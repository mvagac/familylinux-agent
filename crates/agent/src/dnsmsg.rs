//! The little of the DNS wire format (RFC 1035) the proxy needs: the question of a query, building
//! answers, and the A/AAAA records of a response. Queries come from the child's programs and responses from
//! the network, so every read is bounds-checked and anything odd is refused.

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;
const HEADER: usize = 12;
const MAX_NAME: usize = 255;
/// The answer section starts with a pointer to the question's name at offset 12.
const NAME_POINTER: [u8; 2] = [0xC0, 0x0C];

pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub id: u16,
    /// Lower case, without the trailing dot; the root is "".
    pub name: String,
    pub qtype: u16,
    /// The query up to the end of the question (header and question), copied into answers.
    end: usize,
}

/// One A or AAAA record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    pub rtype: u16,
    pub ttl: u32,
    pub data: Vec<u8>,
}

/// The question of a standard query with exactly one question.
pub fn parse_query(packet: &[u8]) -> Option<Question> {
    if packet.len() < HEADER {
        return None;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let is_response = flags & 0x8000 != 0;
    let opcode = (flags >> 11) & 0xF;
    let questions = u16::from_be_bytes([packet[4], packet[5]]);
    if is_response || opcode != 0 || questions != 1 {
        return None;
    }
    let (name, at) = read_query_name(packet, HEADER)?;
    let qtype = u16::from_be_bytes([*packet.get(at)?, *packet.get(at + 1)?]);
    let qclass = u16::from_be_bytes([*packet.get(at + 2)?, *packet.get(at + 3)?]);
    if qclass != CLASS_IN {
        return None;
    }
    Some(Question {
        id: u16::from_be_bytes([packet[0], packet[1]]),
        name,
        qtype,
        end: at + 4,
    })
}

/// A name in a query: plain labels, no compression.
fn read_query_name(packet: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    loop {
        let length = usize::from(*packet.get(at)?);
        at += 1;
        if length == 0 {
            break;
        }
        if length > 63 {
            return None;
        }
        let label = packet.get(at..at + length)?;
        at += length;
        if !name.is_empty() {
            name.push('.');
        }
        name.extend(label.iter().map(|b| char::from(b.to_ascii_lowercase())));
        if name.len() > MAX_NAME {
            return None;
        }
    }
    Some((name, at))
}

/// An answer to `query` with these records (all with the question's name), or an error code.
pub fn answer(query: &[u8], question: &Question, rcode: u8, records: &[Address]) -> Vec<u8> {
    let mut out = Vec::with_capacity(question.end + records.len() * 28);
    out.extend_from_slice(&query[..question.end]);
    // QR, keep opcode and RD, RA, no AD/CD
    let rd = query[2] & 0x01;
    out[2] = 0x80 | rd;
    out[3] = 0x80 | (rcode & 0x0F);
    let count = u16::try_from(records.len()).unwrap_or(0);
    out[6..8].copy_from_slice(&count.to_be_bytes());
    // no authority or additional records (also drops the client's EDNS record)
    out[8..12].fill(0);
    for record in records.iter().take(usize::from(count)) {
        out.extend_from_slice(&NAME_POINTER);
        out.extend_from_slice(&record.rtype.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&record.ttl.to_be_bytes());
        out.extend_from_slice(&u16::try_from(record.data.len()).unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&record.data);
    }
    out
}

/// The "blocked" answer: 0.0.0.0 for A, :: for AAAA, no records for other types.
pub fn blocked(query: &[u8], question: &Question) -> Vec<u8> {
    let record = match question.qtype {
        TYPE_A => Some(vec![0; 4]),
        TYPE_AAAA => Some(vec![0; 16]),
        _ => None,
    };
    let records: Vec<Address> = record
        .map(|data| Address {
            rtype: question.qtype,
            ttl: 60,
            data,
        })
        .into_iter()
        .collect();
    answer(query, question, 0, &records)
}

/// A query for `name` (recursion desired).
pub fn query(id: u16, name: &str, qtype: u16) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(HEADER + name.len() + 6);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.').filter(|l| !l.is_empty()) {
        let length = u8::try_from(label.len()).ok().filter(|l| *l <= 63)?;
        out.push(length);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    Some(out)
}

/// The id and response code of a response.
pub fn response_header(packet: &[u8]) -> Option<(u16, u8)> {
    if packet.len() < HEADER || packet[2] & 0x80 == 0 {
        return None;
    }
    Some((u16::from_be_bytes([packet[0], packet[1]]), packet[3] & 0x0F))
}

/// The A and AAAA records in the answer section of a response (CNAMEs are followed by the resolver, so
/// the addresses at the end of the chain are there too).
pub fn addresses(packet: &[u8]) -> Option<Vec<Address>> {
    response_header(packet)?;
    let questions = u16::from_be_bytes([packet[4], packet[5]]);
    let answers = u16::from_be_bytes([packet[6], packet[7]]);
    let mut at = HEADER;
    for _ in 0..questions {
        at = skip_name(packet, at)? + 4;
    }
    let mut out = Vec::new();
    for _ in 0..answers {
        at = skip_name(packet, at)?;
        let fixed = packet.get(at..at + 10)?;
        let rtype = u16::from_be_bytes([fixed[0], fixed[1]]);
        let class = u16::from_be_bytes([fixed[2], fixed[3]]);
        let ttl = u32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]);
        let length = usize::from(u16::from_be_bytes([fixed[8], fixed[9]]));
        at += 10;
        let data = packet.get(at..at + length)?;
        at += length;
        let expected = match rtype {
            TYPE_A => 4,
            TYPE_AAAA => 16,
            _ => continue,
        };
        if class == CLASS_IN && length == expected {
            out.push(Address {
                rtype,
                ttl,
                data: data.to_vec(),
            });
        }
    }
    Some(out)
}

/// The offset after a name in a response; a pointer ends the name.
fn skip_name(packet: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let length = *packet.get(at)?;
        match length {
            0 => return Some(at + 1),
            l if l & 0xC0 == 0xC0 => {
                packet.get(at + 1)?;
                return Some(at + 2);
            }
            l if l <= 63 => at += 1 + usize::from(l),
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_query_it_built() {
        let packet = query(0x1234, "WWW.Example.com.", TYPE_AAAA).expect("query");
        let q = parse_query(&packet).expect("parses");
        assert_eq!(q.id, 0x1234);
        assert_eq!(q.name, "www.example.com");
        assert_eq!(q.qtype, TYPE_AAAA);
        assert_eq!(q.end, packet.len());
    }

    #[test]
    fn refuses_odd_queries() {
        assert!(parse_query(&[0; 5]).is_none());
        let mut response = query(1, "a.b", TYPE_A).expect("query");
        response[2] |= 0x80;
        assert!(parse_query(&response).is_none());
        let mut truncated = query(1, "example.com", TYPE_A).expect("query");
        truncated.truncate(20);
        assert!(parse_query(&truncated).is_none());
        let mut pointer = query(1, "a", TYPE_A).expect("query");
        pointer[12] = 0xC0;
        assert!(parse_query(&pointer).is_none());
    }

    #[test]
    fn blocked_answers() {
        let packet = query(7, "tiktok.com", TYPE_A).expect("query");
        let q = parse_query(&packet).expect("parses");
        let a = blocked(&packet, &q);
        assert_eq!(response_header(&a), Some((7, 0)));
        let records = addresses(&a).expect("addresses");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].data, vec![0; 4]);

        let packet = query(8, "tiktok.com", 65).expect("query");
        let q = parse_query(&packet).expect("parses");
        assert_eq!(addresses(&blocked(&packet, &q)), Some(vec![]));
    }

    #[test]
    fn reads_addresses_behind_compressed_names() {
        // response for www.example.com: CNAME to example.com (pointer), then A 93.184.215.14
        let mut packet = query(9, "www.example.com", TYPE_A).expect("query");
        packet[2] = 0x81;
        packet[3] = 0x80;
        packet[7] = 2;
        packet.extend_from_slice(&[0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xC0, 16]);
        packet.extend_from_slice(&[0xC0, 16, 0, 1, 0, 1, 0, 0, 1, 0, 0, 4, 93, 184, 215, 14]);
        let records = addresses(&packet).expect("addresses");
        assert_eq!(
            records,
            vec![Address {
                rtype: TYPE_A,
                ttl: 256,
                data: vec![93, 184, 215, 14]
            }]
        );
        packet.truncate(packet.len() - 2);
        assert!(addresses(&packet).is_none());
    }

    #[test]
    fn nxdomain() {
        let packet = query(3, "use-application-dns.net", TYPE_A).expect("query");
        let q = parse_query(&packet).expect("parses");
        let a = answer(&packet, &q, RCODE_NXDOMAIN, &[]);
        assert_eq!(response_header(&a), Some((3, RCODE_NXDOMAIN)));
    }
}
