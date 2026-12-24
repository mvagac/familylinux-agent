//! Process events from the kernel: the netlink proc connector (`CN_PROC`). Needs root (CAP_NET_ADMIN).
//!
//! The messages are C structs (`linux/connector.h`, `linux/cn_proc.h`) in native byte order. They are
//! parsed from bytes, without `unsafe`.

use std::io;
use std::time::Duration;

use netlink_sys::{
    AsyncSocket, AsyncSocketExt, SocketAddr, TokioSocket, protocols::NETLINK_CONNECTOR,
};

const CN_IDX_PROC: u32 = 1;
const CN_VAL_PROC: u32 = 1;
const PROC_CN_MCAST_LISTEN: u32 = 1;
const NLMSG_DONE: u16 = 3;
const NLMSG_HEADER: usize = 16;
const CN_MSG_HEADER: usize = 20;

const PROC_EVENT_NONE: u32 = 0;
const PROC_EVENT_FORK: u32 = 0x1;
const PROC_EVENT_EXEC: u32 = 0x2;
const PROC_EVENT_UID: u32 = 0x4;
const PROC_EVENT_COMM: u32 = 0x200;
const PROC_EVENT_EXIT: u32 = 0x8000_0000;

/// The events the tracker uses. `pid` is the thread id, `tgid` the process id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcEvent {
    /// The answer to the listen request; `err` 0 means it worked.
    Ack {
        err: u32,
    },
    Fork {
        parent_tgid: u32,
        child_pid: u32,
        child_tgid: u32,
    },
    Exec {
        pid: u32,
        tgid: u32,
    },
    /// The process changed its uid (setuid, su).
    Uid {
        pid: u32,
        tgid: u32,
    },
    /// The process renamed itself (`prctl(PR_SET_NAME)`).
    Comm {
        pid: u32,
        tgid: u32,
    },
    Exit {
        pid: u32,
        tgid: u32,
    },
}

pub struct ProcEvents {
    socket: TokioSocket,
}

impl ProcEvents {
    /// Subscribes to process events. Fails without root.
    pub async fn subscribe() -> io::Result<Self> {
        let mut socket = TokioSocket::new(NETLINK_CONNECTOR)?;
        socket.socket_mut().bind(&SocketAddr::new(0, CN_IDX_PROC))?;
        // a burst of events (a build, a fork bomb) must not overflow too easily
        let _ = socket.socket_ref().set_rx_buf_sz(4 * 1024 * 1024);
        let mut address = SocketAddr::new(0, 0);
        socket.socket_ref().get_address(&mut address)?;
        socket.send(&listen_message(address.port_number())).await?;

        let mut events = Self { socket };
        // the kernel answers the listen request with an ack (EPERM without root)
        let ack = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                for event in events.next_batch().await? {
                    if let ProcEvent::Ack { err } = event {
                        return Ok::<u32, io::Error>(err);
                    }
                }
            }
        })
        .await
        .map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "no answer from the proc connector")
        })??;
        if ack != 0 {
            return Err(io::Error::from_raw_os_error(ack as i32));
        }
        Ok(events)
    }

    /// The next datagram's events. An error of kind `ENOBUFS` means events were lost.
    pub async fn next_batch(&mut self) -> io::Result<Vec<ProcEvent>> {
        let (bytes, _) = self.socket.recv_from_full().await?;
        Ok(parse_messages(&bytes))
    }
}

fn listen_message(port: u32) -> Vec<u8> {
    let total = NLMSG_HEADER + CN_MSG_HEADER + 4;
    let mut m = Vec::with_capacity(total);
    // nlmsghdr
    m.extend_from_slice(&(total as u32).to_ne_bytes());
    m.extend_from_slice(&NLMSG_DONE.to_ne_bytes());
    m.extend_from_slice(&0u16.to_ne_bytes()); // flags
    m.extend_from_slice(&0u32.to_ne_bytes()); // seq
    m.extend_from_slice(&port.to_ne_bytes());
    // cn_msg
    m.extend_from_slice(&CN_IDX_PROC.to_ne_bytes());
    m.extend_from_slice(&CN_VAL_PROC.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes()); // seq
    m.extend_from_slice(&0u32.to_ne_bytes()); // ack
    m.extend_from_slice(&4u16.to_ne_bytes()); // len
    m.extend_from_slice(&0u16.to_ne_bytes()); // flags
    m.extend_from_slice(&PROC_CN_MCAST_LISTEN.to_ne_bytes());
    m
}

fn u32_at(b: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(
        b.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

/// Every proc event in a datagram (it may hold several netlink messages).
pub fn parse_messages(mut bytes: &[u8]) -> Vec<ProcEvent> {
    let mut events = Vec::new();
    while let Some(len) = u32_at(bytes, 0) {
        let len = len as usize;
        if len < NLMSG_HEADER || len > bytes.len() {
            break;
        }
        if let Some(event) = parse_proc_event(&bytes[NLMSG_HEADER..len]) {
            events.push(event);
        }
        // messages are aligned to 4 bytes
        let next = (len + 3) & !3;
        bytes = bytes.get(next..).unwrap_or_default();
    }
    events
}

/// One `cn_msg` with a `proc_event` inside.
fn parse_proc_event(cn: &[u8]) -> Option<ProcEvent> {
    if u32_at(cn, 0)? != CN_IDX_PROC || u32_at(cn, 4)? != CN_VAL_PROC {
        return None;
    }
    let ev = cn.get(CN_MSG_HEADER..)?;
    // proc_event: what (u32), cpu (u32), timestamp_ns (u64), then the event data
    let what = u32_at(ev, 0)?;
    let d = |i: usize| u32_at(ev, 16 + 4 * i);
    Some(match what {
        PROC_EVENT_NONE => ProcEvent::Ack { err: d(0)? },
        PROC_EVENT_FORK => ProcEvent::Fork {
            parent_tgid: d(1)?,
            child_pid: d(2)?,
            child_tgid: d(3)?,
        },
        PROC_EVENT_EXEC => ProcEvent::Exec {
            pid: d(0)?,
            tgid: d(1)?,
        },
        PROC_EVENT_UID => ProcEvent::Uid {
            pid: d(0)?,
            tgid: d(1)?,
        },
        PROC_EVENT_COMM => ProcEvent::Comm {
            pid: d(0)?,
            tgid: d(1)?,
        },
        PROC_EVENT_EXIT => ProcEvent::Exit {
            pid: d(0)?,
            tgid: d(1)?,
        },
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A netlink message with a proc event, as the kernel sends it.
    fn message(what: u32, data: &[u32]) -> Vec<u8> {
        let mut ev = Vec::new();
        ev.extend_from_slice(&what.to_ne_bytes());
        ev.extend_from_slice(&0u32.to_ne_bytes()); // cpu
        ev.extend_from_slice(&0u64.to_ne_bytes()); // timestamp
        for v in data {
            ev.extend_from_slice(&v.to_ne_bytes());
        }
        let mut cn = Vec::new();
        cn.extend_from_slice(&CN_IDX_PROC.to_ne_bytes());
        cn.extend_from_slice(&CN_VAL_PROC.to_ne_bytes());
        cn.extend_from_slice(&[0; 8]); // seq, ack
        cn.extend_from_slice(&(ev.len() as u16).to_ne_bytes());
        cn.extend_from_slice(&0u16.to_ne_bytes());
        cn.extend_from_slice(&ev);
        let len = NLMSG_HEADER + cn.len();
        let mut m = Vec::new();
        m.extend_from_slice(&(len as u32).to_ne_bytes());
        m.extend_from_slice(&NLMSG_DONE.to_ne_bytes());
        m.extend_from_slice(&[0; 10]); // flags, seq, pid
        m.extend_from_slice(&cn);
        while m.len() % 4 != 0 {
            m.push(0);
        }
        m
    }

    #[test]
    fn parses_events() {
        let mut bytes = message(PROC_EVENT_EXEC, &[42, 42]);
        bytes.extend(message(PROC_EVENT_FORK, &[1, 1, 43, 43]));
        bytes.extend(message(PROC_EVENT_EXIT, &[42, 42, 0, 17, 1, 1]));
        bytes.extend(message(PROC_EVENT_NONE, &[1]));
        bytes.extend(message(0x40, &[42, 42, 100, 100])); // gid change: not used
        assert_eq!(
            parse_messages(&bytes),
            vec![
                ProcEvent::Exec { pid: 42, tgid: 42 },
                ProcEvent::Fork {
                    parent_tgid: 1,
                    child_pid: 43,
                    child_tgid: 43
                },
                ProcEvent::Exit { pid: 42, tgid: 42 },
                ProcEvent::Ack { err: 1 },
            ]
        );
    }

    #[test]
    fn truncated_input_is_safe() {
        let bytes = message(PROC_EVENT_EXEC, &[42, 42]);
        for cut in 0..bytes.len() {
            let _ = parse_messages(&bytes[..cut]);
        }
        assert!(parse_messages(&[]).is_empty());
    }

    #[test]
    fn listen_message_layout() {
        let m = listen_message(7);
        assert_eq!(m.len(), 40);
        assert_eq!(u32_at(&m, 0), Some(40));
        assert_eq!(u32_at(&m, 12), Some(7));
        assert_eq!(u32_at(&m, 16), Some(CN_IDX_PROC));
        assert_eq!(u32_at(&m, 36), Some(PROC_CN_MCAST_LISTEN));
    }
}
