//! DNS proxy: one port per child on 127.0.0.1 and ::1 (`port(index)`). The network controller redirects
//! the child's DNS there (`network.rs`). Per query, in this order:
//! 1. internet off now → blocked;
//! 2. Firefox's DoH canary → NXDOMAIN (Firefox then keeps DoH off), known DoH hostnames → blocked;
//! 3. the parent's allow list → let through; the parent's block list → blocked;
//!    whitelist mode: anything else → blocked;
//! 4. SafeSearch: Google, YouTube, Bing and DuckDuckGo answer with the addresses of their safe variants;
//! 5. everything else goes to the upstream (a family resolver by default, which filters categories).
//!
//! Blocked names get 0.0.0.0 / :: (fails fast in browsers). The proxy's own upstream queries carry
//! `network::OWN_MARK`, so they are never redirected back to it.
//!
//! Each answered name is counted per child and day for the reports (`DnsHit`, kept by the store).
//!
//! Not implemented yet: public blocklists and allow bundles (from the server's catalog).

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Context;
use familylinux_common::clock;
use familylinux_common::policy::{ChildPolicy, FilterMode, InternetPolicy, Upstream};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::{debug, error, info, warn};

use crate::dnsmsg::{self, Question, TYPE_A, TYPE_AAAA};
use crate::network::OWN_MARK;
use crate::state::{AgentState, Shutdown};
use crate::store::DnsHit;

/// The first child's port; the next child gets the next one.
const PORT_BASE: u16 = 5301;
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(2);
/// How long a start waits for its port to be free.
const BIND_PATIENCE: Duration = Duration::from_secs(2);
/// After a failed start (a port still in use), the next try.
const START_RETRY: Duration = Duration::from_secs(1);
const TCP_IDLE: Duration = Duration::from_secs(10);
/// Queries answered at the same time per child; more are dropped (the client retries).
const MAX_IN_FLIGHT: usize = 256;
/// TTL of the SafeSearch answers.
const SAFE_TTL: u32 = 300;

/// Firefox turns off its automatic DoH when this name does not resolve.
const DOH_CANARY: &str = "use-application-dns.net";

/// DoH/DoT resolvers a browser or app could use to get around the proxy (subdomains included).
/// The server will ship this list later; their addresses are blocked by `network.rs`.
const DOH_HOSTS: &[&str] = &[
    "dns.google",
    "dns.google.com",
    "cloudflare-dns.com",
    "one.one.one.one",
    "dns.quad9.net",
    "doh.opendns.com",
    "dns.nextdns.io",
    "dns.adguard.com",
    "dns.adguard-dns.com",
    "doh.cleanbrowsing.org",
    "dns.mullvad.net",
    "doh.mullvad.net",
    "dns.controld.com",
    "freedns.controld.com",
];

/// Always reachable in whitelist mode.
const ALWAYS_ALLOWED: &[&str] = &["familylinux.org"];

/// Name (and subdomains, for entries starting with a dot) → safe variant.
const SAFE_SEARCH: &[(&str, &str)] = &[
    ("www.youtube.com", "restrictmoderate.youtube.com"),
    ("m.youtube.com", "restrictmoderate.youtube.com"),
    ("youtubei.googleapis.com", "restrictmoderate.youtube.com"),
    ("youtube.googleapis.com", "restrictmoderate.youtube.com"),
    ("www.youtube-nocookie.com", "restrictmoderate.youtube.com"),
    ("bing.com", "strict.bing.com"),
    ("www.bing.com", "strict.bing.com"),
    ("duckduckgo.com", "safe.duckduckgo.com"),
    ("www.duckduckgo.com", "safe.duckduckgo.com"),
];
const GOOGLE_SAFE: &str = "forcesafesearch.google.com";

/// The proxy port of the child at this position in the policy.
pub fn port(index: usize) -> u16 {
    PORT_BASE.saturating_add(u16::try_from(index).unwrap_or(u16::MAX))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Forward,
    Block(&'static str),
    NxDomain(&'static str),
    SafeSearch(&'static str),
}

/// The reason the learning mode can override (`crate::learn`); every other block stays.
pub const NOT_ON_WHITELIST: &str = "not on the whitelist";

/// The decision part, without sockets.
#[derive(Debug, Clone)]
pub struct Filter {
    mode: FilterMode,
    allow: Vec<String>,
    block: Vec<String>,
    safe_search: bool,
}

impl Filter {
    pub fn new(child: &ChildPolicy, server_host: Option<&str>) -> Self {
        let clean = |list: &[String]| -> Vec<String> {
            list.iter()
                .map(|d| d.trim().trim_matches('.').to_ascii_lowercase())
                .filter(|d| !d.is_empty())
                .collect()
        };
        let mut allow = clean(&child.dns.allow);
        if child.dns.mode == FilterMode::Whitelist {
            allow.extend(ALWAYS_ALLOWED.iter().map(|d| (*d).to_owned()));
            allow.extend(server_host.map(str::to_owned));
        }
        Self {
            mode: child.dns.mode,
            allow,
            block: clean(&child.dns.block),
            safe_search: child.dns.safe_search,
        }
    }

    pub fn decide(&self, name: &str, internet_allowed: bool) -> Verdict {
        if !internet_allowed {
            return Verdict::Block("internet off");
        }
        if name == DOH_CANARY {
            return Verdict::NxDomain("DoH canary");
        }
        if DOH_HOSTS.iter().any(|d| within(name, d)) {
            return Verdict::Block("DoH resolver");
        }
        let allowed = self.allow.iter().any(|d| within(name, d));
        if !allowed {
            if self.block.iter().any(|d| within(name, d)) {
                return Verdict::Block("block list");
            }
            if self.mode == FilterMode::Whitelist {
                return Verdict::Block(NOT_ON_WHITELIST);
            }
        }
        if self.safe_search {
            if let Some(target) = safe_variant(name) {
                return Verdict::SafeSearch(target);
            }
        }
        Verdict::Forward
    }
}

/// `name` is `domain` or one of its subdomains.
fn within(name: &str, domain: &str) -> bool {
    name == domain
        || (name.len() > domain.len()
            && name.ends_with(domain)
            && name.as_bytes()[name.len() - domain.len() - 1] == b'.')
}

fn safe_variant(name: &str) -> Option<&'static str> {
    if let Some((_, target)) = SAFE_SEARCH.iter().find(|(n, _)| *n == name) {
        return Some(target);
    }
    // google.<tld> and www.google.<tld>, e.g. www.google.sk, google.co.uk (not mail.google.com)
    let rest = name.strip_prefix("www.").unwrap_or(name);
    let tld = rest.strip_prefix("google.")?;
    (!tld.is_empty() && tld.split('.').count() <= 2).then_some(GOOGLE_SAFE)
}

/// One child's proxy.
struct ChildProxy {
    state: Arc<AgentState>,
    child_id: String,
    filter: Filter,
    internet: InternetPolicy,
    upstream: Vec<SocketAddr>,
    in_flight: Arc<Semaphore>,
}

impl ChildProxy {
    async fn handle(&self, query: &[u8], tcp: bool) -> Option<Vec<u8>> {
        let question = dnsmsg::parse_query(query)?;
        let (day, time) = clock::day_and_time();
        let verdict = match self
            .filter
            .decide(&question.name, self.internet.allowed_at(day, time))
        {
            Verdict::Block(NOT_ON_WHITELIST)
                if self.state.learn(&self.child_id, &question.name) =>
            {
                info!(child = %self.child_id, domain = %question.name, "learning: let through");
                Verdict::Forward
            }
            verdict => verdict,
        };
        if !matches!(verdict, Verdict::NxDomain(_)) {
            self.state.log_dns(DnsHit {
                child_id: self.child_id.clone(),
                name: question.name.clone(),
                blocked: matches!(verdict, Verdict::Block(_)),
            });
        }
        match verdict {
            Verdict::Forward => {
                debug!(child = %self.child_id, domain = %question.name, qtype = question.qtype, "query");
                Some(match self.forward(query, question.id, tcp).await {
                    Some(response) => response,
                    None => dnsmsg::answer(query, &question, dnsmsg::RCODE_SERVFAIL, &[]),
                })
            }
            Verdict::Block(reason) => {
                info!(child = %self.child_id, domain = %question.name, reason, "blocked");
                Some(dnsmsg::blocked(query, &question))
            }
            Verdict::NxDomain(reason) => {
                debug!(child = %self.child_id, domain = %question.name, reason, "NXDOMAIN");
                Some(dnsmsg::answer(
                    query,
                    &question,
                    dnsmsg::RCODE_NXDOMAIN,
                    &[],
                ))
            }
            Verdict::SafeSearch(target) => {
                debug!(child = %self.child_id, domain = %question.name, target, "SafeSearch");
                Some(self.safe_search(query, &question, target).await)
            }
        }
    }

    /// Answers with the addresses of `target` under the asked name. Other record types (HTTPS, …) get an
    /// empty answer, so that they cannot point around the safe variant.
    async fn safe_search(&self, query: &[u8], question: &Question, target: &str) -> Vec<u8> {
        if question.qtype != TYPE_A && question.qtype != TYPE_AAAA {
            return dnsmsg::answer(query, question, 0, &[]);
        }
        let id = random_id();
        let records = match dnsmsg::query(id, target, question.qtype) {
            Some(target_query) => self
                .forward(&target_query, id, false)
                .await
                .and_then(|r| dnsmsg::addresses(&r)),
            None => None,
        };
        match records {
            Some(mut records) => {
                records.retain(|r| r.rtype == question.qtype);
                for r in &mut records {
                    r.ttl = r.ttl.min(SAFE_TTL);
                }
                dnsmsg::answer(query, question, 0, &records)
            }
            None => dnsmsg::answer(query, question, dnsmsg::RCODE_SERVFAIL, &[]),
        }
    }

    /// The first valid response of the upstream servers, tried in order.
    async fn forward(&self, query: &[u8], id: u16, tcp: bool) -> Option<Vec<u8>> {
        for server in &self.upstream {
            let attempt = async {
                if tcp {
                    forward_tcp(*server, query).await
                } else {
                    forward_udp(*server, query).await
                }
            };
            match tokio::time::timeout(UPSTREAM_TIMEOUT, attempt).await {
                Ok(Ok(response))
                    if dnsmsg::response_header(&response).map(|(i, _)| i) == Some(id) =>
                {
                    return Some(response);
                }
                Ok(Ok(_)) => debug!(%server, "upstream answered with another id"),
                Ok(Err(e)) => debug!(%server, "upstream failed: {e}"),
                Err(_) => debug!(%server, "upstream timed out"),
            }
        }
        warn!(child = %self.child_id, "no upstream DNS server answered");
        None
    }
}

fn random_id() -> u16 {
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u8(0);
    (hasher.finish() & 0xFFFF) as u16
}

static MARK_WARNED: AtomicBool = AtomicBool::new(false);

/// A socket marked as the agent's own traffic (needs CAP_NET_ADMIN; without it the mark is skipped,
/// which only matters when the agent itself is filtered, i.e. in tests).
fn marked_socket(server: SocketAddr, kind: Type, protocol: Protocol) -> std::io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(server), kind, Some(protocol))?;
    if let Err(e) = socket.set_mark(OWN_MARK)
        && !MARK_WARNED.swap(true, Ordering::Relaxed)
    {
        debug!("cannot mark the upstream sockets: {e}");
    }
    socket.set_nonblocking(true)?;
    Ok(socket)
}

async fn forward_udp(server: SocketAddr, query: &[u8]) -> std::io::Result<Vec<u8>> {
    let std_socket: std::net::UdpSocket = marked_socket(server, Type::DGRAM, Protocol::UDP)?.into();
    let socket = UdpSocket::from_std(std_socket)?;
    socket.connect(server).await?;
    socket.send(query).await?;
    let mut buffer = vec![0; 65_535];
    let n = socket.recv(&mut buffer).await?;
    buffer.truncate(n);
    Ok(buffer)
}

async fn forward_tcp(server: SocketAddr, query: &[u8]) -> std::io::Result<Vec<u8>> {
    let std_stream: std::net::TcpStream =
        marked_socket(server, Type::STREAM, Protocol::TCP)?.into();
    let mut stream = TcpSocket::from_std_stream(std_stream)
        .connect(server)
        .await?;
    write_framed(&mut stream, query).await?;
    read_framed(&mut stream).await
}

async fn write_framed(stream: &mut TcpStream, message: &[u8]) -> std::io::Result<()> {
    let length = u16::try_from(message.len()).map_err(|_| std::io::ErrorKind::InvalidInput)?;
    let mut framed = Vec::with_capacity(message.len() + 2);
    framed.extend_from_slice(&length.to_be_bytes());
    framed.extend_from_slice(message);
    stream.write_all(&framed).await
}

async fn read_framed(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let length = stream.read_u16().await?;
    let mut message = vec![0; usize::from(length)];
    stream.read_exact(&mut message).await?;
    Ok(message)
}

/// The resolvers in `/etc/resolv.conf` (read when the proxy starts).
fn system_resolvers() -> Vec<SocketAddr> {
    std::fs::read_to_string("/etc/resolv.conf")
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver"))
        .filter_map(|ip| ip.trim().parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, 53))
        .collect()
}

/// The server's host name, allowed even by a whitelist (the enrolled server, or the configured one).
pub fn server_host(state: &AgentState) -> Option<String> {
    let enrolled = state
        .uplink
        .credentials
        .borrow()
        .as_ref()
        .map(|c| c.server.clone());
    host_of(
        enrolled
            .or_else(|| state.config.server_url.clone())?
            .as_str(),
    )
}

fn host_of(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let host = rest.split(['/', ':']).next()?;
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

pub async fn run(state: Arc<AgentState>, mut shutdown: Shutdown) -> anyhow::Result<()> {
    let mut changes = state.policy_changes.subscribe();
    loop {
        let mut servers = JoinSet::new();
        let mut failed = false;
        if let Some(policy) = state.policy() {
            for (index, child) in policy.children.iter().enumerate() {
                if let Err(e) = start(&mut servers, &state, child, port(index)).await {
                    // the child's DNS stays redirected to a closed port: no DNS (fail closed) until a retry works
                    error!(child = %child.child_id, "cannot start the DNS proxy: {e:#}");
                    failed = true;
                }
            }
        }
        tokio::select! {
            _ = shutdown.wait() => return Ok(()),
            changed = changes.changed() => {
                if changed.is_err() {
                    return Ok(());
                }
                info!("the policy changed, restarting the DNS proxy");
            }
            _ = tokio::time::sleep(START_RETRY), if failed => info!("starting the DNS proxy again"),
        }
        // also ends the queries in flight: they hold the sockets, which must be free for the next start
        servers.shutdown().await;
    }
}

async fn start(
    servers: &mut JoinSet<()>,
    state: &Arc<AgentState>,
    child: &ChildPolicy,
    port: u16,
) -> anyhow::Result<()> {
    let upstream = match child.dns.upstream().map_err(anyhow::Error::msg)? {
        Upstream::System => system_resolvers(),
        Upstream::Servers(servers) => servers,
    };
    if upstream.is_empty() {
        anyhow::bail!("no upstream DNS server");
    }
    let proxy = Arc::new(ChildProxy {
        state: state.clone(),
        child_id: child.child_id.clone(),
        filter: Filter::new(child, server_host(state).as_deref()),
        internet: child.internet.clone(),
        upstream,
        in_flight: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
    });
    let mut bound = 0;
    for ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        let address = SocketAddr::new(ip, port);
        match bind(address).await {
            Ok((udp, tcp)) => {
                servers.spawn(serve_udp(proxy.clone(), udp));
                servers.spawn(serve_tcp(proxy.clone(), tcp));
                bound += 1;
            }
            // IPv6 may be turned off; IPv4 must work
            Err(e) if ip.is_ipv6() => debug!(%address, "not listening: {e}"),
            Err(e) => {
                return Err(e).with_context(|| format!("cannot listen on {address}"));
            }
        }
    }
    info!(child = %child.child_id, port, upstream = ?proxy.upstream, listeners = bound, "DNS proxy listening");
    Ok(())
}

/// Binds both sockets of one address. A program the agent starts (`nft`, at the same moment after a policy change)
/// holds copies of the old sockets until its exec is done, so the port may be busy for a moment: tried for up to
/// [`BIND_PATIENCE`].
async fn bind(address: SocketAddr) -> std::io::Result<(UdpSocket, TcpListener)> {
    let deadline = tokio::time::Instant::now() + BIND_PATIENCE;
    loop {
        let result = match UdpSocket::bind(address).await {
            Ok(udp) => TcpListener::bind(address).await.map(|tcp| (udp, tcp)),
            Err(e) => Err(e),
        };
        match result {
            Err(e)
                if e.kind() == std::io::ErrorKind::AddrInUse
                    && tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            result => return result,
        }
    }
}

/// Only this task holds the socket (queries hand their answers back), so that it is free for the next start as
/// soon as this task ends.
async fn serve_udp(proxy: Arc<ChildProxy>, socket: UdpSocket) {
    let mut buffer = vec![0; 4096];
    let mut queries = JoinSet::new();
    loop {
        tokio::select! {
            received = socket.recv_from(&mut buffer) => {
                let (n, peer) = match received {
                    Ok(received) => received,
                    Err(e) => {
                        debug!("receiving a query failed: {e}");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                };
                let Ok(permit) = proxy.in_flight.clone().try_acquire_owned() else {
                    continue;
                };
                let query = buffer[..n].to_vec();
                let proxy = proxy.clone();
                queries.spawn(async move {
                    let response = proxy.handle(&query, false).await;
                    drop(permit);
                    response.map(|r| (r, peer))
                });
            }
            Some(done) = queries.join_next() => {
                if let Ok(Some((response, peer))) = done {
                    let _ = socket.send_to(&response, peer).await;
                }
            }
        }
    }
}

async fn serve_tcp(proxy: Arc<ChildProxy>, listener: TcpListener) {
    let mut connections = JoinSet::new();
    loop {
        while connections.try_join_next().is_some() {}
        let Ok((mut stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(10)).await;
            continue;
        };
        let proxy = proxy.clone();
        connections.spawn(async move {
            while let Ok(Ok(query)) = tokio::time::timeout(TCP_IDLE, read_framed(&mut stream)).await
            {
                let Ok(_permit) = proxy.in_flight.clone().try_acquire_owned() else {
                    break;
                };
                let Some(response) = proxy.handle(&query, true).await else {
                    break;
                };
                if write_framed(&mut stream, &response).await.is_err() {
                    break;
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use familylinux_common::policy::Policy;

    fn filter(dns: &str) -> Filter {
        let json = format!(
            r#"{{"version":1,"timezone":"UTC","children":[{{"childId":"a","uids":[1001],"dns":{dns}}}]}}"#
        );
        let policy = Policy::from_json(&json).expect("valid policy");
        Filter::new(&policy.children[0], Some("example.org"))
    }

    #[test]
    fn subdomains() {
        assert!(within("tiktok.com", "tiktok.com"));
        assert!(within("www.tiktok.com", "tiktok.com"));
        assert!(!within("nottiktok.com", "tiktok.com"));
        assert!(!within("com", "tiktok.com"));
    }

    #[test]
    fn blocklist_mode() {
        let f = filter(r#"{"block":["TikTok.com."],"allow":["ok.tiktok.com"]}"#);
        assert_eq!(f.decide("example.com", true), Verdict::Forward);
        assert_eq!(
            f.decide("vm.tiktok.com", true),
            Verdict::Block("block list")
        );
        assert_eq!(f.decide("ok.tiktok.com", true), Verdict::Forward);
        assert_eq!(
            f.decide("example.com", false),
            Verdict::Block("internet off")
        );
        assert_eq!(
            f.decide("use-application-dns.net", true),
            Verdict::NxDomain("DoH canary")
        );
        assert_eq!(
            f.decide("mozilla.cloudflare-dns.com", true),
            Verdict::Block("DoH resolver")
        );
    }

    #[test]
    fn whitelist_mode() {
        let f = filter(r#"{"mode":"whitelist","allow":["wikipedia.org"],"safeSearch":false}"#);
        assert_eq!(f.decide("sk.wikipedia.org", true), Verdict::Forward);
        assert_eq!(f.decide("familylinux.org", true), Verdict::Forward);
        assert_eq!(f.decide("example.org", true), Verdict::Forward);
        assert_eq!(
            f.decide("example.com", true),
            Verdict::Block("not on the whitelist")
        );
    }

    #[test]
    fn safe_search() {
        let f = filter("{}");
        assert_eq!(
            f.decide("www.google.sk", true),
            Verdict::SafeSearch(GOOGLE_SAFE)
        );
        assert_eq!(
            f.decide("google.co.uk", true),
            Verdict::SafeSearch(GOOGLE_SAFE)
        );
        assert_eq!(f.decide("mail.google.com", true), Verdict::Forward);
        assert_eq!(f.decide("www.googleapis.com", true), Verdict::Forward);
        assert_eq!(
            f.decide("www.youtube.com", true),
            Verdict::SafeSearch("restrictmoderate.youtube.com")
        );
        assert_eq!(
            f.decide("www.bing.com", true),
            Verdict::SafeSearch("strict.bing.com")
        );
        let off = filter(r#"{"safeSearch":false}"#);
        assert_eq!(off.decide("www.google.sk", true), Verdict::Forward);
    }

    #[test]
    fn ports_follow_the_policy_order() {
        assert_eq!(port(0), 5301);
        assert_eq!(port(2), 5303);
    }

    #[test]
    fn server_hosts() {
        assert_eq!(
            host_of("https://FamilyLinux.org:8443/x"),
            Some("familylinux.org".into())
        );
        assert_eq!(host_of("http://localhost"), Some("localhost".into()));
    }
}
