//! Uplink: the connection to the server (`docs/protocol.md`). Enrollment with a pairing code, the device's
//! credentials (root only, in the state directory), and one WebSocket with `hello`, a `heartbeat` every 30 s and
//! reconnects with backoff.
//!
//! The server sends the policy (`policy.update`, stored in the policy file so it holds offline) and commands
//! (grant time, lock, log out, lock test, message, whitelist learning); the agent sends daily reports, tamper
//! reports and redeemed offline codes, kept while offline.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use familylinux_common::ipc::{ChildAction, IpcRequest, IpcResponse, LearnAction};
use familylinux_common::policy::Policy;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::{self, Message, client::IntoClientRequest, http};
use tracing::{debug, info, warn};

use crate::state::{AgentState, Shutdown};

const CREDENTIALS_FILE: &str = "server.json";
/// The heartbeat after a command or a policy: once the balance is recomputed (the accountant ticks every second).
const AFTER_COMMAND: Duration = Duration::from_millis(1500);
const HEARTBEAT: Duration = Duration::from_secs(30);
/// How often changed daily reports go to the server (`report.day`); the first tick sends the last days.
const REPORTS: Duration = Duration::from_secs(5 * 60);
/// Days sent after connecting: what happened while offline (the server keeps the newest of each day).
const REPORT_BACKFILL_DAYS: i64 = 7;
/// The server answers every message; this long without anything from it means the connection is dead.
const SILENCE_LIMIT: Duration = Duration::from_secs(90);
const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(60);
const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// What `familylinux enroll` stored: the server and this computer's identity there.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Credentials {
    pub server: String,
    pub device_id: String,
    pub device_secret: String,
}

/// The secret stays out of logs.
impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("server", &self.server)
            .field("device_id", &self.device_id)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct LinkStatus {
    pub connected: bool,
    /// Why the last attempt failed (cleared when connected).
    pub error: Option<String>,
}

/// The uplink's part of the agent's state.
#[derive(Debug)]
pub struct Uplink {
    /// `None`: not enrolled (standalone). Replaced by `enroll`; the connection follows.
    pub credentials: watch::Sender<Option<Credentials>>,
    pub status: watch::Sender<LinkStatus>,
    /// Events for the server (e.g. `grant.redeemed`), sent when connected; kept while offline.
    outbox: std::sync::Mutex<std::collections::VecDeque<(&'static str, Value)>>,
    outbox_ready: tokio::sync::Notify,
}

/// Events kept while offline; the oldest go first when there are more.
const OUTBOX: usize = 100;

impl Uplink {
    pub fn new(credentials: Option<Credentials>) -> Self {
        Self {
            credentials: watch::Sender::new(credentials),
            status: watch::Sender::new(LinkStatus::default()),
            outbox: std::sync::Mutex::new(std::collections::VecDeque::new()),
            outbox_ready: tokio::sync::Notify::new(),
        }
    }

    /// Tells the server, now or after reconnecting. Nothing when standalone.
    pub fn send_event(&self, kind: &'static str, payload: Value) {
        if self.credentials.borrow().is_none() {
            return;
        }
        let mut outbox = self.outbox.lock().unwrap_or_else(|e| e.into_inner());
        if outbox.len() >= OUTBOX {
            outbox.pop_front();
        }
        outbox.push_back((kind, payload));
        drop(outbox);
        self.outbox_ready.notify_one();
    }

    fn take_events(&self) -> Vec<(&'static str, Value)> {
        let mut outbox = self.outbox.lock().unwrap_or_else(|e| e.into_inner());
        outbox.drain(..).collect()
    }
}

pub fn credentials_path(state_dir: &Path) -> PathBuf {
    state_dir.join(CREDENTIALS_FILE)
}

/// The stored credentials; `None` if there are none or they cannot be read (logged).
pub fn load_credentials(state_dir: &Path) -> Option<Credentials> {
    let path = credentials_path(state_dir);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            warn!(path = %path.display(), "cannot read the server credentials: {e}");
            return None;
        }
    };
    match serde_json::from_str(&text) {
        Ok(credentials) => Some(credentials),
        Err(e) => {
            warn!(path = %path.display(), "invalid server credentials: {e}");
            None
        }
    }
}

/// The server's base URL: `https://…`, or `http://` only for this computer (development). No user or password in
/// it, no query; without a trailing slash.
pub fn server_base(input: &str) -> Result<String, String> {
    let url = reqwest::Url::parse(input.trim())
        .map_err(|_| format!("not a server address: {input} (e.g. https://familylinux.org)"))?;
    let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    match url.scheme() {
        "https" => {}
        "http" if local => {}
        "http" => return Err("the server must use https (http only for localhost)".into()),
        _ => {
            return Err(format!(
                "not a server address: {input} (e.g. https://familylinux.org)"
            ));
        }
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(format!("not a server address: {input}"));
    }
    if url.host_str().is_none() {
        return Err(format!("not a server address: {input}"));
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

/// `https://host/x` → `wss://host/x/agent/ws`.
fn socket_url(server: &str) -> String {
    let rest = server
        .strip_prefix("https://")
        .map(|r| format!("wss://{r}"))
        .or_else(|| server.strip_prefix("http://").map(|r| format!("ws://{r}")))
        .unwrap_or_else(|| server.to_owned());
    format!("{rest}/agent/ws")
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LocalUser {
    pub uid: u32,
    pub username: String,
}

/// Regular accounts from `/etc/passwd` (uid 1000–59999: not system accounts, not `nobody`).
pub fn parse_passwd(text: &str) -> Vec<LocalUser> {
    let mut users: Vec<LocalUser> = text
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            let uid: u32 = fields.nth(1)?.parse().ok()?;
            ((1000..60000).contains(&uid) && !name.is_empty() && !name.starts_with(['#', '+', '-']))
                .then(|| LocalUser {
                    uid,
                    username: name.to_owned(),
                })
        })
        .collect();
    users.sort_by_key(|u| u.uid);
    users.dedup_by_key(|u| u.uid);
    users
}

fn local_users() -> Vec<LocalUser> {
    std::fs::read_to_string("/etc/passwd")
        .map(|t| parse_passwd(&t))
        .unwrap_or_default()
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|h| h.trim().to_owned())
        .ok()
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "linux".into())
}

/// `PRETTY_NAME` from os-release.
fn os_name() -> String {
    let text = std::fs::read_to_string("/etc/os-release")
        .or_else(|_| std::fs::read_to_string("/usr/lib/os-release"))
        .unwrap_or_default();
    text.lines()
        .find_map(|l| l.strip_prefix("PRETTY_NAME="))
        .map(|v| v.trim_matches('"').to_owned())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "Linux".into())
}

fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|b| b.trim().to_owned())
        .unwrap_or_default()
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Enrolled {
    device_id: String,
    device_secret: String,
}

/// `familylinux enroll`: registers this computer with the code, stores the credentials and connects. The answer
/// for the CLI, or why it failed.
pub async fn enroll(state: &AgentState, code: &str, server: &str) -> Result<String, String> {
    let server = server_base(server)?;
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if code.is_empty() || code.len() > 20 {
        return Err("the code is the 8 characters shown on the website, e.g. ABCD-EFGH".into());
    }
    let client = reqwest::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .user_agent(format!("familylinux-agent/{VERSION}"))
        .build()
        .map_err(|e| format!("cannot start an HTTP client: {e}"))?;
    let body = json!({
        "code": code,
        "hostname": hostname(),
        "os": os_name(),
        "agentVersion": VERSION,
        "users": local_users(),
    });
    let response = client
        .post(format!("{server}/api/agent/enroll"))
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("cannot reach {server}: {}", error_chain(&e)))?;
    let status = response.status();
    if !status.is_success() {
        // the server's Problem Details: a message meant for people
        let detail = response
            .json::<Value>()
            .await
            .ok()
            .and_then(|v| v.get("detail").and_then(Value::as_str).map(str::to_owned));
        return Err(match detail {
            Some(detail) => detail,
            None => format!("the server refused the code (HTTP {})", status.as_u16()),
        });
    }
    let enrolled: Enrolled = response
        .json()
        .await
        .map_err(|e| format!("unexpected answer from the server: {e}"))?;
    let credentials = Credentials {
        server: server.clone(),
        device_id: enrolled.device_id,
        device_secret: enrolled.device_secret,
    };
    save_credentials(&state.config.state_dir, &credentials).map_err(|e| {
        format!(
            "cannot save the credentials in {}: {e}",
            state.config.state_dir.display()
        )
    })?;
    let replaced = state
        .uplink
        .credentials
        .send_replace(Some(credentials.clone()));
    // the DNS filters allow the server's host even with a whitelist: rebuild them
    state.policy_changes.send_modify(|n| *n += 1);
    info!(server, device = credentials.device_id, "enrolled");
    let mut message = format!(
        "This computer is now connected to {server}. On the website, choose which accounts belong to which child."
    );
    if let Some(old) = replaced.filter(|old| old.device_id != credentials.device_id) {
        message.push_str(&format!(
            "\nIt was connected before (to {}); remove the old computer there.",
            old.server
        ));
    }
    Ok(message)
}

/// `familylinux unenroll`: forgets the server (the device stays listed there until a parent removes it).
pub fn unenroll(state: &AgentState) -> Result<String, String> {
    let path = credentials_path(&state.config.state_dir);
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("cannot remove {}: {e}", path.display())),
    }
    match state.uplink.credentials.send_replace(None) {
        Some(old) => {
            info!(server = old.server, "unenrolled");
            Ok(format!(
                "Disconnected from {}. The computer runs standalone now; remove it on the website too.",
                old.server
            ))
        }
        None => Ok("This computer was not connected to a server.".into()),
    }
}

fn save_credentials(state_dir: &Path, credentials: &Credentials) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::create_dir_all(state_dir)?;
    let path = credentials_path(state_dir);
    let temporary = path.with_extension("tmp");
    let _ = std::fs::remove_file(&temporary);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    file.write_all(serde_json::to_string_pretty(credentials)?.as_bytes())?;
    file.sync_all()?;
    std::fs::rename(&temporary, &path)
}

fn error_chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(e) = source {
        // many errors repeat their source in their own text
        let part = e.to_string();
        if !text.contains(&part) {
            text.push_str(": ");
            text.push_str(&part);
        }
        source = e.source();
    }
    text
}

/// Connects whenever there are credentials, and again after every failure (with backoff).
pub async fn run(state: Arc<AgentState>, mut shutdown: Shutdown) -> anyhow::Result<()> {
    let missing = state.uplink.credentials.borrow().is_none();
    if missing {
        if let Some(stored) = load_credentials(&state.config.state_dir) {
            state.uplink.credentials.send_replace(Some(stored));
        }
    }
    let mut credentials_rx = state.uplink.credentials.subscribe();
    let mut backoff = BACKOFF_MIN;
    loop {
        let current = credentials_rx.borrow_and_update().clone();
        let Some(credentials) = current else {
            state.uplink.status.send_replace(LinkStatus::default());
            tokio::select! {
                _ = shutdown.wait() => return Ok(()),
                changed = credentials_rx.changed() => if changed.is_err() { return Ok(()) },
            }
            continue;
        };
        let started = Instant::now();
        let outcome = tokio::select! {
            _ = shutdown.wait() => return Ok(()),
            _ = credentials_rx.changed() => {
                debug!("credentials changed, reconnecting");
                backoff = BACKOFF_MIN;
                continue;
            }
            outcome = session(state.clone(), &credentials) => outcome,
        };
        if started.elapsed() > Duration::from_secs(60) {
            backoff = BACKOFF_MIN;
        }
        let error = match outcome {
            Ok(()) => "the server closed the connection".to_owned(),
            Err(Failure {
                refused: true,
                message,
            }) => {
                // removed on the website (the answer comes from the server itself: TLS, or localhost): standalone
                // again, keeping the policy it has; a parent who wants it back enrolls it with a new code
                warn!(
                    server = credentials.server,
                    "{message}: unenrolling, the computer runs standalone now"
                );
                if let Err(e) = unenroll(&state) {
                    warn!("{e}");
                    backoff = BACKOFF_MAX;
                } else {
                    backoff = BACKOFF_MIN;
                    continue;
                }
                message
            }
            Err(Failure { message, .. }) => message,
        };
        state.uplink.status.send_replace(LinkStatus {
            connected: false,
            error: Some(error.clone()),
        });
        let delay = jitter(backoff);
        info!(
            server = credentials.server,
            "not connected: {error}; again in {:.1} s",
            delay.as_secs_f32()
        );
        tokio::select! {
            _ = shutdown.wait() => return Ok(()),
            _ = credentials_rx.changed() => { backoff = BACKOFF_MIN; continue; }
            _ = tokio::time::sleep(delay) => {}
        }
        backoff = (backoff * 2).min(BACKOFF_MAX);
    }
}

/// ±20 %, from the clock (good enough to spread reconnects; no random generator needed).
fn jitter(delay: Duration) -> Duration {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let factor = 0.8 + f64::from(nanos % 1000) / 1000.0 * 0.4;
    delay.mul_f64(factor)
}

/// One connection, until it breaks: `Ok` when the server closed it, otherwise why it failed.
/// Why a connection ended; `refused`: the server does not accept this device any more (removed on the website),
/// so the agent unenrolls.
struct Failure {
    message: String,
    refused: bool,
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self {
            message,
            refused: false,
        }
    }
}

impl From<&str> for Failure {
    fn from(message: &str) -> Self {
        message.to_owned().into()
    }
}

impl Failure {
    fn refused(message: &str) -> Self {
        Self {
            message: message.into(),
            refused: true,
        }
    }
}

async fn session(state: Arc<AgentState>, credentials: &Credentials) -> Result<(), Failure> {
    let mut request = socket_url(&credentials.server)
        .into_client_request()
        .map_err(|e| format!("invalid server address: {e}"))?;
    let authorization = format!(
        "Device {} {}",
        credentials.device_id, credentials.device_secret
    );
    request.headers_mut().insert(
        http::header::AUTHORIZATION,
        http::HeaderValue::from_str(&authorization)
            .map_err(|_| "invalid device credentials".to_owned())?,
    );
    request.headers_mut().insert(
        http::header::USER_AGENT,
        http::HeaderValue::from_str(&format!("familylinux-agent/{VERSION}")).expect("ASCII"),
    );
    let connect = tokio_tungstenite::connect_async(request);
    let (mut socket, _) = match tokio::time::timeout(HTTP_TIMEOUT, connect).await {
        Err(_) => return Err("the server did not answer".into()),
        Ok(Err(tungstenite::Error::Http(response)))
            if response.status() == http::StatusCode::UNAUTHORIZED =>
        {
            return Err(Failure::refused(
                "the server does not know this computer (removed on the website? enroll it again)",
            ));
        }
        Ok(Err(e)) => return Err(format!("cannot connect: {}", error_chain(&e)).into()),
        Ok(Ok(connected)) => connected,
    };
    info!(server = credentials.server, "connected");
    state.uplink.status.send_replace(LinkStatus {
        connected: true,
        error: None,
    });
    let started = Instant::now();
    // answers to the server (policy and command results), from tasks running the commands
    let (replies, mut outgoing) = mpsc::channel::<(&'static str, Value)>(16);
    socket
        .send(Message::text(envelope("hello", hello(&state), started)))
        .await
        .map_err(|e| format!("connection lost: {e}"))?;
    // the first tick is immediate: the website shows the children's status right after connecting
    let mut heartbeat = tokio::time::interval(HEARTBEAT);
    let mut last_heard = Instant::now();
    let mut reports = tokio::time::interval(REPORTS);
    reports.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut sent_reports = SentReports::default();
    loop {
        tokio::select! {
            _ = reports.tick() => {
                for payload in sent_reports.changed(&state) {
                    socket
                        .send(Message::text(envelope("report.day", payload, started)))
                        .await
                        .map_err(|e| format!("connection lost: {e}"))?;
                }
            }
            _ = heartbeat.tick() => {
                if last_heard.elapsed() > SILENCE_LIMIT {
                    return Err("the server stopped answering".into());
                }
                socket
                    .send(Message::text(envelope("heartbeat", heartbeat_payload(&state), started)))
                    .await
                    .map_err(|e| format!("connection lost: {e}"))?;
            }
            () = state.uplink.outbox_ready.notified() => {
                for (kind, payload) in state.uplink.take_events() {
                    socket
                        .send(Message::text(envelope(kind, payload, started)))
                        .await
                        .map_err(|e| format!("connection lost: {e}"))?;
                }
            }
            Some((kind, payload)) = outgoing.recv() => {
                socket
                    .send(Message::text(envelope(kind, payload, started)))
                    .await
                    .map_err(|e| format!("connection lost: {e}"))?;
                // a command or new rules changed the time left: show it on the website soon, not in 30 s; after the
                // accountant's next tick (every second), so that the heartbeat has the new balance
                heartbeat.reset_after(AFTER_COMMAND);
            }
            message = socket.next() => {
                last_heard = Instant::now();
                match message {
                    None => return Ok(()),
                    Some(Err(e)) => return Err(format!("connection lost: {e}").into()),
                    Some(Ok(Message::Text(text))) => received(&state, text.as_str(), &replies),
                    Some(Ok(Message::Close(frame))) => {
                        let reason = frame.map(|f| f.reason.to_string()).unwrap_or_default();
                        return if reason == "removed" {
                            Err(Failure::refused("this computer was removed on the website"))
                        } else {
                            Ok(())
                        };
                    }
                    // pings are answered by the library
                    Some(Ok(_)) => {}
                }
            }
        }
    }
}

/// A message from the server: the policy, a command, or an ack. Anything else is ignored: the server never sends
/// code, and the agent does only what these messages name (`docs/protocol.md`).
fn received(state: &Arc<AgentState>, text: &str, replies: &mpsc::Sender<(&'static str, Value)>) {
    let Ok(message) = serde_json::from_str::<Value>(text) else {
        warn!("invalid message from the server");
        return;
    };
    let payload = message.get("payload").cloned().unwrap_or(Value::Null);
    match message.get("type").and_then(Value::as_str) {
        Some("ack") => {
            let server_time = payload.get("serverTime").and_then(Value::as_str);
            debug!(server_time, "ack");
        }
        Some("policy.update") => {
            let version = payload.get("version").and_then(Value::as_u64);
            let result = serde_json::from_value::<Policy>(payload)
                .map_err(|e| format!("invalid policy: {e}"))
                .and_then(|policy| state.apply_server_policy(policy));
            let reply = match result {
                Ok(()) => {
                    info!(version, "policy from the server applied");
                    json!({"version": version, "ok": true})
                }
                Err(error) => {
                    warn!(version, "policy from the server refused: {error}");
                    json!({"version": version, "ok": false, "error": error})
                }
            };
            let _ = replies.try_send(("policy.result", reply));
        }
        // shared daily time: what each child used today on the family's other computers
        Some("balance.update") => {
            for child in payload
                .get("children")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let id = child.get("childId").and_then(Value::as_str);
                let day = child.get("day").and_then(Value::as_str);
                let seconds = child.get("usedElsewhereSeconds").and_then(Value::as_u64);
                if let (Some(id), Some(day), Some(seconds)) = (id, day, seconds) {
                    state.set_used_elsewhere(id, day, seconds);
                }
                // and what was granted on all computers (servers since 2026-12-26)
                let granted = child.get("grantedSeconds").and_then(Value::as_i64);
                if let (Some(id), Some(day), Some(granted)) = (id, day, granted) {
                    state.set_shared_granted(id, day, granted);
                }
            }
        }
        Some(kind) if kind.starts_with("command.") => {
            let command_id = payload
                .get("commandId")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let request = command_request(kind, &payload);
            let (state, replies) = (state.clone(), replies.clone());
            // commands may take seconds (a lock test): the connection keeps going meanwhile
            tokio::spawn(async move {
                let mut names = None;
                let mut code = None;
                let (ok, text) = match request {
                    Ok(request) => match crate::ipc::execute(&state, request).await {
                        IpcResponse::Ok { message, code: c } => {
                            code = c;
                            (true, message)
                        }
                        IpcResponse::Error { message, code: c } => {
                            code = c;
                            (false, message)
                        }
                        IpcResponse::Learned { names: learned } => {
                            let text = format!("{} names", learned.len());
                            names = Some(learned);
                            (true, text)
                        }
                        other => (false, format!("unexpected answer: {other:?}")),
                    },
                    Err(error) => (false, error),
                };
                info!(command = command_id, ok, "command from the server: {text}");
                let mut reply = json!({"commandId": command_id, "ok": ok, "message": text});
                if let Some(names) = names {
                    reply["names"] = json!(names);
                }
                if let Some(code) = code {
                    reply["code"] = json!(code);
                }
                let _ = replies.send(("command.result", reply)).await;
            });
        }
        other => warn!(kind = other, "unknown message from the server, ignored"),
    }
}

/// The server's command as the request the CLI would send (the same checks and the same code).
fn command_request(kind: &str, payload: &Value) -> Result<IpcRequest, String> {
    let child_id = payload
        .get("childId")
        .and_then(Value::as_str)
        .ok_or("the command names no child")?
        .to_owned();
    Ok(match kind {
        "command.grant_time" => IpcRequest::Grant {
            child_id,
            seconds: payload
                .get("seconds")
                .and_then(Value::as_i64)
                .ok_or("grant_time without seconds")?,
        },
        "command.lock_now" => IpcRequest::Act {
            child_id,
            action: ChildAction::Lock,
        },
        "command.logout_now" => IpcRequest::Act {
            child_id,
            action: ChildAction::Logout,
        },
        "command.test_lock" => IpcRequest::TestLock { child_id },
        "command.learn" => IpcRequest::Learn {
            child_id,
            action: match payload.get("action").and_then(Value::as_str) {
                Some("start") => LearnAction::Start {
                    seconds: payload
                        .get("seconds")
                        .and_then(Value::as_u64)
                        .ok_or("learn start without seconds")?,
                },
                Some("take") => LearnAction::Take,
                Some("cancel") => LearnAction::Cancel,
                Some("status") => LearnAction::Status,
                _ => return Err("learn needs an action: start, take, cancel or status".into()),
            },
        },
        "command.message" => IpcRequest::Message {
            child_id,
            text: payload
                .get("text")
                .and_then(Value::as_str)
                .ok_or("message without text")?
                .to_owned(),
        },
        other => return Err(format!("unknown command {other}")),
    })
}

fn envelope(kind: &str, payload: Value, started: Instant) -> String {
    json!({
        "id": message_id(),
        "type": kind,
        "ts": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "mono": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "payload": payload,
    })
    .to_string()
}

/// Unique per message: boot id, process id, time and a counter.
fn message_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!(
        "{:x}-{:x}-{:x}",
        std::process::id(),
        nanos,
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

/// Daily reports already sent on this connection, so an unchanged day is not sent again.
#[derive(Default)]
struct SentReports {
    /// (child, day) → a hash of the report sent.
    sent: std::collections::HashMap<(String, String), u64>,
    backfilled: bool,
}

impl SentReports {
    /// Reports that changed since sent: today and yesterday, after connecting the last week.
    fn changed(&mut self, state: &AgentState) -> Vec<Value> {
        let Some(policy) = state.policy() else {
            return Vec::new();
        };
        let Some(today) = crate::store::parse_day(&familylinux_common::clock::today()) else {
            return Vec::new();
        };
        let days = if self.backfilled {
            2
        } else {
            REPORT_BACKFILL_DAYS
        };
        self.backfilled = true;
        let mut out = Vec::new();
        for child in &policy.children {
            for back in (0..days).rev() {
                let day = today - chrono::Duration::days(back);
                let report = match crate::reports::daily(state, child, day) {
                    Ok(report) => crate::reports::for_server(report),
                    Err(e) => {
                        warn!(child = %child.child_id, error = %e, "cannot read a daily report");
                        continue;
                    }
                };
                // nothing happened that day (on this computer)
                if report.screen_seconds == 0
                    && report.events.is_empty()
                    && report.domains.is_empty()
                {
                    continue;
                }
                let Ok(payload) = serde_json::to_value(&report) else {
                    continue;
                };
                let hash = {
                    use std::hash::{Hash, Hasher};
                    let mut hasher = std::collections::hash_map::DefaultHasher::new();
                    payload.to_string().hash(&mut hasher);
                    hasher.finish()
                };
                let key = (report.child_id.clone(), report.day.clone());
                if self.sent.get(&key) != Some(&hash) {
                    self.sent.insert(key, hash);
                    out.push(payload);
                }
            }
        }
        out
    }
}

fn hello(state: &AgentState) -> Value {
    json!({
        "hostname": hostname(),
        "os": os_name(),
        "agentVersion": VERSION,
        "users": local_users(),
        "bootId": boot_id(),
        "policyVersion": state.policy().map(|p| p.version),
    })
}

/// Per child: logged in, time used and left. Apps and websites come in the reports (2c).
fn heartbeat_payload(state: &AgentState) -> Value {
    let report = state.status_report(Some(0));
    let learning = state.learning.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    let children: Vec<Value> = report
        .children
        .iter()
        .map(|c| {
            let mut child = json!({
                "childId": c.child_id,
                "loggedIn": c.logged_in,
                "usedSeconds": c.used_seconds,
                "usedElsewhereSeconds": c.used_elsewhere_seconds,
                "remainingSeconds": c.remaining_seconds,
                "limitSeconds": c.limit_seconds,
                "outOfTime": c.out_of_time,
                "internet": c.internet,
            });
            // whitelist learning, for the website: time left (0: ended, the names wait to be taken) and names seen
            if let Some(l) = learning.get(&c.child_id) {
                child["learning"] = json!({
                    "secondsLeft": l.until.saturating_duration_since(now).as_secs(),
                    "names": l.names.len(),
                });
            }
            child
        })
        .collect();
    json!({
        "policyVersion": report.policy_version,
        "today": report.today,
        "timezone": report.timezone,
        "children": children,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_addresses() {
        assert_eq!(
            server_base("https://familylinux.org/").expect("test"),
            "https://familylinux.org"
        );
        assert_eq!(
            server_base(" https://example.org/fl ").expect("test"),
            "https://example.org/fl"
        );
        assert_eq!(
            server_base("http://localhost:8081").expect("test"),
            "http://localhost:8081"
        );
        assert_eq!(
            server_base("http://127.0.0.1:8081/").expect("test"),
            "http://127.0.0.1:8081"
        );
        assert!(server_base("http://familylinux.org").is_err());
        assert!(server_base("https://user:pw@familylinux.org").is_err());
        assert!(server_base("https://familylinux.org/?x=1").is_err());
        assert!(server_base("familylinux.org").is_err());
        assert!(server_base("ftp://familylinux.org").is_err());
    }

    #[test]
    fn socket_urls() {
        assert_eq!(
            socket_url("https://familylinux.org"),
            "wss://familylinux.org/agent/ws"
        );
        assert_eq!(
            socket_url("http://localhost:8081"),
            "ws://localhost:8081/agent/ws"
        );
        assert_eq!(
            socket_url("https://example.org/fl"),
            "wss://example.org/fl/agent/ws"
        );
    }

    #[test]
    fn regular_accounts_only() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      sshd:x:101:65534::/run/sshd:/usr/sbin/nologin\n\
                      anna:x:1001:1001:Anna,,,:/home/anna:/bin/bash\n\
                      parent:x:1000:1000::/home/parent:/bin/bash\n\
                      nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n\
                      broken line\n\
                      +nis:x:1002:1002::/:/bin/sh\n\
                      anna2:x:1001:1001::/home/anna:/bin/bash\n";
        assert_eq!(
            parse_passwd(passwd),
            vec![
                LocalUser {
                    uid: 1000,
                    username: "parent".into()
                },
                LocalUser {
                    uid: 1001,
                    username: "anna".into()
                },
            ]
        );
    }

    #[test]
    fn the_secret_stays_out_of_debug_output() {
        let c = Credentials {
            server: "https://familylinux.org".into(),
            device_id: "d1".into(),
            device_secret: "very-secret".into(),
        };
        assert!(!format!("{c:?}").contains("very-secret"));
    }

    #[test]
    fn credentials_are_root_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("familylinux-uplink-{}", std::process::id()));
        let c = Credentials {
            server: "https://familylinux.org".into(),
            device_id: "d1".into(),
            device_secret: "s".into(),
        };
        save_credentials(&dir, &c).expect("test");
        let mode = std::fs::metadata(credentials_path(&dir))
            .expect("test")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(load_credentials(&dir), Some(c));
        std::fs::remove_dir_all(&dir).expect("test");
    }

    #[test]
    fn server_commands_become_cli_requests() {
        let grant = json!({"commandId": "c1", "childId": "anna", "seconds": 1800});
        assert_eq!(
            command_request("command.grant_time", &grant),
            Ok(IpcRequest::Grant {
                child_id: "anna".into(),
                seconds: 1800
            })
        );
        let child = json!({"childId": "anna"});
        assert_eq!(
            command_request("command.logout_now", &child),
            Ok(IpcRequest::Act {
                child_id: "anna".into(),
                action: ChildAction::Logout
            })
        );
        assert!(command_request("command.grant_time", &child).is_err());
        assert!(command_request("command.message", &child).is_err());
        assert!(command_request("command.run", &child).is_err());
        let learn = json!({"childId": "anna", "action": "start", "seconds": 600});
        assert_eq!(
            command_request("command.learn", &learn),
            Ok(IpcRequest::Learn {
                child_id: "anna".into(),
                action: LearnAction::Start { seconds: 600 }
            })
        );
        let take = json!({"childId": "anna", "action": "take"});
        assert!(matches!(
            command_request("command.learn", &take),
            Ok(IpcRequest::Learn {
                action: LearnAction::Take,
                ..
            })
        ));
        // `stop` would change the policy: never from the server
        assert!(
            command_request(
                "command.learn",
                &json!({"childId": "anna", "action": "stop"})
            )
            .is_err()
        );
        assert!(command_request("command.lock_now", &json!({})).is_err());
    }

    #[test]
    fn backoff_jitter_stays_close() {
        for _ in 0..20 {
            let d = jitter(Duration::from_secs(10));
            assert!(
                d >= Duration::from_secs(8) && d <= Duration::from_secs(12),
                "{d:?}"
            );
        }
    }
}
