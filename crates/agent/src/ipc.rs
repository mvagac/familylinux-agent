//! The local socket for the `familylinux` CLI and the PAM helper. Protocol: `familylinux_common::ipc`.

use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use familylinux_common::clock;
use familylinux_common::ipc::{self, IpcRequest, IpcResponse, LearnAction, MAX_REQUEST};
use familylinux_common::login::{self, Verdict};
use familylinux_common::policy::FilterMode;
use familylinux_common::{accounts, duration};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::oneshot;
use tracing::{debug, info, warn};

use crate::enforcer::{Command, CommandKind};
use crate::learn::{self, Learning};
use crate::procfs;
use crate::state::{AgentState, Shutdown};
use crate::store;

/// Connections served at once; more are closed at once.
const MAX_CONNECTIONS: usize = 32;
/// A client that sends nothing for this long is disconnected.
const IDLE_TIMEOUT: Duration = Duration::from_secs(10);
/// The longest report range.
const MAX_REPORT_DAYS: i64 = 93;

pub async fn run(state: Arc<AgentState>, mut shutdown: Shutdown) -> anyhow::Result<()> {
    let path = state.config.socket.clone();
    let listener = bind(&path)?;
    info!(socket = %path.display(), "listening");

    let connections = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    loop {
        tokio::select! {
            _ = shutdown.wait() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => match connections.clone().try_acquire_owned() {
                    Ok(permit) => {
                        let state = state.clone();
                        tokio::spawn(async move {
                            serve(state, stream).await;
                            drop(permit);
                        });
                    }
                    Err(_) => debug!("too many connections, refusing one"),
                },
                Err(e) => warn!("accepting a connection failed: {e}"),
            },
        }
    }
    let _ = std::fs::remove_file(&path);
    Ok(())
}

fn bind(path: &Path) -> anyhow::Result<UnixListener> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }
    // A socket left behind by a crash; anything else at that path is not ours to remove.
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        anyhow::ensure!(
            meta.file_type().is_socket(),
            "{} exists and is not a socket",
            path.display()
        );
        anyhow::ensure!(
            std::os::unix::net::UnixStream::connect(path).is_err(),
            "another agent is already running on {}",
            path.display()
        );
        std::fs::remove_file(path)
            .with_context(|| format!("cannot remove the old {}", path.display()))?;
    }
    let listener =
        UnixListener::bind(path).with_context(|| format!("cannot listen on {}", path.display()))?;
    // Everyone may connect (a child asks for their remaining time); privileged requests check the caller's uid.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))
        .with_context(|| format!("cannot set the permissions of {}", path.display()))?;
    Ok(listener)
}

async fn serve(state: Arc<AgentState>, stream: UnixStream) {
    let caller_uid = stream.peer_cred().ok().map(|c| c.uid());
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader.take(MAX_REQUEST as u64)).lines();
    loop {
        let line = match tokio::time::timeout(IDLE_TIMEOUT, lines.next_line()).await {
            Ok(Ok(Some(line))) => line,
            Ok(Ok(None)) | Err(_) => break,
            Ok(Err(e)) => {
                debug!("reading from a client failed: {e}");
                break;
            }
        };
        let response = if line.len() >= MAX_REQUEST {
            IpcResponse::Error {
                message: "request too long".into(),
            }
        } else {
            match serde_json::from_str::<IpcRequest>(&line) {
                Ok(request) => respond(&state, caller_uid, request).await,
                Err(e) => IpcResponse::Error {
                    message: format!("invalid request: {e}"),
                },
            }
        };
        if writer
            .write_all(ipc::encode(&response).as_bytes())
            .await
            .is_err()
        {
            break;
        }
    }
}

/// A request from the server (enrolled): handled as root's, with the same checks as from the CLI.
pub async fn execute(state: &AgentState, request: IpcRequest) -> IpcResponse {
    respond(state, Some(0), request).await
}

/// Commands name a child by id or by name (from the website); inside, the id is used, and the answer shows the name.
async fn respond(
    state: &AgentState,
    caller_uid: Option<u32>,
    mut request: IpcRequest,
) -> IpcResponse {
    let Some(named) = request_child(&mut request) else {
        return respond_as(state, caller_uid, request).await;
    };
    let Some(child) = state.policy().and_then(|p| p.child(named).cloned()) else {
        return respond_as(state, caller_uid, request).await;
    };
    let (id, label) = (child.child_id.clone(), child.label().to_owned());
    *named = id.clone();
    let mut response = respond_as(state, caller_uid, request).await;
    if label != id
        && let IpcResponse::Ok { message } | IpcResponse::Error { message } = &mut response
    {
        *message = message.replace(&id, &label);
    }
    response
}

/// The child a request names, if any.
fn request_child(request: &mut IpcRequest) -> Option<&mut String> {
    match request {
        IpcRequest::Grant { child_id, .. }
        | IpcRequest::Act { child_id, .. }
        | IpcRequest::TestLock { child_id }
        | IpcRequest::Message { child_id, .. }
        | IpcRequest::Learn { child_id, .. } => Some(child_id),
        IpcRequest::Report { child_id, .. } => child_id.as_mut(),
        _ => None,
    }
}

async fn respond_as(
    state: &AgentState,
    caller_uid: Option<u32>,
    request: IpcRequest,
) -> IpcResponse {
    // only the kind: codes are secrets and stay out of the logs
    debug!(?caller_uid, request = kind(&request), "request");
    // the agent's own uid counts as root: the same as root in production, the developer in development
    let root = caller_uid == Some(0) || caller_uid == procfs::own_uid();
    match request {
        IpcRequest::Status => IpcResponse::Status(state.status_report(caller_uid)),
        IpcRequest::Report { child_id, from, to } => {
            report(state, caller_uid, child_id, &from, &to)
        }
        IpcRequest::Redeem { code } => redeem(state, caller_uid, root, &code),
        IpcRequest::LoginCheck { .. } if !root => IpcResponse::Error {
            message: "login checks are for the PAM helper (root)".into(),
        },
        IpcRequest::LoginCheck { user, service } => login_check(state, &user, &service),
        _ if !root => error("this needs root: run it with sudo"),
        IpcRequest::Enroll { code, server } => {
            match crate::uplink::enroll(state, &code, &server).await {
                Ok(message) => IpcResponse::Ok { message },
                Err(message) => IpcResponse::Error { message },
            }
        }
        IpcRequest::Unenroll => match crate::uplink::unenroll(state) {
            Ok(message) => IpcResponse::Ok { message },
            Err(message) => IpcResponse::Error { message },
        },
        IpcRequest::GetPolicy => IpcResponse::Policy {
            policy: state.policy(),
        },
        IpcRequest::SetPolicy {
            policy,
            base_version,
        } => match state.set_policy(policy, base_version) {
            Ok(version) => {
                info!(version, "policy changed from the command line");
                IpcResponse::Ok {
                    message: format!("policy version {version} saved"),
                }
            }
            Err(message) => error(message),
        },
        IpcRequest::Grant { child_id, seconds } => grant(state, &child_id, seconds),
        IpcRequest::Act { child_id, action } => {
            enforce(state, child_id, CommandKind::Act(action)).await
        }
        IpcRequest::TestLock { child_id } => enforce(state, child_id, CommandKind::TestLock).await,
        IpcRequest::Message { child_id, text } => {
            let text: String = text
                .chars()
                .map(|c| if c.is_control() && c != '\n' { ' ' } else { c })
                .collect();
            let text = text.trim();
            if text.is_empty() {
                return error("the message is empty");
            }
            if text.chars().count() > MAX_MESSAGE {
                return error(format!("a message has at most {MAX_MESSAGE} characters"));
            }
            enforce(state, child_id, CommandKind::Message(text.to_owned())).await
        }
        IpcRequest::Learn { child_id, action } => learn(state, &child_id, action),
    }
}

/// Characters in a parent's message (a notification, not a letter).
const MAX_MESSAGE: usize = 500;

fn learn(state: &AgentState, child_id: &str, action: LearnAction) -> IpcResponse {
    let Some(policy) = state.policy() else {
        return error("there is no policy");
    };
    let Some(child) = policy.child(child_id) else {
        return error(format!("no child {child_id:?} in the policy"));
    };
    let now = Instant::now();
    let mut all = state.learning.lock().unwrap_or_else(|e| e.into_inner());
    let message = match action {
        LearnAction::Start { seconds } => {
            if child.dns.mode != FilterMode::Whitelist {
                return error(format!(
                    "{child_id} is not in whitelist mode: every site is open except the blocked ones, \
                     so there is nothing to learn (familylinux dns {child_id} mode whitelist)"
                ));
            }
            let length = Duration::from_secs(seconds.max(60)).min(learn::MAX_LENGTH);
            all.insert(child_id.to_owned(), Learning::new(now, length));
            state.store.log_event(child_id, "learning", "started");
            info!(child = %child_id, seconds = length.as_secs(), "learning started");
            format!(
                "Learning for {child_id} until {}: open the sites now (as {child_id}); the whitelist lets \
                 everything through meanwhile and notes it.\nThen: sudo familylinux dns {child_id} learn stop",
                (clock::now() + chrono::Duration::from_std(length).unwrap_or_default())
                    .format("%H:%M")
            )
        }
        LearnAction::Status => match all.get(child_id) {
            None => format!("{child_id}: not learning"),
            Some(l) => {
                let left = l.until.saturating_duration_since(now).as_secs();
                let head = if left > 0 {
                    format!("{child_id}: learning, {} left", duration::format(left))
                } else {
                    format!(
                        "{child_id}: learning has ended; `learn stop` adds the names, `learn cancel` drops them"
                    )
                };
                format!("{head}\n{}", list_names(&l.names))
            }
        },
        LearnAction::Cancel => match all.remove(child_id) {
            Some(l) => {
                state.store.log_event(child_id, "learning", "cancelled");
                format!(
                    "{child_id}: learning cancelled, {} names dropped",
                    l.names.len()
                )
            }
            None => format!("{child_id}: not learning"),
        },
        LearnAction::Stop => {
            let Some(learned) = all.remove(child_id) else {
                return error(format!(
                    "{child_id} is not learning: start with `learn start`"
                ));
            };
            drop(all);
            if learned.names.is_empty() {
                return IpcResponse::Ok {
                    message: format!(
                        "{child_id}: nothing was blocked meanwhile, the whitelist stays"
                    ),
                };
            }
            let mut changed = policy.clone();
            if let Some(c) = changed.child_mut(child_id) {
                for name in learned.names.keys() {
                    if !c.dns.allow.contains(name) {
                        c.dns.allow.push(name.clone());
                    }
                }
            }
            if let Err(e) = state.set_policy(changed, Some(policy.version)) {
                return error(format!("cannot add the names: {e}"));
            }
            let detail = format!("{} names added", learned.names.len());
            state.store.log_event(child_id, "learning", &detail);
            info!(child = %child_id, names = learned.names.len(), "learning stopped, names added");
            format!(
                "Added to the whitelist of {child_id}:\n{}\nRemove any you do not want with \
                 `sudo familylinux dns {child_id} unblock <name>`.",
                list_names(&learned.names)
            )
        }
    };
    IpcResponse::Ok { message }
}

fn list_names(names: &std::collections::BTreeMap<String, u64>) -> String {
    if names.is_empty() {
        return "  (nothing yet)".into();
    }
    names
        .iter()
        .map(|(name, count)| {
            format!(
                "  {name:<50} {count} {}",
                if *count == 1 { "query" } else { "queries" }
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn kind(request: &IpcRequest) -> &'static str {
    match request {
        IpcRequest::Status => "status",
        IpcRequest::Redeem { .. } => "redeem",
        IpcRequest::Enroll { .. } => "enroll",
        IpcRequest::Unenroll => "unenroll",
        IpcRequest::GetPolicy => "get_policy",
        IpcRequest::SetPolicy { .. } => "set_policy",
        IpcRequest::Grant { .. } => "grant",
        IpcRequest::Act { .. } => "act",
        IpcRequest::TestLock { .. } => "test_lock",
        IpcRequest::Message { .. } => "message",
        IpcRequest::Learn { .. } => "learn",
        IpcRequest::Report { .. } => "report",
        IpcRequest::LoginCheck { .. } => "login_check",
    }
}

fn grant(state: &AgentState, child_id: &str, seconds: i64) -> IpcResponse {
    if state
        .policy()
        .and_then(|p| p.child(child_id).cloned())
        .is_none()
    {
        return error(format!("no child {child_id:?} in the policy"));
    }
    if seconds == 0 || seconds.abs() > 24 * 3600 {
        return error("a grant is between 1 s and 24 h");
    }
    if let Err(e) = state
        .store
        .add_grant(child_id, &clock::today(), seconds, "cli")
    {
        return error(format!("cannot save the grant: {e}"));
    }
    state
        .grants_changed
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let text = duration::format_signed(seconds);
    state
        .store
        .log_event(child_id, "grant", &format!("{text} by a parent"));
    info!(child = %child_id, seconds, "time granted from the command line");
    IpcResponse::Ok {
        message: format!("{child_id}: {text} today"),
    }
}

/// An offline code typed by a child (or a parent): time for the child it was made for. Any account may try; the
/// redeemer limits wrong codes per account.
fn redeem(state: &AgentState, caller_uid: Option<u32>, root: bool, code: &str) -> IpcResponse {
    let Some(uid) = caller_uid else {
        return error("cannot tell who asks");
    };
    let policy = state.policy();
    let unix_now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let redeemed =
        match state
            .offline_codes
            .redeem(policy.as_ref(), uid, root, code, unix_now, Instant::now())
        {
            Ok(redeemed) => redeemed,
            Err(message) => {
                info!(uid, "offline code refused");
                return error(message);
            }
        };
    let seconds = i64::from(redeemed.minutes) * 60;
    if let Err(e) =
        state
            .store
            .add_grant(&redeemed.child_id, &clock::today(), seconds, "offline_code")
    {
        return error(format!("cannot save the grant: {e}"));
    }
    state
        .grants_changed
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let text = duration::format_signed(seconds);
    state.store.log_event(
        &redeemed.child_id,
        "grant",
        &format!("{text} with an offline code"),
    );
    info!(child = %redeemed.child_id, seconds, "offline code redeemed");
    state.uplink.send_event(
        "grant.redeemed",
        serde_json::json!({ "childId": redeemed.child_id, "seconds": seconds }),
    );
    let name = policy
        .as_ref()
        .and_then(|p| p.child(&redeemed.child_id).map(|c| c.label().to_owned()))
        .unwrap_or(redeemed.child_id);
    IpcResponse::Ok {
        message: format!("{name}: {text} today"),
    }
}

/// Hands a command to the enforcer and waits for its answer.
async fn enforce(state: &AgentState, child_id: String, kind: CommandKind) -> IpcResponse {
    let (reply, answer) = oneshot::channel();
    let command = Command {
        child_id,
        kind,
        reply,
    };
    if state.commands.send(command).await.is_err() {
        return error("the enforcer is not running");
    }
    match tokio::time::timeout(Duration::from_secs(20), answer).await {
        Ok(Ok(Ok(message))) => IpcResponse::Ok { message },
        Ok(Ok(Err(message))) => error(message),
        _ => error("the enforcer did not answer"),
    }
}

fn report(
    state: &AgentState,
    caller_uid: Option<u32>,
    child_id: Option<String>,
    from: &str,
    to: &str,
) -> IpcResponse {
    let (Some(first), Some(last)) = (store::parse_day(from), store::parse_day(to)) else {
        return error("days are written YYYY-MM-DD");
    };
    if last < first || (last - first).num_days() >= MAX_REPORT_DAYS {
        return error(format!("the range must be 1 to {MAX_REPORT_DAYS} days"));
    }
    let Some(policy) = state.policy() else {
        return error("there is no policy");
    };
    let visible: Vec<_> = policy
        .children
        .iter()
        .filter(|c| caller_uid == Some(0) || caller_uid.is_some_and(|uid| c.uids.contains(&uid)))
        .filter(|c| child_id.as_ref().is_none_or(|id| *id == c.child_id))
        .collect();
    if visible.is_empty() {
        return error(match child_id {
            Some(id) => format!("no child {id:?} (or not yours to see)"),
            None => "no children to report on".into(),
        });
    }
    let mut reports = Vec::new();
    for child in visible {
        let mut day = first;
        while day <= last {
            let name = day.format("%Y-%m-%d").to_string();
            match state.store.report(&child.child_id, &name) {
                Ok(mut r) => {
                    use chrono::Datelike;
                    r.limit_seconds = child
                        .daily_quota
                        .for_day(day.weekday())
                        .map(|q| (i64::from(q) + r.granted_seconds).max(0) as u64);
                    for usage in &mut r.app_limits {
                        usage.limit_seconds = child
                            .apps
                            .iter()
                            .find(|rule| rule.matcher.to_string() == usage.rule)
                            .and_then(|rule| rule.daily_quota)
                            .map(u64::from);
                    }
                    reports.push(r);
                }
                Err(e) => return error(format!("cannot read the report: {e}")),
            }
            match day.succ_opt() {
                Some(next) => day = next,
                None => break,
            }
        }
    }
    IpcResponse::Reports { reports }
}

/// The policy's time windows and the remaining quota.
fn login_check(state: &AgentState, user: &str, service: &str) -> IpcResponse {
    let (Some(account), Some(policy)) = (accounts::by_name(user), state.policy()) else {
        return IpcResponse::Login {
            allowed: true,
            message: None,
        };
    };
    let (day, time) = clock::day_and_time();
    let quota_left = policy
        .child_of_uid(account.uid)
        .and_then(|c| state.balances.borrow().get(&c.child_id).cloned())
        .and_then(|b| b.quota_left);
    let verdict = login::decide(&policy, account.uid, service, day, time, quota_left);
    match verdict {
        Verdict::Allow => {
            debug!(user, service, "login allowed");
            IpcResponse::Login {
                allowed: true,
                message: None,
            }
        }
        Verdict::Deny(message) => {
            info!(user, service, reason = %message, "login refused");
            if let Some(child) = policy.child_of_uid(account.uid) {
                state.store.log_event(
                    &child.child_id,
                    "login-refused",
                    &format!("{service}: {message}"),
                );
            }
            IpcResponse::Login {
                allowed: false,
                message: Some(message),
            }
        }
    }
}

fn error(message: impl Into<String>) -> IpcResponse {
    IpcResponse::Error {
        message: message.into(),
    }
}

