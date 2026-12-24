//! The local socket for the `familylinux` CLI and the PAM helper. Protocol: `familylinux_common::ipc`.

use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use familylinux_common::ipc::{self, IpcRequest, IpcResponse, MAX_REQUEST};
use familylinux_common::login::{self, Verdict};
use familylinux_common::policy::local_now;
use familylinux_common::{accounts, duration};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::oneshot;
use tracing::{debug, info, warn};

use crate::enforcer::{Command, CommandKind};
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

async fn respond(state: &AgentState, caller_uid: Option<u32>, request: IpcRequest) -> IpcResponse {
    // only the kind: codes are secrets and stay out of the logs
    debug!(?caller_uid, request = kind(&request), "request");
    // the agent's own uid counts as root: the same as root in production, the developer in development
    let root = caller_uid == Some(0) || caller_uid == procfs::own_uid();
    match request {
        IpcRequest::Status => IpcResponse::Status(state.status_report(caller_uid)),
        IpcRequest::Report { child_id, from, to } => {
            report(state, caller_uid, child_id, &from, &to)
        }
        IpcRequest::Redeem { .. } => not_yet("offline codes come in phase 2"),
        IpcRequest::LoginCheck { .. } if !root => IpcResponse::Error {
            message: "login checks are for the PAM helper (root)".into(),
        },
        IpcRequest::LoginCheck { user, service } => login_check(state, &user, &service),
        _ if !root => error("this needs root: run it with sudo"),
        IpcRequest::Enroll { .. } => not_yet("enrollment comes in phase 2"),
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
    }
}

fn kind(request: &IpcRequest) -> &'static str {
    match request {
        IpcRequest::Status => "status",
        IpcRequest::Redeem { .. } => "redeem",
        IpcRequest::Enroll { .. } => "enroll",
        IpcRequest::GetPolicy => "get_policy",
        IpcRequest::SetPolicy { .. } => "set_policy",
        IpcRequest::Grant { .. } => "grant",
        IpcRequest::Act { .. } => "act",
        IpcRequest::TestLock { .. } => "test_lock",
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
        .add_grant(child_id, &store::today(), seconds, "cli")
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
    let (day, time) = local_now();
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

fn not_yet(what: &str) -> IpcResponse {
    IpcResponse::Error {
        message: format!("not implemented yet: {what}"),
    }
}
