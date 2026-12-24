//! The local socket for the `familylinux` CLI and (later) the PAM helper. Protocol: `familylinux_common::ipc`.

use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use familylinux_common::accounts;
use familylinux_common::ipc::{self, IpcRequest, IpcResponse, MAX_LINE};
use familylinux_common::login::{self, Verdict};
use familylinux_common::policy::{InternetMode, local_now};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tracing::{debug, info, warn};

use crate::procfs;
use crate::state::{AgentState, Shutdown};

/// A client that sends nothing for this long is disconnected.
const IDLE_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn run(state: Arc<AgentState>, mut shutdown: Shutdown) -> anyhow::Result<()> {
    let path = state.config.socket.clone();
    let listener = bind(&path)?;
    info!(socket = %path.display(), "listening");

    loop {
        tokio::select! {
            _ = shutdown.wait() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => { tokio::spawn(serve(state.clone(), stream)); }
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
    let mut lines = BufReader::new(reader.take(MAX_LINE as u64 * 16)).lines();
    loop {
        let line = match tokio::time::timeout(IDLE_TIMEOUT, lines.next_line()).await {
            Ok(Ok(Some(line))) => line,
            Ok(Ok(None)) | Err(_) => break,
            Ok(Err(e)) => {
                debug!("reading from a client failed: {e}");
                break;
            }
        };
        let response = if line.len() > MAX_LINE {
            IpcResponse::Error {
                message: "request too long".into(),
            }
        } else {
            match serde_json::from_str::<IpcRequest>(&line) {
                Ok(request) => respond(&state, caller_uid, request),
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

fn respond(state: &AgentState, caller_uid: Option<u32>, request: IpcRequest) -> IpcResponse {
    // only the kind: codes are secrets and stay out of the logs
    debug!(?caller_uid, request = kind(&request), "request");
    match request {
        IpcRequest::Status => IpcResponse::Status(state.status_report(caller_uid)),
        IpcRequest::Redeem { .. } => not_yet("offline codes come in phase 2"),
        IpcRequest::Enroll { .. } if caller_uid != Some(0) => IpcResponse::Error {
            message: "enrolling needs root: run it with sudo".into(),
        },
        IpcRequest::Enroll { .. } => not_yet("enrollment comes in phase 2"),
        IpcRequest::LoginCheck { .. }
            if caller_uid != Some(0) && caller_uid != procfs::own_uid() =>
        {
            IpcResponse::Error {
                message: "login checks are for the PAM helper (root)".into(),
            }
        }
        IpcRequest::LoginCheck { user, service } => login_check(state, &user, &service),
        IpcRequest::SetInternet { .. } if caller_uid != Some(0) => IpcResponse::Error {
            message: "changing the policy needs root: run it with sudo".into(),
        },
        IpcRequest::SetInternet { child_id, mode } => {
            let edit = state.edit_policy(|policy| {
                let child = policy
                    .child_mut(&child_id)
                    .ok_or_else(|| format!("no child {child_id:?} in the policy"))?;
                child.internet.mode = mode;
                Ok(())
            });
            match edit {
                Ok(()) => {
                    info!(child = %child_id, ?mode, "internet changed from the command line");
                    IpcResponse::Ok {
                        message: format!("internet of {child_id}: {}", mode_name(mode)),
                    }
                }
                Err(message) => IpcResponse::Error { message },
            }
        }
    }
}

fn kind(request: &IpcRequest) -> &'static str {
    match request {
        IpcRequest::Status => "status",
        IpcRequest::Redeem { .. } => "redeem",
        IpcRequest::Enroll { .. } => "enroll",
        IpcRequest::SetInternet { .. } => "set_internet",
        IpcRequest::LoginCheck { .. } => "login_check",
    }
}

/// The policy's time windows; the remaining quota is added when the accountant exists (phase 1).
fn login_check(state: &AgentState, user: &str, service: &str) -> IpcResponse {
    let (Some(account), Some(policy)) = (accounts::by_name(user), state.policy()) else {
        return IpcResponse::Login {
            allowed: true,
            message: None,
        };
    };
    let (day, time) = local_now();
    let verdict = login::decide(&policy, account.uid, service, day, time);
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
            IpcResponse::Login {
                allowed: false,
                message: Some(message),
            }
        }
    }
}

fn mode_name(mode: InternetMode) -> &'static str {
    match mode {
        InternetMode::On => "on",
        InternetMode::Off => "off",
        InternetMode::Schedule => "by the schedule",
    }
}

fn not_yet(what: &str) -> IpcResponse {
    IpcResponse::Error {
        message: format!("not implemented yet: {what}"),
    }
}
