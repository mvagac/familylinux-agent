//! The desktop's own screen locker, for desktops whose locker does not follow logind: on Cinnamon the locker runs
//! only once something calls it (so logind's `Lock` reaches nobody in a fresh session), and Cinnamon, MATE and
//! XFCE never set the session's `LockedHint` (so the agent cannot see the lock).
//!
//! To lock such a session, the agent starts itself again as the child ([`HELPER_FLAG`], like the notification
//! helper). The helper finds the desktop from the notification server's environment (`XDG_CURRENT_DESKTOP`),
//! calls that desktop's locker, prints `locked` once the locker is active, keeps asking it every second, and
//! prints `unlocked` and ends when it is not. On other desktops it prints `none` and ends (GNOME and KDE lock
//! through logind and set the hint themselves).
//!
//! While the helper says locked, the agent sets the session's `LockedHint` (root may), so the time counting, the
//! relock and the lock test see a locked session. On `unlocked`, or when the helper ends otherwise (killed by the
//! child, the session ended), the hint is cleared: the agent never takes a session for locked that nobody
//! watches, and locks it again if the child is out of time. One helper per session.

use std::collections::HashSet;
use std::process::{ExitCode, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, bail};
use familylinux_common::accounts;
use tokio::io::AsyncBufReadExt;
use tracing::{debug, info, warn};

use crate::logind::{ManagerProxy, SessionProxy};
use crate::notifier;
use crate::procfs;

pub const HELPER_FLAG: &str = "--lock-helper";
/// How long the locker may take to become active after the call.
const ACTIVATION: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_secs(1);

/// A desktop's locker on the session bus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Locker {
    service: &'static str,
    path: &'static str,
    /// Cinnamon's `Lock` takes a message (`s`); MATE's and XFCE's take nothing.
    lock_with_message: bool,
}

const CINNAMON: Locker = Locker {
    service: "org.cinnamon.ScreenSaver",
    path: "/org/cinnamon/ScreenSaver",
    lock_with_message: true,
};
const MATE: Locker = Locker {
    service: "org.mate.ScreenSaver",
    path: "/org/mate/ScreenSaver",
    lock_with_message: false,
};
const XFCE: Locker = Locker {
    service: "org.xfce.ScreenSaver",
    path: "/org/xfce/ScreenSaver",
    lock_with_message: false,
};

/// The locker of a desktop by its `XDG_CURRENT_DESKTOP` (`X-Cinnamon`, `MATE`, `XFCE`); `None`: logind's lock.
fn locker_for(desktop: &str) -> Option<Locker> {
    let desktop = desktop.to_ascii_uppercase();
    desktop
        .split(':')
        .find_map(|d| match d.trim_start_matches("X-") {
            "CINNAMON" => Some(CINNAMON),
            "MATE" => Some(MATE),
            "XFCE" => Some(XFCE),
            _ => None,
        })
}

/// The sessions with a helper running.
#[derive(Default)]
pub struct Watched(Mutex<HashSet<String>>);

impl Watched {
    /// Starts the helper for the session of `uid` unless one runs; it reports to the log and sets the hint.
    pub fn lock(self: &Arc<Self>, system: zbus::Connection, session: String, uid: u32) {
        {
            let mut running = self.0.lock().unwrap_or_else(|e| e.into_inner());
            if !running.insert(session.clone()) {
                return;
            }
        }
        let watched = Arc::clone(self);
        tokio::spawn(async move {
            if let Err(e) = watch(&system, &session, uid).await {
                warn!(session, uid, "screen locker: {e:#}");
            }
            watched
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&session);
        });
    }
}

/// Runs the helper as the session's user and follows what it says.
async fn watch(system: &zbus::Connection, session: &str, uid: u32) -> anyhow::Result<()> {
    let account = accounts::by_uid(uid).with_context(|| format!("no account with uid {uid}"))?;
    let mut child = notifier::helper_command(&account, HELPER_FLAG)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        // dropped with the task only when the agent stops: the hint is cleared below otherwise
        .kill_on_drop(true)
        .spawn()
        .context("cannot start the screen locker helper")?;
    let stdout = child.stdout.take().context("no stdout")?;
    let mut lines = tokio::io::BufReader::new(stdout).lines();
    let mut hinted = false;
    while let Some(line) = lines.next_line().await? {
        match line.trim() {
            "locked" => {
                info!(
                    session,
                    uid, "the desktop's screen locker locked the session"
                );
                set_hint(system, session, true).await?;
                hinted = true;
            }
            "unlocked" => {
                info!(session, uid, "the desktop's screen locker was unlocked");
                break;
            }
            "none" => debug!(session, uid, "no screen locker to call: logind's lock only"),
            other => info!(session, uid, "screen locker: {other}"),
        }
    }
    let _ = child.kill().await;
    if hinted {
        // also when the helper was killed: nobody watches the locker any more
        if let Err(e) = set_hint(system, session, false).await {
            debug!(
                session,
                "cannot clear the locked hint (the session ended?): {e:#}"
            );
        }
    }
    Ok(())
}

async fn set_hint(system: &zbus::Connection, session: &str, locked: bool) -> anyhow::Result<()> {
    let path = ManagerProxy::new(system)
        .await?
        .get_session(session)
        .await?;
    SessionProxy::builder(system)
        .path(path)?
        .build()
        .await?
        .set_locked_hint(locked)
        .await?;
    Ok(())
}

/// The helper, as the child: see the module documentation. Prints one word per line.
pub async fn helper_main() -> ExitCode {
    match helper().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            println!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn helper() -> anyhow::Result<()> {
    let uid = procfs::own_uid().context("unknown uid")?;
    if uid == 0 {
        bail!("the screen locker helper does not run as root");
    }
    let bus = notifier::session_bus(uid).await?;
    let desktop = notifier::session_environment(&bus)
        .await
        .ok()
        .and_then(|(_, vars)| {
            vars.into_iter()
                .find(|(name, _)| name == "XDG_CURRENT_DESKTOP")
                .map(|(_, value)| value)
        })
        .unwrap_or_default();
    let Some(locker) = locker_for(&desktop) else {
        println!("none");
        return Ok(());
    };
    let proxy = zbus::Proxy::new(&bus, locker.service, locker.path, locker.service).await?;
    if !active(&proxy).await.unwrap_or(false) {
        // starts the locker when it is not running (D-Bus activation)
        let called = if locker.lock_with_message {
            proxy.call_method("Lock", &("",)).await
        } else {
            proxy.call_method("Lock", &()).await
        };
        called.with_context(|| format!("{}.Lock failed", locker.service))?;
    }
    let deadline = tokio::time::Instant::now() + ACTIVATION;
    while !active(&proxy).await? {
        if tokio::time::Instant::now() > deadline {
            bail!(
                "{} did not lock within {} s",
                locker.service,
                ACTIVATION.as_secs()
            );
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    println!("locked");
    // while the screen is locked; a failing call (the session ended) ends it too
    while active(&proxy).await.unwrap_or(false) {
        tokio::time::sleep(POLL).await;
    }
    println!("unlocked");
    Ok(())
}

async fn active(proxy: &zbus::Proxy<'_>) -> anyhow::Result<bool> {
    Ok(proxy.call("GetActive", &()).await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_locker_by_the_desktop() {
        assert_eq!(locker_for("X-Cinnamon"), Some(CINNAMON));
        assert_eq!(locker_for("MATE"), Some(MATE));
        assert_eq!(locker_for("XFCE"), Some(XFCE));
        assert_eq!(locker_for("ubuntu:GNOME"), None);
        assert_eq!(locker_for("KDE"), None);
        assert_eq!(locker_for("sway"), None);
        assert_eq!(locker_for(""), None);
    }
}
