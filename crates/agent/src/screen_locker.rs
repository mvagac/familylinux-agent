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
//!
//! The mark can also be set by the session's own user (logind allows it, so that desktops can): a child could
//! mark an unlocked session locked, and screen time would stop counting. So when a child's session is marked
//! locked, [`run`] asks the desktop's locker (also GNOME's and KDE's) through a second helper ([`CHECK_FLAG`]),
//! after [`SETTLE`] and every [`RECHECK`] while the mark stays. When the locker says twice that it is not active,
//! the agent clears the mark and reports `fake_lock` to the parents. A desktop without a locker to ask (sway, …):
//! the mark is trusted.

use std::collections::{HashMap, HashSet};
use std::process::{ExitCode, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use familylinux_common::accounts;
use familylinux_common::events::Tamper;
use tokio::io::AsyncBufReadExt;
use tracing::{debug, info, warn};

use crate::logind::{ManagerProxy, SessionProxy};
use crate::notifier;
use crate::procfs;
use crate::state::{AgentState, Shutdown};

pub const HELPER_FLAG: &str = "--lock-helper";
/// The helper that only asks the locker: prints `active`, `inactive` or `unknown`.
pub const CHECK_FLAG: &str = "--lock-check";
/// A session marked locked is checked this long after (the desktop sets the mark as its locker comes up).
const SETTLE: Duration = Duration::from_secs(3);
/// And again this often while the mark stays.
const RECHECK: Duration = Duration::from_secs(120);
/// A second check before the mark is cleared.
const CONFIRM: Duration = Duration::from_secs(2);
const CHECK_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the locker may take to become active after the call.
const ACTIVATION: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_secs(1);

/// A desktop's locker on the session bus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Locker {
    service: &'static str,
    path: &'static str,
    interface: &'static str,
    /// Cinnamon's `Lock` takes a message (`s`); MATE's and XFCE's take nothing.
    lock_with_message: bool,
}

const CINNAMON: Locker = Locker {
    service: "org.cinnamon.ScreenSaver",
    path: "/org/cinnamon/ScreenSaver",
    interface: "org.cinnamon.ScreenSaver",
    lock_with_message: true,
};
const MATE: Locker = Locker {
    service: "org.mate.ScreenSaver",
    path: "/org/mate/ScreenSaver",
    interface: "org.mate.ScreenSaver",
    lock_with_message: false,
};
const XFCE: Locker = Locker {
    service: "org.xfce.ScreenSaver",
    path: "/org/xfce/ScreenSaver",
    interface: "org.xfce.ScreenSaver",
    lock_with_message: false,
};
/// Asked only (GNOME locks through logind).
const GNOME: Locker = Locker {
    service: "org.gnome.ScreenSaver",
    path: "/org/gnome/ScreenSaver",
    interface: "org.gnome.ScreenSaver",
    lock_with_message: false,
};
/// Asked only (KDE locks through logind).
const KDE: Locker = Locker {
    service: "org.freedesktop.ScreenSaver",
    path: "/ScreenSaver",
    interface: "org.freedesktop.ScreenSaver",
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

/// The locker to ask whether the screen is locked: the lockers above, and GNOME's and KDE's.
fn checker_for(desktop: &str) -> Option<Locker> {
    locker_for(desktop).or_else(|| {
        let desktop = desktop.to_ascii_uppercase();
        let parts: Vec<&str> = desktop.split(':').collect();
        if parts.contains(&"GNOME") {
            Some(GNOME)
        } else if parts.contains(&"KDE") {
            Some(KDE)
        } else {
            None
        }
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
    let proxy = zbus::Proxy::new(&bus, locker.service, locker.path, locker.interface).await?;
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

/// The check helper, as the child: whether the desktop's locker is active. Prints `active`, `inactive` or
/// `unknown` (no locker known for the desktop, or no answer).
pub async fn check_main() -> ExitCode {
    let answer = match check().await {
        Ok(Some(true)) => "active",
        Ok(Some(false)) => "inactive",
        Ok(None) | Err(_) => "unknown",
    };
    println!("{answer}");
    ExitCode::SUCCESS
}

async fn check() -> anyhow::Result<Option<bool>> {
    let uid = procfs::own_uid().context("unknown uid")?;
    if uid == 0 {
        bail!("the check helper does not run as root");
    }
    let bus = notifier::session_bus(uid).await?;
    let (_, vars) = notifier::session_environment(&bus).await?;
    let desktop = vars
        .into_iter()
        .find(|(name, _)| name == "XDG_CURRENT_DESKTOP")
        .map(|(_, value)| value)
        .unwrap_or_default();
    let Some(locker) = checker_for(&desktop) else {
        return Ok(None);
    };
    // a locker that does not run has not locked anything (and asking it would start it)
    let dbus = zbus::fdo::DBusProxy::new(&bus).await?;
    if !dbus
        .name_has_owner(zbus::names::BusName::try_from(locker.service)?)
        .await?
    {
        return Ok(Some(false));
    }
    let proxy = zbus::Proxy::new(&bus, locker.service, locker.path, locker.interface).await?;
    Ok(Some(active(&proxy).await?))
}

/// Asks the locker of `uid`'s desktop through the check helper; `None`: cannot tell.
async fn locker_active(uid: u32) -> Option<bool> {
    let account = accounts::by_uid(uid)?;
    let output = tokio::time::timeout(
        CHECK_TIMEOUT,
        notifier::helper_command(&account, CHECK_FLAG)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    match String::from_utf8_lossy(&output.stdout).trim() {
        "active" => Some(true),
        "inactive" => Some(false),
        _ => None,
    }
}

/// Where a child's session marked locked stands.
#[derive(Debug, Clone, Copy)]
enum Mark {
    /// Marked since then, not asked yet.
    Seen(Instant),
    /// The locker said active (or cannot tell) then.
    Checked(Instant),
}

/// Checks the children's sessions marked locked (see the module documentation).
pub async fn run(state: Arc<AgentState>, mut shutdown: Shutdown) -> anyhow::Result<()> {
    let mut sessions = state.sessions.subscribe();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut marks: HashMap<String, Mark> = HashMap::new();
    loop {
        tokio::select! {
            _ = shutdown.wait() => break,
            changed = sessions.changed() => if changed.is_err() { break },
            _ = tick.tick() => {}
        }
        let Some(policy) = state.policy() else {
            marks.clear();
            continue;
        };
        let locked: Vec<(String, u32, String)> = sessions
            .borrow_and_update()
            .values()
            .filter(|s| s.locked && s.is_interactive())
            .filter_map(|s| {
                let child = policy.children.iter().find(|c| c.uids.contains(&s.uid))?;
                Some((s.id.clone(), s.uid, child.label().to_owned()))
            })
            .collect();
        marks.retain(|id, _| locked.iter().any(|(l, _, _)| l == id));
        for (id, uid, child) in locked {
            let due = match marks.get(&id) {
                None => {
                    marks.insert(id, Mark::Seen(Instant::now()));
                    continue;
                }
                Some(Mark::Seen(since)) => since.elapsed() >= SETTLE,
                Some(Mark::Checked(at)) => at.elapsed() >= RECHECK,
            };
            if !due {
                continue;
            }
            let answer = locker_active(uid).await;
            debug!(
                session = id,
                uid,
                ?answer,
                "session marked locked: the screen locker asked"
            );
            if answer != Some(false) {
                marks.insert(id, Mark::Checked(Instant::now()));
                continue;
            }
            tokio::time::sleep(CONFIRM).await;
            let still_marked = state.sessions.borrow().get(&id).is_some_and(|s| s.locked);
            if !still_marked || locker_active(uid).await != Some(false) {
                marks.insert(id, Mark::Checked(Instant::now()));
                continue;
            }
            marks.remove(&id);
            warn!(
                session = id,
                uid, "the session is marked locked, but its screen locker is not active"
            );
            if state.config.dry_run {
                info!(session = id, "dry run: the locked mark stays");
                continue;
            }
            match zbus::Connection::system().await {
                Ok(system) => {
                    if let Err(e) = set_hint(&system, &id, false).await {
                        warn!(session = id, "cannot clear the locked mark: {e:#}");
                    }
                }
                Err(e) => warn!("no system bus: {e}"),
            }
            crate::tamper::report(&state, Tamper::FakeLock { child });
        }
    }
    Ok(())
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

    #[test]
    fn the_locker_to_ask() {
        assert_eq!(checker_for("X-Cinnamon"), Some(CINNAMON));
        assert_eq!(checker_for("ubuntu:GNOME"), Some(GNOME));
        assert_eq!(checker_for("GNOME"), Some(GNOME));
        assert_eq!(checker_for("KDE"), Some(KDE));
        assert_eq!(checker_for("sway"), None);
    }
}
