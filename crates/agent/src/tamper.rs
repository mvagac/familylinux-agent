//! Signs that someone works around the agent (docs/agent.md, "Tamper resistance"): the agent killed while the
//! system kept running, the clock moved, the login check or the firewall rules removed. Each is logged, shown in
//! the children's day (`tamper` events) and sent to the server (`tamper`), which tells the parents.

use std::collections::HashMap;
use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::json;
use tracing::{info, warn};

use crate::procfs;
use crate::state::{AgentState, Shutdown};

/// The same kind is reported again only after this long.
const REPEAT_AFTER: Duration = Duration::from_secs(6 * 3600);
const CHECK_EVERY: Duration = Duration::from_secs(60);
/// A difference between the wall clock and the time since boot larger than this is a clock change.
const CLOCK_TOLERANCE_SECONDS: i64 = 120;
/// Written while the agent runs (with the boot's id), removed when it stops cleanly.
const RUNNING_MARKER: &str = "running";
const PAM_PROFILE: &str = "/usr/share/pam-configs/familylinux";
const PAM_ACCOUNT: &str = "/etc/pam.d/common-account";

/// Kinds reported lately, so a lasting problem is not reported every minute.
#[derive(Debug, Default)]
pub struct Reported(Mutex<HashMap<&'static str, Instant>>);

/// Reports a sign of tampering (once per kind in [`REPEAT_AFTER`]).
pub fn report(state: &AgentState, kind: &'static str, detail: &str) {
    {
        let mut reported = state.tamper.0.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if reported
            .get(kind)
            .is_some_and(|at| now.duration_since(*at) < REPEAT_AFTER)
        {
            return;
        }
        reported.insert(kind, now);
    }
    warn!(kind, detail, "tampering");
    if let Some(policy) = state.policy() {
        let text = familylinux_common::events::Detail::Tamper {
            kind: kind.to_owned(),
            detail: detail.to_owned(),
        }
        .entry(&policy.locale);
        for child in &policy.children {
            state.store.log_event(&child.child_id, "tamper", &text);
        }
    }
    state
        .uplink
        .send_event("tamper", json!({ "kind": kind, "detail": detail }));
}

pub async fn run(state: std::sync::Arc<AgentState>, mut shutdown: Shutdown) -> anyhow::Result<()> {
    let marker = state.config.state_dir.join(RUNNING_MARKER);
    let boot = boot_id();
    if let Some(when) = killed_before(&marker, &boot) {
        report(
            &state,
            "unclean_stop",
            &format!("the agent stopped without shutting down ({when}); the computer kept running"),
        );
    }
    if let Err(e) = std::fs::write(&marker, &boot) {
        warn!("cannot write {}: {e}", marker.display());
    }
    let root = procfs::own_uid() == Some(0);
    let mut clock = ClockWatch::new();
    let mut tick = tokio::time::interval(CHECK_EVERY);
    loop {
        tokio::select! {
            _ = shutdown.wait() => break,
            _ = tick.tick() => {}
        }
        if let Some(seconds) = clock.jump() {
            report(
                &state,
                "clock_jump",
                &format!("the clock moved by {}", signed_minutes(seconds)),
            );
        }
        if root && pam_check_missing(Path::new(PAM_PROFILE), Path::new(PAM_ACCOUNT)) {
            report(
                &state,
                "pam_missing",
                "the login check is not in the PAM configuration",
            );
        }
    }
    // a clean stop: no report at the next start
    let _ = std::fs::remove_file(&marker);
    info!("tamper checks stopped");
    Ok(())
}

/// The marker of an earlier run in the same boot: the agent did not stop cleanly. Its time, for the report.
fn killed_before(marker: &Path, boot: &str) -> Option<String> {
    let previous = std::fs::read_to_string(marker).ok()?;
    if previous.trim() != boot.trim() || boot.is_empty() {
        // another boot: a power cut or a crash of the system, not the agent
        return None;
    }
    let modified = std::fs::metadata(marker).and_then(|m| m.modified()).ok();
    Some(match modified {
        Some(time) => chrono::DateTime::<chrono::Local>::from(time)
            .format("started %H:%M")
            .to_string(),
        None => "earlier".into(),
    })
}

fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

/// The package's PAM profile is installed, but the login check is not in the account stack.
fn pam_check_missing(profile: &Path, account: &Path) -> bool {
    if !profile.exists() {
        // not installed from the package (development): nothing to compare with
        return false;
    }
    std::fs::read_to_string(account).is_ok_and(|text| !text.contains("familylinux pam-check"))
}

/// Compares the wall clock with the time since boot (which counts suspend too, and cannot be set).
struct ClockWatch {
    last: Option<(i64, i64)>,
}

impl ClockWatch {
    fn new() -> Self {
        Self {
            last: read_clocks(),
        }
    }

    /// Seconds the wall clock moved beyond the time that passed, if more than the tolerance.
    fn jump(&mut self) -> Option<i64> {
        let now = read_clocks()?;
        let previous = self.last.replace(now)?;
        jump_between(previous, now)
    }
}

fn jump_between((wall_a, boot_a): (i64, i64), (wall_b, boot_b): (i64, i64)) -> Option<i64> {
    let difference = (wall_b - wall_a) - (boot_b - boot_a);
    (difference.abs() > CLOCK_TOLERANCE_SECONDS).then_some(difference)
}

/// (wall clock, time since boot) in seconds.
fn read_clocks() -> Option<(i64, i64)> {
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    let boot = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    Some((i64::try_from(wall).ok()?, boot.tv_sec))
}

fn signed_minutes(seconds: i64) -> String {
    let minutes = seconds / 60;
    if minutes >= 0 {
        format!("+{minutes} min")
    } else {
        format!("{minutes} min")
    }
}

/// For tests: a marker path in a directory.
#[cfg(test)]
fn marker_in(dir: &Path) -> PathBuf {
    dir.join(RUNNING_MARKER)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("familylinux-tamper-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn a_kill_in_the_same_boot_is_noticed_a_reboot_is_not() {
        let dir = temp_dir("marker");
        let marker = marker_in(&dir);
        assert_eq!(killed_before(&marker, "boot-1"), None, "first start");
        std::fs::write(&marker, "boot-1\n").expect("write");
        assert!(killed_before(&marker, "boot-1").is_some());
        assert_eq!(
            killed_before(&marker, "boot-2"),
            None,
            "after a reboot or a power cut"
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn clock_jumps() {
        // a minute passed on both clocks
        assert_eq!(jump_between((1000, 50), (1060, 110)), None);
        // suspended an hour: both moved (the boot clock counts suspend)
        assert_eq!(jump_between((1000, 50), (4660, 3710)), None);
        // set two hours ahead, or back
        assert_eq!(jump_between((1000, 50), (8260, 110)), Some(7200));
        assert_eq!(jump_between((10000, 50), (2860, 110)), Some(-7200));
        assert_eq!(signed_minutes(7200), "+120 min");
        assert_eq!(signed_minutes(-300), "-5 min");
        assert!(read_clocks().is_some());
    }

    #[test]
    fn the_login_check_in_pam() {
        let dir = temp_dir("pam");
        let profile = dir.join("profile");
        let account = dir.join("common-account");
        std::fs::write(&account, "account required pam_unix.so\n").expect("write");
        assert!(
            !pam_check_missing(&profile, &account),
            "no package: no check"
        );
        std::fs::write(&profile, "Name: FamilyLinux\n").expect("write");
        assert!(pam_check_missing(&profile, &account));
        std::fs::write(
            &account,
            "account required pam_exec.so quiet stdout /usr/bin/familylinux pam-check\n",
        )
        .expect("write");
        assert!(!pam_check_missing(&profile, &account));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_kind_is_reported_once_in_a_while() {
        let state = AgentState::new(
            familylinux_common::config::AgentConfig {
                state_dir: temp_dir("state"),
                ..Default::default()
            },
            None,
        );
        report(&state, "clock_jump", "+120 min");
        let first = state.tamper.0.lock().expect("lock")["clock_jump"];
        report(&state, "clock_jump", "+240 min");
        assert_eq!(state.tamper.0.lock().expect("lock")["clock_jump"], first);
    }
}
