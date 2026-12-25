//! Refuses to start a program a child may not use now (blocked, or its daily time used up), with fanotify
//! permission events (`FAN_OPEN_EXEC_PERM`): the kernel waits for the agent's answer before it runs a file.
//!
//! The answer must come quickly for every program on the computer, so a dedicated thread answers from what is
//! already known: anyone who is not a child, and a child with no app closed now, are allowed at once. Otherwise the
//! program is identified from its file alone (the catalog's `exe`/`comm` rules, Steam's game folder, `.desktop`
//! files); apps known only by their command line (Minecraft on Java) are still closed right after they start
//! (`enforcer::plan_apps`). If the agent dies, the kernel allows everything again.

use std::collections::HashMap;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use familylinux_common::messages::Message;
use familylinux_common::policy::Policy;
use nix::sys::fanotify::{
    EventFFlags, Fanotify, FanotifyResponse, InitFlags, MarkFlags, MaskFlags, Response,
};
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

use crate::accounting::RuleBalance;
use crate::apps::{DesktopIndex, Identifier};
use crate::notifier::{Notice, Urgency};
use crate::procfs::{self, ProcInfo};
use crate::state::{AgentState, Shutdown};

/// File systems where programs can be: marked when mounted (checked every minute).
const PROGRAM_FILESYSTEMS: &[&str] = &[
    "ext4", "ext3", "ext2", "btrfs", "xfs", "f2fs", "vfat", "exfat", "ntfs3", "ntfs", "zfs",
    "tmpfs", "overlay", "squashfs", "fuseblk",
];
const REMARK_EVERY: Duration = Duration::from_secs(60);
/// The `.desktop` files are read again this often (new apps installed).
const DESKTOP_RELOAD: Duration = Duration::from_secs(300);
/// A child trying again and again sees one message a minute.
const NOTICE_INTERVAL: Duration = Duration::from_secs(60);

/// A refused start, for the log and the child's message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub uid: u32,
    pub child_id: String,
    pub app_id: String,
    pub app_name: String,
    pub blocked: bool,
}

/// The app a program file is, if a closed rule covers it.
pub fn verdict<'a>(
    identifier: &Identifier,
    rules: &'a [RuleBalance],
    uid: u32,
    exe: &Path,
) -> Option<(crate::apps::App, &'a RuleBalance)> {
    let comm: String = exe
        .file_name()?
        .to_string_lossy()
        .chars()
        .take(15)
        .collect();
    // only the file: the command line and cgroup at this moment are still the starting program's
    let program = ProcInfo {
        pid: 0,
        ppid: 0,
        uid,
        start: 0,
        comm,
        exe: Some(exe.to_path_buf()),
        cmdline: Vec::new(),
        cgroup: String::new(),
    };
    let app = identifier.identify(&program)?;
    let rule = rules
        .iter()
        .find(|r| r.closed() && r.matcher.matches(&app.id, &app.category))?;
    Some((app, rule))
}

/// What the answering thread reads: rebuilt by the agent, read for every program start.
struct Shared {
    identifier: RwLock<Identifier>,
}

pub async fn run(state: Arc<AgentState>, mut shutdown: Shutdown) -> anyhow::Result<()> {
    if !state.config.exec_guard {
        info!("exec guard off (agent.toml): apps a child may not use are closed after they start");
        shutdown.wait().await;
        return Ok(());
    }
    if procfs::own_uid() != Some(0) {
        info!(
            "not running as root: apps a child may not use are closed after they start, not refused"
        );
        shutdown.wait().await;
        return Ok(());
    }
    let fanotify = match Fanotify::init(
        InitFlags::FAN_CLASS_CONTENT | InitFlags::FAN_CLOEXEC,
        EventFFlags::O_RDONLY | EventFFlags::O_CLOEXEC | EventFFlags::O_LARGEFILE,
    ) {
        Ok(f) => Arc::new(f),
        Err(e) => {
            warn!(
                "fanotify unavailable ({e}): apps a child may not use are closed after they start"
            );
            shutdown.wait().await;
            return Ok(());
        }
    };
    let mut marked: Vec<PathBuf> = Vec::new();
    mark_mounts(&fanotify, &mut marked);
    let shared = Arc::new(Shared {
        identifier: RwLock::new(build_identifier(&state)),
    });
    let (refused_tx, mut refused_rx) = mpsc::channel::<Refused>(64);
    {
        let (fanotify, shared, state) = (fanotify.clone(), shared.clone(), state.clone());
        std::thread::Builder::new()
            .name("exec-guard".into())
            .spawn(move || answer(&fanotify, &shared, &state, &refused_tx))?;
    }
    info!(mounts = marked.len(), "exec guard on");

    let mut changes = state.policy_changes.subscribe();
    let mut remark = tokio::time::interval(REMARK_EVERY);
    let mut reload = tokio::time::interval(DESKTOP_RELOAD);
    let mut noticed: HashMap<(u32, String), Instant> = HashMap::new();
    loop {
        tokio::select! {
            _ = shutdown.wait() => break,
            changed = changes.changed() => {
                if changed.is_err() { break }
                rebuild(&state, &shared).await;
            }
            _ = reload.tick() => rebuild(&state, &shared).await,
            _ = remark.tick() => mark_mounts(&fanotify, &mut marked),
            Some(refused) = refused_rx.recv() => tell(&state, refused, &mut noticed).await,
        }
    }
    // the thread stays blocked in read until the process ends; the kernel then allows everything
    Ok(())
}

/// The answering thread: every permission event gets an answer, whatever happens.
fn answer(
    fanotify: &Fanotify,
    shared: &Shared,
    state: &AgentState,
    refused: &mpsc::Sender<Refused>,
) {
    let own = std::process::id();
    loop {
        let events = match fanotify.read_events() {
            Ok(events) => events,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(e) => {
                error!("exec guard stopped reading: {e}");
                return;
            }
        };
        for event in events {
            let Some(fd) = event.fd() else { continue };
            if !event.mask().contains(MaskFlags::FAN_OPEN_EXEC_PERM) {
                continue;
            }
            let pid = u32::try_from(event.pid()).unwrap_or(0);
            let decision = if pid == own {
                None
            } else {
                decide(shared, state, pid, fd.as_raw_fd())
            };
            let response = match &decision {
                Some(r) if !state.config.dry_run => {
                    let _ = refused.try_send(r.clone());
                    Response::FAN_DENY
                }
                Some(r) => {
                    info!(child = %r.child_id, app = %r.app_id, "dry run: would refuse to start");
                    Response::FAN_ALLOW
                }
                None => Response::FAN_ALLOW,
            };
            if let Err(e) = fanotify.write_response(FanotifyResponse::new(fd, response)) {
                warn!("exec guard cannot answer: {e}");
            }
        }
    }
}

/// `Some`: refuse. Reads only the policy, the balances, the starting process's uid and the file's path.
fn decide(shared: &Shared, state: &AgentState, pid: u32, fd: i32) -> Option<Refused> {
    // most of the time no app is closed for anyone: answer without reading anything
    let balances = state.balances.borrow();
    if !balances
        .values()
        .any(|b| b.rules.iter().any(RuleBalance::closed))
    {
        return None;
    }
    let uid = real_uid(pid)?;
    let policy = state.policy()?;
    let child = policy.child_of_uid(uid)?;
    let rules = &balances.get(&child.child_id)?.rules;
    if !rules.iter().any(RuleBalance::closed) {
        return None;
    }
    let exe = std::fs::read_link(format!("/proc/self/fd/{fd}")).ok()?;
    let identifier = shared.identifier.read().ok()?;
    let (app, rule) = verdict(&identifier, rules, uid, &exe)?;
    debug!(uid, exe = %exe.display(), app = %app.id, "refusing to start");
    Some(Refused {
        uid,
        child_id: child.child_id.clone(),
        app_id: app.id,
        app_name: app.name,
        blocked: rule.blocked,
    })
}

/// The real uid from `/proc/<pid>/status` (does not wait for the starting program).
fn real_uid(pid: u32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

fn build_identifier(state: &AgentState) -> Identifier {
    let policy = state.policy();
    let catalog = policy
        .as_ref()
        .map(Policy::catalog)
        .unwrap_or_else(familylinux_common::policy::default_catalog);
    let homes: Vec<PathBuf> = policy
        .iter()
        .flat_map(|p| p.children.iter().flat_map(|c| c.uids.iter().copied()))
        .filter_map(|uid| familylinux_common::accounts::by_uid(uid).map(|a| a.home))
        .collect();
    Identifier::new(&catalog, DesktopIndex::load(&homes))
}

/// Built away from the lock (reading `.desktop` files takes a while), then swapped in.
async fn rebuild(state: &Arc<AgentState>, shared: &Arc<Shared>) {
    let state = state.clone();
    match tokio::task::spawn_blocking(move || build_identifier(&state)).await {
        Ok(identifier) => {
            if let Ok(mut current) = shared.identifier.write() {
                *current = identifier;
            }
        }
        Err(e) => warn!("cannot rebuild the exec guard's apps: {e}"),
    }
}

/// Marks every mount of a file system with programs (new ones too: USB sticks, a mounted home).
fn mark_mounts(fanotify: &Fanotify, marked: &mut Vec<PathBuf>) {
    let Ok(mounts) = std::fs::read_to_string("/proc/self/mounts") else {
        return;
    };
    for point in program_mounts(&mounts) {
        if marked.contains(&point) {
            continue;
        }
        match fanotify.mark(
            MarkFlags::FAN_MARK_ADD | MarkFlags::FAN_MARK_MOUNT,
            MaskFlags::FAN_OPEN_EXEC_PERM,
            None,
            Some(point.as_path()),
        ) {
            Ok(()) => marked.push(point),
            Err(e) => {
                debug!(mount = %point.display(), "cannot watch: {e}");
                marked.push(point);
            }
        }
    }
}

/// Mount points of file systems that can hold programs, from `/proc/self/mounts`.
fn program_mounts(mounts: &str) -> Vec<PathBuf> {
    mounts
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let (_, point, kind) = (fields.next()?, fields.next()?, fields.next()?);
            PROGRAM_FILESYSTEMS
                .contains(&kind)
                .then(|| PathBuf::from(unescape(point)))
        })
        .collect()
}

/// `/proc/mounts` writes spaces and such as `\040`.
fn unescape(field: &str) -> String {
    let mut out = String::new();
    let mut chars = field.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let code: String = chars.by_ref().take(3).collect();
            if let Ok(byte) = u8::from_str_radix(&code, 8) {
                out.push(char::from(byte));
                continue;
            }
            out.push(c);
            out.push_str(&code);
        } else {
            out.push(c);
        }
    }
    out
}

/// Logs a refused start and tells the child (once a minute per app).
async fn tell(state: &AgentState, refused: Refused, noticed: &mut HashMap<(u32, String), Instant>) {
    let key = (refused.uid, refused.app_id.clone());
    let now = Instant::now();
    if noticed
        .get(&key)
        .is_some_and(|at| now.duration_since(*at) < NOTICE_INTERVAL)
    {
        return;
    }
    noticed.insert(key, now);
    noticed.retain(|_, at| now.duration_since(*at) < NOTICE_INTERVAL);
    info!(child = %refused.child_id, app = %refused.app_id, "refused to start");
    let kind = if refused.blocked {
        "app-blocked"
    } else {
        "app-time-up"
    };
    state.store.log_event(
        &refused.child_id,
        kind,
        &format!("{} (did not start)", refused.app_name),
    );
    let locale = state.policy().map(|p| p.locale.clone()).unwrap_or_default();
    let message = if refused.blocked {
        Message::AppBlocked(&refused.app_name)
    } else {
        Message::AppTimeUp(&refused.app_name)
    };
    let notice = Notice {
        summary: message.text(&locale),
        body: String::new(),
        urgency: Urgency::Normal,
        timeout_ms: None,
        replaces: 0,
    };
    if let Err(e) = crate::notifier::notify(refused.uid, &notice).await {
        debug!("cannot tell the child: {e:#}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use familylinux_common::policy::{AppDefinition, AppMatch};

    fn rule(matcher: &str, blocked: bool, left: Option<u64>) -> RuleBalance {
        RuleBalance {
            matcher: AppMatch::try_from(matcher.to_string()).expect("matcher"),
            blocked,
            used: 0,
            limit: left,
            left,
        }
    }

    fn identifier() -> Identifier {
        let catalog: Vec<AppDefinition> = serde_json::from_str(
            r#"[{"id":"supertux","name":"SuperTux","category":"game",
                 "rules":[{"exe":"supertux2"}]},
                {"id":"minecraft","name":"Minecraft","category":"game",
                 "rules":[{"comm":"java","cmdlineRegex":"net\\.minecraft"}]}]"#,
        )
        .expect("catalog");
        let mut desktop = DesktopIndex::default();
        desktop.add(
            "firefox-esr",
            crate::apps::parse_desktop_entry(
                "[Desktop Entry]\nType=Application\nName=Firefox\nExec=/usr/lib/firefox-esr/firefox-esr %u\nCategories=Network;WebBrowser;\n",
            )
            .expect("entry"),
        );
        Identifier::new(&catalog, desktop)
    }

    #[test]
    fn closed_apps_do_not_start() {
        let id = identifier();
        let rules = vec![
            rule("category:game", false, Some(0)),
            rule("app:desktop:firefox-esr", true, None),
        ];
        let (app, r) =
            verdict(&id, &rules, 1001, Path::new("/usr/games/supertux2")).expect("a game");
        assert_eq!(app.id, "supertux");
        assert!(!r.blocked);
        let (app, r) = verdict(
            &id,
            &rules,
            1001,
            Path::new("/usr/lib/firefox-esr/firefox-esr"),
        )
        .expect("the browser");
        assert_eq!(app.id, "desktop:firefox-esr");
        assert!(r.blocked);
        // a Steam game, by its folder
        let (app, _) = verdict(
            &id,
            &rules,
            1001,
            Path::new("/home/anna/.local/share/Steam/steamapps/common/Celeste/Celeste"),
        )
        .expect("steam");
        assert_eq!(app.category, "game");
        // anything else starts; Java too (Minecraft is closed after it starts, by its command line)
        assert!(verdict(&id, &rules, 1001, Path::new("/usr/bin/bash")).is_none());
        assert!(
            verdict(
                &id,
                &rules,
                1001,
                Path::new("/usr/lib/jvm/java-21/bin/java")
            )
            .is_none()
        );
    }

    #[test]
    fn open_rules_let_everything_start() {
        let id = identifier();
        let rules = vec![rule("category:game", false, Some(600))];
        assert!(verdict(&id, &rules, 1001, Path::new("/usr/games/supertux2")).is_none());
    }

    #[test]
    fn mounts_with_programs() {
        let mounts = "sysfs /sys sysfs rw 0 0\n\
                      /dev/nvme0n1p2 / ext4 rw,relatime 0 0\n\
                      proc /proc proc rw 0 0\n\
                      /dev/sdb1 /media/anna/USB\\040STICK vfat rw 0 0\n\
                      /dev/nvme0n1p3 /home btrfs rw 0 0\n";
        assert_eq!(
            program_mounts(mounts),
            vec![
                PathBuf::from("/"),
                PathBuf::from("/media/anna/USB STICK"),
                PathBuf::from("/home"),
            ]
        );
    }

    #[test]
    fn own_uid_from_status() {
        let uid = real_uid(std::process::id()).expect("own status");
        assert_eq!(Some(uid), procfs::own_uid());
    }
}
