//! Process tracker: which apps each child is running, published in [`AgentState::apps`].
//!
//! Events come from the kernel's proc connector (root). Without it, `/proc` is scanned every
//! 2 s. Either way, `/proc` is compared with what is known every 30 s, and right after the kernel
//! reports lost events (`ENOBUFS`). Apps are identified by [`crate::apps`].
//!
//! Findings of the spike: `docs/spikes/processes.md`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tracing::{debug, info, warn};

use crate::apps::{App, DesktopIndex, Identifier, Source, resolve};
use crate::proc_events::{ProcEvent, ProcEvents};
use crate::procfs::{self, ProcInfo};
use crate::state::{AgentState, Shutdown};

const PROC: &str = "/proc";
const RESYNC_INTERVAL: Duration = Duration::from_secs(30);
const POLL_INTERVAL: Duration = Duration::from_secs(2);
const DESKTOP_RELOAD_INTERVAL: Duration = Duration::from_secs(300);
/// Rebuilding the app list happens at most this often (process bursts during builds).
const PUBLISH_INTERVAL: Duration = Duration::from_millis(250);
const ENOBUFS: i32 = 105;

/// An app running for one user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningApp {
    pub id: String,
    pub name: String,
    pub category: String,
    pub pids: BTreeSet<u32>,
    pub since: Instant,
}

/// uid → app id → app.
pub type AppMap = BTreeMap<u32, BTreeMap<String, RunningApp>>;

/// Whose processes are followed.
#[derive(Debug, Clone)]
pub enum Users {
    /// The children's uids from the policy.
    Only(HashSet<u32>),
    /// Every regular account (uid 1000–59999): for `--probe-processes`.
    AllRegular,
}

impl Users {
    fn contains(&self, uid: u32) -> bool {
        match self {
            Users::Only(uids) => uids.contains(&uid),
            Users::AllRegular => (1000..60000).contains(&uid),
        }
    }

    fn from_policy(state: &AgentState) -> Self {
        let uids = state
            .policy()
            .map(|p| {
                p.children
                    .iter()
                    .flat_map(|c| c.uids.iter().copied())
                    .collect()
            })
            .unwrap_or_default();
        Users::Only(uids)
    }
}

pub async fn run(state: Arc<AgentState>, shutdown: Shutdown) -> anyhow::Result<()> {
    let users = Users::from_policy(&state);
    run_for(state, shutdown, users).await
}

pub async fn run_for(
    state: Arc<AgentState>,
    mut shutdown: Shutdown,
    users: Users,
) -> anyhow::Result<()> {
    let catalog = state
        .policy()
        .map(|p| p.catalog())
        .unwrap_or_else(familylinux_common::policy::default_catalog);
    let mut tracker = Tracker::new(Path::new(PROC), users, &catalog);
    tracker.resync(&state);

    let mut events = match ProcEvents::subscribe().await {
        Ok(events) => {
            info!("following processes with the kernel's proc connector");
            Some(events)
        }
        Err(e) => {
            warn!(
                "no process events from the kernel ({e}); scanning /proc every {} s instead",
                POLL_INTERVAL.as_secs()
            );
            None
        }
    };

    let mut resync = tokio::time::interval(if events.is_some() {
        RESYNC_INTERVAL
    } else {
        POLL_INTERVAL
    });
    resync.tick().await;
    let mut reload = tokio::time::interval(DESKTOP_RELOAD_INTERVAL);
    reload.tick().await;
    let mut publish = tokio::time::interval(PUBLISH_INTERVAL);
    publish.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let follows_policy = matches!(tracker.users, Users::Only(_));
    let mut changes = state.policy_changes.subscribe();

    loop {
        tokio::select! {
            _ = shutdown.wait() => return Ok(()),
            Ok(()) = changes.changed(), if follows_policy => {
                // children or the catalog may have changed: start over with the new policy
                let catalog = state
                    .policy()
                    .map(|p| p.catalog())
                    .unwrap_or_else(familylinux_common::policy::default_catalog);
                tracker = Tracker::new(Path::new(PROC), Users::from_policy(&state), &catalog);
                tracker.resync(&state);
                tracker.publish(&state);
            }
            _ = resync.tick() => tracker.resync(&state),
            _ = reload.tick() => tracker.reload_desktop_index(),
            _ = publish.tick(), if tracker.dirty => tracker.publish(&state),
            batch = next_batch(&mut events) => match batch {
                Ok(batch) => {
                    for event in batch {
                        tracker.handle(event);
                    }
                }
                Err(e) if e.raw_os_error() == Some(ENOBUFS) => {
                    warn!("the kernel dropped process events (too many at once), rescanning /proc");
                    tracker.resync(&state);
                }
                Err(e) => {
                    warn!("process events failed ({e}); scanning /proc every {} s instead", POLL_INTERVAL.as_secs());
                    events = None;
                    resync = tokio::time::interval(POLL_INTERVAL);
                }
            },
        }
    }
}

async fn next_batch(events: &mut Option<ProcEvents>) -> std::io::Result<Vec<ProcEvent>> {
    match events {
        Some(events) => events.next_batch().await,
        None => std::future::pending().await,
    }
}

#[derive(Debug, Clone)]
struct Tracked {
    start: u64,
    uid: u32,
    /// The program image, to notice an exec when polling.
    exe: Option<PathBuf>,
    cmdline: Vec<String>,
    app: Option<App>,
}

impl Tracked {
    fn same_process(&self, info: &ProcInfo) -> bool {
        (self.start == 0 || self.start == info.start)
            && self.uid == info.uid
            && self.exe == info.exe
            && self.cmdline == info.cmdline
    }
}

struct Tracker {
    proc_root: PathBuf,
    users: Users,
    identifier: Identifier,
    procs: HashMap<u32, Tracked>,
    /// When each (uid, app) was first seen running, kept while it runs.
    since: HashMap<(u32, String), Instant>,
    published: AppMap,
    /// An app may have started or ended since the last publish.
    dirty: bool,
}

impl Tracker {
    fn new(
        proc_root: &Path,
        users: Users,
        catalog: &[familylinux_common::policy::AppDefinition],
    ) -> Self {
        let desktop = DesktopIndex::load(&homes(&users));
        debug!(applications = desktop.entries.len(), "read .desktop files");
        Self {
            proc_root: proc_root.to_owned(),
            identifier: Identifier::new(catalog, desktop),
            users,
            procs: HashMap::new(),
            since: HashMap::new(),
            published: AppMap::new(),
            dirty: true,
        }
    }

    fn reload_desktop_index(&mut self) {
        self.identifier
            .set_desktop_index(DesktopIndex::load(&homes(&self.users)));
    }

    /// Reads a process and works out its app. `None` if it is gone or not followed.
    fn examine(&self, pid: u32) -> Option<Tracked> {
        let info = procfs::read(&self.proc_root, pid).ok()?;
        self.users.contains(info.uid).then(|| self.identify(info))
    }

    fn identify(&self, info: ProcInfo) -> Tracked {
        let parent = self.procs.get(&info.ppid).and_then(|p| p.app.as_ref());
        let own = self.identifier.identify(&info);
        // a program hidden in the background (an app store's update checks) is no app, unless a rule names it
        let app = if own.as_ref().is_none_or(|a| a.source != Source::Catalog)
            && self.identifier.is_background(&info)
        {
            None
        } else {
            resolve(own, parent)
        };
        Tracked {
            start: info.start,
            uid: info.uid,
            exe: info.exe,
            cmdline: info.cmdline,
            app,
        }
    }

    /// Reads the process again; publishes at once when its app changed (a new app started, or it became another).
    fn reexamine(&mut self, tgid: u32) {
        let new = self.examine(tgid);
        let new_app = new.as_ref().and_then(|t| t.app.clone());
        let old = match new {
            Some(t) => self.procs.insert(tgid, t),
            None => self.procs.remove(&tgid),
        };
        self.dirty |= old.and_then(|t| t.app) != new_app;
    }

    fn handle(&mut self, event: ProcEvent) {
        match event {
            // a new process starts as a copy of its parent, until it execs
            // a new process is a copy of its parent until it execs: copy the entry without reading /proc
            // (start 0 = not read yet; the next resync fills it in)
            ProcEvent::Fork {
                parent_tgid,
                child_pid,
                child_tgid,
            } if child_pid == child_tgid => {
                if self.procs.contains_key(&child_tgid) {
                    // events come per CPU and may be out of order: the child's exec was handled first (or the
                    // pid is reused). A copy of the parent would hide the app it became: read it instead.
                    self.reexamine(child_tgid);
                } else if let Some(parent) = self.procs.get(&parent_tgid) {
                    let child = Tracked {
                        start: 0,
                        ..parent.clone()
                    };
                    self.dirty |= child.app.is_some();
                    self.procs.insert(child_tgid, child);
                }
            }
            ProcEvent::Exec { tgid, .. }
            | ProcEvent::Uid { tgid, .. }
            | ProcEvent::Comm { tgid, .. } => self.reexamine(tgid),
            ProcEvent::Exit { pid, tgid } if pid == tgid => {
                self.dirty |= self.procs.remove(&tgid).is_some_and(|t| t.app.is_some());
            }
            _ => {}
        }
    }

    /// Compares with `/proc`: adds missed processes, drops ended ones, notices reused pids and
    /// (when polling) execs. A process that is unchanged keeps its app, also one inherited from a
    /// parent that has exited meanwhile.
    fn resync(&mut self, state: &AgentState) {
        let pids: HashSet<u32> = procfs::list_pids(&self.proc_root).into_iter().collect();
        self.procs.retain(|pid, _| pids.contains(pid));
        // parents before children, so that children can inherit (a lower pid is usually older)
        let mut pids: Vec<u32> = pids.into_iter().collect();
        pids.sort_unstable();
        for pid in pids {
            let info = match procfs::read(&self.proc_root, pid) {
                Ok(info) if self.users.contains(info.uid) => info,
                _ => {
                    self.procs.remove(&pid);
                    continue;
                }
            };
            if let Some(t) = self.procs.get_mut(&pid).filter(|t| t.same_process(&info)) {
                t.start = info.start;
                continue;
            }
            let tracked = self.identify(info);
            self.procs.insert(pid, tracked);
        }
        self.publish(state);
    }

    /// Publishes the running apps if they changed, and logs apps that started or ended.
    fn publish(&mut self, state: &AgentState) {
        self.dirty = false;
        let now = Instant::now();
        let mut apps = AppMap::new();
        for (pid, t) in &self.procs {
            let Some(app) = &t.app else { continue };
            let since = *self.since.entry((t.uid, app.id.clone())).or_insert(now);
            apps.entry(t.uid)
                .or_default()
                .entry(app.id.clone())
                .or_insert_with(|| RunningApp {
                    id: app.id.clone(),
                    name: app.name.clone(),
                    category: app.category.clone(),
                    pids: BTreeSet::new(),
                    since,
                })
                .pids
                .insert(*pid);
        }
        if apps == self.published {
            return;
        }
        for (uid, running) in &apps {
            for app in running.values() {
                if !self
                    .published
                    .get(uid)
                    .is_some_and(|old| old.contains_key(&app.id))
                {
                    info!(uid, app = %app.id, name = %app.name, category = %app.category, processes = app.pids.len(), "app started");
                }
            }
        }
        for (uid, running) in &self.published {
            for app in running.values() {
                if !apps.get(uid).is_some_and(|new| new.contains_key(&app.id)) {
                    info!(uid, app = %app.id, name = %app.name, "app ended");
                    self.since.remove(&(*uid, app.id.clone()));
                }
            }
        }
        self.published = apps.clone();
        state.apps.send_replace(apps);
    }
}

/// Home directories of the followed users, for their own `.desktop` files.
fn homes(users: &Users) -> Vec<PathBuf> {
    familylinux_common::accounts::accounts()
        .into_iter()
        .filter(|a| users.contains(a.uid))
        .map(|a| a.home)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tests that start a fake game as this user take turns: each one's scan would see the other's game.
    static FAKE_GAMES: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn users() {
        assert!(Users::AllRegular.contains(1000));
        assert!(!Users::AllRegular.contains(0));
        assert!(!Users::AllRegular.contains(65534));
        let only = Users::Only(HashSet::from([1001]));
        assert!(only.contains(1001) && !only.contains(1000));
    }

    #[test]
    fn follows_this_users_processes() {
        // the test runs as some regular user (or root in CI): follow its uid
        let uid = procfs::read(Path::new("/proc"), std::process::id())
            .expect("self")
            .uid;
        let mut tracker = Tracker::new(Path::new("/proc"), Users::Only(HashSet::from([uid])), &[]);
        let state = AgentState::new(Default::default(), None);
        tracker.resync(&state);
        assert!(tracker.procs.contains_key(&std::process::id()));
    }

    #[test]
    fn an_app_started_later_is_published_at_once() {
        let _turn = FAKE_GAMES.lock().unwrap_or_else(|e| e.into_inner());
        use std::os::unix::process::CommandExt;
        let uid = procfs::read(Path::new("/proc"), std::process::id())
            .expect("self")
            .uid;
        let catalog = familylinux_common::policy::default_catalog();
        let mut tracker = Tracker::new(
            Path::new("/proc"),
            Users::Only(HashSet::from([uid])),
            &catalog,
        );
        let state = AgentState::new(Default::default(), None);
        tracker.resync(&state);
        assert!(!tracker.dirty);
        // spawn returns after the exec, like the kernel's exec event
        let mut game = std::process::Command::new("sleep")
            .arg0("net.minecraft.client.main.Main")
            .arg("30")
            .spawn()
            .expect("sleep");
        tracker.handle(ProcEvent::Exec {
            pid: game.id(),
            tgid: game.id(),
        });
        let _ = game.kill();
        let _ = game.wait();
        assert!(tracker.dirty, "the new app waits for the next resync");
        tracker.publish(&state);
        assert!(state.apps.borrow()[&uid].contains_key("minecraft"));
    }

    #[test]
    fn a_late_fork_event_does_not_hide_the_app() {
        let _turn = FAKE_GAMES.lock().unwrap_or_else(|e| e.into_inner());
        use std::os::unix::process::CommandExt;
        let own = std::process::id();
        let uid = procfs::read(Path::new("/proc"), own).expect("self").uid;
        let catalog = familylinux_common::policy::default_catalog();
        let mut tracker = Tracker::new(
            Path::new("/proc"),
            Users::Only(HashSet::from([uid])),
            &catalog,
        );
        let state = AgentState::new(Default::default(), None);
        tracker.resync(&state);
        let mut game = std::process::Command::new("sleep")
            .arg0("net.minecraft.client.main.Main")
            .arg("30")
            .spawn()
            .expect("sleep");
        // the exec event first, then the fork that came before it
        tracker.handle(ProcEvent::Exec {
            pid: game.id(),
            tgid: game.id(),
        });
        tracker.handle(ProcEvent::Fork {
            parent_tgid: own,
            child_pid: game.id(),
            child_tgid: game.id(),
        });
        let app = tracker.procs.get(&game.id()).and_then(|t| t.app.clone());
        let _ = game.kill();
        let _ = game.wait();
        assert_eq!(app.map(|a| a.id), Some("minecraft".into()));
    }
}
