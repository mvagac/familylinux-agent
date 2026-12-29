//! State shared by the parts of the agent.

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::AtomicBool;
use std::sync::{Mutex, RwLock};
use std::time::Instant;

use anyhow::Context;
use familylinux_common::VERSION;
use familylinux_common::config::AgentConfig;
use familylinux_common::ipc::{
    AppLimitStatus, AppStatus, ChildStatus, InputStatus, SessionStatus, StatusReport,
};
use familylinux_common::policy::Policy;
use tokio::sync::{mpsc, watch};
use tracing::debug;

use crate::accounting::Balances;
use crate::enforcer::Command;
use crate::input::InputActivity;
use crate::learn::Learning;
use crate::processes::AppMap;
use crate::sessions::{SessionMap, SessionSnapshot};
use crate::store::{DnsHit, Store};

/// DNS queries waiting for the store; more are dropped (the report misses them, nothing else).
const DNS_LOG_QUEUE: usize = 4096;

pub struct AgentState {
    pub config: AgentConfig,
    started: Instant,
    policy: RwLock<Option<Policy>>,
    /// Bumped whenever the policy changes (the network controller and the DNS proxy follow it).
    pub policy_changes: watch::Sender<u64>,
    /// Current login sessions, published by the session tracker.
    pub sessions: watch::Sender<SessionMap>,
    /// Last keyboard/mouse activity, updated by the input tracker.
    pub input: InputActivity,
    /// Running apps per uid, published by the process tracker.
    pub apps: watch::Sender<AppMap>,
    /// Screen time per child, published by the accountant every second.
    pub balances: watch::Sender<Balances>,
    /// Set when a grant was saved: the accountant reads today's grants again.
    pub grants_changed: AtomicBool,
    pub store: Store,
    dns_log: mpsc::Sender<DnsHit>,
    /// Learning mode of the whitelist, per child.
    pub learning: Mutex<HashMap<String, Learning>>,
    dns_log_rx: Mutex<Option<mpsc::Receiver<DnsHit>>>,
    /// Lock, logout and lock tests asked for over the socket.
    pub commands: mpsc::Sender<Command>,
    /// The server connection (`None` credentials: standalone).
    pub uplink: crate::uplink::Uplink,
    /// Offline override codes: used ones, and wrong attempts per account.
    pub offline_codes: crate::offline_code::Redeemer,
    /// Signs of tampering reported lately (`crate::tamper`).
    pub tamper: crate::tamper::Reported,
    /// Per child: the day and the seconds used that day on the family's other computers (`balance.update`).
    elsewhere: Mutex<HashMap<String, (String, u64)>>,
    /// Per child: the day and the time granted that day on all the family's computers (`balance.update`).
    shared_grants: Mutex<HashMap<String, (String, i64)>>,
    commands_rx: Mutex<Option<mpsc::Receiver<Command>>>,
    /// The site in front of each child's browser (`crate::browser`).
    pub browser: crate::browser::Fronts,
}

impl AgentState {
    /// Opens the database in the configured state directory.
    pub fn new(config: AgentConfig, policy: Option<Policy>) -> Self {
        let store = Store::open(&config.state_dir);
        Self::with_store(config, policy, store)
    }

    pub fn with_store(config: AgentConfig, policy: Option<Policy>, store: Store) -> Self {
        let (dns_log, dns_log_rx) = mpsc::channel(DNS_LOG_QUEUE);
        let (commands, commands_rx) = mpsc::channel(16);
        Self {
            config,
            started: Instant::now(),
            policy: RwLock::new({
                familylinux_common::clock::set_zone(policy.as_ref().map(|p| p.timezone.as_str()));
                policy
            }),
            policy_changes: watch::Sender::new(0),
            sessions: watch::Sender::new(SessionMap::new()),
            input: InputActivity::new(),
            apps: watch::Sender::new(AppMap::new()),
            balances: watch::Sender::new(Balances::new()),
            grants_changed: AtomicBool::new(false),
            store,
            dns_log,
            learning: Mutex::new(HashMap::new()),
            dns_log_rx: Mutex::new(Some(dns_log_rx)),
            commands,
            commands_rx: Mutex::new(Some(commands_rx)),
            uplink: crate::uplink::Uplink::new(None),
            offline_codes: crate::offline_code::Redeemer::default(),
            tamper: crate::tamper::Reported::default(),
            elsewhere: Mutex::new(HashMap::new()),
            shared_grants: Mutex::new(HashMap::new()),
            browser: crate::browser::Fronts::default(),
        }
    }

    /// Records a DNS query for the report; drops it if the store is behind.
    /// Records a name the child's whitelist blocks while learning is on; `false`: not learning (keep it blocked).
    pub fn learn(&self, child_id: &str, name: &str) -> bool {
        let mut learning = self.learning.lock().unwrap_or_else(|e| e.into_inner());
        learning
            .get_mut(child_id)
            .is_some_and(|l| l.record(name, std::time::Instant::now()))
    }

    pub fn log_dns(&self, hit: DnsHit) {
        let _ = self.dns_log.try_send(hit);
    }

    /// For the store task (once).
    pub fn take_dns_log(&self) -> Option<mpsc::Receiver<DnsHit>> {
        self.dns_log_rx.lock().ok()?.take()
    }

    /// For the enforcer (once).
    pub fn take_commands(&self) -> Option<mpsc::Receiver<Command>> {
        self.commands_rx.lock().ok()?.take()
    }

    pub fn policy(&self) -> Option<Policy> {
        self.policy
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Standalone mode: replaces the local policy, saves it to the policy file and tells the other parts.
    /// `base_version` must be the current version (`None`: no policy yet), so that an edit made from an older
    /// copy is refused. Returns the new version. The change is kept only if it validates and is saved.
    pub fn set_policy(&self, mut policy: Policy, base_version: Option<u64>) -> Result<u64, String> {
        if let Some(server) = self.uplink.credentials.borrow().as_ref() {
            return Err(format!(
                "this computer is managed by {}: change the rules on the website \
                 (or disconnect it with `sudo familylinux unenroll`)",
                server.server
            ));
        }
        let path = self.config.policy_path();
        let mut guard = self.policy.write().unwrap_or_else(|e| e.into_inner());
        let current = guard.as_ref().map(|p| p.version);
        if current != base_version {
            return Err(match current {
                Some(v) => format!("the policy changed meanwhile (now version {v}); try again"),
                None => "there is no policy yet: run `familylinux init` first".into(),
            });
        }
        policy.version = current.unwrap_or(0) + 1;
        policy.validate().map_err(|e| e.to_string())?;
        save_atomically(&path, &policy.to_json())
            .map_err(|e| format!("cannot save {}: {e}", path.display()))?;
        let version = policy.version;
        familylinux_common::clock::set_zone(Some(&policy.timezone));
        *guard = Some(policy);
        drop(guard);
        self.policy_changes.send_modify(|n| *n += 1);
        Ok(version)
    }

    /// Enrolled: the policy from the server replaces the local one as it is (the server owns the version, which
    /// may be lower than a local one). Saved to the policy file too, so it holds when the agent starts offline.
    /// The same policy again changes nothing.
    pub fn apply_server_policy(&self, policy: Policy) -> Result<(), String> {
        policy.validate().map_err(|e| e.to_string())?;
        let mut guard = self.policy.write().unwrap_or_else(|e| e.into_inner());
        if guard.as_ref() == Some(&policy) {
            return Ok(());
        }
        let path = self.config.policy_path();
        save_atomically(&path, &policy.to_json())
            .map_err(|e| format!("cannot save {}: {e}", path.display()))?;
        familylinux_common::clock::set_zone(Some(&policy.timezone));
        *guard = Some(policy);
        drop(guard);
        self.policy_changes.send_modify(|n| *n += 1);
        Ok(())
    }

    /// Seconds the child used on `day` on the family's other computers, as the server last said (kept in the
    /// store, so also after a restart without internet).
    pub fn used_elsewhere(&self, child_id: &str, day: &str) -> u64 {
        let mut known = self.elsewhere.lock().unwrap_or_else(|e| e.into_inner());
        let (known_day, seconds) = known.entry(child_id.to_owned()).or_insert_with(|| {
            self.store
                .get(&elsewhere_key(child_id))
                .and_then(|v| {
                    let (d, s) = v.split_once(' ')?;
                    Some((d.to_owned(), s.parse().ok()?))
                })
                .unwrap_or_default()
        });
        if known_day == day { *seconds } else { 0 }
    }

    /// From the server: the child used `seconds` on `day` on the other computers. Time used does not shrink
    /// within a day, so a smaller number for the same day (a report the server has not received yet) is ignored.
    pub fn set_used_elsewhere(&self, child_id: &str, day: &str, seconds: u64) {
        let seconds = seconds.min(86_400);
        // loads the saved value first
        if self.used_elsewhere(child_id, day) >= seconds {
            return;
        }
        let mut known = self.elsewhere.lock().unwrap_or_else(|e| e.into_inner());
        known.insert(child_id.to_owned(), (day.to_owned(), seconds));
        drop(known);
        self.store
            .set(&elsewhere_key(child_id), &format!("{day} {seconds}"));
        debug!(
            child = child_id,
            day, seconds, "time used on other computers"
        );
    }

    /// Seconds granted to the child on `day` on all the family's computers (the website's grants and offline
    /// codes, as the server last said; kept in the store). `None`: not known for that day.
    pub fn shared_granted(&self, child_id: &str, day: &str) -> Option<i64> {
        let mut known = self.shared_grants.lock().unwrap_or_else(|e| e.into_inner());
        let (known_day, seconds) = known.entry(child_id.to_owned()).or_insert_with(|| {
            self.store
                .get(&granted_key(child_id))
                .and_then(|v| {
                    let (d, s) = v.split_once(' ')?;
                    Some((d.to_owned(), s.parse().ok()?))
                })
                .unwrap_or_default()
        });
        (known_day == day).then_some(*seconds)
    }

    /// From the server: the child was granted `seconds` on `day` across the computers. The latest value counts (a
    /// parent may also take time back).
    pub fn set_shared_granted(&self, child_id: &str, day: &str, seconds: i64) {
        let seconds = seconds.clamp(-86_400, 86_400);
        if self.shared_granted(child_id, day) == Some(seconds) {
            return;
        }
        self.shared_grants
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(child_id.to_owned(), (day.to_owned(), seconds));
        self.store
            .set(&granted_key(child_id), &format!("{day} {seconds}"));
        self.grants_changed
            .store(true, std::sync::atomic::Ordering::Relaxed);
        debug!(
            child = child_id,
            day, seconds, "time granted on all computers"
        );
    }

    /// The status for a caller: root sees every child, anyone else only the child with their uid.
    pub fn status_report(&self, caller_uid: Option<u32>) -> StatusReport {
        let policy = self.policy();
        let sessions = self.sessions.borrow().clone();
        let balances = self.balances.borrow().clone();
        let visible = |uid: u32| caller_uid == Some(0) || caller_uid == Some(uid);
        let children = policy
            .as_ref()
            .map(|p| {
                p.children
                    .iter()
                    .filter(|c| c.uids.iter().any(|uid| visible(*uid)))
                    .map(|c| {
                        let balance = balances.get(&c.child_id);
                        ChildStatus {
                            child_id: c.child_id.clone(),
                            name: c.name.clone(),
                            uids: c.uids.clone(),
                            logged_in: sessions
                                .values()
                                .any(|s| c.uids.contains(&s.uid) && s.is_interactive()),
                            remaining_seconds: balance.and_then(|b| b.remaining()),
                            used_seconds: balance.map_or(0, |b| b.used),
                            used_elsewhere_seconds: balance.map_or(0, |b| b.elsewhere),
                            limit_seconds: balance.and_then(|b| b.limit),
                            out_of_time: balance.and_then(|b| b.out_of_time()).map(str::to_owned),
                            app_limits: balance
                                .map(|b| {
                                    b.rules
                                        .iter()
                                        .map(|r| AppLimitStatus {
                                            rule: r.matcher.to_string(),
                                            blocked: r.blocked,
                                            used_seconds: r.used,
                                            limit_seconds: r.limit,
                                        })
                                        .collect()
                                })
                                .unwrap_or_default(),
                            lock_works: self
                                .store
                                .get(&lock_test_key(&c.child_id))
                                .map(|v| v == "ok"),
                            internet: {
                                let (day, time) = familylinux_common::clock::day_and_time();
                                c.internet.allowed_at(day, time)
                            },
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        let credentials = self.uplink.credentials.borrow().clone();
        let link = self.uplink.status.borrow().clone();
        let locale = policy
            .as_ref()
            .map_or_else(|| "en".to_owned(), |p| p.locale.clone());
        StatusReport {
            agent_version: VERSION.into(),
            server_url: credentials
                .as_ref()
                .map(|c| c.server.clone())
                .or_else(|| self.config.server_url.clone()),
            enrolled: credentials.is_some(),
            server_connected: link.connected,
            server_error: link.error,
            policy_version: policy.map(|p| p.version),
            uptime_seconds: self.started.elapsed().as_secs(),
            timezone: familylinux_common::clock::zone_name(),
            today: familylinux_common::clock::today(),
            locale,
            children,
            sessions: sessions
                .values()
                .filter(|s| visible(s.uid))
                .map(session_status)
                .collect(),
            apps: self.app_statuses(visible),
            input: (caller_uid == Some(0)).then(|| self.input_status()),
        }
    }

    pub fn app_statuses(&self, visible: impl Fn(u32) -> bool) -> Vec<AppStatus> {
        self.apps
            .borrow()
            .iter()
            .filter(|(uid, _)| visible(**uid))
            .flat_map(|(uid, apps)| {
                apps.values().map(move |a| AppStatus {
                    uid: *uid,
                    id: a.id.clone(),
                    name: a.name.clone(),
                    category: a.category.clone(),
                    processes: a.pids.len() as u32,
                    running_seconds: a.since.elapsed().as_secs(),
                })
            })
            .collect()
    }

    pub fn input_status(&self) -> InputStatus {
        InputStatus {
            access: self.input.has_access(),
            devices: self.input.devices() as u32,
            idle_seconds: self.input.idle_for().map(|d| d.as_secs()),
        }
    }
}

fn session_status(s: &SessionSnapshot) -> SessionStatus {
    SessionStatus {
        id: s.id.clone(),
        uid: s.uid,
        user: s.user.clone(),
        kind: format!("{:?}", s.kind).to_lowercase(),
        class: s.class.clone(),
        seat: s.seat.clone(),
        tty: s.tty.clone(),
        remote: s.remote,
        active: s.active,
        locked: s.locked,
        idle: s.idle,
        in_use: s.in_use(),
    }
}

/// Store key of the time granted on all computers: `<day> <seconds>`.
fn granted_key(child_id: &str) -> String {
    format!("granted:{child_id}")
}

/// Store key of the time used on other computers: `<day> <seconds>`.
fn elsewhere_key(child_id: &str) -> String {
    format!("elsewhere:{child_id}")
}

/// The key under which the result of the last lock test is kept (`ok` or `failed`).
pub fn lock_test_key(child_id: &str) -> String {
    format!("lock_test.{child_id}")
}

/// Reads the policy file. A missing file is no policy (a fresh install, before `familylinux init`).
pub fn load_local_policy(config: &AgentConfig) -> anyhow::Result<Option<Policy>> {
    let path = config.policy_path();
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    };
    let policy = Policy::from_json(&text).with_context(|| format!("in {}", path.display()))?;
    Ok(Some(policy))
}

/// Writes next to the file, then renames, so a crash never leaves half a policy. Readable by root only: the
/// policy holds the secret for offline codes.
fn save_atomically(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".new");
    std::fs::write(&temporary, text)?;
    std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o600))?;
    std::fs::rename(&temporary, path)
}

/// Tells every part of the agent to stop.
#[derive(Clone)]
pub struct Shutdown(watch::Receiver<bool>);

impl Shutdown {
    pub fn channel() -> (watch::Sender<bool>, Shutdown) {
        let (tx, rx) = watch::channel(false);
        (tx, Shutdown(rx))
    }

    /// Returns once shutdown is requested (also when the sender is gone).
    pub async fn wait(&mut self) {
        let _ = self.0.wait_for(|stop| *stop).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> AgentState {
        let policy =
            Policy::from_json(include_str!("../../../examples/policy.json")).expect("example");
        AgentState::with_store(AgentConfig::default(), Some(policy), Store::in_memory())
    }

    #[test]
    fn time_granted_on_all_computers_is_kept() {
        let state = state();
        assert_eq!(state.shared_granted("c1", "2026-12-25"), None);
        state.set_shared_granted("c1", "2026-12-25", 1800);
        // a parent took time back: the latest value counts
        state.set_shared_granted("c1", "2026-12-25", 900);
        assert_eq!(state.shared_granted("c1", "2026-12-25"), Some(900));
        state.shared_grants.lock().expect("test").clear();
        assert_eq!(state.shared_granted("c1", "2026-12-25"), Some(900));
        assert_eq!(state.shared_granted("c1", "2026-12-26"), None);
    }

    #[test]
    fn time_used_on_other_computers_is_kept() {
        let state = state();
        assert_eq!(state.used_elsewhere("c1", "2026-12-25"), 0);
        state.set_used_elsewhere("c1", "2026-12-25", 1200);
        // a smaller number the same day (a report not in yet) does not give time back
        state.set_used_elsewhere("c1", "2026-12-25", 600);
        assert_eq!(state.used_elsewhere("c1", "2026-12-25"), 1200);
        // after a restart: from the store
        state.elsewhere.lock().expect("test").clear();
        assert_eq!(state.used_elsewhere("c1", "2026-12-25"), 1200);
        // another day starts at 0
        assert_eq!(state.used_elsewhere("c1", "2026-12-26"), 0);
        state.set_used_elsewhere("c1", "2026-12-26", 300);
        assert_eq!(state.used_elsewhere("c1", "2026-12-26"), 300);
        assert_eq!(state.used_elsewhere("c1", "2026-12-25"), 0);
    }

    #[test]
    fn edits_are_saved_to_the_policy_file() {
        use familylinux_common::policy::InternetMode;
        let dir = std::env::temp_dir().join(format!("familylinux-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("policy.json");
        std::fs::write(&path, include_str!("../../../examples/policy.json")).expect("write");
        let config = AgentConfig {
            policy_file: Some(path.clone()),
            ..AgentConfig::default()
        };
        let policy = load_local_policy(&config).expect("loads");
        let state = AgentState::with_store(config, policy, Store::in_memory());
        let changes = state.policy_changes.subscribe();

        let mut edited = state.policy().expect("policy");
        edited.child_mut("c1").expect("c1").internet.mode = InternetMode::Off;
        assert!(
            state.set_policy(edited.clone(), Some(41)).is_err(),
            "old base version"
        );
        assert_eq!(state.set_policy(edited, Some(42)), Ok(43));
        let saved = load_local_policy(&state.config)
            .expect("loads")
            .expect("policy");
        assert_eq!(saved.version, 43);
        assert_eq!(saved.children[0].internet.mode, InternetMode::Off);
        assert!(changes.has_changed().expect("open"));

        // an invalid edit changes nothing
        let mut invalid = state.policy().expect("policy");
        invalid.children[0].uids = vec![0];
        assert!(state.set_policy(invalid, Some(43)).is_err());
        assert_eq!(state.policy().expect("policy").version, 43);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn the_first_policy_is_created() {
        let dir = std::env::temp_dir().join(format!("familylinux-init-{}", std::process::id()));
        let config = AgentConfig {
            policy_file: Some(dir.join("sub/policy.json")),
            ..AgentConfig::default()
        };
        assert_eq!(load_local_policy(&config).expect("no file is fine"), None);
        let state = AgentState::with_store(config.clone(), None, Store::in_memory());
        let policy = Policy::new("UTC", "en");
        assert!(state.set_policy(policy.clone(), Some(1)).is_err());
        assert_eq!(state.set_policy(policy, None), Ok(1));
        let saved = load_local_policy(&config).expect("loads").expect("saved");
        assert_eq!(saved.version, 1);
        let mode = std::fs::metadata(dir.join("sub/policy.json"))
            .expect("exists")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn root_sees_every_child() {
        assert_eq!(state().status_report(Some(0)).children.len(), 1);
    }

    #[test]
    fn a_child_sees_only_themselves() {
        let s = state();
        assert_eq!(s.status_report(Some(1001)).children.len(), 1);
        assert!(s.status_report(Some(1002)).children.is_empty());
        assert!(s.status_report(None).children.is_empty());
    }
}
