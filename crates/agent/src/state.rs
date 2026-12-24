//! State shared by the parts of the agent.

use std::sync::RwLock;
use std::time::Instant;

use anyhow::Context;
use familylinux_common::VERSION;
use familylinux_common::config::AgentConfig;
use familylinux_common::ipc::{AppStatus, ChildStatus, InputStatus, SessionStatus, StatusReport};
use familylinux_common::policy::Policy;
use tokio::sync::watch;

use crate::input::InputActivity;
use crate::processes::AppMap;
use crate::sessions::{SessionMap, SessionSnapshot};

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
}

impl AgentState {
    pub fn new(config: AgentConfig, policy: Option<Policy>) -> Self {
        Self {
            config,
            started: Instant::now(),
            policy: RwLock::new(policy),
            policy_changes: watch::Sender::new(0),
            sessions: watch::Sender::new(SessionMap::new()),
            input: InputActivity::new(),
            apps: watch::Sender::new(AppMap::new()),
        }
    }

    pub fn policy(&self) -> Option<Policy> {
        self.policy
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Standalone mode: changes the local policy, saves it to the policy file and tells the other parts.
    /// The change is kept only if it validates and is saved.
    pub fn edit_policy(
        &self,
        edit: impl FnOnce(&mut Policy) -> Result<(), String>,
    ) -> Result<(), String> {
        if self.config.server_url.is_some() {
            return Err(
                "this computer is managed by the server: change the policy on the website".into(),
            );
        }
        let path = self
            .config
            .policy_file
            .as_ref()
            .ok_or("no policy file in the configuration")?;
        let mut guard = self.policy.write().unwrap_or_else(|e| e.into_inner());
        let mut policy = guard.clone().ok_or("no policy loaded")?;
        edit(&mut policy)?;
        policy.version += 1;
        policy.validate().map_err(|e| e.to_string())?;
        save_atomically(path, &policy.to_json())
            .map_err(|e| format!("cannot save {}: {e}", path.display()))?;
        *guard = Some(policy);
        drop(guard);
        self.policy_changes.send_modify(|n| *n += 1);
        Ok(())
    }

    /// The status for a caller: root sees every child, anyone else only the child with their uid.
    pub fn status_report(&self, caller_uid: Option<u32>) -> StatusReport {
        let policy = self.policy();
        let sessions = self.sessions.borrow().clone();
        let visible = |uid: u32| caller_uid == Some(0) || caller_uid == Some(uid);
        let children = policy
            .as_ref()
            .map(|p| {
                p.children
                    .iter()
                    .filter(|c| c.uids.iter().any(|uid| visible(*uid)))
                    .map(|c| ChildStatus {
                        child_id: c.child_id.clone(),
                        uids: c.uids.clone(),
                        logged_in: sessions
                            .values()
                            .any(|s| c.uids.contains(&s.uid) && s.is_interactive()),
                        // computed by the accountant (phase 1)
                        remaining_seconds: None,
                        internet: {
                            let (day, time) = familylinux_common::policy::local_now();
                            c.internet.allowed_at(day, time)
                        },
                    })
                    .collect()
            })
            .unwrap_or_default();
        StatusReport {
            agent_version: VERSION.into(),
            server_url: self.config.server_url.clone(),
            enrolled: false,
            policy_version: policy.map(|p| p.version),
            uptime_seconds: self.started.elapsed().as_secs(),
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

/// Reads the policy file from the configuration, if one is set.
pub fn load_local_policy(config: &AgentConfig) -> anyhow::Result<Option<Policy>> {
    let Some(path) = &config.policy_file else {
        return Ok(None);
    };
    let text =
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    let policy = Policy::from_json(&text).with_context(|| format!("in {}", path.display()))?;
    Ok(Some(policy))
}

/// Writes next to the file, then renames, so a crash never leaves half a policy.
fn save_atomically(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".new");
    std::fs::write(&temporary, text)?;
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
        AgentState::new(AgentConfig::default(), Some(policy))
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
        let state = AgentState::new(config, policy);
        let changes = state.policy_changes.subscribe();

        state
            .edit_policy(|p| {
                p.child_mut("c1").ok_or("no c1")?.internet.mode = InternetMode::Off;
                Ok(())
            })
            .expect("edited");
        let saved = load_local_policy(&state.config)
            .expect("loads")
            .expect("policy");
        assert_eq!(saved.version, 43);
        assert_eq!(saved.children[0].internet.mode, InternetMode::Off);
        assert!(changes.has_changed().expect("open"));

        // an invalid edit changes nothing
        assert!(
            state
                .edit_policy(|p| {
                    p.children[0].uids = vec![0];
                    Ok(())
                })
                .is_err()
        );
        assert_eq!(state.policy().expect("policy").version, 43);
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
