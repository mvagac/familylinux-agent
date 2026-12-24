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
