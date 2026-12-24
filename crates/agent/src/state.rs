//! State shared by the parts of the agent.

use std::sync::RwLock;
use std::time::Instant;

use anyhow::Context;
use familylinux_common::VERSION;
use familylinux_common::config::AgentConfig;
use familylinux_common::ipc::{ChildStatus, StatusReport};
use familylinux_common::policy::Policy;
use tokio::sync::watch;

pub struct AgentState {
    pub config: AgentConfig,
    started: Instant,
    policy: RwLock<Option<Policy>>,
}

impl AgentState {
    pub fn new(config: AgentConfig, policy: Option<Policy>) -> Self {
        Self {
            config,
            started: Instant::now(),
            policy: RwLock::new(policy),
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
        let children = policy
            .as_ref()
            .map(|p| {
                p.children
                    .iter()
                    .filter(|c| {
                        caller_uid == Some(0) || caller_uid.is_some_and(|uid| c.uids.contains(&uid))
                    })
                    .map(|c| ChildStatus {
                        child_id: c.child_id.clone(),
                        uids: c.uids.clone(),
                        // filled in by the session tracker and the accountant (phase 1)
                        logged_in: false,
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
        }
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
