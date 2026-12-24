//! Keeps the `familylinux-child` group in step with the policy (ADR-016): the PAM check runs only for its
//! members, so every child account must be in it and nobody else. Uses `groupadd` and `gpasswd` (shadow
//! utilities, present on every supported distribution). Root only.

use std::collections::BTreeSet;
use std::sync::Arc;

use familylinux_common::policy::Policy;
use familylinux_common::{CHILD_GROUP, accounts};
use tokio::process::Command;
use tracing::{info, warn};

use crate::procfs;
use crate::state::{AgentState, Shutdown};

pub async fn run(state: Arc<AgentState>, mut shutdown: Shutdown) -> anyhow::Result<()> {
    if procfs::own_uid() != Some(0) {
        shutdown.wait().await;
        return Ok(());
    }
    let mut changes = state.policy_changes.subscribe();
    loop {
        if let Some(policy) = state.policy() {
            sync(&policy).await;
        }
        tokio::select! {
            _ = shutdown.wait() => return Ok(()),
            changed = changes.changed() => if changed.is_err() { return Ok(()) },
        }
    }
}

/// The login names the group should have.
pub fn wanted_members(policy: &Policy) -> BTreeSet<String> {
    policy
        .children
        .iter()
        .flat_map(|c| c.uids.iter())
        .filter_map(|uid| accounts::by_uid(*uid))
        .map(|a| a.name)
        .collect()
}

/// The members listed in `/etc/group` (not those who have it as their primary group).
fn current_members() -> Option<BTreeSet<String>> {
    let text = std::fs::read_to_string("/etc/group").ok()?;
    text.lines()
        .map(|line| line.split(':').collect::<Vec<_>>())
        .find(|f| f.len() >= 4 && f[0] == CHILD_GROUP)
        .map(|f| {
            f[3].split(',')
                .filter(|m| !m.is_empty())
                .map(str::to_owned)
                .collect()
        })
}

async fn sync(policy: &Policy) {
    let current = match current_members() {
        Some(members) => members,
        None => {
            if !run_tool("groupadd", &["--system", CHILD_GROUP]).await {
                return;
            }
            info!(group = CHILD_GROUP, "group created");
            BTreeSet::new()
        }
    };
    let wanted = wanted_members(policy);
    for name in wanted.difference(&current) {
        if run_tool("gpasswd", &["--add", name, CHILD_GROUP]).await {
            info!(user = %name, group = CHILD_GROUP, "added to the group");
        }
    }
    for name in current.difference(&wanted) {
        if run_tool("gpasswd", &["--delete", name, CHILD_GROUP]).await {
            info!(user = %name, group = CHILD_GROUP, "removed from the group (not a child in the policy)");
        }
    }
}

async fn run_tool(tool: &str, args: &[&str]) -> bool {
    let output = Command::new(tool)
        .args(args)
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .output()
        .await;
    match output {
        Ok(o) if o.status.success() => true,
        Ok(o) => {
            warn!(
                tool,
                ?args,
                "failed: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            );
            false
        }
        Err(e) => {
            warn!(tool, "cannot run: {e}");
            false
        }
    }
}
