//! Enforcer: warnings, lock → grace → `TerminateUser` → kill leftover processes in
//! `user-<uid>.slice`, refusing logins (PAM), killing blocked apps.
//!
//! Not implemented yet: phase 0 spike: PAM pam_exec deny; enforcement itself in phase 1 (`docs/roadmap.md`).

use std::sync::Arc;

use crate::state::{AgentState, Shutdown};

pub async fn run(_state: Arc<AgentState>, mut shutdown: Shutdown) -> anyhow::Result<()> {
    tracing::debug!("not implemented yet");
    shutdown.wait().await;
    Ok(())
}
