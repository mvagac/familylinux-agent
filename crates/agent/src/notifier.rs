//! Notifier: desktop notifications on the child's session bus (`/run/user/<uid>/bus`,
//! `org.freedesktop.Notifications`) and messages on TTYs.
//!
//! Not implemented yet: phase 0 spike: notification to the child's session bus from root (`docs/roadmap.md`).

use std::sync::Arc;

use crate::state::{AgentState, Shutdown};

pub async fn run(_state: Arc<AgentState>, mut shutdown: Shutdown) -> anyhow::Result<()> {
    tracing::debug!("not implemented yet");
    shutdown.wait().await;
    Ok(())
}
