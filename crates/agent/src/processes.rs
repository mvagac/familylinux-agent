//! Process tracker: exec/exit events from the netlink proc connector (`CN_PROC`), with a
//! `/proc` scan as fallback. Maps processes to apps with the policy's app catalog.
//!
//! Not implemented yet: phase 0 spike: proc connector events (netlink-sys) (`docs/roadmap.md`).

use std::sync::Arc;

use crate::state::{AgentState, Shutdown};

pub async fn run(_state: Arc<AgentState>, mut shutdown: Shutdown) -> anyhow::Result<()> {
    tracing::debug!("not implemented yet");
    shutdown.wait().await;
    Ok(())
}
