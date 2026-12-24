//! Time accountant: counts screen time (an active, unlocked session with recent input) with
//! monotonic clock deltas, keeps the daily ledger and computes the remaining time per child.
//!
//! Not implemented yet: phase 1 (`docs/roadmap.md`).

use std::sync::Arc;

use crate::state::{AgentState, Shutdown};

pub async fn run(_state: Arc<AgentState>, mut shutdown: Shutdown) -> anyhow::Result<()> {
    tracing::debug!("not implemented yet");
    shutdown.wait().await;
    Ok(())
}
