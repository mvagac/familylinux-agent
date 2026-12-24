//! DNS proxy: one port per child on 127.0.0.1, schedule, blocklist/whitelist, SafeSearch,
//! forwarding to the chosen family resolver, domain log (`docs/network-filtering.md`).
//!
//! Not implemented yet: phase 4 (`docs/roadmap.md`).

use std::sync::Arc;

use crate::state::{AgentState, Shutdown};

pub async fn run(_state: Arc<AgentState>, mut shutdown: Shutdown) -> anyhow::Result<()> {
    tracing::debug!("not implemented yet");
    shutdown.wait().await;
    Ok(())
}
