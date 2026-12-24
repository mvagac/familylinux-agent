//! Uplink: WebSocket to the server (`docs/protocol.md`), reconnect with backoff, sending the
//! outbox, receiving the policy and commands.
//!
//! Not implemented yet: phase 2 (`docs/roadmap.md`).

use std::sync::Arc;

use crate::state::{AgentState, Shutdown};

pub async fn run(_state: Arc<AgentState>, mut shutdown: Shutdown) -> anyhow::Result<()> {
    tracing::debug!("not implemented yet");
    shutdown.wait().await;
    Ok(())
}
