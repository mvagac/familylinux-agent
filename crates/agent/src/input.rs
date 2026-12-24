//! Input activity: the time of the last keyboard/mouse event from `/dev/input/event*`.
//! Only the timestamp is kept; key codes are never read into anything or logged (ADR-007).
//!
//! Not implemented yet: phase 0 spike: evdev on every input device, including hotplug (`docs/roadmap.md`).

use std::sync::Arc;

use crate::state::{AgentState, Shutdown};

pub async fn run(_state: Arc<AgentState>, mut shutdown: Shutdown) -> anyhow::Result<()> {
    tracing::debug!("not implemented yet");
    shutdown.wait().await;
    Ok(())
}
