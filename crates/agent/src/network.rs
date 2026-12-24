//! Network controller: the `inet familylinux` nftables table with a chain per child
//! (`meta skuid`), applied atomically as JSON with `nft -j -f -`, checked every minute.
//!
//! Not implemented yet: phase 0 spike: nft JSON ruleset, per-uid DNS redirect (`docs/roadmap.md`).

use std::sync::Arc;

use crate::state::{AgentState, Shutdown};

pub async fn run(_state: Arc<AgentState>, mut shutdown: Shutdown) -> anyhow::Result<()> {
    tracing::debug!("not implemented yet");
    shutdown.wait().await;
    Ok(())
}
