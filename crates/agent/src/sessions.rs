//! Session tracker: logind over D-Bus (`org.freedesktop.login1`): sessions appearing and
//! disappearing, `Active`, `LockedHint`, `Type`, and `TerminateUser`/`LockSession` for the enforcer.
//!
//! Not implemented yet: phase 0 spike: zbus, session events and properties on GNOME and KDE, X11 and Wayland (`docs/roadmap.md`).

use std::sync::Arc;

use crate::state::{AgentState, Shutdown};

pub async fn run(_state: Arc<AgentState>, mut shutdown: Shutdown) -> anyhow::Result<()> {
    tracing::debug!("not implemented yet");
    shutdown.wait().await;
    Ok(())
}
