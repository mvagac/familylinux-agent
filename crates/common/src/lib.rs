//! Types shared by the FamilyLinux agent and its CLI: configuration, the policy document,
//! the agent ↔ server protocol (`docs/protocol.md`) and the local IPC protocol.

pub mod config;
pub mod ipc;
pub mod policy;
pub mod protocol;

/// Version of the agent and the CLI (both are released together).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default paths on an installed system.
pub mod paths {
    pub const CONFIG_FILE: &str = "/etc/familylinux/agent.toml";
    pub const STATE_DIR: &str = "/var/lib/familylinux";
    pub const SOCKET: &str = "/run/familylinux/agent.sock";
}
