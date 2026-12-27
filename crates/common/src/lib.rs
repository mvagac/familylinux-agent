//! Types shared by the FamilyLinux agent and its CLI: configuration, the policy document,
//! daily reports and the local IPC protocol. The agent ↔ server messages are built in the
//! agent's `uplink.rs` (`docs/protocol.md`).

pub mod accounts;
pub mod clock;
pub mod config;
pub mod duration;
pub mod events;
pub mod ipc;
pub mod login;
pub mod messages;
pub mod policy;
pub mod report;

/// Version of the agent and the CLI (both are released together).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default paths on an installed system.
pub mod paths {
    pub const CONFIG_FILE: &str = "/etc/familylinux/agent.toml";
    /// The standalone policy, used when the configuration names no other and no server.
    pub const POLICY_FILE: &str = "/etc/familylinux/policy.json";
    pub const STATE_DIR: &str = "/var/lib/familylinux";
    pub const SOCKET: &str = "/run/familylinux/agent.sock";
}

/// Children's accounts are members of this group; the PAM check runs only for them, so a fault in FamilyLinux
/// can never lock out a parent or root.
pub const CHILD_GROUP: &str = "familylinux-child";
