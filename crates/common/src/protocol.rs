//! Messages between the agent and the server over the WebSocket (`docs/protocol.md`).
//!
//! Each frame is one JSON object: `{"id", "ts", "mono"?, "type", "payload"?}`.
//! Only the types listed here exist. A server message of any other type fails to parse and
//! the agent rejects it (ADR-005: no commands beyond a fixed set).

use std::collections::BTreeMap;

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::policy::{InternetMode, Policy};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Envelope<T> {
    /// Unique, so the receiver can drop duplicates and acknowledge the message.
    pub id: Uuid,
    pub ts: DateTime<Utc>,
    /// The agent's monotonic clock in milliseconds (agent messages only), to detect clock changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mono: Option<u64>,
    #[serde(flatten)]
    pub body: T,
}

impl<T> Envelope<T> {
    pub fn new(body: T, mono: Option<u64>) -> Self {
        Self {
            id: Uuid::new_v4(),
            ts: Utc::now(),
            mono,
            body,
        }
    }
}

pub type AgentEnvelope = Envelope<AgentMessage>;
pub type ServerEnvelope = Envelope<ServerMessage>;

/// Agent → server.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload")]
pub enum AgentMessage {
    #[serde(rename = "hello")]
    Hello(Hello),
    #[serde(rename = "heartbeat")]
    Heartbeat { children: Vec<ChildLiveState> },
    #[serde(rename = "session.start")]
    SessionStart(SessionInfo),
    #[serde(rename = "session.end")]
    SessionEnd(SessionRef),
    #[serde(rename = "session.lock")]
    SessionLock(SessionRef),
    #[serde(rename = "session.unlock")]
    SessionUnlock(SessionRef),
    #[serde(rename = "process.start")]
    ProcessStart(ProcessInfo),
    #[serde(rename = "process.end")]
    ProcessEnd(ProcessInfo),
    #[serde(rename = "usage.tick")]
    UsageTick(UsageTick),
    #[serde(rename = "dns.batch")]
    DnsBatch {
        child_id: String,
        entries: Vec<DnsEntry>,
    },
    #[serde(rename = "net.counters")]
    NetCounters {
        child_id: String,
        bytes_in: u64,
        bytes_out: u64,
    },
    #[serde(rename = "enforce.action")]
    EnforceAction {
        child_id: String,
        action: EnforceKind,
        reason: String,
    },
    #[serde(rename = "tamper")]
    Tamper { kind: TamperKind, details: String },
    /// The answer to `command.test_lock`.
    #[serde(rename = "lock.test_result")]
    LockTestResult {
        child_id: String,
        /// `None` when the child had no session to lock.
        session_id: Option<String>,
        worked: bool,
        details: String,
    },
    #[serde(rename = "grant.redeemed")]
    GrantRedeemed {
        code_id: String,
        child_id: String,
        seconds: u32,
    },
    #[serde(rename = "ack")]
    Ack { ids: Vec<Uuid> },
}

/// Server → agent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload")]
pub enum ServerMessage {
    /// The complete policy; the agent stores it and acknowledges it.
    #[serde(rename = "policy.update")]
    PolicyUpdate(Policy),
    /// Per child: the seconds used today on the family's other computers (shared daily time).
    #[serde(rename = "balance.update")]
    BalanceUpdate { children: Vec<ChildBalance> },
    #[serde(rename = "command.grant_time")]
    GrantTime(GrantTime),
    #[serde(rename = "command.lock_now")]
    LockNow { child_id: String },
    /// Lock the child's session and report whether the desktop really locked
    /// (so the parent can choose `limitAction: lock`).
    #[serde(rename = "command.test_lock")]
    TestLock { child_id: String },
    #[serde(rename = "command.logout_now")]
    LogoutNow { child_id: String },
    #[serde(rename = "command.internet")]
    Internet {
        child_id: String,
        mode: InternetMode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until: Option<DateTime<Utc>>,
    },
    #[serde(rename = "command.message")]
    Message { child_id: String, text: String },
    #[serde(rename = "server.time")]
    ServerTime { now: DateTime<Utc> },
    #[serde(rename = "ack")]
    Ack { ids: Vec<Uuid> },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Hello {
    pub agent_version: String,
    pub policy_version: Option<u64>,
    /// `/proc/sys/kernel/random/boot_id`: a new value means the computer restarted.
    pub boot_id: String,
    pub hostname: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChildLiveState {
    pub child_id: String,
    pub logged_in: bool,
    pub active: bool,
    pub locked: bool,
    pub remaining_seconds: Option<u64>,
    pub apps: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SessionKind {
    X11,
    Wayland,
    Tty,
    Other,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionInfo {
    pub uid: u32,
    pub session_id: String,
    pub kind: SessionKind,
    pub seat: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionRef {
    pub uid: u32,
    pub session_id: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub uid: u32,
    pub pid: u32,
    pub app_id: String,
    pub exe: String,
    pub at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsageTick {
    pub child_id: String,
    /// The start of the minute.
    pub minute: DateTime<Utc>,
    /// Counted screen time in that minute (0–60).
    pub seconds: u32,
    /// Seconds per app id in that minute.
    pub apps: BTreeMap<String, u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnsEntry {
    pub domain: String,
    pub count: u32,
    pub blocked: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforceKind {
    Warn,
    Lock,
    Logout,
    Kill,
    DenyLogin,
    BlockApp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TamperKind {
    ClockJump,
    NftMissing,
    PamMissing,
    DohEnabled,
    /// The agent stopped without a clean shutdown (found at the next start).
    UncleanStop,
    /// A kind this agent version does not know yet.
    #[serde(other)]
    Other,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChildBalance {
    pub child_id: String,
    pub day: NaiveDate,
    pub used_elsewhere_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GrantTime {
    pub grant_id: Uuid,
    pub child_id: String,
    /// Extra seconds for today…
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seconds: Option<u32>,
    /// …or allowed until this time today (`HH:MM`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    #[test]
    fn agent_message_has_type_and_payload() {
        let msg = AgentEnvelope::new(
            AgentMessage::SessionEnd(SessionRef {
                uid: 1001,
                session_id: "3".into(),
            }),
            Some(123),
        );
        let v: Value = serde_json::to_value(&msg).expect("serializes");
        assert_eq!(v["type"], "session.end");
        assert_eq!(v["payload"], json!({"uid": 1001, "session_id": "3"}));
        assert_eq!(v["mono"], 123);
        let back: AgentEnvelope = serde_json::from_value(v).expect("parses");
        assert_eq!(back, msg);
    }

    #[test]
    fn server_command_parses() {
        let v = json!({
            "id": "6f1c0a3e-6a51-4a39-9a0e-1d1c2d1a7b10",
            "ts": "2026-12-24T10:15:00Z",
            "type": "command.lock_now",
            "payload": {"child_id": "c1"}
        });
        let msg: ServerEnvelope = serde_json::from_value(v).expect("parses");
        assert_eq!(
            msg.body,
            ServerMessage::LockNow {
                child_id: "c1".into()
            }
        );
    }

    #[test]
    fn policy_update_carries_the_policy() {
        let policy =
            Policy::from_json(include_str!("../../../examples/policy.json")).expect("example");
        let msg = ServerEnvelope::new(ServerMessage::PolicyUpdate(policy.clone()), None);
        let text = serde_json::to_string(&msg).expect("serializes");
        let back: ServerEnvelope = serde_json::from_str(&text).expect("parses");
        assert_eq!(back.body, ServerMessage::PolicyUpdate(policy));
    }

    #[test]
    fn unknown_server_message_is_rejected() {
        let v = json!({
            "id": "6f1c0a3e-6a51-4a39-9a0e-1d1c2d1a7b10",
            "ts": "2026-12-24T10:15:00Z",
            "type": "command.exec",
            "payload": {"cmd": "rm -rf /"}
        });
        assert!(serde_json::from_value::<ServerEnvelope>(v).is_err());
    }

    #[test]
    fn unknown_tamper_kind_is_kept_as_other() {
        let kind: TamperKind = serde_json::from_value(json!("something_new")).expect("parses");
        assert_eq!(kind, TamperKind::Other);
    }
}
