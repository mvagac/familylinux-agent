//! The local protocol between the agent and the `familylinux` CLI (later also the PAM helper)
//! over the Unix socket: one JSON object per line, a request and then its response.
//!
//! Anyone may connect. The agent checks the caller's uid (SO_PEERCRED) for privileged
//! requests, and a child sees only their own status.

use serde::{Deserialize, Serialize};

use crate::policy::InternetMode;

/// The longest line either side accepts.
pub const MAX_LINE: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "request", rename_all = "snake_case")]
pub enum IpcRequest {
    /// The agent's state and the remaining time (of the caller, or of everyone for root).
    Status,
    /// An offline override code from the parent.
    Redeem { code: String },
    /// Register this computer with the server (root only).
    Enroll { code: String, server: String },
    /// Standalone mode: turn a child's internet on, off or back to the schedule (root only). Saved in the
    /// policy file.
    SetInternet {
        child_id: String,
        mode: InternetMode,
    },
    /// From the PAM helper: may this user log in now through this PAM service (root only)?
    LoginCheck { user: String, service: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "response", rename_all = "snake_case")]
pub enum IpcResponse {
    Status(StatusReport),
    Ok {
        message: String,
    },
    Error {
        message: String,
    },
    /// The answer to `LoginCheck`; the message is shown to the child.
    Login {
        allowed: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatusReport {
    pub agent_version: String,
    pub server_url: Option<String>,
    pub enrolled: bool,
    pub policy_version: Option<u64>,
    pub uptime_seconds: u64,
    pub children: Vec<ChildStatus>,
    /// Login sessions (root sees all, anyone else only their own).
    #[serde(default)]
    pub sessions: Vec<SessionStatus>,
    /// Running apps (root sees all users, anyone else only their own).
    #[serde(default)]
    pub apps: Vec<AppStatus>,
    /// Keyboard/mouse activity (root only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<InputStatus>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppStatus {
    pub uid: u32,
    pub id: String,
    pub name: String,
    pub category: String,
    pub processes: u32,
    pub running_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InputStatus {
    /// Whether the agent can read the input devices (it runs as root).
    pub access: bool,
    pub devices: u32,
    /// Seconds since the last input; `None` if there was none since the agent started.
    pub idle_seconds: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionStatus {
    pub id: String,
    pub uid: u32,
    pub user: String,
    /// `x11`, `wayland`, `tty` or `other`.
    pub kind: String,
    pub class: String,
    pub seat: Option<String>,
    pub tty: Option<String>,
    pub remote: bool,
    pub active: bool,
    pub locked: bool,
    pub idle: bool,
    /// Counts as screen time (interactive, in the foreground, not locked).
    pub in_use: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChildStatus {
    pub child_id: String,
    pub uids: Vec<u32>,
    pub logged_in: bool,
    /// `None`: no limit today (or not computed yet).
    pub remaining_seconds: Option<u64>,
    /// Whether the child may use the internet now.
    #[serde(default = "yes")]
    pub internet: bool,
}

fn yes() -> bool {
    true
}

/// One message as a line, with the newline.
pub fn encode<T: Serialize>(msg: &T) -> String {
    // Serializing these types cannot fail: no maps with non-string keys, no custom serializers that error.
    let mut line = serde_json::to_string(msg)
        .unwrap_or_else(|e| format!(r#"{{"response":"error","message":"cannot encode: {e}"}}"#));
    line.push('\n');
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_format() {
        assert_eq!(encode(&IpcRequest::Status), "{\"request\":\"status\"}\n");
        let r: IpcRequest =
            serde_json::from_str(r#"{"request":"redeem","code":"30-482913"}"#).expect("parses");
        assert_eq!(
            r,
            IpcRequest::Redeem {
                code: "30-482913".into()
            }
        );
    }

    #[test]
    fn status_round_trip() {
        let resp = IpcResponse::Status(StatusReport {
            agent_version: "0.1.0".into(),
            server_url: None,
            enrolled: false,
            policy_version: Some(42),
            uptime_seconds: 5,
            children: vec![ChildStatus {
                child_id: "c1".into(),
                uids: vec![1001],
                logged_in: true,
                remaining_seconds: Some(3600),
                internet: true,
            }],
            sessions: vec![],
            apps: vec![],
            input: None,
        });
        let line = encode(&resp);
        assert!(line.starts_with("{\"response\":\"status\""));
        let back: IpcResponse = serde_json::from_str(line.trim_end()).expect("parses");
        assert_eq!(back, resp);
    }
}
