//! The local protocol between the agent and the `familylinux` CLI (later also the PAM helper)
//! over the Unix socket: one JSON object per line, a request and then its response.
//!
//! Anyone may connect. The agent checks the caller's uid (SO_PEERCRED) for privileged
//! requests, and a child sees only their own status.

use serde::{Deserialize, Serialize};

use crate::policy::Policy;
use crate::report::DailyReport;

/// The longest answer the CLI accepts (a whole policy or a week of reports fits).
pub const MAX_LINE: usize = 4 * 1024 * 1024;
/// The most a client may send on one connection (anyone may connect, children too).
pub const MAX_REQUEST: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "request", rename_all = "snake_case")]
pub enum IpcRequest {
    /// The agent's state and the remaining time (of the caller, or of everyone for root).
    Status,
    /// An offline override code from the parent.
    Redeem { code: String },
    /// Register this computer with the server (root only).
    Enroll { code: String, server: String },
    /// Forget the server: the computer runs standalone again (root only).
    Unenroll,
    /// The current policy (root only).
    GetPolicy,
    /// Standalone mode: replace the policy (root only). Refused unless `base_version` is the current version
    /// (`None`: there is no policy yet), so that two edits never overwrite each other. The agent sets the
    /// new version, validates, saves the policy file and applies it.
    SetPolicy {
        policy: Policy,
        base_version: Option<u64>,
    },
    /// Extra screen time for today, negative to take time away (root only).
    Grant { child_id: String, seconds: i64 },
    /// Lock the child's screen or log the child out now (root only).
    Act {
        child_id: String,
        action: ChildAction,
    },
    /// Lock the child's active session and report whether the lock took effect (root only).
    TestLock { child_id: String },
    /// Show a message from a parent as a notification in the child's graphical sessions (root only).
    Message { child_id: String, text: String },
    /// Learning mode of the child's whitelist (root only).
    Learn {
        child_id: String,
        action: LearnAction,
    },
    /// Daily summaries for days `from`..=`to` (`YYYY-MM-DD`). Root sees every child; a child only themselves
    /// (`child_id` `None`: every visible child).
    Report {
        child_id: Option<String>,
        from: String,
        to: String,
    },
    /// From the PAM helper: may this user log in now through this PAM service (root only)?
    LoginCheck { user: String, service: String },
    /// From the browser extension, through `familylinux browser-host` running as the caller: the site of the tab
    /// in front (`None`: the browser is not in front, or the tab is not a website) and the sites of every open
    /// tab. Answered with [`IpcResponse::Browser`]; the caller's uid says which child.
    Browser {
        active: Option<String>,
        #[serde(default)]
        open: Vec<String>,
    },
}

/// The most open sites one [`IpcRequest::Browser`] may name.
pub const MAX_BROWSER_SITES: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "learn", rename_all = "lowercase")]
pub enum LearnAction {
    /// Let through and record what the whitelist blocks, for this long (at most an hour).
    Start { seconds: u64 },
    /// What was recorded so far.
    Status,
    /// End it and add the recorded names to the whitelist.
    Stop,
    /// End it without adding anything.
    Cancel,
    /// End it and hand over the recorded names without adding them ([`IpcResponse::Learned`]): the website lets
    /// the parent choose, then sends the whitelist in the policy.
    Take,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChildAction {
    Lock,
    Logout,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "response", rename_all = "snake_case")]
pub enum IpcResponse {
    Status(StatusReport),
    Ok {
        message: String,
        /// What happened, for the website to say in the parent's language (`messageShown`, `notLoggedIn`, …).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
    },
    Error {
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
    },
    Policy {
        policy: Option<Policy>,
    },
    Reports {
        reports: Vec<DailyReport>,
    },
    /// The answer to [`LearnAction::Take`]: name → queries.
    Learned {
        names: std::collections::BTreeMap<String, u64>,
    },
    /// The answer to `Browser`: the sites (of those named) the child's rules block now; the extension shows a
    /// "blocked" page in their tabs.
    Browser {
        blocked: Vec<String>,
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
    /// Connected to the server right now.
    #[serde(default)]
    pub server_connected: bool,
    /// Why the last connection attempt failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_error: Option<String>,
    pub policy_version: Option<u64>,
    pub uptime_seconds: u64,
    /// The family's time zone (the policy's, or the computer's without a policy) and its date today.
    #[serde(default)]
    pub timezone: String,
    #[serde(default)]
    pub today: String,
    /// The language of what the children read (the policy's, `en` without one).
    #[serde(default)]
    pub locale: String,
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
    /// The name from the website, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub uids: Vec<u32>,
    pub logged_in: bool,
    /// The screen time left now: the smaller of the quota left and the time until the current window ends.
    /// `None`: no limit today; `Some(0)`: out of time or outside the allowed hours.
    pub remaining_seconds: Option<u64>,
    /// Screen time counted today on this computer.
    #[serde(default)]
    pub used_seconds: u64,
    /// Used today on the family's other computers (shared daily time); counts against the same quota.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub used_elsewhere_seconds: u64,
    /// Today's quota plus grants (`None`: no limit).
    #[serde(default)]
    pub limit_seconds: Option<u64>,
    /// Why the child is out of time: `quota` or `window`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out_of_time: Option<String>,
    /// Apps with a daily time today (and blocked apps).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub app_limits: Vec<AppLimitStatus>,
    /// The result of the last `test-lock` (`None`: never tested).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_works: Option<bool>,
    /// Whether the child may use the internet now.
    #[serde(default = "yes")]
    pub internet: bool,
}

/// One app rule of a child today.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppLimitStatus {
    /// `app:<id>` or `category:<name>`.
    pub rule: String,
    pub blocked: bool,
    pub used_seconds: u64,
    pub limit_seconds: Option<u64>,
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

fn is_zero(n: &u64) -> bool {
    *n == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_code_is_optional_both_ways() {
        let old: IpcResponse = serde_json::from_str(r#"{"response":"ok","message":"done"}"#)
            .expect("an older agent's answer");
        assert_eq!(
            old,
            IpcResponse::Ok {
                message: "done".into(),
                code: None
            }
        );
        let none = serde_json::to_string(&old).expect("json");
        assert!(!none.contains("code"), "{none}");
        let with = IpcResponse::Error {
            message: "anna is not logged in".into(),
            code: Some("notLoggedIn".into()),
        };
        let json = serde_json::to_string(&with).expect("json");
        assert_eq!(
            serde_json::from_str::<IpcResponse>(&json).expect("back"),
            with
        );
    }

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
            server_connected: false,
            server_error: None,
            policy_version: Some(42),
            uptime_seconds: 5,
            timezone: "Europe/Bratislava".into(),
            today: "2026-12-24".into(),
            locale: "en".into(),
            children: vec![ChildStatus {
                child_id: "c1".into(),
                name: None,
                uids: vec![1001],
                logged_in: true,
                remaining_seconds: Some(3600),
                used_seconds: 600,
                used_elsewhere_seconds: 0,
                limit_seconds: Some(4200),
                out_of_time: None,
                lock_works: Some(true),
                app_limits: vec![],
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
