//! Notifier: desktop notifications on the child's session bus (`/run/user/<uid>/bus`,
//! `org.freedesktop.Notifications`, the same on GNOME, KDE, Cinnamon, XFCE and sway with mako/dunst).
//!
//! The agent runs as root, but it never connects to a child's bus as root: the child owns that socket and
//! whatever answers on it. Instead the agent starts itself again as the child (`--notify-helper`, uid/gid
//! dropped by `Command::uid`/`gid`, empty environment) and the helper sends the notification. Its reply is
//! untrusted (the child can ptrace a process with its uid): it is size-limited and only used for logging
//! and for the id of the notification to replace.
//!
//! Used for the warnings before the time runs out, the limit action, parents' messages and whitelist learning.
//! Desktops without a notification server get none (no fallback, by decision: parents choose a supported desktop, ADR-014).

use std::collections::HashMap;
use std::path::Path;
use std::process::{ExitCode, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zbus::zvariant::Value;

use crate::procfs;
use crate::state::{AgentState, Shutdown};
use familylinux_common::accounts::{self, Account};

/// The first argument that turns the agent binary into the notification helper.
pub const HELPER_FLAG: &str = "--notify-helper";
/// The whole delivery, the helper included.
const TIMEOUT: Duration = Duration::from_secs(5);
const MAX_REPLY: u64 = 16 * 1024;
const MAX_NOTICE: u64 = 64 * 1024;
const APP_NAME: &str = "FamilyLinux";

pub async fn run(_state: Arc<AgentState>, mut shutdown: Shutdown) -> anyhow::Result<()> {
    shutdown.wait().await;
    Ok(())
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Urgency {
    Low,
    #[default]
    Normal,
    /// Stays on screen until dismissed (GNOME, KDE, dunst, mako).
    Critical,
}

impl Urgency {
    fn hint(self) -> u8 {
        match self {
            Urgency::Low => 0,
            Urgency::Normal => 1,
            Urgency::Critical => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notice {
    /// Plain text.
    pub summary: String,
    /// Plain text: escaped when the server reads markup.
    pub body: String,
    #[serde(default)]
    pub urgency: Urgency,
    /// None: the server decides.
    #[serde(default)]
    pub timeout_ms: Option<u32>,
    /// The id of an earlier notification to replace in place (a countdown), 0 for a new one.
    #[serde(default)]
    pub replaces: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delivered {
    pub id: u32,
    /// "name version" of the notification server.
    pub server: String,
    pub capabilities: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum HelperReply {
    Ok(Delivered),
    Error(String),
}

/// Remembers the last notification per uid so that the next one replaces it (one countdown on screen,
/// not a stack of them).
#[derive(Default)]
pub struct Notifier {
    last: Mutex<HashMap<u32, u32>>,
}

impl Notifier {
    pub async fn show(&self, uid: u32, mut notice: Notice) -> anyhow::Result<Delivered> {
        notice.replaces = self.last_id(uid);
        let delivered = notify(uid, &notice).await?;
        if let Ok(mut last) = self.last.lock() {
            last.insert(uid, delivered.id);
        }
        Ok(delivered)
    }

    fn last_id(&self, uid: u32) -> u32 {
        self.last
            .lock()
            .map(|last| last.get(&uid).copied().unwrap_or(0))
            .unwrap_or(0)
    }
}

/// Shows a notification on the desktop of `uid`: directly when the agent runs as that user (development),
/// through the helper when it runs as root.
pub async fn notify(uid: u32, notice: &Notice) -> anyhow::Result<Delivered> {
    let own = procfs::own_uid();
    let delivery = async {
        if own == Some(uid) {
            send(uid, notice).await
        } else if own == Some(0) {
            let account =
                accounts::by_uid(uid).with_context(|| format!("no account with uid {uid}"))?;
            send_as(&account, notice).await
        } else {
            bail!("cannot notify uid {uid}: the agent is not running as root")
        }
    };
    tokio::time::timeout(TIMEOUT, delivery)
        .await
        .context("the notification timed out")?
}

/// Starts the helper as `account` and passes the notice on stdin.
async fn send_as(account: &Account, notice: &Notice) -> anyhow::Result<Delivered> {
    let mut child = tokio::process::Command::new("/proc/self/exe")
        .arg(HELPER_FLAG)
        .uid(account.uid)
        .gid(account.gid)
        .env_clear()
        .env("HOME", &account.home)
        .env("USER", &account.name)
        .env("LOGNAME", &account.name)
        .env("PATH", "/usr/bin:/bin")
        .env("XDG_RUNTIME_DIR", format!("/run/user/{}", account.uid))
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .context("cannot start the notification helper")?;

    let mut stdin = child.stdin.take().context("no stdin")?;
    stdin.write_all(&serde_json::to_vec(notice)?).await?;
    drop(stdin);

    let mut reply = Vec::new();
    child
        .stdout
        .take()
        .context("no stdout")?
        .take(MAX_REPLY)
        .read_to_end(&mut reply)
        .await?;
    child.wait().await?;
    match serde_json::from_slice(&reply).context("the helper gave no valid reply")? {
        HelperReply::Ok(delivered) => Ok(delivered),
        HelperReply::Error(message) => bail!("{message}"),
    }
}

/// The helper: reads a notice from stdin, sends it on its own user's bus and prints the reply.
pub async fn helper_main() -> ExitCode {
    let reply = match helper().await {
        Ok(delivered) => HelperReply::Ok(delivered),
        Err(e) => HelperReply::Error(format!("{e:#}")),
    };
    let ok = matches!(reply, HelperReply::Ok(_));
    match serde_json::to_string(&reply) {
        Ok(json) => println!("{json}"),
        Err(_) => return ExitCode::FAILURE,
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

async fn helper() -> anyhow::Result<Delivered> {
    let uid = procfs::own_uid().context("unknown uid")?;
    if uid == 0 {
        bail!("the notification helper does not run as root");
    }
    let mut input = Vec::new();
    tokio::io::stdin()
        .take(MAX_NOTICE)
        .read_to_end(&mut input)
        .await?;
    let notice: Notice = serde_json::from_slice(&input).context("invalid notice")?;
    send(uid, &notice).await
}

#[zbus::proxy(
    interface = "org.freedesktop.Notifications",
    default_service = "org.freedesktop.Notifications",
    default_path = "/org/freedesktop/Notifications"
)]
trait Notifications {
    #[allow(clippy::too_many_arguments)]
    fn notify(
        &self,
        app_name: &str,
        replaces_id: u32,
        app_icon: &str,
        summary: &str,
        body: &str,
        actions: &[&str],
        hints: HashMap<&str, Value<'_>>,
        expire_timeout: i32,
    ) -> zbus::Result<u32>;

    fn get_capabilities(&self) -> zbus::Result<Vec<String>>;

    fn get_server_information(&self) -> zbus::Result<(String, String, String, String)>;
}

/// Sends the notice on the session bus of `uid`; the caller runs as that user.
async fn send(uid: u32, notice: &Notice) -> anyhow::Result<Delivered> {
    let path = format!("/run/user/{uid}/bus");
    if !Path::new(&path).exists() {
        bail!("no session bus at {path} (not logged in?)");
    }
    let connection = zbus::connection::Builder::address(format!("unix:path={path}").as_str())?
        .build()
        .await
        .context("cannot connect to the session bus")?;
    let proxy = NotificationsProxy::new(&connection).await?;
    let (name, _vendor, version, _spec) = proxy
        .get_server_information()
        .await
        .context("no notification server on the session bus")?;
    let capabilities = proxy.get_capabilities().await.unwrap_or_default();

    let body = if capabilities.iter().any(|c| c == "body-markup") {
        escape_markup(&notice.body)
    } else {
        notice.body.clone()
    };
    let icon = match notice.urgency {
        Urgency::Critical => "dialog-warning",
        _ => "dialog-information",
    };
    let hints = HashMap::from([("urgency", Value::U8(notice.urgency.hint()))]);
    let timeout = notice
        .timeout_ms
        .map(|ms| i32::try_from(ms).unwrap_or(i32::MAX))
        .unwrap_or(-1);
    let id = proxy
        .notify(
            APP_NAME,
            notice.replaces,
            icon,
            &notice.summary,
            &body,
            &[],
            hints,
            timeout,
        )
        .await
        .context("the notification server refused the notification")?;
    Ok(Delivered {
        id,
        server: format!("{name} {version}"),
        capabilities,
    })
}

/// The body may hold a subset of HTML on servers with `body-markup`: names of apps or children must not.
fn escape_markup(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_markup() {
        assert_eq!(escape_markup("a <b> & c"), "a &lt;b&gt; &amp; c");
    }

    #[test]
    fn notice_json() {
        let notice: Notice =
            serde_json::from_str(r#"{"summary":"s","body":"b"}"#).expect("valid JSON");
        assert_eq!(notice.urgency, Urgency::Normal);
        assert_eq!(notice.replaces, 0);
        let json = serde_json::to_string(&Notice {
            urgency: Urgency::Critical,
            ..notice.clone()
        })
        .expect("valid JSON");
        assert!(json.contains(r#""urgency":"critical""#));
    }

    #[test]
    fn helper_reply_json() {
        let ok: HelperReply =
            serde_json::from_str(r#"{"ok":{"id":7,"server":"dunst 1.12","capabilities":[]}}"#)
                .expect("valid JSON");
        assert!(matches!(ok, HelperReply::Ok(Delivered { id: 7, .. })));
        let error: HelperReply = serde_json::from_str(r#"{"error":"no bus"}"#).expect("valid JSON");
        assert!(matches!(error, HelperReply::Error(m) if m == "no bus"));
    }

    #[test]
    fn urgency_hints() {
        assert_eq!(Urgency::Low.hint(), 0);
        assert_eq!(Urgency::Critical.hint(), 2);
    }
}
