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
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use anyhow::{Context, bail};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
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
/// How long a notification's button is listened for (the helper stays that long at most).
const ACTION_WAIT: Duration = Duration::from_secs(15 * 60);
/// The variables of the graphical session the code window needs (taken from the notification server's process).
const SESSION_VARS: &[&str] = &[
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_CURRENT_DESKTOP",
    "XDG_SESSION_TYPE",
    "XDG_SESSION_DESKTOP",
    "DESKTOP_SESSION",
    // the language: without it zenity cannot read non-ASCII text ("Zadať kód") and refuses to start
    "LANG",
    "LANGUAGE",
    "LC_ALL",
    "LC_CTYPE",
    "LC_MESSAGES",
];

/// The agent's socket, for the code window the button opens (set once at start).
static SOCKET: OnceLock<PathBuf> = OnceLock::new();

pub fn set_socket(socket: &Path) {
    let _ = SOCKET.set(socket.to_path_buf());
}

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
    /// A button that opens the offline-code window (`familylinux code`), with this label; clicking the
    /// notification itself does the same. Shown only by servers with actions.
    #[serde(default)]
    pub code_button: Option<String>,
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
            let (delivered, waiting) = send(uid, notice).await?;
            if let Some(waiting) = waiting {
                tokio::spawn(async move {
                    let outcome = waiting.run().await;
                    tracing::info!("notification for uid {uid}: {outcome}");
                });
            }
            Ok(delivered)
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

/// The agent started again with `flag` as `account` (a helper on the child's session bus): a clean environment;
/// the user is switched only when the agent runs as root (as the same user in development).
pub(crate) fn helper_command(account: &Account, flag: &str) -> tokio::process::Command {
    let mut command = tokio::process::Command::new("/proc/self/exe");
    command.arg(flag);
    if procfs::own_uid() != Some(account.uid) {
        command.uid(account.uid).gid(account.gid);
    }
    command
        .env_clear()
        .env("HOME", &account.home)
        .env("USER", &account.name)
        .env("LOGNAME", &account.name)
        .env("PATH", "/usr/bin:/bin")
        .env("XDG_RUNTIME_DIR", format!("/run/user/{}", account.uid))
        .env(
            "FAMILYLINUX_SOCKET",
            SOCKET.get().map_or_else(
                || PathBuf::from(familylinux_common::paths::SOCKET),
                Clone::clone,
            ),
        )
        .current_dir("/");
    command
}

/// Starts the helper as `account` and passes the notice on stdin.
async fn send_as(account: &Account, notice: &Notice) -> anyhow::Result<Delivered> {
    let mut child = helper_command(account, HELPER_FLAG)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        // with a button the helper stays to listen for it, and is left running
        .kill_on_drop(notice.code_button.is_none())
        .spawn()
        .context("cannot start the notification helper")?;

    let mut stdin = child.stdin.take().context("no stdin")?;
    stdin.write_all(&serde_json::to_vec(notice)?).await?;
    drop(stdin);

    // one line; the helper may stay to listen for the button
    let mut reply = String::new();
    let mut lines =
        tokio::io::BufReader::new(child.stdout.take().context("no stdout")?.take(MAX_REPLY));
    lines.read_line(&mut reply).await?;
    let uid = account.uid;
    if notice.code_button.is_none() {
        child.wait().await?;
    } else {
        // the helper reports whether the button was pressed, then ends
        tokio::spawn(async move {
            let mut outcome = String::new();
            let read =
                tokio::time::timeout(ACTION_WAIT + TIMEOUT, lines.read_line(&mut outcome)).await;
            if matches!(read, Ok(Ok(n)) if n > 0) {
                tracing::info!("notification for uid {uid}: {}", outcome.trim_end());
            }
            let _ = child.wait().await;
        });
    }
    match serde_json::from_str(&reply).context("the helper gave no valid reply")? {
        HelperReply::Ok(delivered) => Ok(delivered),
        HelperReply::Error(message) => bail!("{message}"),
    }
}

/// The helper: reads a notice from stdin, sends it on its own user's bus and prints the reply.
/// With a button, it then stays until the notification is closed or the button pressed (at most [`ACTION_WAIT`]).
pub async fn helper_main() -> ExitCode {
    let (reply, waiting) = match helper().await {
        Ok((delivered, waiting)) => (HelperReply::Ok(delivered), waiting),
        Err(e) => (HelperReply::Error(format!("{e:#}")), None),
    };
    let ok = matches!(reply, HelperReply::Ok(_));
    match serde_json::to_string(&reply) {
        Ok(json) => println!("{json}"),
        Err(_) => return ExitCode::FAILURE,
    }
    if let Some(waiting) = waiting {
        // a second line, for the agent's log
        println!("{}", waiting.run().await);
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

async fn helper() -> anyhow::Result<(Delivered, Option<Waiting>)> {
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

    #[zbus(signal)]
    fn action_invoked(&self, id: u32, action_key: String) -> zbus::Result<()>;

    #[zbus(signal)]
    fn notification_closed(&self, id: u32, reason: u32) -> zbus::Result<()>;
}

/// A notification with the code button, listened to after it was shown.
pub struct Waiting {
    connection: zbus::Connection,
    id: u32,
    invoked: ActionInvokedStream,
    closed: NotificationClosedStream,
}

/// `NotificationClosed` reason: the notification expired. Its pop-up went away, but some desktops (Cinnamon, GNOME)
/// keep it in their list, where the button can still be pressed.
const CLOSED_EXPIRED: u32 = 1;
/// How long a press may come after the close: the server may send them in either order.
const PRESS_AFTER_CLOSE: Duration = Duration::from_secs(1);

impl Waiting {
    /// Until the notification is closed (nothing) or its button pressed (the code window opens), at most
    /// [`ACTION_WAIT`]. Returns what happened, for the agent's log.
    pub async fn run(mut self) -> String {
        let id = self.id;
        let outcome = tokio::time::timeout(ACTION_WAIT, async {
            loop {
                tokio::select! {
                    // a press waiting next to a close wins
                    biased;
                    Some(signal) = self.invoked.next() => {
                        if signal.args().is_ok_and(|a| is_press(id, a.id, &a.action_key)) {
                            return Ok(());
                        }
                    }
                    Some(signal) = self.closed.next() => {
                        let Ok(args) = signal.args() else { continue };
                        if args.id != id || args.reason == CLOSED_EXPIRED {
                            continue;
                        }
                        let reason = args.reason;
                        let press = tokio::time::timeout(PRESS_AFTER_CLOSE, async {
                            while let Some(signal) = self.invoked.next().await {
                                if signal.args().is_ok_and(|a| is_press(id, a.id, &a.action_key)) {
                                    return true;
                                }
                            }
                            false
                        });
                        return if press.await.unwrap_or(false) { Ok(()) } else { Err(format!("closed (reason {reason})")) };
                    }
                    else => return Err("the session bus went away".to_owned()),
                }
            }
        })
        .await
        .unwrap_or_else(|_| Err("not pressed in time".to_owned()));
        match outcome {
            Ok(()) => match open_code_window(&self.connection).await {
                Ok((pid, display)) => format!(
                    "code button pressed: the code window started (pid {pid}, {display}; its errors in \
                     /run/user/<uid>/familylinux-code.log)"
                ),
                Err(e) => format!("code button pressed, but the code window did not start: {e:#}"),
            },
            Err(why) => format!("code button not pressed: {why}"),
        }
    }
}

/// Whether `ActionInvoked(invoked, key)` is a press of notification `id`'s button or of the notification itself.
fn is_press(id: u32, invoked: u32, key: &str) -> bool {
    invoked == id && matches!(key, "code" | "default")
}

/// Starts `familylinux code` in the graphical session: its variables come from the notification server's process
/// (which is on this session's screen); the caller runs as the session's user.
/// Returns its pid and which display it got (for the agent's log: names and values of DISPLAY, WAYLAND_DISPLAY,
/// XDG_SESSION_TYPE; nothing secret). Its error output goes to `familylinux-code.log` in the runtime directory.
async fn open_code_window(connection: &zbus::Connection) -> anyhow::Result<(u32, String)> {
    let (pid, session) = session_environment(connection).await?;
    let display = session
        .iter()
        .filter(|(name, _)| {
            [
                "DISPLAY",
                "WAYLAND_DISPLAY",
                "XDG_SESSION_TYPE",
                "XAUTHORITY",
            ]
            .contains(&name.as_str())
        })
        .map(|(name, value)| {
            if name == "XAUTHORITY" {
                format!("{name} set")
            } else {
                format!("{name}={value}")
            }
        })
        .collect::<Vec<_>>();
    let display = if display.is_empty() {
        format!("no display variables in process {pid}")
    } else {
        display.join(" ")
    };
    let errors = std::env::var_os("XDG_RUNTIME_DIR")
        .map(|dir| PathBuf::from(dir).join("familylinux-code.log"))
        .and_then(|path| std::fs::File::create(path).ok())
        .map_or_else(Stdio::null, Stdio::from);
    let cli = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("familylinux")))
        .filter(|path| path.is_file())
        .unwrap_or_else(|| PathBuf::from("/usr/bin/familylinux"));
    let mut command = tokio::process::Command::new(cli);
    command
        .arg("code")
        .envs(session)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(errors)
        .kill_on_drop(false)
        .process_group(0);
    for name in ["HOME", "USER", "LOGNAME", "PATH", "XDG_RUNTIME_DIR"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    if let Some(socket) = std::env::var_os("FAMILYLINUX_SOCKET")
        .or_else(|| SOCKET.get().map(|s| s.clone().into_os_string()))
    {
        command.env("FAMILYLINUX_SOCKET", socket);
    }
    let child = command.spawn().context("cannot start familylinux code")?;
    let pid = child.id().context("familylinux code ended at once")?;
    Ok((pid, display))
}

/// The graphical session's variables ([`SESSION_VARS`]), from the environment of the notification server's
/// process (on the session's screen), and that process id. The caller runs as the session's user.
pub(crate) async fn session_environment(
    connection: &zbus::Connection,
) -> anyhow::Result<(u32, Vec<(String, String)>)> {
    let bus = zbus::fdo::DBusProxy::new(connection).await?;
    let pid = bus
        .get_connection_unix_process_id(zbus::names::BusName::try_from(
            "org.freedesktop.Notifications",
        )?)
        .await
        .context("no process for the notification server")?;
    let environ = std::fs::read(format!("/proc/{pid}/environ"))
        .context("cannot read the session's environment")?;
    Ok((pid, session_vars(&environ)))
}

/// The session bus of `uid` (the caller runs as that user).
pub(crate) async fn session_bus(uid: u32) -> anyhow::Result<zbus::Connection> {
    let path = format!("/run/user/{uid}/bus");
    if !Path::new(&path).exists() {
        bail!("no session bus at {path} (not logged in?)");
    }
    Ok(
        zbus::connection::Builder::address(format!("unix:path={path}").as_str())?
            .build()
            .await?,
    )
}

/// The graphical session's variables out of a NUL-separated environment.
fn session_vars(environ: &[u8]) -> Vec<(String, String)> {
    environ
        .split(|b| *b == 0)
        .filter_map(|entry| std::str::from_utf8(entry).ok()?.split_once('='))
        .filter(|(name, _)| SESSION_VARS.contains(name))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
}

/// Sends the notice on the session bus of `uid`; the caller runs as that user. With a code button: what to listen
/// to afterwards.
async fn send(uid: u32, notice: &Notice) -> anyhow::Result<(Delivered, Option<Waiting>)> {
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
    let button = notice
        .code_button
        .as_deref()
        .filter(|_| capabilities.iter().any(|c| c == "actions"));
    let actions: Vec<&str> =
        button.map_or_else(Vec::new, |label| vec!["default", label, "code", label]);
    // subscribed before the notification is shown, so no press is missed
    let streams = match button {
        Some(_) => Some((
            proxy.receive_action_invoked().await?,
            proxy.receive_notification_closed().await?,
        )),
        None => None,
    };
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
            &actions,
            hints,
            timeout,
        )
        .await
        .context("the notification server refused the notification")?;
    let waiting = streams.map(|(invoked, closed)| Waiting {
        connection: connection.clone(),
        id,
        invoked,
        closed,
    });
    Ok((
        Delivered {
            id,
            server: format!("{name} {version}"),
            capabilities,
        },
        waiting,
    ))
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
    fn a_press_is_the_button_or_the_notification_itself() {
        assert!(is_press(7, 7, "code"));
        assert!(is_press(7, 7, "default"));
        assert!(!is_press(7, 8, "code"), "another notification");
        assert!(!is_press(7, 7, "other"), "another action");
    }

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
