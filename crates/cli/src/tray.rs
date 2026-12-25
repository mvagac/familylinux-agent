//! `familylinux tray`: a tray icon for a child, started at login (`/etc/xdg/autostart/familylinux-tray.desktop`).
//! Its tooltip has the time left today; a click opens the code window (`familylinux code`).
//!
//! The icon is a StatusNotifierItem on the session bus, which KDE, Cinnamon (xapp-sn-watcher), XFCE and waybar
//! show; GNOME only with an extension, so the autostart entry leaves GNOME out for now. No toolkit is linked in:
//! the item is a D-Bus object (zbus). It ends quietly for an account that is not a child's, and when the session
//! ends. One icon per session (the bus name [`ONE`]).

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use familylinux_common::duration;
use familylinux_common::ipc::{IpcRequest, IpcResponse, StatusReport};
use futures_util::StreamExt;
use zbus::fdo::{DBusProxy, RequestNameFlags, RequestNameReply};
use zbus::object_server::SignalEmitter;

use crate::ask;

/// How often the time left is asked.
const REFRESH: Duration = Duration::from_secs(30);
/// From this many seconds left, the icon asks for attention.
const SOON: u64 = 5 * 60;
/// The icon: `/usr/share/icons/hicolor/scalable/apps/familylinux.svg`.
const ICON: &str = "familylinux";
const ATTENTION_ICON: &str = "dialog-warning";
const ITEM_PATH: &str = "/StatusNotifierItem";
const WATCHER: &str = "org.kde.StatusNotifierWatcher";
/// Taken by the session's tray icon: a second one (started by hand) ends.
const ONE: &str = "org.familylinux.Tray";

pub fn run(socket: &Path) -> anyhow::Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("cannot start the runtime")?
        .block_on(serve(socket.to_owned()))
}

/// What the icon shows.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Shown {
    /// Only the time left today: `25 min`, `0 min`, `∞` (no limit).
    time: String,
    attention: bool,
}

/// What to show for `uid`; `None` when the account is not a child's.
fn shown(status: &StatusReport, uid: u32) -> Option<Shown> {
    let remaining = status
        .children
        .iter()
        .find(|c| c.uids.contains(&uid))?
        .remaining_seconds;
    Some(Shown {
        time: match remaining {
            None => "∞".to_owned(),
            Some(0) => "0 min".to_owned(),
            Some(s) => duration::format(s),
        },
        attention: remaining.is_some_and(|s| s <= SOON),
    })
}

async fn status(socket: &Path) -> anyhow::Result<StatusReport> {
    let socket = socket.to_owned();
    let answer = tokio::task::spawn_blocking(move || ask(&socket, &IpcRequest::Status))
        .await
        .context("the status request ended")??;
    match answer {
        IpcResponse::Status(report) => Ok(report),
        IpcResponse::Error { message, .. } => anyhow::bail!("{message}"),
        other => anyhow::bail!("unexpected answer: {other:?}"),
    }
}

async fn serve(socket: PathBuf) -> anyhow::Result<()> {
    let uid = own_uid()?;
    // the agent may still be starting
    let first = loop {
        match status(&socket).await {
            Ok(report) => break report,
            Err(_) => tokio::time::sleep(REFRESH).await,
        }
    };
    let Some(mut current) = shown(&first, uid) else {
        // not a child: no icon
        return Ok(());
    };

    let connection = zbus::Connection::session()
        .await
        .context("no session bus")?;
    let one = connection
        .request_name_with_flags(ONE, RequestNameFlags::DoNotQueue.into())
        .await;
    if !matches!(one, Ok(RequestNameReply::PrimaryOwner)) {
        // this session has its icon already
        return Ok(());
    }
    connection
        .object_server()
        .at(
            ITEM_PATH,
            Item {
                shown: current.clone(),
                socket: socket.clone(),
            },
        )
        .await?;
    let service = format!("org.kde.StatusNotifierItem-{}-1", std::process::id());
    connection.request_name(service.as_str()).await?;

    // the panel may start after us, or restart: register whenever a watcher appears
    let dbus = DBusProxy::new(&connection).await?;
    let mut watchers = dbus
        .receive_name_owner_changed_with_args(&[(0, WATCHER)])
        .await?;
    let _ = register(&connection, &service).await;

    let mut tick = tokio::time::interval(REFRESH);
    tick.tick().await;
    loop {
        tokio::select! {
            Some(change) = watchers.next() => {
                if change.args().is_ok_and(|a| a.new_owner().is_some()) {
                    let _ = register(&connection, &service).await;
                }
            }
            _ = tick.tick() => {
                let Ok(report) = status(&socket).await else { continue };
                let Some(next) = shown(&report, uid) else {
                    // no longer a child
                    return Ok(());
                };
                if next != current {
                    update(&connection, &next).await?;
                    current = next;
                }
            }
        }
    }
}

async fn register(connection: &zbus::Connection, service: &str) -> zbus::Result<()> {
    connection
        .call_method(
            Some(WATCHER),
            "/StatusNotifierWatcher",
            Some(WATCHER),
            "RegisterStatusNotifierItem",
            &(service,),
        )
        .await
        .map(|_| ())
}

async fn update(connection: &zbus::Connection, next: &Shown) -> anyhow::Result<()> {
    let iface = connection
        .object_server()
        .interface::<_, Item>(ITEM_PATH)
        .await?;
    let attention_changed = {
        let mut item = iface.get_mut().await;
        let changed = item.shown.attention != next.attention;
        item.shown = next.clone();
        changed
    };
    let emitter = iface.signal_emitter();
    Item::new_tool_tip(emitter).await?;
    Item::new_title(emitter).await?;
    if attention_changed {
        Item::new_status(emitter, status_name(next.attention)).await?;
    }
    Ok(())
}

fn status_name(attention: bool) -> &'static str {
    if attention {
        "NeedsAttention"
    } else {
        "Active"
    }
}

fn own_uid() -> anyhow::Result<u32> {
    use std::os::unix::fs::MetadataExt;
    Ok(std::fs::metadata("/proc/self")
        .context("cannot tell who runs this")?
        .uid())
}

/// A tooltip: icon name, icon pixmaps (width, height, ARGB), title, text.
type ToolTip = (String, Vec<(i32, i32, Vec<u8>)>, String, String);

/// The StatusNotifierItem.
struct Item {
    shown: Shown,
    socket: PathBuf,
}

impl Item {
    /// Opens the code window (it allows one per account).
    fn open_code_window(&self) {
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        let started = tokio::process::Command::new(exe)
            .arg("code")
            .env("FAMILYLINUX_SOCKET", &self.socket)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
        if let Ok(mut child) = started {
            tokio::spawn(async move {
                let _ = child.wait().await;
            });
        }
    }
}

#[zbus::interface(name = "org.kde.StatusNotifierItem")]
impl Item {
    #[zbus(property)]
    fn category(&self) -> &str {
        "ApplicationStatus"
    }

    #[zbus(property)]
    fn id(&self) -> &str {
        "familylinux"
    }

    /// Some panels show the title as the tooltip.
    #[zbus(property)]
    fn title(&self) -> String {
        format!("FamilyLinux: {}", self.shown.time)
    }

    #[zbus(property)]
    fn status(&self) -> &str {
        status_name(self.shown.attention)
    }

    #[zbus(property)]
    fn icon_name(&self) -> &str {
        ICON
    }

    #[zbus(property)]
    fn attention_icon_name(&self) -> &str {
        ATTENTION_ICON
    }

    /// (icon, pixmaps, title, text)
    #[zbus(property)]
    fn tool_tip(&self) -> ToolTip {
        (
            ICON.to_owned(),
            Vec::new(),
            self.shown.time.clone(),
            String::new(),
        )
    }

    /// No menu: every click opens the window.
    #[zbus(property)]
    fn item_is_menu(&self) -> bool {
        false
    }

    fn activate(&self, _x: i32, _y: i32) {
        self.open_code_window();
    }

    fn secondary_activate(&self, _x: i32, _y: i32) {
        self.open_code_window();
    }

    fn context_menu(&self, _x: i32, _y: i32) {
        self.open_code_window();
    }

    fn scroll(&self, _delta: i32, _orientation: &str) {}

    #[zbus(signal)]
    async fn new_title(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_tool_tip(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_status(emitter: &SignalEmitter<'_>, status: &str) -> zbus::Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use familylinux_common::ipc::ChildStatus;

    fn report(remaining: Option<u64>) -> StatusReport {
        let mut child: ChildStatus = serde_json::from_str(
            r#"{"child_id":"anna","uids":[1001],"logged_in":true,"remaining_seconds":null,
            "internet":true}"#,
        )
        .expect("test");
        child.remaining_seconds = remaining;
        let mut report: StatusReport = serde_json::from_str(
            r#"{"agent_version":"0","server_url":null,"enrolled":false,
            "policy_version":null,"uptime_seconds":0,"children":[]}"#,
        )
        .expect("test");
        report.locale = "sk".into();
        report.children = vec![child];
        report
    }

    #[test]
    fn the_time_left_and_attention_near_the_end() {
        let plenty = shown(&report(Some(3600)), 1001).expect("a child");
        assert_eq!(plenty.time, "1 h");
        assert!(!plenty.attention);
        let soon = shown(&report(Some(300)), 1001).expect("a child");
        assert_eq!((soon.time.as_str(), soon.attention), ("5 min", true));
        assert_eq!(
            shown(&report(Some(0)), 1001).expect("a child").time,
            "0 min"
        );
        let unlimited = shown(&report(None), 1001).expect("a child");
        assert_eq!((unlimited.time.as_str(), unlimited.attention), ("∞", false));
    }

    #[test]
    fn no_icon_for_other_accounts() {
        assert_eq!(shown(&report(Some(60)), 1000), None);
    }
}
