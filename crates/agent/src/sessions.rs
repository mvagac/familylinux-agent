//! Session tracker: follows logind's sessions and publishes them in [`AgentState::sessions`].
//!
//! - Signals `SessionNew`/`SessionRemoved` add and remove sessions; one task per session follows its
//!   properties (`Active`, `LockedHint`, `IdleHint`, `State`, `Class`, `Type`, `TTY`).
//! - Every minute the list is compared with `ListSessions`, in case a signal was missed.
//! - logind does not signal changes of `State`, so each session is also read again every 2 s; only real changes
//!   are published. Without this a session that is `closing` after a logout looked logged in.
//! - If the D-Bus connection is lost, it reconnects. The last known sessions stay published meanwhile
//!   (enforcement keeps working with them).
//!
//! Findings of the spike: `docs/spikes/logind.md`.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use futures_util::{StreamExt, stream};
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinSet};
use tracing::{debug, info, warn};
use zbus::Connection;
use zbus::zvariant::OwnedObjectPath;

use crate::logind::{ManagerProxy, SessionProxy};
use crate::state::{AgentState, Shutdown};

const RESYNC_INTERVAL: Duration = Duration::from_secs(60);
const RECONNECT_DELAY: Duration = Duration::from_secs(2);
/// How often each session's properties are read again, for those without change signals (`State`).
const REREAD_INTERVAL: Duration = Duration::from_secs(2);

/// What logind says about one session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSnapshot {
    pub id: String,
    pub uid: u32,
    pub user: String,
    pub kind: SessionKind,
    /// logind's class: `user`, `greeter`, `lock-screen`, `manager`, …
    pub class: String,
    pub seat: Option<String>,
    pub tty: Option<String>,
    pub remote: bool,
    pub service: String,
    pub desktop: String,
    /// `online`, `active` or `closing`.
    pub state: String,
    pub active: bool,
    pub locked: bool,
    pub idle: bool,
}

impl SessionSnapshot {
    /// A session a person logged into (not a greeter, lock screen, systemd --user manager or background job).
    pub fn is_interactive(&self) -> bool {
        matches!(
            self.class.as_str(),
            "user" | "user-early" | "user-incomplete"
        ) && self.state != "closing"
    }

    /// Whether the session may count as screen time: interactive, in the foreground and not locked.
    /// (Input activity is checked separately by the accountant.)
    pub fn in_use(&self) -> bool {
        self.is_interactive() && self.active && !self.locked
    }
}

pub type SessionMap = BTreeMap<String, SessionSnapshot>;

/// A change worth logging (and, later, reporting to the server).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    Started,
    Ended,
    Activated,
    Deactivated,
    Locked,
    Unlocked,
    Idle,
    NotIdle,
    Closing,
}

/// The events between two states of one session (`None`: the session does not exist).
pub fn diff(old: Option<&SessionSnapshot>, new: Option<&SessionSnapshot>) -> Vec<SessionEvent> {
    use SessionEvent::*;
    match (old, new) {
        (None, None) => vec![],
        (None, Some(_)) => vec![Started],
        (Some(_), None) => vec![Ended],
        (Some(o), Some(n)) => {
            let mut events = vec![];
            if o.active != n.active {
                events.push(if n.active { Activated } else { Deactivated });
            }
            if o.locked != n.locked {
                events.push(if n.locked { Locked } else { Unlocked });
            }
            if o.idle != n.idle {
                events.push(if n.idle { Idle } else { NotIdle });
            }
            if o.state != n.state && n.state == "closing" {
                events.push(Closing);
            }
            events
        }
    }
}

/// logind's session type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionKind {
    X11,
    Wayland,
    Tty,
    Other,
}

pub fn parse_kind(kind: &str) -> SessionKind {
    match kind {
        "x11" => SessionKind::X11,
        "wayland" => SessionKind::Wayland,
        "tty" => SessionKind::Tty,
        _ => SessionKind::Other,
    }
}

fn non_empty(s: String) -> Option<String> {
    (!s.is_empty()).then_some(s)
}

pub async fn run(state: Arc<AgentState>, mut shutdown: Shutdown) -> anyhow::Result<()> {
    loop {
        tokio::select! {
            _ = shutdown.wait() => return Ok(()),
            result = track(&state) => match result {
                Ok(()) => warn!("the connection to logind ended, reconnecting"),
                Err(e) => warn!("following logind failed, reconnecting: {e:#}"),
            },
        }
        tokio::select! {
            _ = shutdown.wait() => return Ok(()),
            _ = tokio::time::sleep(RECONNECT_DELAY) => {}
        }
    }
}

/// Messages from the per-session tasks.
enum Update {
    Snapshot(SessionSnapshot),
    Failed { id: String, error: zbus::Error },
}

/// Follows logind until the connection fails.
async fn track(state: &AgentState) -> anyhow::Result<()> {
    let conn = Connection::system()
        .await
        .context("cannot connect to the system bus")?;
    let manager = ManagerProxy::new(&conn).await?;
    // Subscribe before listing, so that no session falls between the two.
    let mut new_sessions = manager.receive_session_new().await?;
    let mut removed_sessions = manager.receive_session_removed().await?;
    let mut sleep_signals = manager.receive_prepare_for_sleep().await?;

    let (tx, mut rx) = mpsc::channel::<Update>(64);
    let mut watchers = Watchers::new(conn, tx);
    let mut sessions: SessionMap = state.sessions.borrow().clone();
    let mut resync = tokio::time::interval(RESYNC_INTERVAL);
    info!("following logind sessions");

    loop {
        tokio::select! {
            // the first tick is immediate: the initial list
            _ = resync.tick() => {
                let listed = manager.list_sessions().await.context("ListSessions failed")?;
                resynchronize(listed, &mut watchers, &mut sessions);
                state.sessions.send_replace(sessions.clone());
            }
            signal = new_sessions.next() => {
                let signal = signal.context("the SessionNew stream ended")?;
                let args = signal.args()?;
                watchers.start(args.session_id(), args.object_path());
            }
            signal = removed_sessions.next() => {
                let signal = signal.context("the SessionRemoved stream ended")?;
                forget(signal.args()?.session_id(), &mut watchers, &mut sessions);
                state.sessions.send_replace(sessions.clone());
            }
            signal = sleep_signals.next() => {
                let signal = signal.context("the PrepareForSleep stream ended")?;
                let start = *signal.args()?.start();
                info!("{}", if start { "the computer is going to sleep" } else { "the computer woke up" });
            }
            Some(update) = rx.recv() => {
                if apply(update, &mut watchers, &mut sessions) {
                    state.sessions.send_replace(sessions.clone());
                }
            }
            Some(_) = watchers.tasks.join_next(), if !watchers.tasks.is_empty() => {}
        }
    }
}

/// The tasks following individual sessions.
struct Watchers {
    conn: Connection,
    tx: mpsc::Sender<Update>,
    tasks: JoinSet<()>,
    handles: HashMap<String, AbortHandle>,
}

impl Watchers {
    fn new(conn: Connection, tx: mpsc::Sender<Update>) -> Self {
        Self {
            conn,
            tx,
            tasks: JoinSet::new(),
            handles: HashMap::new(),
        }
    }

    /// Starts following a session, unless it is followed already.
    fn start(&mut self, id: &str, path: &OwnedObjectPath) {
        if let Entry::Vacant(entry) = self.handles.entry(id.to_owned()) {
            let task = watch_session(
                self.conn.clone(),
                id.to_owned(),
                path.clone(),
                self.tx.clone(),
            );
            entry.insert(self.tasks.spawn(task));
        }
    }

    fn stop(&mut self, id: &str) {
        if let Some(handle) = self.handles.remove(id) {
            handle.abort();
        }
    }

    fn follows(&self, id: &str) -> bool {
        self.handles.contains_key(id)
    }
}

/// Compares with `ListSessions`: follows sessions that were missed, drops those that are gone.
fn resynchronize(
    listed: Vec<(String, u32, String, String, OwnedObjectPath)>,
    watchers: &mut Watchers,
    sessions: &mut SessionMap,
) {
    let listed: HashMap<String, OwnedObjectPath> = listed
        .into_iter()
        .map(|(id, _, _, _, path)| (id, path))
        .collect();
    for (id, path) in &listed {
        watchers.start(id, path);
    }
    let gone: Vec<String> = watchers
        .handles
        .keys()
        .chain(sessions.keys())
        .filter(|id| !listed.contains_key(*id))
        .cloned()
        .collect();
    for id in gone {
        debug!(session = %id, "no longer in ListSessions");
        forget(&id, watchers, sessions);
    }
}

/// Applies a message from a session task; `true` if the sessions changed.
fn apply(update: Update, watchers: &mut Watchers, sessions: &mut SessionMap) -> bool {
    match update {
        // ignore late messages from a session that was removed meanwhile
        Update::Snapshot(snapshot) if watchers.follows(&snapshot.id) => {
            let old = sessions.get(&snapshot.id);
            if old == Some(&snapshot) {
                return false;
            }
            log_events(&snapshot, &diff(old, Some(&snapshot)));
            sessions.insert(snapshot.id.clone(), snapshot);
            true
        }
        Update::Snapshot(_) => false,
        Update::Failed { id, error } => {
            // usually the session closed between the signal and reading it; the next resync retries
            debug!(session = %id, "cannot follow the session: {error}");
            watchers.stop(&id);
            false
        }
    }
}

fn forget(id: &str, watchers: &mut Watchers, sessions: &mut SessionMap) {
    watchers.stop(id);
    if let Some(old) = sessions.remove(id) {
        log_events(&old, &diff(Some(&old), None));
    }
}

fn log_events(s: &SessionSnapshot, events: &[SessionEvent]) {
    for event in events {
        info!(
            session = %s.id, uid = s.uid, user = %s.user, kind = ?s.kind, class = %s.class,
            seat = s.seat.as_deref().unwrap_or("-"), tty = s.tty.as_deref().unwrap_or("-"),
            active = s.active, locked = s.locked, in_use = s.in_use(),
            "session {}", format!("{event:?}").to_lowercase()
        );
    }
}

/// Follows one session's properties and sends a snapshot whenever one of them changes.
async fn watch_session(
    conn: Connection,
    id: String,
    path: OwnedObjectPath,
    tx: mpsc::Sender<Update>,
) {
    if let Err(error) = follow(&conn, &path, &tx).await {
        let _ = tx.send(Update::Failed { id, error }).await;
    }
}

async fn follow(
    conn: &Connection,
    path: &OwnedObjectPath,
    tx: &mpsc::Sender<Update>,
) -> zbus::Result<()> {
    let proxy = SessionProxy::builder(conn)
        .path(path.clone())?
        .build()
        .await?;
    let mut changes = stream::select_all([
        proxy.receive_active_changed().await.map(|_| ()).boxed(),
        proxy
            .receive_locked_hint_changed()
            .await
            .map(|_| ())
            .boxed(),
        proxy.receive_idle_hint_changed().await.map(|_| ()).boxed(),
        proxy.receive_state_changed().await.map(|_| ()).boxed(),
        proxy.receive_class_changed().await.map(|_| ()).boxed(),
        proxy.receive_kind_changed().await.map(|_| ()).boxed(),
        proxy.receive_tty_changed().await.map(|_| ()).boxed(),
    ]);
    loop {
        if tx
            .send(Update::Snapshot(read(&proxy).await?))
            .await
            .is_err()
        {
            return Ok(()); // the tracker is gone
        }
        // logind sends no change signal for `State` (a session turning `closing`): read again now and then
        tokio::select! {
            change = changes.next() => if change.is_none() { return Ok(()) },
            _ = tokio::time::sleep(REREAD_INTERVAL) => {}
        }
    }
}

async fn read(p: &SessionProxy<'_>) -> zbus::Result<SessionSnapshot> {
    let (uid, _) = p.user().await?;
    let (seat, _) = p.seat().await?;
    Ok(SessionSnapshot {
        id: p.id().await?,
        uid,
        user: p.name().await?,
        kind: parse_kind(&p.kind().await?),
        class: p.class().await?,
        seat: non_empty(seat),
        tty: non_empty(p.tty().await?),
        remote: p.remote().await?,
        service: p.service().await?,
        desktop: p.desktop().await?,
        state: p.state().await?,
        active: p.active().await?,
        locked: p.locked_hint().await?,
        idle: p.idle_hint().await?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use SessionEvent::*;

    fn session() -> SessionSnapshot {
        SessionSnapshot {
            id: "2".into(),
            uid: 1001,
            user: "kid".into(),
            kind: SessionKind::Wayland,
            class: "user".into(),
            seat: Some("seat0".into()),
            tty: None,
            remote: false,
            service: "gdm-password".into(),
            desktop: "gnome".into(),
            state: "active".into(),
            active: true,
            locked: false,
            idle: false,
        }
    }

    #[test]
    fn start_and_end() {
        let s = session();
        assert_eq!(diff(None, Some(&s)), vec![Started]);
        assert_eq!(diff(Some(&s), None), vec![Ended]);
        assert_eq!(diff(Some(&s), Some(&s)), vec![]);
    }

    #[test]
    fn property_changes() {
        let old = session();
        let mut new = old.clone();
        new.active = false;
        new.locked = true;
        new.state = "closing".into();
        assert_eq!(
            diff(Some(&old), Some(&new)),
            vec![Deactivated, Locked, Closing]
        );
        assert_eq!(diff(Some(&new), Some(&old)), vec![Activated, Unlocked]);
    }

    #[test]
    fn what_counts_as_in_use() {
        let s = session();
        assert!(s.in_use());
        assert!(
            !SessionSnapshot {
                locked: true,
                ..s.clone()
            }
            .in_use()
        );
        assert!(
            !SessionSnapshot {
                active: false,
                ..s.clone()
            }
            .in_use()
        );
        assert!(
            !SessionSnapshot {
                state: "closing".into(),
                ..s.clone()
            }
            .in_use()
        );
        for class in [
            "greeter",
            "lock-screen",
            "background",
            "manager",
            "manager-early",
        ] {
            assert!(
                !SessionSnapshot {
                    class: class.into(),
                    ..s.clone()
                }
                .is_interactive(),
                "{class}"
            );
        }
    }

    #[test]
    fn kinds() {
        assert_eq!(parse_kind("x11"), SessionKind::X11);
        assert_eq!(parse_kind("wayland"), SessionKind::Wayland);
        assert_eq!(parse_kind("tty"), SessionKind::Tty);
        assert_eq!(parse_kind("unspecified"), SessionKind::Other);
    }
}
