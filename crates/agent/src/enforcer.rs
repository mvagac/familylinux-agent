//! Enforcer: warnings before the time runs out, then the child's limit action (ADR-013):
//!
//! - **logout** (default): a notification, a courtesy screen lock, `graceSeconds`, then logind's `TerminateUser`
//!   and killing what is left in `user-<uid>.slice`. A child who logs in again anyway (PAM bypassed) is logged
//!   out again within seconds.
//! - **lock**: `LockSession`, and again whenever the child unlocks. If the screen does not report locked within
//!   [`LOCK_TIMEOUT`] (a desktop whose locker ignores logind, a TTY), the child is logged out instead.
//!
//! Also the immediate `lock`/`logout` and the lock test from the CLI. The decisions are made by [`plan`], a pure
//! function of the policy, the balance, the sessions and the time; [`Executor`] carries them out.
//! Messages are in the policy's language (`familylinux_common::messages`).

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use familylinux_common::duration;
use familylinux_common::ipc::ChildAction;
use familylinux_common::messages::Message;
use familylinux_common::policy::{ChildPolicy, LimitAction};
use familylinux_common::protocol::SessionKind;
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, info, warn};
use zbus::Connection;

use crate::accounting::Balance;
use crate::logind::ManagerProxy;
use crate::notifier::{Notice, Notifier, Urgency};
use crate::sessions::SessionSnapshot;
use crate::state::{AgentState, Shutdown, lock_test_key};

const TICK: Duration = Duration::from_secs(1);
/// How long a lock may take before it counts as not working.
pub const LOCK_TIMEOUT: Duration = Duration::from_secs(10);
const DBUS_TIMEOUT: Duration = Duration::from_secs(5);

/// A request from the socket, answered with a message for the CLI.
pub struct Command {
    pub child_id: String,
    pub kind: CommandKind,
    pub reply: oneshot::Sender<Result<String, String>>,
}

pub enum CommandKind {
    Act(ChildAction),
    TestLock,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Notify {
        uid: u32,
        notice: Notice,
    },
    Lock {
        session: String,
    },
    Terminate {
        uid: u32,
    },
    KillLeftovers {
        uid: u32,
    },
    /// For the report and the log.
    Event {
        kind: &'static str,
        detail: String,
    },
}

/// What the enforcer remembers about one child.
#[derive(Debug, Default)]
pub struct ChildState {
    day: String,
    /// Warning thresholds (seconds) already shown.
    warned: BTreeSet<u32>,
    phase: Phase,
    /// Sessions already ended while out of time. They may stay listed (`closing`, or not yet) for a while after
    /// the logout; only a session not in here is a new login to end.
    ended: BTreeSet<String>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Phase {
    #[default]
    Normal,
    /// Logout mode: told, waiting for the grace period to end.
    Grace { until: Instant },
    /// Locked (or asked to lock at `requested`, not confirmed yet).
    Locked { requested: Option<Instant> },
    /// Logged out; new sessions are ended at once (`reported`: a new login was recorded once).
    LoggedOut { reported: bool },
}

/// Decides what to do for one child now. `sessions` are all current sessions (the child's are picked here).
pub fn plan(
    child: &ChildPolicy,
    locale: &str,
    balance: &Balance,
    sessions: &[&SessionSnapshot],
    st: &mut ChildState,
    now: Instant,
) -> Vec<Action> {
    if st.day != balance.day {
        *st = ChildState {
            day: balance.day.clone(),
            ..ChildState::default()
        };
    }
    let mine: Vec<&SessionSnapshot> = sessions
        .iter()
        .copied()
        .filter(|s| child.uids.contains(&s.uid) && s.is_interactive())
        .collect();
    let mut actions = Vec::new();
    let remaining = balance.remaining();

    let Some(left) = remaining.filter(|left| *left == 0) else {
        // time left, or no limit
        if let Phase::Grace { .. } = st.phase {
            actions.push(event("limit-cancelled", "more time was given"));
        }
        st.phase = Phase::Normal;
        st.ended.clear();
        match remaining {
            None => st.warned.clear(),
            Some(left) => warn(child, locale, left, &mine, st, &mut actions),
        }
        return actions;
    };
    debug_assert_eq!(left, 0);
    let reason = match balance.out_of_time() {
        Some("window") => "outside the allowed hours",
        _ => "the daily time is used up",
    };
    if mine.is_empty() {
        if let Phase::Grace { .. } = st.phase {
            st.phase = Phase::LoggedOut { reported: false }; // logged out by themselves
        }
        return actions;
    }
    let uids = session_uids(&mine);
    match (st.phase, child.limit_action) {
        (Phase::Normal, LimitAction::Logout) => {
            let grace = u64::from(child.grace_seconds);
            for uid in graphical_uids(&mine) {
                actions.push(Action::Notify {
                    uid,
                    notice: notice(
                        &Message::TimeIsOver.text(locale),
                        &Message::LogoutIn(&duration::format(grace)).text(locale),
                        Urgency::Critical,
                    ),
                });
            }
            for s in &mine {
                if s.active && !s.locked {
                    actions.push(Action::Lock {
                        session: s.id.clone(),
                    });
                }
            }
            actions.push(event(
                "limit",
                &format!("{reason}; logout in {}", duration::format(grace)),
            ));
            st.phase = Phase::Grace {
                until: now + Duration::from_secs(grace),
            };
        }
        (Phase::Grace { until }, _) if now >= until => {
            terminate(&uids, &mut actions);
            st.ended.extend(mine.iter().map(|s| s.id.clone()));
            actions.push(event("logout", reason));
            st.phase = Phase::LoggedOut { reported: false };
        }
        (Phase::Grace { .. }, _) => {}
        (Phase::Normal, LimitAction::Lock) => {
            for uid in graphical_uids(&mine) {
                actions.push(Action::Notify {
                    uid,
                    notice: notice(
                        &Message::TimeIsOver.text(locale),
                        &Message::ScreenLocked.text(locale),
                        Urgency::Critical,
                    ),
                });
            }
            lock_unlocked(&mine, &mut actions);
            actions.push(event("lock", reason));
            st.phase = Phase::Locked {
                requested: Some(now),
            };
        }
        (Phase::Locked { requested }, _) => {
            let unlocked = mine.iter().any(|s| s.active && !s.locked);
            st.phase = match (unlocked, requested) {
                (false, _) => Phase::Locked { requested: None },
                (true, Some(at)) if now.duration_since(at) >= LOCK_TIMEOUT => {
                    actions.push(event(
                        "lock-failed",
                        "the screen did not lock; logging out instead",
                    ));
                    terminate(&uids, &mut actions);
                    st.ended.extend(mine.iter().map(|s| s.id.clone()));
                    Phase::LoggedOut { reported: false }
                }
                (true, Some(at)) => Phase::Locked {
                    requested: Some(at),
                },
                (true, None) => {
                    // unlocked by the child: lock again
                    lock_unlocked(&mine, &mut actions);
                    Phase::Locked {
                        requested: Some(now),
                    }
                }
            };
        }
        (Phase::LoggedOut { reported }, _) => {
            let new: Vec<&SessionSnapshot> = mine
                .iter()
                .copied()
                .filter(|s| !st.ended.contains(&s.id))
                .collect();
            if !new.is_empty() {
                if !reported {
                    actions.push(event("logout", "logged in again while out of time"));
                }
                terminate(&session_uids(&new), &mut actions);
                st.ended.extend(new.iter().map(|s| s.id.clone()));
                st.phase = Phase::LoggedOut { reported: true };
            }
        }
    }
    actions
}

/// Shows the warning for the threshold just crossed (once), and forgets thresholds that are above the time left
/// again (after a grant).
fn warn(
    child: &ChildPolicy,
    locale: &str,
    left: u64,
    mine: &[&SessionSnapshot],
    st: &mut ChildState,
    actions: &mut Vec<Action>,
) {
    st.warned.retain(|w| left <= u64::from(*w));
    let crossed = child
        .warnings
        .iter()
        .any(|w| left <= u64::from(*w) && !st.warned.contains(w));
    if !crossed || mine.is_empty() {
        return;
    }
    st.warned
        .extend(child.warnings.iter().filter(|w| left <= u64::from(**w)));
    let minutes = left.div_ceil(60);
    let urgency = if left <= 60 {
        Urgency::Critical
    } else {
        Urgency::Normal
    };
    let what = match child.limit_action {
        LimitAction::Logout => Message::SaveYourWork,
        LimitAction::Lock => Message::ScreenWillLock,
    };
    for uid in graphical_uids(mine) {
        actions.push(Action::Notify {
            uid,
            notice: notice(
                &Message::MinutesLeft(minutes).text(locale),
                &what.text(locale),
                urgency,
            ),
        });
    }
    actions.push(event("warning", &format!("{minutes} min left")));
}

fn notice(summary: &str, body: &str, urgency: Urgency) -> Notice {
    Notice {
        summary: summary.into(),
        body: body.into(),
        urgency,
        timeout_ms: None,
        replaces: 0,
    }
}

fn event(kind: &'static str, detail: &str) -> Action {
    Action::Event {
        kind,
        detail: detail.into(),
    }
}

fn session_uids(sessions: &[&SessionSnapshot]) -> BTreeSet<u32> {
    sessions.iter().map(|s| s.uid).collect()
}

/// Uids with a graphical session (TTY sessions get no notifications).
fn graphical_uids(sessions: &[&SessionSnapshot]) -> BTreeSet<u32> {
    sessions
        .iter()
        .filter(|s| matches!(s.kind, SessionKind::X11 | SessionKind::Wayland))
        .map(|s| s.uid)
        .collect()
}

fn lock_unlocked(sessions: &[&SessionSnapshot], actions: &mut Vec<Action>) {
    for s in sessions {
        if s.active && !s.locked {
            actions.push(Action::Lock {
                session: s.id.clone(),
            });
        }
    }
}

fn terminate(uids: &BTreeSet<u32>, actions: &mut Vec<Action>) {
    for uid in uids {
        actions.push(Action::Terminate { uid: *uid });
        actions.push(Action::KillLeftovers { uid: *uid });
    }
}

pub async fn run(state: Arc<AgentState>, mut shutdown: Shutdown) -> anyhow::Result<()> {
    let mut commands = state.take_commands();
    let executor = Arc::new(Executor::new(state.clone()));
    let mut children: HashMap<String, ChildState> = HashMap::new();
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    if state.config.dry_run {
        warn!("dry run: locks, logouts and kills are only logged");
    }
    loop {
        tokio::select! {
            _ = shutdown.wait() => return Ok(()),
            _ = tick.tick() => {
                let Some(policy) = state.policy() else { continue };
                let balances = state.balances.borrow().clone();
                let sessions = state.sessions.borrow().clone();
                let all: Vec<&SessionSnapshot> = sessions.values().collect();
                let now = Instant::now();
                for child in &policy.children {
                    let Some(balance) = balances.get(&child.child_id) else { continue };
                    let st = children.entry(child.child_id.clone()).or_default();
                    for action in plan(child, &policy.locale, balance, &all, st, now) {
                        executor.execute(&child.child_id, action).await;
                    }
                }
                children.retain(|id, _| policy.child(id).is_some());
            }
            Some(command) = recv(&mut commands) => {
                let executor = executor.clone();
                tokio::spawn(async move {
                    let result = executor.command(&command.child_id, command.kind).await;
                    let _ = command.reply.send(result);
                });
            }
        }
    }
}

async fn recv(commands: &mut Option<mpsc::Receiver<Command>>) -> Option<Command> {
    match commands {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// Carries out actions: logind over the system bus, notifications through the helper, cgroup kills.
pub struct Executor {
    state: Arc<AgentState>,
    notifier: Arc<Notifier>,
    conn: tokio::sync::Mutex<Option<Connection>>,
}

impl Executor {
    fn new(state: Arc<AgentState>) -> Self {
        Self {
            state,
            notifier: Arc::new(Notifier::default()),
            conn: tokio::sync::Mutex::new(None),
        }
    }

    async fn execute(&self, child_id: &str, action: Action) {
        let dry = self.state.config.dry_run;
        match action {
            Action::Notify { uid, notice } => {
                // up to 5 s each: not in the way of the next tick
                let notifier = self.notifier.clone();
                tokio::spawn(async move {
                    if let Err(e) = notifier.show(uid, notice).await {
                        warn!(uid, "cannot show the notification: {e:#}");
                    }
                });
            }
            Action::Lock { session } if dry => info!(child_id, session, "dry run: lock"),
            Action::Lock { session } => {
                if let Err(e) = self
                    .manager(|m| async move { m.lock_session(&session).await })
                    .await
                {
                    warn!(child_id, "cannot lock the session: {e:#}");
                }
            }
            Action::Terminate { uid } if dry => info!(child_id, uid, "dry run: log out"),
            Action::Terminate { uid } => {
                // the event says it once; repeats while out of time only in the debug log
                debug!(child_id, uid, "logging out");
                if let Err(e) = self
                    .manager(|m| async move { m.terminate_user(uid).await })
                    .await
                {
                    warn!(child_id, uid, "cannot log out: {e:#}");
                }
            }
            Action::KillLeftovers { uid } if dry => info!(child_id, uid, "dry run: kill leftovers"),
            Action::KillLeftovers { uid } => kill_leftovers(uid),
            Action::Event { kind, detail } => {
                info!(child_id, kind, detail, "enforcement");
                self.state.store.log_event(child_id, kind, &detail);
            }
        }
    }

    /// Calls logind, connecting (again) when needed.
    async fn manager<F, Fut>(&self, call: F) -> anyhow::Result<()>
    where
        F: FnOnce(ManagerProxy<'static>) -> Fut,
        Fut: Future<Output = zbus::Result<()>>,
    {
        let mut guard = self.conn.lock().await;
        if guard.is_none() {
            *guard = Some(Connection::system().await?);
        }
        let conn = guard
            .clone()
            .ok_or_else(|| anyhow::anyhow!("no connection"))?;
        drop(guard);
        let manager = ManagerProxy::new(&conn).await?;
        let result = tokio::time::timeout(DBUS_TIMEOUT, call(manager)).await;
        match result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                if matches!(e, zbus::Error::InputOutput(_)) {
                    *self.conn.lock().await = None;
                }
                Err(e.into())
            }
            Err(_) => {
                *self.conn.lock().await = None;
                anyhow::bail!("logind did not answer")
            }
        }
    }

    async fn command(&self, child_id: &str, kind: CommandKind) -> Result<String, String> {
        let policy = self.state.policy().ok_or("there is no policy")?;
        let child = policy
            .child(child_id)
            .ok_or_else(|| format!("no child {child_id:?} in the policy"))?;
        let sessions = self.state.sessions.borrow().clone();
        let mine: Vec<&SessionSnapshot> = sessions
            .values()
            .filter(|s| child.uids.contains(&s.uid) && s.is_interactive())
            .collect();
        if mine.is_empty() {
            return Err(format!("{child_id} is not logged in"));
        }
        match kind {
            CommandKind::Act(ChildAction::Lock) => {
                let mut actions = Vec::new();
                lock_unlocked(&mine, &mut actions);
                if actions.is_empty() {
                    return Ok(format!("{child_id}: the screen is already locked"));
                }
                actions.push(event("lock", "by a parent"));
                for action in actions {
                    self.execute(child_id, action).await;
                }
                Ok(format!("{child_id}: locking the screen"))
            }
            CommandKind::Act(ChildAction::Logout) => {
                let mut actions = Vec::new();
                terminate(&session_uids(&mine), &mut actions);
                actions.push(event("logout", "by a parent"));
                for action in actions {
                    self.execute(child_id, action).await;
                }
                Ok(format!("{child_id}: logged out"))
            }
            CommandKind::TestLock => self.test_lock(child_id, &mine).await,
        }
    }

    /// Locks the child's session in front and waits for the desktop to report it locked.
    async fn test_lock(&self, child_id: &str, mine: &[&SessionSnapshot]) -> Result<String, String> {
        let session = mine.iter().find(|s| s.active && !s.locked).ok_or_else(|| {
            format!("{child_id} has no unlocked session in front: log in as the child first")
        })?;
        let id = session.id.clone();
        self.execute(
            child_id,
            Action::Lock {
                session: id.clone(),
            },
        )
        .await;
        let mut sessions = self.state.sessions.subscribe();
        let locked = tokio::time::timeout(
            LOCK_TIMEOUT,
            sessions.wait_for(|all| all.get(&id).is_none_or(|s| s.locked)),
        )
        .await
        .is_ok_and(|r| r.is_ok());
        let (value, message) = if locked {
            (
                "ok",
                format!("{child_id}: locking works on this computer (session {id} locked)"),
            )
        } else {
            (
                "failed",
                format!(
                    "{child_id}: the screen did not report locked within {} s; use `limit-action {child_id} logout`",
                    LOCK_TIMEOUT.as_secs()
                ),
            )
        };
        self.state.store.set(&lock_test_key(child_id), value);
        self.execute(child_id, event("lock-test", value)).await;
        Ok(message)
    }
}

/// Kills every process left in the user's slice (cgroup v2 `cgroup.kill`).
fn kill_leftovers(uid: u32) {
    let path = format!("/sys/fs/cgroup/user.slice/user-{uid}.slice/cgroup.kill");
    match std::fs::write(&path, "1") {
        Ok(()) => debug!(uid, "killed leftover processes"),
        // the slice is gone once everything has exited
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => warn!(uid, "cannot kill leftover processes: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(id: &str, uid: u32) -> SessionSnapshot {
        SessionSnapshot {
            id: id.into(),
            uid,
            user: "kid".into(),
            kind: SessionKind::Wayland,
            class: "user".into(),
            seat: Some("seat0".into()),
            tty: None,
            remote: false,
            service: "lightdm".into(),
            desktop: "cinnamon".into(),
            state: "active".into(),
            active: true,
            locked: false,
            idle: false,
        }
    }

    fn balance(left: Option<u64>) -> Balance {
        Balance {
            day: "2026-12-24".into(),
            used: 0,
            limit: left,
            quota_left: left,
            window_left: None,
            counting: true,
        }
    }

    fn kinds(actions: &[Action]) -> Vec<String> {
        actions
            .iter()
            .map(|a| match a {
                Action::Notify { uid, notice } => format!("notify {uid} {}", notice.summary),
                Action::Lock { session } => format!("lock {session}"),
                Action::Terminate { uid } => format!("terminate {uid}"),
                Action::KillLeftovers { uid } => format!("kill {uid}"),
                Action::Event { kind, .. } => format!("event {kind}"),
            })
            .collect()
    }

    #[test]
    fn warnings_once_per_threshold() {
        let child = ChildPolicy::new("c1", vec![1001]);
        let s = session("2", 1001);
        let mut st = ChildState::default();
        let now = Instant::now();
        let at = |left: u64, st: &mut ChildState| {
            kinds(&plan(&child, "en", &balance(Some(left)), &[&s], st, now))
        };
        assert!(at(700, &mut st).is_empty());
        assert_eq!(
            at(600, &mut st),
            vec!["notify 1001 10 min of computer time left", "event warning"]
        );
        assert!(at(599, &mut st).is_empty());
        assert_eq!(
            at(300, &mut st)[0],
            "notify 1001 5 min of computer time left"
        );
        // a grant: the 5 min warning comes again later
        assert!(at(900, &mut st).is_empty());
        assert_eq!(
            at(590, &mut st)[0],
            "notify 1001 10 min of computer time left"
        );
        // logging in with 2 min left: one warning, not three
        let mut fresh = ChildState::default();
        assert_eq!(at(120, &mut fresh).len(), 2);
        assert!(at(119, &mut fresh).is_empty());
        assert_eq!(
            at(60, &mut fresh)[0],
            "notify 1001 1 min of computer time left"
        );
    }

    #[test]
    fn messages_in_the_policys_language() {
        let child = ChildPolicy::new("c1", vec![1001]);
        let s = session("2", 1001);
        let mut st = ChildState::default();
        let actions = plan(
            &child,
            "sk",
            &balance(Some(0)),
            &[&s],
            &mut st,
            Instant::now(),
        );
        let Some(Action::Notify { notice, .. }) = actions.first() else {
            panic!("no notification: {actions:?}");
        };
        assert_eq!(notice.summary, "Čas na počítači skončil");
        assert_eq!(notice.body, "O 1 min ťa počítač odhlási.");
    }

    #[test]
    fn no_warnings_without_a_session_or_a_limit() {
        let child = ChildPolicy::new("c1", vec![1001]);
        let other = session("3", 1000);
        let mut st = ChildState::default();
        let now = Instant::now();
        assert!(plan(&child, "en", &balance(Some(300)), &[&other], &mut st, now).is_empty());
        assert!(plan(&child, "en", &balance(None), &[], &mut st, now).is_empty());
    }

    #[test]
    fn logout_after_the_grace_period() {
        let child = ChildPolicy::new("c1", vec![1001]);
        let s = session("2", 1001);
        let mut st = ChildState::default();
        let t0 = Instant::now();
        let out = balance(Some(0));
        assert_eq!(
            kinds(&plan(&child, "en", &out, &[&s], &mut st, t0)),
            vec!["notify 1001 Computer time is over", "lock 2", "event limit"]
        );
        assert!(
            plan(
                &child,
                "en",
                &out,
                &[&s],
                &mut st,
                t0 + Duration::from_secs(59)
            )
            .is_empty()
        );
        assert_eq!(
            kinds(&plan(
                &child,
                "en",
                &out,
                &[&s],
                &mut st,
                t0 + Duration::from_secs(60)
            )),
            vec!["terminate 1001", "kill 1001", "event logout"]
        );
        // the ended session is still listed (not closing yet), then closing: nothing more to do
        assert!(
            plan(
                &child,
                "en",
                &out,
                &[&s],
                &mut st,
                t0 + Duration::from_secs(62)
            )
            .is_empty()
        );
        let closing = SessionSnapshot {
            state: "closing".into(),
            ..s.clone()
        };
        assert!(
            plan(
                &child,
                "en",
                &out,
                &[&closing],
                &mut st,
                t0 + Duration::from_secs(70)
            )
            .is_empty()
        );
        // a new login while out of time is ended again, without a grace period
        let again = session("5", 1001);
        assert_eq!(
            kinds(&plan(
                &child,
                "en",
                &out,
                &[&again],
                &mut st,
                t0 + Duration::from_secs(80)
            )),
            vec!["event logout", "terminate 1001", "kill 1001"]
        );
        // still listed a while after: not ended again, and the event is not repeated for the next login
        assert!(
            plan(
                &child,
                "en",
                &out,
                &[&again],
                &mut st,
                t0 + Duration::from_secs(90)
            )
            .is_empty()
        );
        let third = session("6", 1001);
        assert_eq!(
            kinds(&plan(
                &child,
                "en",
                &out,
                &[&again, &third],
                &mut st,
                t0 + Duration::from_secs(95)
            )),
            vec!["terminate 1001", "kill 1001"]
        );
    }

    #[test]
    fn a_grant_during_the_grace_period_cancels_the_logout() {
        let child = ChildPolicy::new("c1", vec![1001]);
        let s = session("2", 1001);
        let mut st = ChildState::default();
        let t0 = Instant::now();
        plan(&child, "en", &balance(Some(0)), &[&s], &mut st, t0);
        assert_eq!(
            kinds(&plan(
                &child,
                "en",
                &balance(Some(1800)),
                &[&s],
                &mut st,
                t0 + Duration::from_secs(10)
            )),
            vec!["event limit-cancelled"]
        );
        assert!(
            plan(
                &child,
                "en",
                &balance(Some(1799)),
                &[&s],
                &mut st,
                t0 + Duration::from_secs(70)
            )
            .is_empty()
        );
    }

    #[test]
    fn lock_relock_and_fallback() {
        let mut child = ChildPolicy::new("c1", vec![1001]);
        child.limit_action = LimitAction::Lock;
        let s = session("2", 1001);
        let locked = SessionSnapshot {
            locked: true,
            ..s.clone()
        };
        let mut st = ChildState::default();
        let t0 = Instant::now();
        let out = balance(Some(0));
        let secs = |n| t0 + Duration::from_secs(n);
        assert_eq!(
            kinds(&plan(&child, "en", &out, &[&s], &mut st, t0)),
            vec!["notify 1001 Computer time is over", "lock 2", "event lock"]
        );
        // the desktop locks
        assert!(plan(&child, "en", &out, &[&locked], &mut st, secs(1)).is_empty());
        // the child unlocks (with their password): locked again at once
        assert_eq!(
            kinds(&plan(&child, "en", &out, &[&s], &mut st, secs(30))),
            vec!["lock 2"]
        );
        assert!(plan(&child, "en", &out, &[&locked], &mut st, secs(31)).is_empty());

        // a desktop that never reports locked: logged out after the timeout
        let mut st = ChildState::default();
        plan(&child, "en", &out, &[&s], &mut st, t0);
        assert!(plan(&child, "en", &out, &[&s], &mut st, secs(9)).is_empty());
        assert_eq!(
            kinds(&plan(&child, "en", &out, &[&s], &mut st, secs(10))),
            vec!["event lock-failed", "terminate 1001", "kill 1001"]
        );
    }

    #[test]
    fn a_new_day_starts_fresh() {
        let child = ChildPolicy::new("c1", vec![1001]);
        let s = session("2", 1001);
        let mut st = ChildState::default();
        let t0 = Instant::now();
        plan(&child, "en", &balance(Some(0)), &[&s], &mut st, t0);
        let tomorrow = Balance {
            day: "2026-12-25".into(),
            ..balance(Some(3600))
        };
        assert!(plan(&child, "en", &tomorrow, &[&s], &mut st, t0).is_empty());
        assert_eq!(st.phase, Phase::Normal);
    }

    #[test]
    fn tty_sessions_get_no_notification() {
        let child = ChildPolicy::new("c1", vec![1001]);
        let tty = SessionSnapshot {
            kind: SessionKind::Tty,
            ..session("4", 1001)
        };
        let mut st = ChildState::default();
        let actions = kinds(&plan(
            &child,
            "en",
            &balance(Some(0)),
            &[&tty],
            &mut st,
            Instant::now(),
        ));
        assert_eq!(actions, vec!["lock 4", "event limit"]);
    }
}
