//! Time accountant: counts screen time with monotonic clock deltas, keeps the ledger in the store and publishes
//! each child's balance ([`AgentState::balances`]) every second.
//!
//! A second counts for a child when one of the child's sessions is in use (interactive, in the foreground, not
//! locked) **and** there was keyboard/mouse input in the last [`IDLE_LIMIT`], or an app of a category in
//! [`COUNTS_WHILE_IDLE`] runs (watching a film). Several sessions of the child count once. App time: every app
//! of the child that runs during a counted second gets the second (without focus data this is an
//! approximation, `docs/agent.md` §3). Nothing counts while the child is out of time (the grace period before
//! the logout, a session that stays unlocked although it should be locked).
//!
//! Shared daily time: one child on several computers of the family has one quota. The server tells each
//! computer the time the child used today on the others (`balance.update`, [`AgentState::set_used_elsewhere`]);
//! it counts against the quota here as well. The last value is kept (also over a restart), so a computer
//! without internet does not hand out the whole quota again.
//!
//! The day is the computer's local date. The monotonic clock does not run during suspend, and a changed wall
//! clock neither adds nor removes counted time (only which day it belongs to).

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use chrono::{Datelike, Timelike, Utc};
use familylinux_common::clock;
use familylinux_common::policy::{AppMatch, ChildPolicy};
use tracing::{debug, info, warn};

use crate::state::{AgentState, Shutdown};
use crate::store::UsageBatch;

/// Without input for this long, screen time stops counting.
pub const IDLE_LIMIT: Duration = Duration::from_secs(300);
/// Apps of these categories keep screen time counting without input.
pub const COUNTS_WHILE_IDLE: &[&str] = &["media"];
const TICK: Duration = Duration::from_secs(1);
const FLUSH_INTERVAL: Duration = Duration::from_secs(10);
/// A longer gap between ticks (the agent was stopped by a debugger, the machine was very busy) counts this much.
const MAX_DELTA: Duration = Duration::from_secs(5);
const CLOCK_JUMP: i64 = 120;

/// A child's screen time today.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Balance {
    /// `YYYY-MM-DD`.
    pub day: String,
    /// Counted today on this computer, seconds.
    pub used: u64,
    /// Used today on the family's other computers, as the server last said.
    pub elsewhere: u64,
    /// Today's quota plus grants (`None`: no limit).
    pub limit: Option<u64>,
    /// `limit - used - elsewhere` (`None`: no limit).
    pub quota_left: Option<u64>,
    /// Until the current time window ends (`None`: no windows; `Some(0)`: outside the windows).
    pub window_left: Option<u64>,
    /// Whether the last second counted.
    pub counting: bool,
    /// The child's app rules today, in the policy's order.
    pub rules: Vec<RuleBalance>,
}

/// One app rule today. Time counts against it during counted screen time while any app it matches runs (once,
/// however many of them run).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleBalance {
    pub matcher: AppMatch,
    pub blocked: bool,
    /// Seconds counted today.
    pub used: u64,
    /// The rule's daily time (`None`: no limit). Grants do not add to it.
    pub limit: Option<u64>,
    /// `limit - used`.
    pub left: Option<u64>,
}

impl RuleBalance {
    /// The app may not run now: blocked, or its time is used up.
    pub fn closed(&self) -> bool {
        self.blocked || self.left == Some(0)
    }
}

/// The child's app rules with the time counted against each (`rule_ms`: by the rule's text).
pub fn rule_balances(child: &ChildPolicy, rule_ms: &HashMap<String, u64>) -> Vec<RuleBalance> {
    child
        .apps
        .iter()
        .map(|rule| {
            let used = rule_ms.get(&rule.matcher.to_string()).copied().unwrap_or(0) / 1000;
            let limit = rule.daily_quota.map(u64::from);
            RuleBalance {
                matcher: rule.matcher.clone(),
                blocked: rule.blocked,
                used,
                limit,
                left: limit.map(|l| l.saturating_sub(used)),
            }
        })
        .collect()
}

impl Balance {
    /// The time left now: the smaller of the quota left and the window left.
    pub fn remaining(&self) -> Option<u64> {
        match (self.quota_left, self.window_left) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Why there is no time left: `window` or `quota`.
    pub fn out_of_time(&self) -> Option<&'static str> {
        if self.window_left == Some(0) {
            Some("window")
        } else if self.quota_left == Some(0) {
            Some("quota")
        } else {
            None
        }
    }
}

/// child id → balance.
pub type Balances = BTreeMap<String, Balance>;

/// The balance from the policy and the ledger (nothing used on other computers).
#[cfg(test)]
pub fn balance(
    child: &ChildPolicy,
    day: &str,
    weekday: chrono::Weekday,
    second_of_day: u32,
    used_ms: u64,
    granted: i64,
    counting: bool,
) -> Balance {
    shared_balance(
        child,
        day,
        weekday,
        second_of_day,
        used_ms,
        0,
        granted,
        counting,
    )
}

/// The balance from the policy, the ledger and the time used on the other computers (`elsewhere`, seconds).
#[allow(clippy::too_many_arguments)]
pub fn shared_balance(
    child: &ChildPolicy,
    day: &str,
    weekday: chrono::Weekday,
    second_of_day: u32,
    used_ms: u64,
    elsewhere: u64,
    granted: i64,
    counting: bool,
) -> Balance {
    let used = used_ms / 1000;
    let limit = child
        .daily_quota
        .for_day(weekday)
        .map(|quota| (i64::from(quota) + granted).max(0) as u64);
    Balance {
        day: day.to_owned(),
        used,
        elsewhere,
        limit,
        quota_left: limit.map(|l| l.saturating_sub(used + elsewhere)),
        window_left: child.window_left(weekday, second_of_day),
        counting,
        rules: Vec::new(),
    }
}

struct Ledger {
    day: String,
    used_ms: u64,
    granted: i64,
    /// Time per app rule (by the rule's text).
    rule_ms: HashMap<String, u64>,
}

pub async fn run(state: Arc<AgentState>, mut shutdown: Shutdown) -> anyhow::Result<()> {
    let mut accountant = Accountant::new();
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut flush = tokio::time::interval(FLUSH_INTERVAL);
    flush.tick().await;
    loop {
        tokio::select! {
            _ = shutdown.wait() => break,
            _ = tick.tick() => accountant.tick(&state),
            _ = flush.tick() => accountant.flush(&state),
        }
    }
    accountant.flush(&state);
    Ok(())
}

struct Accountant {
    ledgers: HashMap<String, Ledger>,
    batch: UsageBatch,
    last: Instant,
    last_wall: chrono::DateTime<Utc>,
}

impl Accountant {
    fn new() -> Self {
        Self {
            ledgers: HashMap::new(),
            batch: UsageBatch::default(),
            last: Instant::now(),
            last_wall: Utc::now(),
        }
    }

    fn tick(&mut self, state: &AgentState) {
        let now = Instant::now();
        let delta = now.duration_since(self.last).min(MAX_DELTA);
        self.last = now;
        let utc = Utc::now();
        let drift = (utc - self.last_wall).num_seconds() - delta.as_secs() as i64;
        if drift.abs() > CLOCK_JUMP {
            warn!(seconds = drift, "the wall clock jumped");
        }
        self.last_wall = utc;
        let wall = clock::now();

        let day = wall.format("%Y-%m-%d").to_string();
        let weekday = wall.weekday();
        let second = wall.num_seconds_from_midnight();
        let minute = second / 60;
        let reload_grants = state.grants_changed.swap(false, Ordering::Relaxed);
        let Some(policy) = state.policy() else {
            state.balances.send_if_modified(|b| {
                let changed = !b.is_empty();
                b.clear();
                changed
            });
            return;
        };
        let sessions = state.sessions.borrow().clone();
        let apps = state.apps.borrow().clone();
        let input_recent = !state.input.has_access() || state.input.idle() < IDLE_LIMIT;
        let ms = delta.as_millis() as u64;

        let mut balances = Balances::new();
        for child in &policy.children {
            let ledger = self
                .ledgers
                .entry(child.child_id.clone())
                .or_insert_with(|| Ledger {
                    day: String::new(),
                    used_ms: 0,
                    granted: 0,
                    rule_ms: HashMap::new(),
                });
            if ledger.day != day {
                *ledger = load(state, &child.child_id, &day, &self.batch);
                debug!(child = %child.child_id, %day, used = ledger.used_ms / 1000, granted = ledger.granted, "ledger loaded");
            } else if reload_grants {
                ledger.granted = state
                    .store
                    .granted(&child.child_id, &day)
                    .unwrap_or_else(|e| {
                        warn!("cannot read grants: {e}");
                        ledger.granted
                    });
            }

            let elsewhere = state.used_elsewhere(&child.child_id, &day);
            // grants: this computer's, or all computers' as the server says when that is more (an offline code
            // typed on another computer, a website grant while this one was off)
            let granted = state
                .shared_granted(&child.child_id, &day)
                .map_or(ledger.granted, |shared| shared.max(ledger.granted));
            let in_use = sessions
                .values()
                .any(|s| child.uids.contains(&s.uid) && s.in_use());
            let child_apps: Vec<_> = child
                .uids
                .iter()
                .filter_map(|uid| apps.get(uid))
                .flat_map(|a| a.values())
                .collect();
            let idle_app = child_apps
                .iter()
                .any(|a| COUNTS_WHILE_IDLE.contains(&a.category.as_str()));
            // out of time (logged out after the grace period, or locked): not counted, so that a grant of
            // 30 min gives 30 min
            let out_of_time = shared_balance(
                child,
                &day,
                weekday,
                second,
                ledger.used_ms,
                elsewhere,
                granted,
                false,
            )
            .remaining()
                == Some(0);
            let counting = in_use && (input_recent || idle_app) && !out_of_time;
            if counting {
                ledger.used_ms += ms;
                *self
                    .batch
                    .minutes
                    .entry((child.child_id.clone(), day.clone(), minute))
                    .or_default() += ms;
                for app in &child_apps {
                    let entry = self
                        .batch
                        .apps
                        .entry((child.child_id.clone(), day.clone(), app.id.clone()))
                        .or_insert_with(|| (app.name.clone(), app.category.clone(), 0));
                    entry.2 += ms;
                }
                // the site in front of the child's browser (the browser extension), under that browser
                if let Some(front) = state.browser.current(&child.child_id, now) {
                    if child_apps.iter().any(|a| a.id == front.app_id) {
                        *self
                            .batch
                            .sites
                            .entry((
                                child.child_id.clone(),
                                day.clone(),
                                front.app_id,
                                front.site,
                            ))
                            .or_default() += ms;
                    }
                }
                for rule in &child.apps {
                    if rule.daily_quota.is_some()
                        && child_apps
                            .iter()
                            .any(|a| rule.matcher.matches(&a.id, &a.category))
                    {
                        let key = rule.matcher.to_string();
                        *ledger.rule_ms.entry(key.clone()).or_default() += ms;
                        *self
                            .batch
                            .rules
                            .entry((child.child_id.clone(), day.clone(), key))
                            .or_default() += ms;
                    }
                }
            }
            let mut b = shared_balance(
                child,
                &day,
                weekday,
                second,
                ledger.used_ms,
                elsewhere,
                granted,
                counting,
            );
            b.rules = rule_balances(child, &ledger.rule_ms);
            balances.insert(child.child_id.clone(), b);
        }
        self.ledgers.retain(|id, _| balances.contains_key(id));
        state.balances.send_if_modified(|b| {
            let changed = *b != balances;
            *b = balances;
            changed
        });
    }

    fn flush(&mut self, state: &AgentState) {
        if self.batch.is_empty() {
            return;
        }
        match state.store.add_usage(&self.batch) {
            Ok(()) => self.batch = UsageBatch::default(),
            // kept and tried again with the next flush
            Err(e) => warn!("cannot save screen time: {e}"),
        }
    }
}

/// Today's ledger from the store, plus what is counted but not saved yet.
fn load(state: &AgentState, child: &str, day: &str, batch: &UsageBatch) -> Ledger {
    let saved = state.store.used_ms(child, day).unwrap_or_else(|e| {
        warn!("cannot read screen time: {e}");
        0
    });
    let pending: u64 = batch
        .minutes
        .iter()
        .filter(|((c, d, _), _)| c == child && d == day)
        .map(|(_, ms)| ms)
        .sum();
    let granted = state.store.granted(child, day).unwrap_or_else(|e| {
        warn!("cannot read grants: {e}");
        0
    });
    if saved + pending > 0 {
        info!(
            child,
            used = (saved + pending) / 1000,
            "screen time so far today"
        );
    }
    let mut rule_ms = state.store.rule_used_ms(child, day).unwrap_or_else(|e| {
        warn!("cannot read app time: {e}");
        HashMap::new()
    });
    for ((c, d, rule), ms) in &batch.rules {
        if c == child && d == day {
            *rule_ms.entry(rule.clone()).or_default() += ms;
        }
    }
    Ledger {
        day: day.to_owned(),
        used_ms: saved + pending,
        granted,
        rule_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Weekday;
    use familylinux_common::policy::{DailyQuota, TimeWindow};

    fn child() -> ChildPolicy {
        let mut child = ChildPolicy::new("c1", vec![1001]);
        child.daily_quota = DailyQuota([("default".to_string(), Some(3600))].into());
        child
    }

    #[test]
    fn time_used_on_other_computers_counts_against_the_quota() {
        let b = shared_balance(&child(), "d", Weekday::Mon, 0, 600_000, 1200, 0, true);
        assert_eq!(
            (b.used, b.elsewhere, b.remaining()),
            (600, 1200, Some(1800))
        );
        let b = shared_balance(&child(), "d", Weekday::Mon, 0, 600_000, 3500, 0, true);
        assert_eq!((b.remaining(), b.out_of_time()), (Some(0), Some("quota")));
        // a grant here adds to the shared quota
        let b = shared_balance(&child(), "d", Weekday::Mon, 0, 600_000, 3500, 900, true);
        assert_eq!(b.remaining(), Some(400));
    }

    #[test]
    fn quota_and_grants() {
        let b = balance(&child(), "d", Weekday::Mon, 0, 1_000_500, 0, true);
        assert_eq!(b.used, 1000);
        assert_eq!(b.limit, Some(3600));
        assert_eq!(b.remaining(), Some(2600));
        assert_eq!(b.out_of_time(), None);

        let b = balance(&child(), "d", Weekday::Mon, 0, 4_000_000, 0, true);
        assert_eq!(b.remaining(), Some(0));
        assert_eq!(b.out_of_time(), Some("quota"));

        let b = balance(&child(), "d", Weekday::Mon, 0, 4_000_000, 1800, true);
        assert_eq!(b.limit, Some(5400));
        assert_eq!(b.remaining(), Some(1400));

        // taking away more than the quota
        let b = balance(&child(), "d", Weekday::Mon, 0, 0, -7200, true);
        assert_eq!(b.limit, Some(0));
        assert_eq!(b.remaining(), Some(0));
    }

    #[test]
    fn app_rules() {
        use familylinux_common::policy::AppRule;
        let mut c = child();
        c.apps = vec![
            AppRule {
                matcher: AppMatch::try_from("category:game".to_string()).expect("valid"),
                daily_quota: Some(3600),
                blocked: false,
            },
            AppRule {
                matcher: AppMatch::try_from("app:roblox".to_string()).expect("valid"),
                daily_quota: None,
                blocked: true,
            },
        ];
        let used: HashMap<String, u64> = [("category:game".to_string(), 3_000_000)].into();
        let rules = rule_balances(&c, &used);
        assert_eq!(rules[0].used, 3000);
        assert_eq!(rules[0].left, Some(600));
        assert!(!rules[0].closed());
        assert!(rules[1].closed());
        let used: HashMap<String, u64> = [("category:game".to_string(), 3_700_000)].into();
        assert!(rule_balances(&c, &used)[0].closed());
    }

    #[test]
    fn no_limit_by_default() {
        let c = ChildPolicy::new("c1", vec![1001]);
        let b = balance(&c, "d", Weekday::Mon, 0, 99_000_000, 600, true);
        assert_eq!(b.limit, None);
        assert_eq!(b.remaining(), None);
        assert_eq!(b.out_of_time(), None);
    }

    #[test]
    fn windows_limit_the_remaining_time() {
        let mut c = child();
        c.windows = vec![TimeWindow::parse("mon-fri", "14:00-20:00").expect("valid")];
        let at = |h: u32, m: u32| h * 3600 + m * 60;
        let b = balance(&c, "d", Weekday::Mon, at(19, 50), 0, 0, true);
        assert_eq!(b.remaining(), Some(600));
        let b = balance(&c, "d", Weekday::Mon, at(15, 0), 3_300_000, 0, true);
        assert_eq!(b.remaining(), Some(300), "the quota ends first");
        let b = balance(&c, "d", Weekday::Mon, at(21, 0), 0, 0, true);
        assert_eq!(b.remaining(), Some(0));
        assert_eq!(b.out_of_time(), Some("window"));
    }
}
