//! The policy document: what each child may do. The server sends it (`policy.update`), and in
//! standalone mode it is read from a file. Example: `examples/policy.json`.
//!
//! Unknown fields are ignored, so an older agent still accepts a policy from a newer server.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};

use chrono::Weekday;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Policy {
    pub version: u64,
    /// IANA name, e.g. `Europe/Bratislava`. Day boundaries and time windows use it.
    pub timezone: String,
    /// Language of the messages shown to the child (`en`, `sk`, `de`, `es`, `fr`).
    #[serde(default = "default_locale")]
    pub locale: String,
    pub children: Vec<ChildPolicy>,
    #[serde(default)]
    pub app_catalog: Vec<AppDefinition>,
    /// Secret for offline override codes (base32).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline_override_secret: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChildPolicy {
    pub child_id: String,
    /// The child's name on the website (shown instead of the id; commands accept it too).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Local Linux accounts of the child on this computer.
    pub uids: Vec<u32>,
    #[serde(default)]
    pub daily_quota: DailyQuota,
    /// When the child may use the computer. Empty: at any time.
    #[serde(default)]
    pub windows: Vec<TimeWindow>,
    #[serde(default)]
    pub apps: Vec<AppRule>,
    #[serde(default)]
    pub internet: InternetPolicy,
    #[serde(default)]
    pub dns: DnsPolicy,
    /// Warn this many seconds before the time runs out.
    #[serde(default = "default_warnings")]
    pub warnings: Vec<u32>,
    /// What happens when the time runs out (the parent chooses after testing locking).
    #[serde(default)]
    pub limit_action: LimitAction,
    /// Logout: seconds between the last warning (screen locked if possible) and logging out.
    #[serde(default = "default_grace")]
    pub grace_seconds: u32,
    /// Refuse logins when the agent cannot decide (e.g. it is not running).
    #[serde(default = "default_true")]
    pub fail_closed: bool,
}

/// What the agent does when a child's time runs out or a time window ends.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LimitAction {
    /// Lock the screen and lock it again whenever it is unlocked. Running apps stay open.
    /// Only works on desktops whose screen locker reacts to logind (the parent tests it first);
    /// if locking does not take effect, the agent logs the child out instead and tells the parent.
    Lock,
    /// End the session and every process of the child (works on every desktop).
    #[default]
    Logout,
}

impl ChildPolicy {
    /// A new child with the defaults (ADR-015): no screen-time limit and no time windows until the parent
    /// sets them, warnings, logout at the limit, fail closed, internet on, DNS protection on.
    pub fn new(child_id: impl Into<String>, uids: Vec<u32>) -> Self {
        Self {
            child_id: child_id.into(),
            name: None,
            uids,
            daily_quota: DailyQuota::default(),
            windows: Vec::new(),
            apps: Vec::new(),
            internet: InternetPolicy::default(),
            dns: DnsPolicy::default(),
            warnings: default_warnings(),
            limit_action: LimitAction::default(),
            grace_seconds: default_grace(),
            fail_closed: true,
        }
    }

    /// The name if the website gave one, otherwise the id.
    pub fn label(&self) -> &str {
        self.name.as_deref().unwrap_or(&self.child_id)
    }

    fn is_named(&self, name: &str) -> bool {
        self.name
            .as_deref()
            .is_some_and(|n| n.to_lowercase() == name.to_lowercase())
    }

    /// Whether the time windows allow using the computer at that moment.
    pub fn allowed_at(&self, day: Weekday, time: ClockTime) -> bool {
        self.windows.is_empty() || self.windows.iter().any(|w| w.contains(day, time))
    }

    /// Seconds from `second` (of the day `day`) until the allowed time ends, following windows that touch
    /// each other, also across midnight. `None`: no windows, or allowed the whole week; `Some(0)`: not allowed
    /// now.
    pub fn window_left(&self, day: Weekday, second: u32) -> Option<u64> {
        if self.windows.is_empty() {
            return None;
        }
        let (mut day, mut at, mut total) = (day, second.min(DAY_SECONDS), 0u64);
        for _ in 0..8 {
            if at >= DAY_SECONDS {
                day = day.succ();
                at = 0;
            }
            let end = self
                .windows
                .iter()
                .filter(|w| {
                    w.days.contains(day)
                        && u32::from(w.from.0) * 60 <= at
                        && at < u32::from(w.to.0) * 60
                })
                .map(|w| u32::from(w.to.0) * 60)
                .max();
            match end {
                Some(end) => {
                    total += u64::from(end - at);
                    at = end;
                }
                None => return Some(total),
            }
        }
        None
    }
}

const DAY_SECONDS: u32 = 24 * 3600;

/// Seconds per day, keyed by `mon`…`sun`, or `default` for the days not listed. `null` is unlimited that day.
/// A day without a value and without `default` is unlimited.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DailyQuota(pub BTreeMap<String, Option<u32>>);

impl DailyQuota {
    pub fn for_day(&self, day: Weekday) -> Option<u32> {
        match self.0.get(day_name(day)) {
            Some(value) => *value,
            None => self.0.get("default").copied().flatten(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimeWindow {
    pub days: DaySet,
    pub from: ClockTime,
    /// Exclusive; `24:00` is the end of the day. Windows across midnight are two windows.
    pub to: ClockTime,
}

impl TimeWindow {
    /// Parses `mon-fri` and `14:00-20:00`.
    pub fn parse(days: &str, span: &str) -> Result<Self, String> {
        let (from, to) = span
            .split_once('-')
            .ok_or_else(|| format!("invalid time span {span:?}, expected HH:MM-HH:MM"))?;
        let window = TimeWindow {
            days: DaySet::try_from(days.to_string())?,
            from: ClockTime::try_from(from.trim().to_string())?,
            to: ClockTime::try_from(to.trim().to_string())?,
        };
        if window.from >= window.to {
            return Err(format!(
                "{span}: the end must be after the start (split windows across midnight, e.g. 22:00-24:00 and 00:00-06:00)"
            ));
        }
        Ok(window)
    }

    pub fn contains(&self, day: Weekday, time: ClockTime) -> bool {
        self.days.contains(day) && self.from <= time && time < self.to
    }
}

/// A time of day in minutes since midnight, written `HH:MM` (`00:00`…`24:00`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ClockTime(u16);

impl ClockTime {
    pub const END_OF_DAY: ClockTime = ClockTime(24 * 60);

    pub fn new(hour: u16, minute: u16) -> Option<Self> {
        let minutes = hour.checked_mul(60)?.checked_add(minute)?;
        (minute < 60 && minutes <= 24 * 60).then_some(ClockTime(minutes))
    }

    pub fn minutes(self) -> u16 {
        self.0
    }
}

impl TryFrom<String> for ClockTime {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        let invalid = || format!("invalid time {s:?}, expected HH:MM");
        let (h, m) = s.split_once(':').ok_or_else(invalid)?;
        if h.len() != 2 || m.len() != 2 {
            return Err(invalid());
        }
        let h: u16 = h.parse().map_err(|_| invalid())?;
        let m: u16 = m.parse().map_err(|_| invalid())?;
        ClockTime::new(h, m).ok_or_else(invalid)
    }
}

impl From<ClockTime> for String {
    fn from(t: ClockTime) -> String {
        t.to_string()
    }
}

impl fmt::Display for ClockTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02}:{:02}", self.0 / 60, self.0 % 60)
    }
}

/// A set of weekdays, written like `mon-fri`, `sat,sun`, `mon-wed,fri` or `fri-mon` (wraps).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DaySet(u8);

impl DaySet {
    pub const ALL: DaySet = DaySet(0b111_1111);

    pub fn contains(self, day: Weekday) -> bool {
        self.0 & (1 << day.num_days_from_monday()) != 0
    }
}

impl TryFrom<String> for DaySet {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        let mut bits = 0u8;
        for part in s.split(',').map(str::trim) {
            let (first, last) = match part.split_once('-') {
                Some((a, b)) => (parse_day(a.trim())?, parse_day(b.trim())?),
                None => (parse_day(part)?, parse_day(part)?),
            };
            let mut day = first;
            loop {
                bits |= 1 << day.num_days_from_monday();
                if day == last {
                    break;
                }
                day = day.succ();
            }
        }
        Ok(DaySet(bits))
    }
}

impl From<DaySet> for String {
    /// Runs of days as ranges, Monday first: `mon-fri`, `sat-sun`, `mon,wed-thu`.
    fn from(d: DaySet) -> String {
        let mut runs: Vec<(Weekday, Weekday)> = Vec::new();
        let mut day = Weekday::Mon;
        for i in 0..7 {
            if d.contains(day) {
                match runs.last_mut() {
                    Some((_, last)) if i > 0 && *last == day.pred() => *last = day,
                    _ => runs.push((day, day)),
                }
            }
            day = day.succ();
        }
        runs.iter()
            .map(|(first, last)| {
                if first == last {
                    day_name(*first).to_owned()
                } else {
                    format!("{}-{}", day_name(*first), day_name(*last))
                }
            })
            .collect::<Vec<_>>()
            .join(",")
    }
}

fn parse_day(s: &str) -> Result<Weekday, String> {
    Ok(match s {
        "mon" => Weekday::Mon,
        "tue" => Weekday::Tue,
        "wed" => Weekday::Wed,
        "thu" => Weekday::Thu,
        "fri" => Weekday::Fri,
        "sat" => Weekday::Sat,
        "sun" => Weekday::Sun,
        _ => return Err(format!("invalid day {s:?}, expected mon…sun")),
    })
}

pub fn day_name(day: Weekday) -> &'static str {
    match day {
        Weekday::Mon => "mon",
        Weekday::Tue => "tue",
        Weekday::Wed => "wed",
        Weekday::Thu => "thu",
        Weekday::Fri => "fri",
        Weekday::Sat => "sat",
        Weekday::Sun => "sun",
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppRule {
    #[serde(rename = "match")]
    pub matcher: AppMatch,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily_quota: Option<u32>,
    #[serde(default)]
    pub blocked: bool,
}

/// `app:<id>` or `category:<name>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum AppMatch {
    App(String),
    Category(String),
}

/// The categories the agent gives apps (from the catalog and the `.desktop` files).
pub const CATEGORIES: &[&str] = &[
    "game",
    "browser",
    "education",
    "communication",
    "media",
    "productivity",
    "system",
    "other",
];

impl AppMatch {
    /// Whether an app with this id and category falls under the rule.
    pub fn matches(&self, id: &str, category: &str) -> bool {
        match self {
            AppMatch::App(app) => app == id,
            AppMatch::Category(c) => c == category,
        }
    }
}

impl fmt::Display for AppMatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AppMatch::App(id) => write!(f, "app:{id}"),
            AppMatch::Category(c) => write!(f, "category:{c}"),
        }
    }
}

impl TryFrom<String> for AppMatch {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        match s.split_once(':') {
            Some(("app", id)) if !id.is_empty() => Ok(AppMatch::App(id.into())),
            Some(("category", c)) if !c.is_empty() => Ok(AppMatch::Category(c.into())),
            _ => Err(format!(
                "invalid app match {s:?}, expected app:<id> or category:<name>"
            )),
        }
    }
}

impl From<AppMatch> for String {
    fn from(m: AppMatch) -> String {
        match m {
            AppMatch::App(id) => format!("app:{id}"),
            AppMatch::Category(c) => format!("category:{c}"),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InternetPolicy {
    pub mode: InternetMode,
    /// Used when `mode` is `schedule`.
    #[serde(default)]
    pub windows: Vec<TimeWindow>,
}

impl InternetPolicy {
    /// Whether the child may use the internet at this local day and time.
    pub fn allowed_at(&self, day: Weekday, time: ClockTime) -> bool {
        match self.mode {
            InternetMode::On => true,
            InternetMode::Off => false,
            InternetMode::Schedule => self.windows.iter().any(|w| w.contains(day, time)),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InternetMode {
    #[default]
    On,
    Off,
    Schedule,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DnsPolicy {
    pub mode: FilterMode,
    /// `cloudflare-family` (default), `cleanbrowsing-family`, `adguard-family`, `system` (the resolvers in
    /// `/etc/resolv.conf`, no category filtering) or an address (`192.168.1.2`, `[::1]:5353`), e.g. a Pi-hole.
    pub upstream: String,
    /// Ids of public blocklists from the server's catalog.
    pub blocklists: Vec<String>,
    /// Ids of allow bundles (for whitelist mode).
    pub bundles: Vec<String>,
    pub allow: Vec<String>,
    pub block: Vec<String>,
    /// Google, YouTube (moderate), Bing and DuckDuckGo in their safe variants.
    pub safe_search: bool,
}

/// Where the DNS proxy sends the queries it lets through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Upstream {
    /// The system's resolvers from `/etc/resolv.conf`.
    System,
    Servers(Vec<SocketAddr>),
}

impl DnsPolicy {
    pub fn upstream(&self) -> Result<Upstream, String> {
        let ips: &[&str] = match self.upstream.as_str() {
            "system" => return Ok(Upstream::System),
            // checked on 2026-12-24 (each blocks adult content); IPv4 only: IPv6 could not be checked
            "cloudflare-family" => &["1.1.1.3", "1.0.0.3"],
            "cleanbrowsing-family" => &["185.228.168.168", "185.228.169.168"],
            "adguard-family" => &["94.140.14.15", "94.140.15.16"],
            other => {
                return other
                    .parse::<SocketAddr>()
                    .or_else(|_| other.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
                    .map(|addr| Upstream::Servers(vec![addr]))
                    .map_err(|_| format!("unknown DNS upstream {other:?}"));
            }
        };
        Ok(Upstream::Servers(
            ips.iter()
                .filter_map(|ip| ip.parse::<IpAddr>().ok())
                .map(|ip| SocketAddr::new(ip, 53))
                .collect(),
        ))
    }
}

impl Default for DnsPolicy {
    fn default() -> Self {
        Self {
            mode: FilterMode::Blocklist,
            upstream: "cloudflare-family".into(),
            blocklists: Vec::new(),
            bundles: Vec::new(),
            allow: Vec::new(),
            block: Vec::new(),
            safe_search: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FilterMode {
    /// Everything except what is blocked.
    #[default]
    Blocklist,
    /// Nothing except what is allowed.
    Whitelist,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppDefinition {
    pub id: String,
    pub name: String,
    pub category: String,
    pub rules: Vec<MatchRule>,
}

/// The apps the agent knows without a server: those `.desktop` files, Steam and Wine do not name (games started
/// through Java or a launcher). The policy's `appCatalog` adds to it and overrides an entry with the same id.
pub fn default_catalog() -> Vec<AppDefinition> {
    serde_json::from_str(include_str!("catalog.json")).unwrap_or_default()
}

impl Policy {
    /// The built-in catalog with the policy's own entries.
    pub fn catalog(&self) -> Vec<AppDefinition> {
        let mut catalog: Vec<AppDefinition> = default_catalog()
            .into_iter()
            .filter(|d| !self.app_catalog.iter().any(|own| own.id == d.id))
            .collect();
        catalog.extend(self.app_catalog.iter().cloned());
        catalog
    }
}

/// A process belongs to the app when every given field matches.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct MatchRule {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cmdline_regex: Option<String>,
}

#[derive(Debug, thiserror::Error)]
#[error("invalid policy: {}", .0.join("; "))]
pub struct PolicyError(pub Vec<String>);

impl Policy {
    /// An empty policy for standalone use (`familylinux init`).
    pub fn new(timezone: impl Into<String>, locale: impl Into<String>) -> Self {
        Self {
            version: 0,
            timezone: timezone.into(),
            locale: locale.into(),
            children: Vec::new(),
            app_catalog: Vec::new(),
            offline_override_secret: None,
        }
    }

    pub fn from_json(text: &str) -> Result<Self, PolicyError> {
        let policy: Policy =
            serde_json::from_str(text).map_err(|e| PolicyError(vec![e.to_string()]))?;
        policy.validate()?;
        Ok(policy)
    }

    /// Checks what the types alone cannot.
    pub fn validate(&self) -> Result<(), PolicyError> {
        let mut problems = Vec::new();
        if let Err(e) = crate::clock::parse_zone(&self.timezone) {
            problems.push(e);
        }
        let mut uids = HashSet::new();
        let mut child_ids = HashSet::new();
        for child in &self.children {
            if !child_ids.insert(&child.child_id) {
                problems.push(format!("child {} is listed twice", child.child_id));
            }
            for uid in &child.uids {
                if *uid == 0 {
                    problems.push(format!(
                        "child {}: uid 0 (root) cannot be a child",
                        child.child_id
                    ));
                }
                if !uids.insert(*uid) {
                    problems.push(format!("uid {uid} belongs to more than one child"));
                }
            }
            for key in child.daily_quota.0.keys() {
                if key != "default" && parse_day(key).is_err() {
                    problems.push(format!(
                        "child {}: invalid quota day {key:?}",
                        child.child_id
                    ));
                }
            }
            if child.child_id.is_empty()
                || !child
                    .child_id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                problems.push(format!(
                    "child id {:?}: use letters, digits, - and _",
                    child.child_id
                ));
            }
            let mut rules = HashSet::new();
            for rule in &child.apps {
                if rule.matcher == AppMatch::Category("system".into()) {
                    problems.push(format!(
                        "child {}: category:system cannot be blocked or limited (it holds parts of the desktop); \
                         use app:<id> for single apps",
                        child.child_id
                    ));
                }
                if !rules.insert(rule.matcher.to_string()) {
                    problems.push(format!(
                        "child {}: the app rule {} is listed twice",
                        child.child_id, rule.matcher
                    ));
                }
            }
            if let Err(e) = child.dns.upstream() {
                problems.push(format!("child {}: {e}", child.child_id));
            }
            for w in child.windows.iter().chain(&child.internet.windows) {
                if w.from >= w.to {
                    problems.push(format!(
                        "child {}: window {}–{} ends before it starts (split windows across midnight)",
                        child.child_id, w.from, w.to
                    ));
                }
            }
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(PolicyError(problems))
        }
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_default()
    }

    /// By id, or by name (any case).
    pub fn child(&self, child: &str) -> Option<&ChildPolicy> {
        self.children
            .iter()
            .find(|c| c.child_id == child)
            .or_else(|| self.children.iter().find(|c| c.is_named(child)))
    }

    pub fn child_mut(&mut self, child: &str) -> Option<&mut ChildPolicy> {
        let index = self
            .children
            .iter()
            .position(|c| c.child_id == child)
            .or_else(|| self.children.iter().position(|c| c.is_named(child)))?;
        self.children.get_mut(index)
    }

    pub fn child_of_uid(&self, uid: u32) -> Option<&ChildPolicy> {
        self.children.iter().find(|c| c.uids.contains(&uid))
    }
}

fn default_locale() -> String {
    "en".into()
}

fn default_warnings() -> Vec<u32> {
    vec![600, 300, 60]
}

fn default_grace() -> u32 {
    60
}

fn default_true() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The contract with the server: the policy the backend's tests produce (PolicyTest) is valid here and means
    /// what the website showed.
    #[test]
    fn the_servers_policy_document() {
        let text =
            include_str!("../../../../backend/src/test/resources/contract/policy-update.json");
        let policy = Policy::from_json(text).expect("the server's policy is valid");
        assert_eq!(policy.timezone, "Europe/Bratislava");
        assert_eq!(policy.locale, "sk");
        let child = &policy.children[0];
        assert_eq!(child.child_id, "00000000-0000-0000-0000-00000000a001");
        assert_eq!(child.name.as_deref(), Some("Anna"));
        assert_eq!(child.label(), "Anna");
        assert_eq!(
            policy.child("anna").map(|c| c.uids.clone()),
            Some(vec![1001])
        );
        assert_eq!(child.uids, vec![1001]);
        assert_eq!(child.daily_quota.0.get("default"), Some(&Some(7200)));
        assert_eq!(child.daily_quota.0.get("sun"), Some(&None));
        assert_eq!(child.windows.len(), 2);
        assert!(child.allowed_at(
            Weekday::Sat,
            ClockTime::try_from("10:00".to_owned()).expect("time")
        ));
        assert!(!child.allowed_at(
            Weekday::Mon,
            ClockTime::try_from("10:00".to_owned()).expect("time")
        ));
        assert_eq!(child.apps[0].matcher, AppMatch::Category("game".into()));
        assert_eq!(child.apps[0].daily_quota, Some(3600));
        assert!(child.apps[1].blocked);
        assert_eq!(child.internet.mode, InternetMode::Schedule);
        assert_eq!(child.dns.mode, FilterMode::Whitelist);
        assert_eq!(child.dns.allow, vec!["wikipedia.org", "khanacademy.org"]);
        assert!(child.dns.upstream().is_ok());
        assert_eq!(child.warnings, vec![900, 300, 60]);
        assert_eq!(child.limit_action, LimitAction::Lock);
        assert!(child.fail_closed);
    }

    const EXAMPLE: &str = include_str!("../../../examples/policy.json");

    fn t(s: &str) -> ClockTime {
        ClockTime::try_from(s.to_string()).expect("valid time")
    }

    #[test]
    fn example_policy_is_valid() {
        let policy = Policy::from_json(EXAMPLE).expect("example policy");
        let child = policy.child_of_uid(1001).expect("child with uid 1001");
        assert_eq!(child.daily_quota.for_day(Weekday::Mon), Some(7200));
        assert_eq!(child.daily_quota.for_day(Weekday::Sat), Some(14400));
        assert_eq!(child.daily_quota.for_day(Weekday::Wed), Some(7200));
        assert_eq!(child.apps[1].matcher, AppMatch::App("roblox".into()));
        assert_eq!(child.dns.mode, FilterMode::Blocklist);
        assert_eq!(child.limit_action, LimitAction::Lock);
    }

    #[test]
    fn limit_action_defaults_to_logout() {
        let json = r#"{"version":1,"timezone":"UTC","children":[{"childId":"a","uids":[1001]}]}"#;
        let policy = Policy::from_json(json).expect("valid");
        assert_eq!(policy.children[0].limit_action, LimitAction::Logout);
    }

    #[test]
    fn policy_survives_a_round_trip() {
        let policy = Policy::from_json(EXAMPLE).expect("example policy");
        let json = serde_json::to_string(&policy).expect("serializes");
        assert_eq!(Policy::from_json(&json).expect("parses again"), policy);
    }

    #[test]
    fn dns_protection_is_on_by_default() {
        let json = r#"{"version":1,"timezone":"UTC","children":[{"childId":"a","uids":[1001]}]}"#;
        let policy = Policy::from_json(json).expect("valid");
        let dns = &policy.children[0].dns;
        assert!(dns.safe_search);
        assert_eq!(dns.mode, FilterMode::Blocklist);
        assert!(
            matches!(dns.upstream(), Ok(Upstream::Servers(s)) if s[0].to_string() == "1.1.1.3:53")
        );
    }

    #[test]
    fn dns_upstreams() {
        let with = |upstream: &str| DnsPolicy {
            upstream: upstream.into(),
            ..DnsPolicy::default()
        };
        assert_eq!(with("system").upstream(), Ok(Upstream::System));
        assert_eq!(
            with("192.168.1.2").upstream(),
            Ok(Upstream::Servers(vec![
                "192.168.1.2:53".parse().expect("addr")
            ]))
        );
        assert_eq!(
            with("[::1]:5353").upstream(),
            Ok(Upstream::Servers(vec!["[::1]:5353".parse().expect("addr")]))
        );
        assert!(with("opendns").upstream().is_err());
        let json = r#"{"version":1,"timezone":"UTC","children":[{"childId":"a","uids":[1001],"dns":{"upstream":"x"}}]}"#;
        assert!(Policy::from_json(json).is_err());
    }

    #[test]
    fn internet_schedule() {
        let mut internet = InternetPolicy::default();
        assert!(internet.allowed_at(Weekday::Mon, t("03:00")));
        internet.mode = InternetMode::Off;
        assert!(!internet.allowed_at(Weekday::Mon, t("12:00")));
        let policy = Policy::from_json(EXAMPLE).expect("example policy");
        let internet = &policy.children[0].internet;
        assert!(internet.allowed_at(Weekday::Mon, t("07:00")));
        assert!(!internet.allowed_at(Weekday::Mon, t("20:30")));
        assert!(!internet.allowed_at(Weekday::Sun, t("06:59")));
    }

    #[test]
    fn quota_per_day_with_unlimited_days() {
        let json = r#"{"version":1,"timezone":"UTC","children":[{"childId":"a","uids":[1001],
            "dailyQuota":{"default":3600,"sat":null}}]}"#;
        let policy = Policy::from_json(json).expect("valid");
        let quota = &policy.children[0].daily_quota;
        assert_eq!(quota.for_day(Weekday::Mon), Some(3600));
        assert_eq!(quota.for_day(Weekday::Sat), None);
        assert_eq!(DailyQuota::default().for_day(Weekday::Mon), None);
    }

    #[test]
    fn new_children_get_the_defaults() {
        let child = ChildPolicy::new("anna", vec![1001]);
        let json = serde_json::to_string(&Policy {
            children: vec![child.clone()],
            ..Policy::new("UTC", "en")
        })
        .expect("serializes");
        // the same as a child written with nothing but its id and uids
        let parsed = Policy::from_json(&json).expect("valid");
        assert_eq!(parsed.children[0], child);
        let minimal =
            r#"{"version":1,"timezone":"UTC","children":[{"childId":"anna","uids":[1001]}]}"#;
        assert_eq!(
            Policy::from_json(minimal).expect("valid").children[0],
            child
        );
        assert!(child.fail_closed && child.dns.safe_search);
        assert_eq!(child.daily_quota.for_day(Weekday::Mon), None);
    }

    #[test]
    fn window_left() {
        let mut child = ChildPolicy::new("a", vec![1001]);
        assert_eq!(child.window_left(Weekday::Mon, 0), None);
        child.windows = vec![
            TimeWindow::parse("mon-fri", "14:00-20:00").expect("valid"),
            TimeWindow::parse("fri", "20:00-24:00").expect("valid"),
            TimeWindow::parse("sat", "00:00-01:00").expect("valid"),
        ];
        let at = |h: u32, m: u32| h * 3600 + m * 60;
        assert_eq!(child.window_left(Weekday::Mon, at(19, 0)), Some(3600));
        assert_eq!(child.window_left(Weekday::Mon, at(19, 59) + 30), Some(30));
        assert_eq!(child.window_left(Weekday::Mon, at(20, 0)), Some(0));
        assert_eq!(child.window_left(Weekday::Mon, at(13, 0)), Some(0));
        // friday 19:00 → saturday 01:00 through touching windows
        assert_eq!(child.window_left(Weekday::Fri, at(19, 0)), Some(6 * 3600));
        child.windows = vec![TimeWindow::parse("mon-sun", "00:00-24:00").expect("valid")];
        assert_eq!(child.window_left(Weekday::Wed, at(12, 0)), None);
    }

    #[test]
    fn parsing_windows() {
        let w = TimeWindow::parse("sat-sun", "08:00-21:30").expect("valid");
        assert!(w.contains(Weekday::Sun, t("21:29")));
        assert!(TimeWindow::parse("mon", "20:00-08:00").is_err());
        assert!(TimeWindow::parse("mon", "20:00").is_err());
        assert!(TimeWindow::parse("monday", "08:00-09:00").is_err());
    }

    #[test]
    fn app_rules_match() {
        let game = AppMatch::try_from("category:game".to_string()).expect("valid");
        assert!(game.matches("minecraft", "game"));
        assert!(!game.matches("firefox", "browser"));
        let firefox = AppMatch::try_from("app:desktop:firefox".to_string()).expect("valid");
        assert!(firefox.matches("desktop:firefox", "browser"));
        assert!(!firefox.matches("desktop:firefox-esr", "browser"));
        assert_eq!(firefox.to_string(), "app:desktop:firefox");
        assert!(AppMatch::try_from("firefox".to_string()).is_err());
    }

    #[test]
    fn the_built_in_catalog() {
        let defaults = default_catalog();
        assert!(defaults.iter().any(|d| d.id == "minecraft"), "{defaults:?}");
        let mut p = Policy::new("UTC", "en");
        assert_eq!(p.catalog().len(), defaults.len());
        p.app_catalog.push(AppDefinition {
            id: "minecraft".into(),
            name: "Minecraft (Java)".into(),
            category: "game".into(),
            rules: vec![],
        });
        let catalog = p.catalog();
        assert_eq!(catalog.len(), defaults.len());
        assert!(catalog.iter().any(|d| d.name == "Minecraft (Java)"));
    }

    #[test]
    fn the_time_zone_must_exist() {
        let json = r#"{"version":1,"timezone":"Europe/Atlantis","children":[]}"#;
        let err = Policy::from_json(json).expect_err("unknown zone");
        assert!(err.to_string().contains("Europe/Atlantis"), "{err}");
    }

    #[test]
    fn unknown_fields_are_ignored() {
        let json = r#"{"version":1,"timezone":"UTC","children":[],"someFutureField":true}"#;
        assert!(Policy::from_json(json).is_ok());
    }

    #[test]
    fn day_sets() {
        let d = DaySet::try_from("mon-fri".to_string()).expect("valid");
        assert!(d.contains(Weekday::Mon) && d.contains(Weekday::Fri) && !d.contains(Weekday::Sat));
        let wrap = DaySet::try_from("fri-mon".to_string()).expect("valid");
        assert_eq!(String::from(wrap), "mon,fri-sun");
        let list = DaySet::try_from("mon, wed-thu".to_string()).expect("valid");
        assert_eq!(String::from(list), "mon,wed-thu");
        assert_eq!(String::from(DaySet::ALL), "mon-sun");
        let weekend = DaySet::try_from("sat,sun".to_string()).expect("valid");
        assert_eq!(String::from(weekend), "sat-sun");
        assert_eq!(
            String::from(DaySet::try_from("wed".to_string()).expect("valid")),
            "wed"
        );
        assert!(DaySet::try_from("monday".to_string()).is_err());
    }

    #[test]
    fn clock_times() {
        assert_eq!(t("00:00").minutes(), 0);
        assert_eq!(t("24:00"), ClockTime::END_OF_DAY);
        assert_eq!(t("07:05").to_string(), "07:05");
        for bad in ["24:01", "7:00", "12:60", "12-00", "ab:cd"] {
            assert!(
                ClockTime::try_from(bad.to_string()).is_err(),
                "{bad} should be invalid"
            );
        }
    }

    #[test]
    fn time_windows() {
        let w = TimeWindow {
            days: DaySet::try_from("mon-fri".to_string()).expect("valid"),
            from: t("14:00"),
            to: t("20:00"),
        };
        assert!(w.contains(Weekday::Tue, t("14:00")));
        assert!(w.contains(Weekday::Tue, t("19:59")));
        assert!(!w.contains(Weekday::Tue, t("20:00")));
        assert!(!w.contains(Weekday::Sat, t("15:00")));
    }

    #[test]
    fn no_windows_means_always_allowed() {
        let mut policy = Policy::from_json(EXAMPLE).expect("example policy");
        let child = &mut policy.children[0];
        assert!(!child.allowed_at(Weekday::Mon, t("03:00")));
        child.windows.clear();
        assert!(child.allowed_at(Weekday::Mon, t("03:00")));
    }

    #[test]
    fn validation_finds_problems() {
        let json = r#"{"version":1,"timezone":"UTC","children":[
            {"childId":"a","uids":[1001,0],"dailyQuota":{"monday":60},
             "windows":[{"days":"mon","from":"20:00","to":"08:00"}]},
            {"childId":"b","uids":[1001]}]}"#;
        let err = Policy::from_json(json).expect_err("invalid");
        let text = err.to_string();
        assert!(text.contains("uid 0"), "{text}");
        assert!(text.contains("more than one child"), "{text}");
        assert!(text.contains("\"monday\""), "{text}");
        assert!(text.contains("across midnight"), "{text}");
    }
}
