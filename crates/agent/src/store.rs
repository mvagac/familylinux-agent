//! Local store: SQLite in the state directory (`agent.db`). It keeps the screen-time ledger (per minute, so that
//! a restart or a power cut loses at most the last flush), app time, grants, enforcement events and domain
//! counts, for `familylinux report` and for the remaining time after a restart. Kept for [`RETENTION_DAYS`].
//!
//! If the database cannot be opened the agent keeps working with one in memory (and says so): enforcement must
//! not depend on the disk.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{Local, NaiveDate};
use familylinux_common::clock;
use familylinux_common::events::EventText;
use familylinux_common::report::{
    AppLimitUsage, AppUsage, DailyReport, DomainUsage, EventEntry, Period, SiteUsage,
};
use rusqlite::{Connection, OptionalExtension, params};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::state::{AgentState, Shutdown};

pub const RETENTION_DAYS: u64 = 90;
const DNS_FLUSH_INTERVAL: Duration = Duration::from_secs(10);
const PRUNE_INTERVAL: Duration = Duration::from_secs(6 * 3600);
/// Screen-time minutes closer than this are one period in the report.
const PERIOD_GAP_MINUTES: u32 = 5;
const REPORT_DOMAINS: usize = 50;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS usage_minute (
    child_id TEXT NOT NULL, day TEXT NOT NULL, minute INTEGER NOT NULL, ms INTEGER NOT NULL,
    PRIMARY KEY (child_id, day, minute));
CREATE TABLE IF NOT EXISTS app_day (
    child_id TEXT NOT NULL, day TEXT NOT NULL, app_id TEXT NOT NULL,
    name TEXT NOT NULL, category TEXT NOT NULL, ms INTEGER NOT NULL,
    PRIMARY KEY (child_id, day, app_id));
CREATE TABLE IF NOT EXISTS grant_log (
    id INTEGER PRIMARY KEY, child_id TEXT NOT NULL, day TEXT NOT NULL, seconds INTEGER NOT NULL,
    source TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS event_log (
    id INTEGER PRIMARY KEY, child_id TEXT NOT NULL, day TEXT NOT NULL, time TEXT NOT NULL,
    kind TEXT NOT NULL, detail TEXT NOT NULL, code TEXT, args TEXT);
CREATE TABLE IF NOT EXISTS dns_day (
    child_id TEXT NOT NULL, day TEXT NOT NULL, domain TEXT NOT NULL,
    queries INTEGER NOT NULL, blocked INTEGER NOT NULL,
    PRIMARY KEY (child_id, day, domain));
CREATE TABLE IF NOT EXISTS rule_day (
    child_id TEXT NOT NULL, day TEXT NOT NULL, rule TEXT NOT NULL, ms INTEGER NOT NULL,
    PRIMARY KEY (child_id, day, rule));
CREATE TABLE IF NOT EXISTS site_day (
    child_id TEXT NOT NULL, day TEXT NOT NULL, app_id TEXT NOT NULL, site TEXT NOT NULL, ms INTEGER NOT NULL,
    PRIMARY KEY (child_id, day, app_id, site));
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
PRAGMA user_version = 3;
";

pub struct Store {
    conn: Mutex<Connection>,
}

/// Counted time since the last flush.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct UsageBatch {
    /// (child, day, minute of the day) → milliseconds.
    pub minutes: HashMap<(String, String, u32), u64>,
    /// (child, day, app id) → (name, category, milliseconds).
    pub apps: HashMap<(String, String, String), (String, String, u64)>,
    /// (child, day, app rule) → milliseconds counted against the rule's daily time.
    pub rules: HashMap<(String, String, String), u64>,
    /// (child, day, browser app id, site) → milliseconds the site was in front (`crate::browser`).
    pub sites: HashMap<(String, String, String, String), u64>,
}

impl UsageBatch {
    pub fn is_empty(&self) -> bool {
        self.minutes.is_empty()
            && self.apps.is_empty()
            && self.rules.is_empty()
            && self.sites.is_empty()
    }
}

/// One DNS query of a child, from the DNS proxy.
#[derive(Debug, Clone)]
pub struct DnsHit {
    pub child_id: String,
    pub name: String,
    pub blocked: bool,
}

impl Store {
    /// Opens `<dir>/agent.db`, or a database in memory if that fails.
    pub fn open(dir: &Path) -> Self {
        let path = dir.join("agent.db");
        let opened = std::fs::create_dir_all(dir)
            .map_err(|e| e.to_string())
            .and_then(|()| Connection::open(&path).map_err(|e| e.to_string()))
            .and_then(|conn| Self::prepare(conn).map_err(|e| e.to_string()));
        match opened {
            Ok(store) => {
                info!(path = %path.display(), "database opened");
                store
            }
            Err(e) => {
                warn!(path = %path.display(), "cannot open the database ({e}); keeping today's time in memory only");
                Self::in_memory()
            }
        }
    }

    pub fn in_memory() -> Self {
        let conn = Connection::open_in_memory().and_then(Self::prepare);
        // an in-memory database only fails without memory
        conn.unwrap_or_else(|e| panic!("cannot create a database in memory: {e}"))
    }

    fn prepare(conn: Connection) -> rusqlite::Result<Self> {
        conn.busy_timeout(Duration::from_secs(2))?;
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")?;
        conn.execute_batch(SCHEMA)?;
        // version 1 had no event codes
        let has_code = conn
            .prepare("SELECT 1 FROM pragma_table_info('event_log') WHERE name = 'code'")?
            .exists([])?;
        if !has_code {
            conn.execute_batch(
                "ALTER TABLE event_log ADD COLUMN code TEXT; ALTER TABLE event_log ADD COLUMN args TEXT;",
            )?;
        }
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn add_usage(&self, batch: &UsageBatch) -> rusqlite::Result<()> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        for ((child, day, minute), ms) in &batch.minutes {
            tx.execute(
                "INSERT INTO usage_minute (child_id, day, minute, ms) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (child_id, day, minute) DO UPDATE SET ms = ms + excluded.ms",
                params![child, day, minute, *ms as i64],
            )?;
        }
        for ((child, day, app), (name, category, ms)) in &batch.apps {
            tx.execute(
                "INSERT INTO app_day (child_id, day, app_id, name, category, ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (child_id, day, app_id) DO UPDATE SET ms = ms + excluded.ms,
                    name = excluded.name, category = excluded.category",
                params![child, day, app, name, category, *ms as i64],
            )?;
        }
        for ((child, day, app, site), ms) in &batch.sites {
            tx.execute(
                "INSERT INTO site_day (child_id, day, app_id, site, ms) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (child_id, day, app_id, site) DO UPDATE SET ms = ms + excluded.ms",
                params![child, day, app, site, *ms as i64],
            )?;
        }
        for ((child, day, rule), ms) in &batch.rules {
            tx.execute(
                "INSERT INTO rule_day (child_id, day, rule, ms) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (child_id, day, rule) DO UPDATE SET ms = ms + excluded.ms",
                params![child, day, rule, *ms as i64],
            )?;
        }
        tx.commit()
    }

    /// Time counted per app rule on a day, in milliseconds.
    pub fn rule_used_ms(&self, child: &str, day: &str) -> rusqlite::Result<HashMap<String, u64>> {
        let conn = self.conn();
        let mut stmt =
            conn.prepare("SELECT rule, ms FROM rule_day WHERE child_id = ?1 AND day = ?2")?;
        stmt.query_map(params![child, day], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?.max(0) as u64,
            ))
        })?
        .collect()
    }

    /// Screen time counted on a day, in milliseconds.
    pub fn used_ms(&self, child: &str, day: &str) -> rusqlite::Result<u64> {
        let ms: i64 = self.conn().query_row(
            "SELECT COALESCE(SUM(ms), 0) FROM usage_minute WHERE child_id = ?1 AND day = ?2",
            params![child, day],
            |row| row.get(0),
        )?;
        Ok(ms.max(0) as u64)
    }

    pub fn granted(&self, child: &str, day: &str) -> rusqlite::Result<i64> {
        self.conn().query_row(
            "SELECT COALESCE(SUM(seconds), 0) FROM grant_log WHERE child_id = ?1 AND day = ?2",
            params![child, day],
            |row| row.get(0),
        )
    }

    pub fn add_grant(
        &self,
        child: &str,
        day: &str,
        seconds: i64,
        source: &str,
    ) -> rusqlite::Result<()> {
        self.conn().execute(
            "INSERT INTO grant_log (child_id, day, seconds, source, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![child, day, seconds, source, Local::now().to_rfc3339()],
        )?;
        Ok(())
    }

    /// Records an event for the report, at the current local time.
    pub fn log_event(&self, child: &str, kind: &str, text: &EventText) {
        let now = clock::now();
        let args =
            (!text.args.is_empty()).then(|| serde_json::to_string(&text.args).unwrap_or_default());
        let result = self.conn().execute(
            "INSERT INTO event_log (child_id, day, time, kind, detail, code, args) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                child,
                now.format("%Y-%m-%d").to_string(),
                now.format("%H:%M:%S").to_string(),
                kind,
                text.detail,
                text.code,
                args
            ],
        );
        if let Err(e) = result {
            warn!("cannot record an event: {e}");
        }
    }

    /// (child, day, site) → (queries, blocked).
    pub fn add_dns(
        &self,
        counts: &HashMap<(String, String, String), (u64, u64)>,
    ) -> rusqlite::Result<()> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        for ((child, day, domain), (queries, blocked)) in counts {
            tx.execute(
                "INSERT INTO dns_day (child_id, day, domain, queries, blocked) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (child_id, day, domain) DO UPDATE SET
                    queries = queries + excluded.queries, blocked = blocked + excluded.blocked",
                params![child, day, domain, *queries as i64, *blocked as i64],
            )?;
        }
        tx.commit()
    }

    pub fn get(&self, key: &str) -> Option<String> {
        self.conn()
            .query_row("SELECT value FROM kv WHERE key = ?1", params![key], |row| {
                row.get(0)
            })
            .optional()
            .unwrap_or_else(|e| {
                warn!("cannot read {key}: {e}");
                None
            })
    }

    pub fn set(&self, key: &str, value: &str) {
        let result = self.conn().execute(
            "INSERT INTO kv (key, value) VALUES (?1, ?2) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![key, value],
        );
        if let Err(e) = result {
            warn!("cannot save {key}: {e}");
        }
    }

    /// The summary of one day (without the limit, which comes from the policy).
    pub fn report(&self, child: &str, day: &str) -> rusqlite::Result<DailyReport> {
        let conn = self.conn();
        let mut minutes = Vec::new();
        let mut total_ms = 0u64;
        {
            let mut stmt = conn.prepare(
                "SELECT minute, ms FROM usage_minute WHERE child_id = ?1 AND day = ?2 ORDER BY minute",
            )?;
            let rows = stmt.query_map(params![child, day], |row| {
                Ok((row.get::<_, u32>(0)?, row.get::<_, i64>(1)?))
            })?;
            for row in rows {
                let (minute, ms) = row?;
                total_ms += ms.max(0) as u64;
                minutes.push(minute);
            }
        }
        let mut sites: HashMap<String, Vec<SiteUsage>> = HashMap::new();
        {
            let mut stmt = conn.prepare(
                "SELECT app_id, site, ms FROM site_day WHERE child_id = ?1 AND day = ?2 ORDER BY ms DESC, site",
            )?;
            let rows = stmt.query_map(params![child, day], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    (row.get::<_, i64>(2)?.max(0) as u64) / 1000,
                ))
            })?;
            for row in rows {
                let (app, site, seconds) = row?;
                if seconds > 0 {
                    sites
                        .entry(app)
                        .or_default()
                        .push(SiteUsage { site, seconds });
                }
            }
        }
        let apps = {
            let mut stmt = conn.prepare(
                "SELECT app_id, name, category, ms FROM app_day WHERE child_id = ?1 AND day = ?2
                 ORDER BY ms DESC, name",
            )?;
            stmt.query_map(params![child, day], |row| {
                let id: String = row.get(0)?;
                Ok(AppUsage {
                    sites: sites.remove(&id).unwrap_or_default(),
                    id,
                    name: row.get(1)?,
                    category: row.get(2)?,
                    seconds: (row.get::<_, i64>(3)?.max(0) as u64) / 1000,
                })
            })?
            .filter(|a| a.as_ref().map_or(true, |a| a.seconds > 0))
            .collect::<rusqlite::Result<Vec<_>>>()?
        };
        let domains = {
            let mut stmt = conn.prepare(
                "SELECT domain, queries, blocked FROM dns_day WHERE child_id = ?1 AND day = ?2
                 ORDER BY queries DESC, domain LIMIT ?3",
            )?;
            stmt.query_map(params![child, day, REPORT_DOMAINS as i64], |row| {
                Ok(DomainUsage {
                    domain: row.get(0)?,
                    queries: row.get::<_, i64>(1)?.max(0) as u64,
                    blocked: row.get::<_, i64>(2)?.max(0) as u64,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
        };
        let events = {
            let mut stmt = conn.prepare(
                "SELECT time, kind, detail, code, args FROM event_log WHERE child_id = ?1 AND day = ?2 ORDER BY id",
            )?;
            stmt.query_map(params![child, day], |row| {
                let args: Option<String> = row.get(4)?;
                Ok(EventEntry {
                    time: row.get(0)?,
                    kind: row.get(1)?,
                    detail: row.get(2)?,
                    code: row.get(3)?,
                    args: args
                        .and_then(|a| serde_json::from_str(&a).ok())
                        .unwrap_or_default(),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
        };
        let app_limits = {
            let mut stmt = conn.prepare(
                "SELECT rule, ms FROM rule_day WHERE child_id = ?1 AND day = ?2 ORDER BY rule",
            )?;
            stmt.query_map(params![child, day], |row| {
                Ok(AppLimitUsage {
                    rule: row.get(0)?,
                    seconds: (row.get::<_, i64>(1)?.max(0) as u64) / 1000,
                    limit_seconds: None,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
        };
        let granted_seconds: i64 = conn.query_row(
            "SELECT COALESCE(SUM(seconds), 0) FROM grant_log WHERE child_id = ?1 AND day = ?2",
            params![child, day],
            |row| row.get(0),
        )?;
        Ok(DailyReport {
            child_id: child.to_owned(),
            day: day.to_owned(),
            screen_seconds: total_ms / 1000,
            limit_seconds: None,
            granted_seconds,
            periods: periods(&minutes),
            apps,
            app_limits,
            domains,
            events,
        })
    }

    /// Deletes everything before `day` (`YYYY-MM-DD`).
    pub fn prune(&self, day: &str) -> rusqlite::Result<usize> {
        let conn = self.conn();
        let mut deleted = 0;
        for table in [
            "usage_minute",
            "app_day",
            "site_day",
            "rule_day",
            "grant_log",
            "event_log",
            "dns_day",
        ] {
            deleted +=
                conn.execute(&format!("DELETE FROM {table} WHERE day < ?1"), params![day])?;
        }
        Ok(deleted)
    }
}

/// Joins minutes of screen time into periods.
fn periods(minutes: &[u32]) -> Vec<Period> {
    let hhmm = |m: u32| format!("{:02}:{:02}", m / 60, m % 60);
    let mut result: Vec<(u32, u32)> = Vec::new();
    for &m in minutes {
        match result.last_mut() {
            Some((_, end)) if m < *end + PERIOD_GAP_MINUTES => *end = m + 1,
            _ => result.push((m, m + 1)),
        }
    }
    result
        .into_iter()
        .map(|(from, to)| Period {
            from: hhmm(from),
            to: hhmm(to.min(24 * 60)),
        })
        .collect()
}

/// The site a domain belongs to, for the report: `www.youtube.com` and `i.ytimg.com` stay apart, but
/// `r3---sn-abc.googlevideo.com` becomes `googlevideo.com`. Country second-level domains (`bbc.co.uk`,
/// `abc.net.au`) keep three labels.
pub fn site_of(name: &str) -> String {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() <= 2 {
        return name;
    }
    let tld = labels[labels.len() - 1];
    let second = labels[labels.len() - 2];
    let country_second_level = tld.len() == 2
        && matches!(
            second,
            "co" | "com" | "org" | "net" | "ac" | "gov" | "edu" | "or" | "ne" | "go"
        );
    let keep = if country_second_level { 3 } else { 2 };
    labels[labels.len().saturating_sub(keep)..].join(".")
}

pub fn parse_day(day: &str) -> Option<NaiveDate> {
    NaiveDate::parse_from_str(day, "%Y-%m-%d").ok()
}

/// Collects DNS queries and writes them every few seconds; deletes old data now and then.
pub async fn run(state: Arc<AgentState>, mut shutdown: Shutdown) -> anyhow::Result<()> {
    let mut hits = state.take_dns_log();
    let mut counts: HashMap<(String, String, String), (u64, u64)> = HashMap::new();
    let mut flush = tokio::time::interval(DNS_FLUSH_INTERVAL);
    let mut prune = tokio::time::interval(PRUNE_INTERVAL);
    loop {
        tokio::select! {
            _ = shutdown.wait() => break,
            Some(hit) = recv(&mut hits) => {
                let entry = counts.entry((hit.child_id, clock::today(), site_of(&hit.name))).or_default();
                entry.0 += 1;
                entry.1 += u64::from(hit.blocked);
            }
            _ = flush.tick() => write_dns(&state, &mut counts),
            _ = prune.tick() => {
                let cutoff = clock::now().date() - chrono::Days::new(RETENTION_DAYS);
                match state.store.prune(&cutoff.format("%Y-%m-%d").to_string()) {
                    Ok(0) => {}
                    Ok(n) => info!(rows = n, "deleted data older than {RETENTION_DAYS} days"),
                    Err(e) => warn!("cannot delete old data: {e}"),
                }
            }
        }
    }
    write_dns(&state, &mut counts);
    Ok(())
}

async fn recv(hits: &mut Option<mpsc::Receiver<DnsHit>>) -> Option<DnsHit> {
    match hits {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

fn write_dns(state: &AgentState, counts: &mut HashMap<(String, String, String), (u64, u64)>) {
    if counts.is_empty() {
        return;
    }
    match state.store.add_dns(counts) {
        Ok(()) => debug!(sites = counts.len(), "domain counts saved"),
        Err(e) => warn!("cannot save domain counts: {e}"),
    }
    counts.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_keep_their_code_also_in_an_old_database() {
        // version 1: event_log without code and args
        let conn = Connection::open_in_memory().expect("memory");
        conn.execute_batch(
            "CREATE TABLE event_log (id INTEGER PRIMARY KEY, child_id TEXT NOT NULL, day TEXT NOT NULL, \
             time TEXT NOT NULL, kind TEXT NOT NULL, detail TEXT NOT NULL); PRAGMA user_version = 1;",
        )
        .expect("old schema");
        let store = Store::prepare(conn).expect("migrated");
        let detail = familylinux_common::events::Detail::MinutesLeft(5);
        store.log_event("c1", "warning", &detail.entry("sk"));
        store.log_event("c1", "message", &EventText::plain("Dinner!"));
        let today = clock::now().format("%Y-%m-%d").to_string();
        let events = store.report("c1", &today).expect("report").events;
        assert_eq!(events[0].detail, "zostáva 5 min");
        assert_eq!(events[0].code.as_deref(), Some("minutes-left"));
        assert_eq!(events[0].args["minutes"], "5");
        assert_eq!(
            (events[1].detail.as_str(), events[1].code.as_ref()),
            ("Dinner!", None)
        );
        // opening again changes nothing
        let conn = store.conn.into_inner().expect("conn");
        Store::prepare(conn).expect("second open");
    }

    #[test]
    fn sites_are_listed_under_their_browser() {
        let store = Store::in_memory();
        let day = "2026-12-29".to_string();
        let mut batch = UsageBatch::default();
        batch.apps.insert(
            ("c1".into(), day.clone(), "desktop:firefox".into()),
            ("Firefox".into(), "browser".into(), 600_000),
        );
        batch.apps.insert(
            ("c1".into(), day.clone(), "minecraft".into()),
            ("Minecraft".into(), "game".into(), 60_000),
        );
        for (site, ms) in [
            ("youtube.com", 400_000),
            ("wikipedia.org", 150_000),
            ("a.org", 400),
        ] {
            batch.sites.insert(
                (
                    "c1".into(),
                    day.clone(),
                    "desktop:firefox".into(),
                    site.into(),
                ),
                ms,
            );
        }
        store.add_usage(&batch).expect("saved");
        let report = store.report("c1", &day).expect("report");
        let firefox = &report.apps[0];
        assert_eq!(firefox.id, "desktop:firefox");
        // longest first; under a second is left out
        assert_eq!(
            firefox.sites,
            vec![
                SiteUsage {
                    site: "youtube.com".into(),
                    seconds: 400
                },
                SiteUsage {
                    site: "wikipedia.org".into(),
                    seconds: 150
                },
            ]
        );
        assert!(report.apps[1].sites.is_empty());
        // and not in the JSON for other apps
        let json = serde_json::to_value(&report.apps[1]).expect("json");
        assert!(json.get("sites").is_none());
        assert_eq!(store.prune("2026-12-30").expect("pruned"), 5);
    }

    #[test]
    fn usage_grants_and_report() {
        let store = Store::in_memory();
        let mut batch = UsageBatch::default();
        let day = "2026-12-24".to_string();
        for minute in [600, 601, 603, 700] {
            batch
                .minutes
                .insert(("c1".into(), day.clone(), minute), 30_000);
        }
        batch.apps.insert(
            ("c1".into(), day.clone(), "minecraft".into()),
            ("Minecraft".into(), "game".into(), 90_000),
        );
        batch
            .rules
            .insert(("c1".into(), day.clone(), "category:game".into()), 60_000);
        store.add_usage(&batch).expect("saved");
        store.add_usage(&batch).expect("saved again: adds up");
        assert_eq!(
            store.rule_used_ms("c1", &day).expect("rules")["category:game"],
            120_000
        );
        assert_eq!(store.used_ms("c1", &day).expect("sum"), 240_000);
        assert_eq!(store.used_ms("c2", &day).expect("sum"), 0);

        store.add_grant("c1", &day, 1800, "cli").expect("grant");
        store.add_grant("c1", &day, -600, "cli").expect("grant");
        assert_eq!(store.granted("c1", &day).expect("sum"), 1200);

        let mut dns = HashMap::new();
        dns.insert(("c1".into(), day.clone(), "youtube.com".into()), (5, 0));
        dns.insert(("c1".into(), day.clone(), "tiktok.com".into()), (2, 2));
        store.add_dns(&dns).expect("dns");
        store.add_dns(&dns).expect("dns");

        let report = store.report("c1", &day).expect("report");
        assert_eq!(report.screen_seconds, 240);
        assert_eq!(report.granted_seconds, 1200);
        assert_eq!(
            report.periods,
            vec![
                Period {
                    from: "10:00".into(),
                    to: "10:04".into()
                },
                Period {
                    from: "11:40".into(),
                    to: "11:41".into()
                }
            ]
        );
        assert_eq!(report.apps[0].seconds, 180);
        assert_eq!(report.app_limits[0].seconds, 120);
        assert_eq!(report.domains[0].domain, "youtube.com");
        assert_eq!(report.domains[0].queries, 10);
        assert_eq!(report.domains[1].blocked, 4);

        assert_eq!(
            store.prune("2026-12-25").expect("pruned"),
            4 + 1 + 1 + 2 + 2
        );
        assert_eq!(store.used_ms("c1", &day).expect("sum"), 0);
    }

    #[test]
    fn key_values() {
        let store = Store::in_memory();
        assert_eq!(store.get("a"), None);
        store.set("a", "1");
        store.set("a", "2");
        assert_eq!(store.get("a").as_deref(), Some("2"));
    }

    #[test]
    fn sites() {
        assert_eq!(site_of("www.youtube.com"), "youtube.com");
        assert_eq!(site_of("r3---sn-abc.googlevideo.com."), "googlevideo.com");
        assert_eq!(site_of("news.bbc.co.uk"), "bbc.co.uk");
        assert_eq!(site_of("example.sk"), "example.sk");
        assert_eq!(site_of("localhost"), "localhost");
        assert_eq!(site_of("a.b.example.de"), "example.de");
    }

    #[test]
    fn periods_join_short_gaps() {
        assert!(periods(&[]).is_empty());
        let p = periods(&[0, 1, 2, 7, 13, 1439]);
        let text: Vec<String> = p.iter().map(|p| format!("{}-{}", p.from, p.to)).collect();
        assert_eq!(text, vec!["00:00-00:08", "00:13-00:14", "23:59-24:00"]);
    }
}
