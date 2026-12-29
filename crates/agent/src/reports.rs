//! Daily reports: the same for `familylinux report` and for the server (`report.day`, docs/protocol.md).

use chrono::{Datelike, NaiveDate};
use familylinux_common::policy::ChildPolicy;
use familylinux_common::report::DailyReport;

use crate::state::AgentState;

/// Most sites and events sent to the server (a message is at most 64 KB).
const MAX_DOMAINS: usize = 100;
const MAX_EVENTS: usize = 200;
const MAX_APPS: usize = 100;
/// Most websites per browser sent to the server.
const MAX_SITES: usize = 30;

/// A child's day from the local store, with the limits of today's policy.
pub fn daily(
    state: &AgentState,
    child: &ChildPolicy,
    day: NaiveDate,
) -> anyhow::Result<DailyReport> {
    let mut r = state
        .store
        .report(&child.child_id, &day.format("%Y-%m-%d").to_string())?;
    r.limit_seconds = child
        .daily_quota
        .for_day(day.weekday())
        .map(|q| (i64::from(q) + r.granted_seconds).max(0).unsigned_abs());
    for usage in &mut r.app_limits {
        usage.limit_seconds = child
            .apps
            .iter()
            .find(|rule| rule.matcher.to_string() == usage.rule)
            .and_then(|rule| rule.daily_quota)
            .map(u64::from);
    }
    Ok(r)
}

/// The report as the server gets it: long lists cut (the most used sites and apps, the latest events).
pub fn for_server(mut report: DailyReport) -> DailyReport {
    report.domains.truncate(MAX_DOMAINS);
    report.apps.truncate(MAX_APPS);
    for app in &mut report.apps {
        app.sites.truncate(MAX_SITES);
    }
    if report.events.len() > MAX_EVENTS {
        report.events.drain(..report.events.len() - MAX_EVENTS);
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use familylinux_common::report::{DomainUsage, EventEntry};

    #[test]
    fn long_lists_are_cut() {
        let report = DailyReport {
            child_id: "anna".into(),
            day: "2026-12-25".into(),
            screen_seconds: 0,
            limit_seconds: None,
            granted_seconds: 0,
            periods: vec![],
            apps: vec![],
            app_limits: vec![],
            domains: (0..150)
                .map(|i| DomainUsage {
                    domain: format!("site{i}.example"),
                    queries: 150 - i,
                    blocked: 0,
                })
                .collect(),
            events: (0..250)
                .map(|i| EventEntry {
                    time: format!("{i}"),
                    kind: "warning".into(),
                    detail: String::new(),
                    code: None,
                    args: Default::default(),
                })
                .collect(),
        };
        let cut = for_server(report);
        assert_eq!(cut.domains.len(), 100);
        assert_eq!(cut.domains[0].domain, "site0.example");
        assert_eq!(cut.events.len(), 200);
        // the latest stay
        assert_eq!(cut.events[199].time, "249");
        assert_eq!(cut.events[0].time, "50");
    }
}
