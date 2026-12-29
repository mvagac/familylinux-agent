//! Daily summaries from the agent's local store (`familylinux report`), also sent to the server (`report.day`).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DailyReport {
    pub child_id: String,
    /// `YYYY-MM-DD`, the computer's local day.
    pub day: String,
    pub screen_seconds: u64,
    /// The day's quota in today's policy (`None`: no limit).
    pub limit_seconds: Option<u64>,
    /// Extra time given by a parent (negative: taken away).
    pub granted_seconds: i64,
    /// Periods of screen time, `HH:MM`–`HH:MM` (gaps under 5 minutes are joined).
    pub periods: Vec<Period>,
    /// Apps by time, longest first. Time is counted for every app running during screen time, so the sum
    /// can be more than the screen time.
    pub apps: Vec<AppUsage>,
    /// Apps and categories with a daily time: how much was used.
    #[serde(default)]
    pub app_limits: Vec<AppLimitUsage>,
    /// Domains by number of queries, most first (subdomains joined into their site).
    pub domains: Vec<DomainUsage>,
    /// Warnings, locks, logouts, refused logins, grants.
    pub events: Vec<EventEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Period {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppUsage {
    pub id: String,
    pub name: String,
    pub category: String,
    pub seconds: u64,
    /// A browser's websites by time in front, longest first (from the browser extension; empty for other apps and
    /// for browsers without it).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sites: Vec<SiteUsage>,
}

/// Time a website was the tab in front of a browser (`youtube.com`, subdomains joined), while screen time counted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteUsage {
    pub site: String,
    pub seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppLimitUsage {
    /// `app:<id>` or `category:<name>`.
    pub rule: String,
    pub seconds: u64,
    /// The daily time in today's policy.
    pub limit_seconds: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainUsage {
    pub domain: String,
    pub queries: u64,
    pub blocked: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventEntry {
    /// `HH:MM:SS`, local time.
    pub time: String,
    pub kind: String,
    /// In the policy's language (older entries: English).
    pub detail: String,
    /// What the detail says, for a text in the reader's language (`events::Detail::code`); none for free text
    /// and for older entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// The values for the code's text.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub args: std::collections::BTreeMap<String, String>,
}
