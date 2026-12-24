//! The family's clock: the wall time in the policy's time zone.
//!
//! Days, allowed hours, internet windows, events and reports all follow it, so a computer set to another zone
//! (or to UTC) still follows the family's day. The agent sets the zone whenever it loads or changes a policy,
//! and the CLI does so after it reads one. Until then, and with no policy, it is the computer's own zone.

use std::str::FromStr;
use std::sync::RwLock;

use chrono::{DateTime, Datelike, Local, NaiveDateTime, Timelike, Utc, Weekday};
use chrono_tz::Tz;

use crate::policy::ClockTime;

static ZONE: RwLock<Option<Tz>> = RwLock::new(None);

/// An IANA time zone such as `Europe/Bratislava` or `UTC`.
pub fn parse_zone(name: &str) -> Result<Tz, String> {
    Tz::from_str(name.trim())
        .map_err(|_| format!("unknown time zone {name:?}: use a name like Europe/Bratislava"))
}

/// Follows this zone from now on (`None`: the computer's zone). A zone that does not parse is not possible in a
/// validated policy; it means the computer's zone too.
pub fn set_zone(name: Option<&str>) {
    let zone = name.and_then(|n| parse_zone(n).ok());
    *ZONE.write().unwrap_or_else(|e| e.into_inner()) = zone;
}

/// The zone followed now, e.g. `Europe/Bratislava`; `local` for the computer's zone.
pub fn zone_name() -> String {
    match *ZONE.read().unwrap_or_else(|e| e.into_inner()) {
        Some(tz) => tz.name().to_owned(),
        None => "local".to_owned(),
    }
}

/// The family's wall time now.
pub fn now() -> NaiveDateTime {
    let zone = *ZONE.read().unwrap_or_else(|e| e.into_inner());
    wall_time(zone, Utc::now())
}

fn wall_time(zone: Option<Tz>, at: DateTime<Utc>) -> NaiveDateTime {
    match zone {
        Some(tz) => at.with_timezone(&tz).naive_local(),
        None => at.with_timezone(&Local).naive_local(),
    }
}

/// Today as `YYYY-MM-DD`, the key of the daily data.
pub fn today() -> String {
    now().format("%Y-%m-%d").to_string()
}

/// The weekday and the time of day now, for windows and schedules.
pub fn day_and_time() -> (Weekday, ClockTime) {
    split(now())
}

fn split(at: NaiveDateTime) -> (Weekday, ClockTime) {
    let time = ClockTime::new(at.hour() as u16, at.minute() as u16).unwrap_or_default();
    (at.weekday(), time)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zones() {
        assert!(parse_zone("Europe/Bratislava").is_ok());
        assert!(parse_zone("UTC").is_ok());
        assert!(parse_zone("Europe/Atlantis").is_err());
        assert!(parse_zone("").is_err());
    }

    #[test]
    fn the_familys_day_not_the_computers() {
        // 2026-12-24 23:30 UTC is already Friday 00:30 in Bratislava, but still Thursday in New York
        let at = DateTime::parse_from_rfc3339("2026-12-24T23:30:00Z")
            .expect("time")
            .with_timezone(&Utc);
        let bratislava = wall_time(Some(parse_zone("Europe/Bratislava").expect("zone")), at);
        assert_eq!(
            bratislava.format("%Y-%m-%d %H:%M").to_string(),
            "2026-12-25 00:30"
        );
        assert_eq!(split(bratislava).0, Weekday::Fri);
        let new_york = wall_time(Some(parse_zone("America/New_York").expect("zone")), at);
        assert_eq!(
            new_york.format("%Y-%m-%d %H:%M").to_string(),
            "2026-12-24 18:30"
        );
        // summer time
        let july = DateTime::parse_from_rfc3339("2026-07-01T12:00:00Z")
            .expect("time")
            .with_timezone(&Utc);
        let summer = wall_time(Some(parse_zone("Europe/Bratislava").expect("zone")), july);
        assert_eq!(summer.format("%H:%M").to_string(), "14:00");
    }
}
