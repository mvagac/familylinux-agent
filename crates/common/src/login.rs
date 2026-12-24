//! Whether a child may log in now (the PAM check, `docs/spikes/pam.md`). The agent decides, using the policy
//! and its live state; the PAM helper uses the policy alone when the agent does not answer.

use chrono::Weekday;

use crate::messages::Message;
use crate::policy::{ChildPolicy, ClockTime, Policy};

/// PAM services that are not a person logging in. They go through `common-account` too (cron jobs, the
/// user's systemd instance, sudo, …) and are never refused.
pub const NOT_A_LOGIN: &[&str] = &[
    "cron",
    "atd",
    "systemd-user",
    "sudo",
    "sudo-i",
    "polkit-1",
    "runuser",
    "runuser-l",
    "cups",
    "ppp",
    "passwd",
    "chfn",
    "chsh",
    "chpasswd",
    "newusers",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    /// The message is shown to the child, in the policy's language.
    Deny(String),
}

/// Whether `uid` may log in through `service` at this local time. `quota_left` is the agent's count of the
/// child's remaining screen time today (`None`: no limit, or not known when the agent is down).
pub fn decide(
    policy: &Policy,
    uid: u32,
    service: &str,
    day: Weekday,
    time: ClockTime,
    quota_left: Option<u64>,
) -> Verdict {
    if NOT_A_LOGIN.contains(&service) {
        return Verdict::Allow;
    }
    let Some(child) = policy.child_of_uid(uid) else {
        return Verdict::Allow;
    };
    if let Some(message) = outside_windows(child, day, time, &policy.locale) {
        return Verdict::Deny(message);
    }
    match quota_left {
        Some(0) => Verdict::Deny(Message::NoTimeLeft.text(&policy.locale)),
        _ => Verdict::Allow,
    }
}

fn outside_windows(
    child: &ChildPolicy,
    day: Weekday,
    time: ClockTime,
    locale: &str,
) -> Option<String> {
    if child.windows.is_empty() || child.windows.iter().any(|w| w.contains(day, time)) {
        return None;
    }
    let mut today: Vec<_> = child
        .windows
        .iter()
        .filter(|w| w.days.contains(day))
        .collect();
    today.sort_by_key(|w| w.from);
    Some(if today.is_empty() {
        Message::NoTimeToday.text(locale)
    } else {
        let list: Vec<String> = today
            .iter()
            .map(|w| format!("{}–{}", w.from, w.to))
            .collect();
        Message::OutsideWindows(&list.join(", ")).text(locale)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: &str) -> ClockTime {
        ClockTime::try_from(s.to_string()).expect("valid time")
    }

    /// The example policy, with English messages.
    fn policy() -> Policy {
        let mut p =
            Policy::from_json(include_str!("../../../examples/policy.json")).expect("example");
        p.locale = "en".into();
        p
    }

    #[test]
    fn windows() {
        let p = policy();
        assert_eq!(
            decide(&p, 1001, "lightdm", Weekday::Mon, t("15:00"), None),
            Verdict::Allow
        );
        assert_eq!(
            decide(&p, 1001, "lightdm", Weekday::Mon, t("21:00"), None),
            Verdict::Deny("Outside the allowed computer time. Today: 14:00–20:00.".into())
        );
        assert_eq!(
            decide(&p, 1001, "login", Weekday::Sat, t("07:00"), None),
            Verdict::Deny("Outside the allowed computer time. Today: 08:00–21:00.".into())
        );
    }

    #[test]
    fn not_a_login_or_not_a_child() {
        let p = policy();
        assert_eq!(
            decide(&p, 1001, "cron", Weekday::Mon, t("23:00"), None),
            Verdict::Allow
        );
        assert_eq!(
            decide(&p, 1001, "systemd-user", Weekday::Mon, t("23:00"), None),
            Verdict::Allow
        );
        assert_eq!(
            decide(&p, 1000, "lightdm", Weekday::Mon, t("23:00"), None),
            Verdict::Allow
        );
    }

    #[test]
    fn no_windows_means_any_time() {
        let mut p = policy();
        p.children[0].windows.clear();
        assert_eq!(
            decide(&p, 1001, "sshd", Weekday::Mon, t("03:00"), None),
            Verdict::Allow
        );
    }

    #[test]
    fn quota_used_up() {
        let p = policy();
        assert_eq!(
            decide(&p, 1001, "lightdm", Weekday::Mon, t("15:00"), Some(0)),
            Verdict::Deny("No computer time left today.".into())
        );
        assert_eq!(
            decide(&p, 1001, "lightdm", Weekday::Mon, t("15:00"), Some(60)),
            Verdict::Allow
        );
        assert_eq!(
            decide(&p, 1001, "cron", Weekday::Mon, t("15:00"), Some(0)),
            Verdict::Allow
        );
    }

    #[test]
    fn in_the_policys_language() {
        let mut p = policy();
        p.locale = "sk".into();
        assert_eq!(
            decide(&p, 1001, "lightdm", Weekday::Mon, t("21:00"), None),
            Verdict::Deny("Teraz nie je povolený čas na počítači. Dnes: 14:00–20:00.".into())
        );
    }

    #[test]
    fn a_day_without_windows() {
        let mut p = policy();
        p.children[0].windows.truncate(1);
        assert_eq!(
            decide(&p, 1001, "lightdm", Weekday::Sun, t("12:00"), None),
            Verdict::Deny("No computer time today.".into())
        );
    }
}
