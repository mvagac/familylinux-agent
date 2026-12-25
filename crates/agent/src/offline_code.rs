//! Offline override codes (`docs/protocol.md`): a parent's page shows a code made from the family's secret, the
//! child, the minutes and the time; the agent checks it without the network. A code works once; wrong codes are
//! limited per account, because the one typing them may be the child guessing.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use familylinux_common::policy::Policy;
use ring::hmac;

/// Codes live in 5-minute slots.
pub const SLOT_SECONDS: i64 = 300;
pub const MIN_MINUTES: u32 = 5;
pub const MAX_MINUTES: u32 = 240;
/// Wrong codes an account may type in [`FAILURE_WINDOW`].
const MAX_FAILURES: usize = 5;
const FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);
/// Used codes are remembered longer than any code is valid.
const USED_KEPT: Duration = Duration::from_secs(20 * 60);

/// The six digits for a child, minutes and slot.
pub fn digits(secret: &[u8], child_id: &str, minutes: u32, slot: i64) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let message = format!("familylinux-offline-code:v1:{child_id}:{minutes}:{slot}");
    let mac = hmac::sign(&key, message.as_bytes());
    let mac = mac.as_ref();
    let offset = usize::from(mac[31] & 0x0f);
    let value = (u32::from(mac[offset] & 0x7f) << 24)
        | (u32::from(mac[offset + 1]) << 16)
        | (u32::from(mac[offset + 2]) << 8)
        | u32::from(mac[offset + 3]);
    format!("{:06}", value % 1_000_000)
}

/// `30-482913` (spaces ignored, the dash may be a space) → minutes and digits.
pub fn parse(text: &str) -> Option<(u32, String)> {
    let cleaned: String = text
        .trim()
        .chars()
        .map(|c| if c == ' ' { '-' } else { c })
        .collect();
    let (minutes, digits) = cleaned.split_once('-')?;
    let digits: String = digits.chars().filter(|c| *c != '-').collect();
    let minutes: u32 = minutes.parse().ok()?;
    if !(MIN_MINUTES..=MAX_MINUTES).contains(&minutes)
        || digits.len() != 6
        || !digits.chars().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    Some((minutes, digits))
}

pub fn slot(unix_seconds: i64) -> i64 {
    unix_seconds.div_euclid(SLOT_SECONDS)
}

/// A redeemed code: for whom and how much.
/// Why a code was refused; the text is for the one typing it, in the policy's language.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeError {
    NoRules,
    NeedsWebsite,
    Wrong,
    TooMany,
}

impl CodeError {
    pub fn text(self, locale: &str) -> String {
        use familylinux_common::messages::Message;
        match self {
            CodeError::NoRules => Message::CodeNoRules,
            CodeError::NeedsWebsite => Message::CodeNeedsWebsite,
            CodeError::Wrong => Message::CodeWrong,
            CodeError::TooMany => Message::CodeTooMany,
        }
        .text(locale)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Redeemed {
    pub child_id: String,
    pub minutes: u32,
}

/// Checks codes: which were used, and who typed wrong ones.
#[derive(Debug, Default)]
pub struct Redeemer {
    used: Mutex<HashMap<(String, u32, i64), Instant>>,
    failures: Mutex<HashMap<u32, Vec<Instant>>>,
}

impl Redeemer {
    /// The code typed by `caller_uid` (`root`: may redeem for any child). The error is for the person typing.
    pub fn redeem(
        &self,
        policy: Option<&Policy>,
        caller_uid: u32,
        root: bool,
        text: &str,
        unix_now: i64,
        now: Instant,
    ) -> Result<Redeemed, CodeError> {
        let policy = policy.ok_or(CodeError::NoRules)?;
        let secret = policy
            .offline_override_secret
            .as_deref()
            .and_then(|s| data_encoding::BASE32_NOPAD.decode(s.trim().as_bytes()).ok())
            .ok_or(CodeError::NeedsWebsite)?;
        {
            let mut failures = self.failures.lock().unwrap_or_else(|e| e.into_inner());
            let recent = failures.entry(caller_uid).or_default();
            recent.retain(|t| now.duration_since(*t) < FAILURE_WINDOW);
            if recent.len() >= MAX_FAILURES {
                return Err(CodeError::TooMany);
            }
        }
        let wrong = || {
            let mut failures = self.failures.lock().unwrap_or_else(|e| e.into_inner());
            failures.entry(caller_uid).or_default().push(now);
            CodeError::Wrong
        };
        let Some((minutes, typed)) = parse(text) else {
            return Err(wrong());
        };
        let current = slot(unix_now);
        let children = policy
            .children
            .iter()
            .filter(|c| root || c.uids.contains(&caller_uid));
        for child in children {
            for slot in [current, current - 1, current + 1] {
                if digits(&secret, &child.child_id, minutes, slot) != typed {
                    continue;
                }
                let mut used = self.used.lock().unwrap_or_else(|e| e.into_inner());
                used.retain(|_, at| now.duration_since(*at) < USED_KEPT);
                let key = (child.child_id.clone(), minutes, slot);
                if used.contains_key(&key) {
                    drop(used);
                    return Err(wrong());
                }
                used.insert(key, now);
                return Ok(Redeemed {
                    child_id: child.child_id.clone(),
                    minutes,
                });
            }
        }
        Err(wrong())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use familylinux_common::policy::ChildPolicy;

    fn contract() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../../../../backend/src/test/resources/contract/offline-codes.json"
        ))
        .expect("test")
    }

    fn secret() -> Vec<u8> {
        let text = contract()["secret"].as_str().expect("test").to_owned();
        data_encoding::BASE32_NOPAD
            .decode(text.as_bytes())
            .expect("test")
    }

    #[test]
    fn the_same_codes_as_the_server() {
        let secret = secret();
        for case in contract()["cases"].as_array().expect("test") {
            let child = case["childId"].as_str().expect("test");
            let minutes = u32::try_from(case["minutes"].as_u64().expect("test")).expect("test");
            let slot = case["slot"].as_i64().expect("test");
            let code = format!("{minutes}-{}", digits(&secret, child, minutes, slot));
            assert_eq!(code, case["code"].as_str().expect("test"), "{case}");
        }
    }

    #[test]
    fn parsing() {
        assert_eq!(parse("30-482913"), Some((30, "482913".into())));
        assert_eq!(parse(" 30 482913 "), Some((30, "482913".into())));
        assert_eq!(parse("30-482-913"), Some((30, "482913".into())));
        assert_eq!(parse("30-48291"), None);
        assert_eq!(parse("3-482913"), None);
        assert_eq!(parse("300-482913"), None);
        assert_eq!(parse("abc"), None);
    }

    fn policy() -> Policy {
        let mut policy = Policy::new("Europe/Bratislava", "sk");
        policy.offline_override_secret = Some(contract()["secret"].as_str().expect("test").into());
        policy.children = vec![
            ChildPolicy::new("anna", vec![1001]),
            ChildPolicy::new("peter", vec![1002]),
        ];
        policy
    }

    /// 5_939_000 × 300 s, inside the contract's first slot.
    const NOW: i64 = 5_939_000 * SLOT_SECONDS + 10;

    #[test]
    fn redeeming() {
        let redeemer = Redeemer::default();
        let policy = policy();
        let now = Instant::now();
        // the contract's code for anna, typed by anna
        assert_eq!(
            redeemer.redeem(Some(&policy), 1001, false, "30-406413", NOW, now),
            Ok(Redeemed {
                child_id: "anna".into(),
                minutes: 30
            })
        );
        // once
        assert!(
            redeemer
                .redeem(Some(&policy), 1001, false, "30-406413", NOW, now)
                .is_err()
        );
        // the next slot's code also works now (clock difference); not for peter, but for root
        assert!(
            redeemer
                .redeem(Some(&policy), 1002, false, "30-265459", NOW, now)
                .is_err()
        );
        assert_eq!(
            redeemer
                .redeem(Some(&policy), 0, true, "30-265459", NOW, now)
                .map(|r| r.child_id),
            Ok("anna".into())
        );
        // too old: two slots later
        assert!(
            redeemer
                .redeem(
                    Some(&policy),
                    1001,
                    false,
                    "60-151735",
                    NOW + 2 * SLOT_SECONDS,
                    now
                )
                .is_err()
        );
    }

    #[test]
    fn guessing_is_limited() {
        let redeemer = Redeemer::default();
        let policy = policy();
        let now = Instant::now();
        for guess in 0..5 {
            assert!(
                redeemer
                    .redeem(
                        Some(&policy),
                        1001,
                        false,
                        &format!("30-00000{guess}"),
                        NOW,
                        now
                    )
                    .is_err()
            );
        }
        // even the right code waits now; another account does not
        assert_eq!(
            redeemer.redeem(Some(&policy), 1001, false, "60-151735", NOW, now),
            Err(CodeError::TooMany)
        );
        assert!(
            redeemer
                .redeem(
                    Some(&policy),
                    1001,
                    false,
                    "60-151735",
                    NOW,
                    now + FAILURE_WINDOW
                )
                .is_ok()
        );
    }

    #[test]
    fn standalone_has_no_codes() {
        let mut policy = policy();
        policy.offline_override_secret = None;
        let error = Redeemer::default()
            .redeem(Some(&policy), 1001, false, "30-406413", NOW, Instant::now())
            .expect_err("test");
        assert_eq!(error, CodeError::NeedsWebsite);
        assert!(error.text("sk").contains("pripojenom"));
    }
}
