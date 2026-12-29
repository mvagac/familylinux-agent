//! The browser extension (docs/browser-extension.md, spike): the extension in the child's browser reports the site of
//! the tab in front and the sites of every open tab, through `familylinux browser-host` running as the child. The
//! agent answers which of them the child's rules block now (the same decision as the DNS proxy), so that a tab opened
//! long ago is blocked too, and keeps which site is in front for how long.
//!
//! Only host names, never URLs or page content. Who the child is comes from the socket (SO_PEERCRED), not from the
//! extension.

use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;
use std::time::Instant;

use familylinux_common::clock;
use familylinux_common::ipc::{IpcResponse, MAX_BROWSER_SITES};
use tracing::debug;

use crate::dns::{self, Filter, NOT_ON_WHITELIST, Verdict};
use crate::state::AgentState;

/// The site in front of a child's browser, and since when.
#[derive(Debug, Default)]
pub struct Fronts {
    by_child: Mutex<HashMap<String, (String, Instant)>>,
}

impl Fronts {
    /// Records the site in front (`None`: none); returns the site that was in front before and for how long, when
    /// it changed.
    fn update(
        &self,
        child_id: &str,
        site: Option<&str>,
        now: Instant,
    ) -> Option<(String, std::time::Duration)> {
        let mut fronts = self.by_child.lock().unwrap_or_else(|e| e.into_inner());
        let same = fronts.get(child_id).map(|(s, _)| s.as_str()) == site;
        if same {
            return None;
        }
        let before = match site {
            Some(site) => fronts.insert(child_id.to_owned(), (site.to_owned(), now)),
            None => fronts.remove(child_id),
        };
        before.map(|(s, since)| (s, now.saturating_duration_since(since)))
    }
}

/// The answer to `IpcRequest::Browser` from `uid`.
pub fn answer(
    state: &AgentState,
    uid: Option<u32>,
    active: Option<String>,
    open: Vec<String>,
) -> IpcResponse {
    let Some(uid) = uid else {
        return IpcResponse::Error {
            message: "unknown caller".into(),
            code: None,
        };
    };
    let Some(policy) = state.policy() else {
        return IpcResponse::Browser { blocked: vec![] };
    };
    // not a child (a parent's browser): nothing is blocked and nothing is kept
    let Some(child) = policy.child_of_uid(uid) else {
        return IpcResponse::Browser { blocked: vec![] };
    };
    let active = active.as_deref().and_then(clean);
    if let Some((site, used)) =
        state
            .browser
            .update(&child.child_id, active.as_deref(), Instant::now())
    {
        debug!(child = %child.child_id, %site, seconds = used.as_secs(), "browser: site no longer in front");
    }
    let names: BTreeSet<String> = open
        .iter()
        .filter_map(|n| clean(n))
        .chain(active)
        .take(MAX_BROWSER_SITES)
        .collect();
    let filter = Filter::new(child, dns::server_host(state).as_deref());
    let (day, time) = clock::day_and_time();
    let internet = child.internet.allowed_at(day, time);
    let open = names.len();
    let blocked: Vec<String> = names
        .into_iter()
        .filter(|name| match filter.decide(name, internet) {
            Verdict::Block(NOT_ON_WHITELIST) => !state.learn(&child.child_id, name),
            Verdict::Block(_) => true,
            _ => false,
        })
        .collect();
    debug!(child = %child.child_id, open, ?blocked, "browser: report");
    IpcResponse::Browser { blocked }
}

/// A host name as the DNS proxy sees it, or `None` for anything else (an IP address is let through: the network
/// rules handle it).
fn clean(name: &str) -> Option<String> {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    let valid = !name.is_empty()
        && name.len() <= 253
        && name.contains('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        && !name.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    valid.then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use familylinux_common::config::AgentConfig;
    use familylinux_common::policy::Policy;

    fn state(dir: &str) -> AgentState {
        let mut policy =
            Policy::from_json(include_str!("../../../examples/policy.json")).expect("example");
        // the internet always on, so that the test does not depend on the time of day
        policy.children[0].internet = Default::default();
        let state_dir =
            std::env::temp_dir().join(format!("fl-browser-{dir}-{}", std::process::id()));
        AgentState::new(
            AgentConfig {
                state_dir,
                ..Default::default()
            },
            Some(policy),
        )
    }

    fn blocked(response: IpcResponse) -> Vec<String> {
        match response {
            IpcResponse::Browser { blocked } => blocked,
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn open_tabs_of_a_blocked_site_are_named() {
        let state = state("block");
        let answer = answer(
            &state,
            Some(1001),
            Some("www.wikipedia.org".into()),
            vec![
                "m.TikTok.com.".into(),
                "www.wikipedia.org".into(),
                "192.168.1.2".into(),
                "not a name".into(),
            ],
        );
        assert_eq!(blocked(answer), ["m.tiktok.com"]);
    }

    #[test]
    fn a_parent_is_not_watched() {
        let state = state("parent");
        let answer = answer(&state, Some(1000), None, vec!["tiktok.com".into()]);
        assert!(blocked(answer).is_empty());
        assert!(state.browser.by_child.lock().expect("lock").is_empty());
    }

    #[test]
    fn the_site_in_front_is_timed() {
        let fronts = Fronts::default();
        let start = Instant::now();
        assert_eq!(fronts.update("c1", Some("a.org"), start), None);
        assert_eq!(
            fronts.update(
                "c1",
                Some("a.org"),
                start + std::time::Duration::from_secs(5)
            ),
            None
        );
        let (site, used) = fronts
            .update("c1", None, start + std::time::Duration::from_secs(30))
            .expect("changed");
        assert_eq!((site.as_str(), used.as_secs()), ("a.org", 30));
        assert_eq!(fronts.update("c1", None, start), None);
    }
}
