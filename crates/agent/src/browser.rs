//! The browser extension (docs/browser-extension.md): the extension in the child's browser reports the site of the
//! tab in front and the sites of every open tab, through `familylinux browser-host` running as the child. The agent
//! answers which of them the child's rules block now (the same decision as the DNS proxy), so that a tab opened long
//! ago is blocked too, and keeps which site is in front of which browser, for the time per site
//! (`crate::accounting`).
//!
//! Only host names, never URLs or page content. Who the child is comes from the socket (SO_PEERCRED), not from the
//! extension; which browser it is, from the host's parent process (the browser starts the host).

use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use familylinux_common::clock;
use familylinux_common::ipc::{IpcResponse, MAX_BROWSER_SITES};
use tracing::debug;

use crate::dns::{self, Filter, NOT_ON_WHITELIST, Verdict};
use crate::state::AgentState;
use crate::store::site_of;

/// A report older than this no longer counts (the extension reports every 15 s): a browser that stopped
/// reporting (closed, frozen) does not keep a site counting.
const FRESH: Duration = Duration::from_secs(40);
/// How far up from the host the browser's process is looked for.
const ANCESTORS: usize = 4;

/// The site in front of one of a child's browsers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Front {
    /// The browser app (`crate::processes`), as in the report's app list.
    pub app_id: String,
    /// The site (`youtube.com`: subdomains joined, `crate::store::site_of`).
    pub site: String,
}

/// The site in front of each child's browsers, and when it was last reported.
#[derive(Debug, Default)]
pub struct Fronts {
    /// (child, browser app) → (site, last report).
    by_browser: Mutex<HashMap<(String, String), (String, Instant)>>,
}

impl Fronts {
    /// Records what a browser has in front (`None`: nothing: not in focus, idle, not a website); whether it changed.
    fn update(&self, child_id: &str, app_id: &str, site: Option<&str>, now: Instant) -> bool {
        let mut fronts = self.by_browser.lock().unwrap_or_else(|e| e.into_inner());
        let key = (child_id.to_owned(), app_id.to_owned());
        let before = match site {
            Some(site) => fronts.insert(key, (site.to_owned(), now)),
            None => fronts.remove(&key),
        };
        before.map(|(s, _)| s).as_deref() != site
    }

    /// The site in front for the child now: of the browser that reported it last, if that is recent.
    pub fn current(&self, child_id: &str, now: Instant) -> Option<Front> {
        let fronts = self.by_browser.lock().unwrap_or_else(|e| e.into_inner());
        fronts
            .iter()
            .filter(|((child, _), (_, at))| {
                child == child_id && now.saturating_duration_since(*at) < FRESH
            })
            .max_by_key(|(_, (_, at))| *at)
            .map(|((_, app_id), (site, _))| Front {
                app_id: app_id.clone(),
                site: site.clone(),
            })
    }
}

/// The answer to `IpcRequest::Browser` from `uid` (the host's process `pid`).
pub fn answer(
    state: &AgentState,
    uid: Option<u32>,
    pid: Option<u32>,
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
    match browser_app(state, uid, pid) {
        Some(app_id) => {
            let site = active.as_deref().map(site_of);
            if state
                .browser
                .update(&child.child_id, &app_id, site.as_deref(), Instant::now())
            {
                debug!(child = %child.child_id, app = %app_id, ?site, "browser: in front");
            }
        }
        None => {
            debug!(child = %child.child_id, ?pid, "browser: which browser is not known, the site not counted")
        }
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

/// The browser app the host runs under: the app of the host's process or of its parents (the browser starts it),
/// else the only browser the child has running.
fn browser_app(state: &AgentState, uid: u32, pid: Option<u32>) -> Option<String> {
    let apps = state.apps.borrow();
    let mine = apps.get(&uid)?;
    let app_of = |pid: u32| mine.values().find(|a| a.pids.contains(&pid));
    let mut current = pid;
    for _ in 0..=ANCESTORS {
        let Some(pid) = current.filter(|p| *p > 1) else {
            break;
        };
        if let Some(app) = app_of(pid) {
            return Some(app.id.clone());
        }
        current = crate::procfs::read(Path::new("/proc"), pid)
            .ok()
            .map(|p| p.ppid);
    }
    let mut browsers = mine.values().filter(|a| a.category == "browser");
    match (browsers.next(), browsers.next()) {
        (Some(only), None) => Some(only.id.clone()),
        _ => None,
    }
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

    /// The child (uid 1001) runs Firefox (pids 500, 501) and a game.
    fn with_apps(state: &AgentState) {
        use crate::processes::RunningApp;
        let app = |id: &str, category: &str, pids: &[u32]| RunningApp {
            id: id.into(),
            name: id.into(),
            category: category.into(),
            pids: pids.iter().copied().collect(),
            since: Instant::now(),
        };
        let mut apps = std::collections::BTreeMap::new();
        apps.insert(
            1001,
            std::collections::BTreeMap::from([
                (
                    "desktop:firefox".to_owned(),
                    app("desktop:firefox", "browser", &[500, 501]),
                ),
                (
                    "app:minecraft".to_owned(),
                    app("app:minecraft", "game", &[600]),
                ),
            ]),
        );
        state.apps.send_replace(apps);
    }

    #[test]
    fn open_tabs_of_a_blocked_site_are_named() {
        let state = state("block");
        let answer = answer(
            &state,
            Some(1001),
            None,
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
        let answer = answer(&state, Some(1000), None, None, vec!["tiktok.com".into()]);
        assert!(blocked(answer).is_empty());
        assert!(state.browser.by_browser.lock().expect("lock").is_empty());
    }

    #[test]
    fn the_site_in_front_counts_for_the_browser_that_reports_it() {
        let state = state("front");
        with_apps(&state);
        // the host is one of Firefox's processes
        answer(
            &state,
            Some(1001),
            Some(501),
            Some("www.youtube.com".into()),
            vec![],
        );
        assert_eq!(
            state.browser.current("c1", Instant::now()),
            Some(Front {
                app_id: "desktop:firefox".into(),
                site: "youtube.com".into()
            })
        );
        // the browser in the background: nothing in front
        answer(
            &state,
            Some(1001),
            Some(501),
            None,
            vec!["youtube.com".into()],
        );
        assert_eq!(state.browser.current("c1", Instant::now()), None);
    }

    #[test]
    fn an_unknown_host_process_falls_back_to_the_only_browser() {
        let state = state("fallback");
        with_apps(&state);
        assert_eq!(
            browser_app(&state, 1001, None).as_deref(),
            Some("desktop:firefox")
        );
        assert_eq!(browser_app(&state, 1002, Some(500)), None);
    }

    #[test]
    fn a_report_goes_stale_and_the_latest_browser_wins() {
        let fronts = Fronts::default();
        let start = Instant::now();
        assert!(fronts.update("c1", "firefox", Some("a.org"), start));
        assert!(!fronts.update("c1", "firefox", Some("a.org"), start));
        let later = start + Duration::from_secs(5);
        assert!(fronts.update("c1", "chrome", Some("b.org"), later));
        assert_eq!(
            fronts.current("c1", later).map(|f| f.app_id),
            Some("chrome".to_owned())
        );
        assert_eq!(fronts.current("c2", later), None);
        assert_eq!(fronts.current("c1", later + FRESH), None);
    }
}
