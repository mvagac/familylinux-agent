//! Browser policies (docs/network-filtering.md, "Closing the bypasses"): the browsers' own secure DNS
//! (DNS-over-HTTPS) is turned off, so their lookups go through the system resolver and so through the child's
//! DNS proxy. The nft set of known DoH addresses stays as the second line, for browsers that ignore policies
//! (Flatpak) or for DoH services not on the list.
//!
//! Browsers have no per-user policies: these hold for every account of the computer, the parents' too. So they are
//! written only while the policy has a child, and taken away when it has none (or with `browser_policies = false`
//! in agent.toml). Checked every minute and written again if they went missing. Removing the package takes them away
//! (`familylinux-agent --remove-browser-policies` from prerm).
//!
//! - Chromium family: a file of our own in each `…/policies/managed/` (Chrome, Chromium, Ubuntu's Chromium,
//!   Vivaldi, Brave, Edge); the directories are made even for browsers not installed yet, so one installed later is
//!   covered at once.
//! - Firefox reads a single `/etc/firefox/policies/policies.json` (Mozilla's builds and Debian's ESR alike): the
//!   `DNSOverHTTPS` policy is added to it, anything else in it is kept, and a file that is not valid JSON is left
//!   alone.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Map, Value, json};
use tracing::{info, warn};

use crate::procfs;
use crate::state::{AgentState, Shutdown};

/// The managed-policy directories of Chromium-based browsers, relative to `/`.
const CHROMIUM_DIRS: &[&str] = &[
    "etc/opt/chrome/policies/managed",
    "etc/chromium/policies/managed",
    "etc/chromium-browser/policies/managed",
    "etc/vivaldi/policies/managed",
    "etc/brave/policies/managed",
    "etc/opt/edge/policies/managed",
];
const CHROMIUM_FILE: &str = "familylinux.json";
const FIREFOX_FILE: &str = "etc/firefox/policies/policies.json";
const FIREFOX_KEY: &str = "DNSOverHTTPS";
const CHECK_EVERY: Duration = Duration::from_secs(60);

fn chromium_policy() -> Value {
    json!({ "DnsOverHttpsMode": "off" })
}

fn firefox_policy() -> Value {
    json!({ "Enabled": false, "Locked": true })
}

pub async fn run(state: Arc<AgentState>, mut shutdown: Shutdown) -> anyhow::Result<()> {
    if procfs::own_uid() != Some(0) {
        info!("not root: browser policies are left alone");
        shutdown.wait().await;
        return Ok(());
    }
    let mut changes = state.policy_changes.subscribe();
    loop {
        let wanted =
            state.config.browser_policies && state.policy().is_some_and(|p| !p.children.is_empty());
        let root = Path::new("/");
        let result = if wanted { apply(root) } else { remove(root) };
        match result {
            Ok(changed) if !changed.is_empty() => info!(
                ?changed,
                wanted, "browser policies (secure DNS off) updated"
            ),
            Ok(_) => {}
            Err(e) => warn!(error = %e, "cannot update the browser policies"),
        }
        tokio::select! {
            _ = shutdown.wait() => return Ok(()),
            changed = changes.changed() => if changed.is_err() { return Ok(()) },
            _ = tokio::time::sleep(CHECK_EVERY) => {}
        }
    }
}

/// Writes what is missing or different; the files changed.
pub fn apply(root: &Path) -> io::Result<Vec<PathBuf>> {
    let mut changed = Vec::new();
    let wanted = format!("{:#}\n", chromium_policy());
    for dir in CHROMIUM_DIRS {
        let file = root.join(dir).join(CHROMIUM_FILE);
        if fs::read_to_string(&file).ok().as_deref() != Some(wanted.as_str()) {
            fs::create_dir_all(root.join(dir))?;
            write_atomically(&file, &wanted)?;
            changed.push(file);
        }
    }
    let file = root.join(FIREFOX_FILE);
    let mut document = match fs::read_to_string(&file) {
        Ok(text) => match serde_json::from_str::<Value>(&text) {
            Ok(Value::Object(map)) => map,
            _ => {
                warn!(path = %file.display(), "not valid policies JSON, left alone");
                return Ok(changed);
            }
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => Map::new(),
        Err(e) => return Err(e),
    };
    let policies = document
        .entry("policies")
        .or_insert_with(|| Value::Object(Map::new()));
    let Value::Object(policies) = policies else {
        warn!(path = %file.display(), "\"policies\" is not an object, left alone");
        return Ok(changed);
    };
    if policies.get(FIREFOX_KEY) != Some(&firefox_policy()) {
        policies.insert(FIREFOX_KEY.into(), firefox_policy());
        fs::create_dir_all(file.parent().expect("a parent"))?;
        write_atomically(&file, &format!("{:#}\n", Value::Object(document)))?;
        changed.push(file);
    }
    Ok(changed)
}

/// Takes our policies away (the files changed): our own files, and in Firefox's file only our policy (the file
/// too when nothing else is left in it). Directories left empty are removed, up to the browser's own.
pub fn remove(root: &Path) -> io::Result<Vec<PathBuf>> {
    let mut changed = Vec::new();
    for dir in CHROMIUM_DIRS {
        let file = root.join(dir).join(CHROMIUM_FILE);
        match fs::remove_file(&file) {
            Ok(()) => {
                changed.push(file);
                remove_empty_dirs(root, dir);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    let file = root.join(FIREFOX_FILE);
    let Ok(text) = fs::read_to_string(&file) else {
        return Ok(changed);
    };
    let Ok(Value::Object(mut document)) = serde_json::from_str::<Value>(&text) else {
        return Ok(changed);
    };
    let Some(Value::Object(policies)) = document.get_mut("policies") else {
        return Ok(changed);
    };
    if policies.get(FIREFOX_KEY) != Some(&firefox_policy()) {
        // not ours (someone set their own): kept
        return Ok(changed);
    }
    policies.remove(FIREFOX_KEY);
    if policies.is_empty() && document.len() == 1 {
        fs::remove_file(&file)?;
        remove_empty_dirs(root, "etc/firefox/policies");
    } else {
        write_atomically(&file, &format!("{:#}\n", Value::Object(document)))?;
    }
    changed.push(file);
    Ok(changed)
}

/// Removes `dir` and its parents while they are empty, but never `etc` or `etc/opt` themselves.
fn remove_empty_dirs(root: &Path, dir: &str) {
    let mut current = Some(Path::new(dir));
    while let Some(relative) = current {
        if matches!(relative.to_str(), Some("" | "etc" | "etc/opt")) {
            break;
        }
        // fails (and stops) when not empty
        if fs::remove_dir(root.join(relative)).is_err() {
            break;
        }
        current = relative.parent();
    }
}

/// Readable by everyone (the browsers run as the users), replaced in one step.
fn write_atomically(file: &Path, text: &str) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let temporary = file.with_extension("familylinux-new");
    fs::write(&temporary, text)?;
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o644))?;
    fs::rename(&temporary, file)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("familylinux-browser-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/opt")).expect("test files");
        dir
    }

    fn firefox(root: &Path) -> Value {
        serde_json::from_str(&fs::read_to_string(root.join(FIREFOX_FILE)).expect("test files"))
            .expect("test files")
    }

    #[test]
    fn written_once_then_removed_without_a_trace() {
        let root = root("fresh");
        let changed = apply(&root).expect("test files");
        assert_eq!(changed.len(), CHROMIUM_DIRS.len() + 1);
        let chrome: Value = serde_json::from_str(
            &fs::read_to_string(root.join("etc/opt/chrome/policies/managed/familylinux.json"))
                .expect("test files"),
        )
        .expect("test files");
        assert_eq!(chrome, json!({"DnsOverHttpsMode": "off"}));
        assert_eq!(
            firefox(&root),
            json!({"policies": {"DNSOverHTTPS": {"Enabled": false, "Locked": true}}})
        );
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(root.join(FIREFOX_FILE))
            .expect("test files")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o644);

        // nothing to do the second time; a removed file comes back
        assert!(apply(&root).expect("test files").is_empty());
        fs::remove_file(root.join("etc/brave/policies/managed/familylinux.json"))
            .expect("test files");
        assert_eq!(apply(&root).expect("test files").len(), 1);

        assert_eq!(
            remove(&root).expect("test files").len(),
            CHROMIUM_DIRS.len() + 1
        );
        // only etc and etc/opt are left
        let mut left: Vec<_> = fs::read_dir(root.join("etc"))
            .expect("test files")
            .map(|e| {
                e.expect("test files")
                    .file_name()
                    .into_string()
                    .expect("test files")
            })
            .collect();
        left.sort();
        assert_eq!(left, ["opt"]);
        assert_eq!(
            fs::read_dir(root.join("etc/opt"))
                .expect("test files")
                .count(),
            0
        );
        assert!(remove(&root).expect("test files").is_empty());
    }

    #[test]
    fn someone_elses_firefox_policies_are_kept() {
        let root = root("merge");
        fs::create_dir_all(root.join("etc/firefox/policies")).expect("test files");
        fs::write(
            root.join(FIREFOX_FILE),
            r#"{"policies": {"DisableTelemetry": true, "DNSOverHTTPS": {"Enabled": true}}, "x": 1}"#,
        )
        .expect("test files");
        // another browser's own policy file stays too
        fs::create_dir_all(root.join("etc/opt/chrome/policies/managed")).expect("test files");
        fs::write(
            root.join("etc/opt/chrome/policies/managed/school.json"),
            "{}",
        )
        .expect("test files");

        apply(&root).expect("test files");
        assert_eq!(
            firefox(&root),
            json!({"policies": {"DisableTelemetry": true,
                    "DNSOverHTTPS": {"Enabled": false, "Locked": true}}, "x": 1})
        );
        remove(&root).expect("test files");
        assert_eq!(
            firefox(&root),
            json!({"policies": {"DisableTelemetry": true}, "x": 1})
        );
        assert!(
            root.join("etc/opt/chrome/policies/managed/school.json")
                .exists()
        );
    }

    #[test]
    fn a_broken_firefox_file_is_left_alone() {
        let root = root("broken");
        fs::create_dir_all(root.join("etc/firefox/policies")).expect("test files");
        fs::write(root.join(FIREFOX_FILE), "{ not json").expect("test files");
        let changed = apply(&root).expect("test files");
        assert_eq!(changed.len(), CHROMIUM_DIRS.len());
        assert_eq!(
            fs::read_to_string(root.join(FIREFOX_FILE)).expect("test files"),
            "{ not json"
        );
        remove(&root).expect("test files");
        assert_eq!(
            fs::read_to_string(root.join(FIREFOX_FILE)).expect("test files"),
            "{ not json"
        );
    }
}
