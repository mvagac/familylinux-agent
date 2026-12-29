//! Browser policies (docs/network-filtering.md, "Closing the bypasses"; docs/browser-extension.md): the browsers'
//! own secure DNS (DNS-over-HTTPS) is turned off, so their lookups go through the system resolver and so through the
//! child's DNS proxy. The nft set of known DoH addresses stays as the second line, for browsers that ignore policies
//! (Flatpak) or for DoH services not on the list.
//!
//! With the browser extension in the package (`/usr/lib/familylinux/browser-host`) and `browser_extension` on, the
//! same policies also force-install the FamilyLinux extension, so that rules reach tabs that are already open and the
//! time per site is known: Firefox from the package's `.xpi` (in private windows too), the Chromium family from
//! familylinux.org (incognito turned off: extensions do not run there). The native messaging host's manifest
//! (`org.familylinux.browser`) is written next to each browser's policies.
//!
//! Browsers have no per-user policies: these hold for every account of the computer, the parents' too. So they are
//! written only while the policy has a child, and taken away when it has none (or with `browser_policies = false`
//! in agent.toml). Checked every minute and written again if they went missing. Removing the package takes them away
//! (`familylinux-agent --remove-browser-policies` from prerm).
//!
//! - Chromium family: a file of our own in each `…/policies/managed/` (Chrome, Chromium, Ubuntu's Chromium,
//!   Vivaldi, Brave, Edge) and in `…/native-messaging-hosts/`; the directories are made even for browsers not
//!   installed yet, so one installed later is covered at once.
//! - Firefox reads a single `/etc/firefox/policies/policies.json` (Mozilla's builds and Debian's ESR alike): the
//!   `DNSOverHTTPS` policy and our entry in `ExtensionSettings` are added to it, anything else in it is kept, and a
//!   file that is not valid JSON is left alone. Its native messaging hosts are in
//!   `/usr/lib/mozilla/native-messaging-hosts/`.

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
const FIREFOX_DNS: &str = "DNSOverHTTPS";
const FIREFOX_EXTENSIONS: &str = "ExtensionSettings";
const FIREFOX_HOSTS: &str = "usr/lib/mozilla/native-messaging-hosts";
const CHECK_EVERY: Duration = Duration::from_secs(60);

/// The extension's manifest, for its version and Chrome id.
const EXTENSION_MANIFEST: &str = include_str!("../../../browser/extension/manifest.json");
const FIREFOX_ID: &str = "browser@familylinux.org";
/// Where Chrome finds the extension and its updates (browser/build.py, deploy.sh --agent).
const CHROME_UPDATE_URL: &str = "https://familylinux.org/download/browser/updates.xml";
/// The native messaging host from the package; without it the extension is not installed.
const HOST: &str = "usr/lib/familylinux/browser-host";
const HOST_NAME: &str = "org.familylinux.browser";
/// The Firefox extension from the package, one file per version: Firefox installs a forced extension again only
/// when its address changes.
const XPI_DIR: &str = "usr/share/familylinux/browser";

/// Whether the children's browsers should have the extension (`crate::browser::unwatched`): the agent writes the
/// policies (root, `browser_policies`), the extension is wanted (`browser_extension`) and in the package.
pub fn extension_expected(state: &AgentState) -> bool {
    crate::procfs::own_uid() == Some(0)
        && state.config.browser_policies
        && state.config.browser_extension
        && Path::new("/").join(HOST).exists()
}

/// What the policies contain: secure DNS off always, the extension when it is in the package and wanted.
#[derive(Debug, Clone)]
pub struct Wanted {
    /// The extension's version (for the `.xpi`'s name) and Chrome id.
    extension: Option<(String, String)>,
    /// Incognito windows of the Chromium family stay (`chrome_incognito`); otherwise they are turned off with the
    /// extension, which does not run there.
    incognito: bool,
}

impl Wanted {
    /// The extension when `on` and the package has its host.
    pub fn new(root: &Path, on: bool) -> Self {
        let extension = (on && root.join(HOST).exists())
            .then(extension_identity)
            .flatten();
        Self {
            extension,
            incognito: false,
        }
    }

    /// Keeps the Chromium family's incognito windows (`chrome_incognito` in agent.toml).
    pub fn keep_incognito(mut self, keep: bool) -> Self {
        self.incognito = keep;
        self
    }

    fn xpi(&self, root: &Path) -> Option<String> {
        let (version, _) = self.extension.as_ref()?;
        let relative = format!("{XPI_DIR}/familylinux-{version}.xpi");
        root.join(&relative)
            .exists()
            .then(|| format!("file:///{relative}"))
    }
}

/// The extension's version and Chrome id (from the public key in its manifest).
fn extension_identity() -> Option<(String, String)> {
    let manifest: Value = serde_json::from_str(EXTENSION_MANIFEST).ok()?;
    let version = manifest["version"].as_str()?.to_owned();
    let key = data_encoding::BASE64
        .decode(manifest["key"].as_str()?.as_bytes())
        .ok()?;
    Some((version, chrome_id(&key)))
}

/// Chrome's extension id: the first 16 bytes of the key's SHA-256, each hex digit as a letter a-p.
fn chrome_id(public_key: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, public_key);
    digest.as_ref()[..16]
        .iter()
        .flat_map(|b| [b >> 4, b & 0xf])
        .map(|n| char::from(b'a' + n))
        .collect()
}

fn chromium_policy(wanted: &Wanted) -> Value {
    let mut policy = json!({ "DnsOverHttpsMode": "off" });
    if let Some((_, id)) = &wanted.extension {
        policy["ExtensionInstallForcelist"] = json!([format!("{id};{CHROME_UPDATE_URL}")]);
        // extensions do not run in incognito windows
        if !wanted.incognito {
            policy["IncognitoModeAvailability"] = json!(1);
        }
    }
    policy
}

fn firefox_dns() -> Value {
    json!({ "Enabled": false, "Locked": true })
}

fn firefox_extension(xpi: &str) -> Value {
    json!({ "installation_mode": "force_installed", "install_url": xpi, "private_browsing": true })
}

/// The native messaging host's manifest: Firefox names the extension by id, Chrome by origin.
fn host_manifest(firefox: bool, chrome_id: &str) -> String {
    let mut manifest = json!({
        "name": HOST_NAME,
        "description": "FamilyLinux: passes the extension's reports to the FamilyLinux agent",
        "path": format!("/{HOST}"),
        "type": "stdio",
    });
    if firefox {
        manifest["allowed_extensions"] = json!([FIREFOX_ID]);
    } else {
        manifest["allowed_origins"] = json!([format!("chrome-extension://{chrome_id}/")]);
    }
    format!("{manifest:#}\n")
}

/// The native messaging host directories, relative to `/`: Firefox's, then one per Chromium browser.
fn host_dirs() -> Vec<String> {
    std::iter::once(FIREFOX_HOSTS.to_owned())
        .chain(CHROMIUM_DIRS.iter().map(|dir| {
            let base = dir.trim_end_matches("/policies/managed");
            format!("{base}/native-messaging-hosts")
        }))
        .collect()
}

pub async fn run(state: Arc<AgentState>, mut shutdown: Shutdown) -> anyhow::Result<()> {
    if procfs::own_uid() != Some(0) {
        info!("not root: browser policies are left alone");
        shutdown.wait().await;
        return Ok(());
    }
    let mut changes = state.policy_changes.subscribe();
    loop {
        let on =
            state.config.browser_policies && state.policy().is_some_and(|p| !p.children.is_empty());
        let root = Path::new("/");
        let result = if on {
            let wanted = Wanted::new(root, state.config.browser_extension)
                .keep_incognito(state.config.chrome_incognito);
            apply(root, &wanted)
        } else {
            remove(root)
        };
        match result {
            Ok(changed) if !changed.is_empty() => {
                info!(?changed, on, "browser policies updated")
            }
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

/// Writes what is missing or different and takes away what is no longer wanted; the files changed.
pub fn apply(root: &Path, wanted: &Wanted) -> io::Result<Vec<PathBuf>> {
    let mut changed = Vec::new();
    let policy = format!("{:#}\n", chromium_policy(wanted));
    for dir in CHROMIUM_DIRS {
        let file = root.join(dir).join(CHROMIUM_FILE);
        if write_if_different(&file, &policy)? {
            changed.push(file);
        }
    }
    for (i, dir) in host_dirs().iter().enumerate() {
        let file = root.join(dir).join(format!("{HOST_NAME}.json"));
        match &wanted.extension {
            Some((_, id)) => {
                if write_if_different(&file, &host_manifest(i == 0, id))? {
                    changed.push(file);
                }
            }
            None => remove_file(root, dir, &file, &mut changed)?,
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
    let mut edited = false;
    if policies.get(FIREFOX_DNS) != Some(&firefox_dns()) {
        policies.insert(FIREFOX_DNS.into(), firefox_dns());
        edited = true;
    }
    let extension = wanted.xpi(root).map(|xpi| firefox_extension(&xpi));
    match (policies.get_mut(FIREFOX_EXTENSIONS), extension) {
        (Some(Value::Object(settings)), Some(entry)) => {
            if settings.get(FIREFOX_ID) != Some(&entry) {
                settings.insert(FIREFOX_ID.into(), entry);
                edited = true;
            }
        }
        (Some(_), Some(_)) => {
            warn!(path = %file.display(), "\"ExtensionSettings\" is not an object, the extension left out")
        }
        (None, Some(entry)) => {
            policies.insert(FIREFOX_EXTENSIONS.into(), json!({ FIREFOX_ID: entry }));
            edited = true;
        }
        (_, None) => edited |= remove_firefox_extension(policies),
    }
    if edited {
        fs::create_dir_all(file.parent().expect("a parent"))?;
        write_atomically(&file, &format!("{:#}\n", Value::Object(document)))?;
        changed.push(file);
    }
    Ok(changed)
}

/// Takes our policies away (the files changed): our own files, and in Firefox's file only our policy and our
/// extension (the file too when nothing else is left in it). Directories left empty are removed, up to the browser's
/// own.
pub fn remove(root: &Path) -> io::Result<Vec<PathBuf>> {
    let mut changed = Vec::new();
    for dir in CHROMIUM_DIRS {
        remove_file(root, dir, &root.join(dir).join(CHROMIUM_FILE), &mut changed)?;
    }
    for dir in host_dirs() {
        let file = root.join(&dir).join(format!("{HOST_NAME}.json"));
        remove_file(root, &dir, &file, &mut changed)?;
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
    let mut edited = remove_firefox_extension(policies);
    // a secure-DNS policy that is not ours (someone set their own) is kept
    if policies.get(FIREFOX_DNS) == Some(&firefox_dns()) {
        policies.remove(FIREFOX_DNS);
        edited = true;
    }
    if !edited {
        return Ok(changed);
    }
    if policies.is_empty() && document.len() == 1 {
        fs::remove_file(&file)?;
        remove_empty_dirs(root, "etc/firefox/policies");
    } else {
        write_atomically(&file, &format!("{:#}\n", Value::Object(document)))?;
    }
    changed.push(file);
    Ok(changed)
}

/// Removes our entry from Firefox's `ExtensionSettings` (and the policy when nothing else is left); whether it did.
fn remove_firefox_extension(policies: &mut Map<String, Value>) -> bool {
    let Some(Value::Object(settings)) = policies.get_mut(FIREFOX_EXTENSIONS) else {
        return false;
    };
    if settings.remove(FIREFOX_ID).is_none() {
        return false;
    }
    if settings.is_empty() {
        policies.remove(FIREFOX_EXTENSIONS);
    }
    true
}

/// Writes `text` unless the file has it already; whether it wrote.
fn write_if_different(file: &Path, text: &str) -> io::Result<bool> {
    if fs::read_to_string(file).ok().as_deref() == Some(text) {
        return Ok(false);
    }
    fs::create_dir_all(file.parent().expect("a parent"))?;
    write_atomically(file, text)?;
    Ok(true)
}

/// Removes one of our files and the directories left empty.
fn remove_file(root: &Path, dir: &str, file: &Path, changed: &mut Vec<PathBuf>) -> io::Result<()> {
    match fs::remove_file(file) {
        Ok(()) => {
            changed.push(file.to_owned());
            remove_empty_dirs(root, dir);
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Removes `dir` and its parents while they are empty, but never the system's own directories.
fn remove_empty_dirs(root: &Path, dir: &str) {
    let mut current = Some(Path::new(dir));
    while let Some(relative) = current {
        if matches!(
            relative.to_str(),
            Some("" | "etc" | "etc/opt" | "usr" | "usr/lib")
        ) {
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
        fs::create_dir_all(dir.join("usr/lib")).expect("test files");
        dir
    }

    /// The package's host and `.xpi` in a test root.
    fn with_extension(root: &Path) -> Wanted {
        let (version, _) = extension_identity().expect("the manifest");
        fs::create_dir_all(root.join(XPI_DIR)).expect("test files");
        fs::create_dir_all(root.join("usr/lib/familylinux")).expect("test files");
        fs::write(root.join(HOST), "#!/bin/sh\n").expect("test files");
        fs::write(
            root.join(format!("{XPI_DIR}/familylinux-{version}.xpi")),
            "xpi",
        )
        .expect("test files");
        Wanted::new(root, true)
    }

    fn json_at(root: &Path, file: &str) -> Value {
        serde_json::from_str(&fs::read_to_string(root.join(file)).expect("test files"))
            .expect("test files")
    }

    fn firefox(root: &Path) -> Value {
        json_at(root, FIREFOX_FILE)
    }

    #[test]
    fn the_chrome_id_comes_from_the_manifests_key() {
        let (version, id) = extension_identity().expect("the manifest");
        assert!(!version.is_empty());
        assert_eq!(id.len(), 32);
        assert!(id.bytes().all(|b| (b'a'..=b'p').contains(&b)));
        // the id browser/host/org.familylinux.browser.chrome.json allows
        assert!(
            include_str!("../../../browser/host/org.familylinux.browser.chrome.json")
                .contains(&format!("chrome-extension://{id}/"))
        );
    }

    #[test]
    fn written_once_then_removed_without_a_trace() {
        let root = root("fresh");
        let wanted = Wanted::new(&root, true);
        assert!(wanted.extension.is_none(), "no host in the package");
        let changed = apply(&root, &wanted).expect("test files");
        assert_eq!(changed.len(), CHROMIUM_DIRS.len() + 1);
        assert_eq!(
            json_at(&root, "etc/opt/chrome/policies/managed/familylinux.json"),
            json!({"DnsOverHttpsMode": "off"})
        );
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
        assert!(apply(&root, &wanted).expect("test files").is_empty());
        fs::remove_file(root.join("etc/brave/policies/managed/familylinux.json"))
            .expect("test files");
        assert_eq!(apply(&root, &wanted).expect("test files").len(), 1);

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
    fn the_extension_is_installed_and_taken_away() {
        let root = root("extension");
        let wanted = with_extension(&root);
        let (version, id) = wanted.extension.clone().expect("the extension");
        let changed = apply(&root, &wanted).expect("test files");
        // the policies, Firefox's file and a host manifest per browser
        assert_eq!(changed.len(), 2 * CHROMIUM_DIRS.len() + 2);
        assert_eq!(
            json_at(&root, "etc/opt/chrome/policies/managed/familylinux.json"),
            json!({
                "DnsOverHttpsMode": "off",
                "ExtensionInstallForcelist": [format!("{id};{CHROME_UPDATE_URL}")],
                "IncognitoModeAvailability": 1,
            })
        );
        assert_eq!(
            firefox(&root)["policies"]["ExtensionSettings"],
            json!({FIREFOX_ID: {
                "installation_mode": "force_installed",
                "install_url": format!("file:///usr/share/familylinux/browser/familylinux-{version}.xpi"),
                "private_browsing": true,
            }})
        );
        let host = json_at(
            &root,
            "usr/lib/mozilla/native-messaging-hosts/org.familylinux.browser.json",
        );
        assert_eq!(host["allowed_extensions"], json!([FIREFOX_ID]));
        assert_eq!(host["path"], "/usr/lib/familylinux/browser-host");
        let host = json_at(
            &root,
            "etc/opt/chrome/native-messaging-hosts/org.familylinux.browser.json",
        );
        assert_eq!(
            host["allowed_origins"],
            json!([format!("chrome-extension://{id}/")])
        );
        assert!(apply(&root, &wanted).expect("test files").is_empty());

        // chrome_incognito = true: the extension stays, incognito comes back
        let changed = apply(&root, &wanted.clone().keep_incognito(true)).expect("test files");
        assert_eq!(changed.len(), CHROMIUM_DIRS.len());
        let chrome = json_at(&root, "etc/opt/chrome/policies/managed/familylinux.json");
        assert!(chrome.get("IncognitoModeAvailability").is_none());
        assert!(chrome.get("ExtensionInstallForcelist").is_some());
        apply(&root, &wanted).expect("test files");

        // turned off (browser_extension = false): only secure DNS stays
        let off = Wanted::new(&root, false);
        let changed = apply(&root, &off).expect("test files");
        assert_eq!(changed.len(), 2 * CHROMIUM_DIRS.len() + 2);
        assert_eq!(
            firefox(&root),
            json!({"policies": {"DNSOverHTTPS": {"Enabled": false, "Locked": true}}})
        );
        assert!(!root.join("usr/lib/mozilla").exists());
        assert!(!root.join("etc/opt/chrome/native-messaging-hosts").exists());

        // removing the package takes everything away
        apply(&root, &wanted).expect("test files");
        remove(&root).expect("test files");
        assert!(!root.join("etc/firefox").exists());
        assert!(!root.join("etc/opt/chrome").exists());
        assert!(!root.join("usr/lib/mozilla").exists());
    }

    #[test]
    fn someone_elses_firefox_policies_are_kept() {
        let root = root("merge");
        let wanted = with_extension(&root);
        fs::create_dir_all(root.join("etc/firefox/policies")).expect("test files");
        fs::write(
            root.join(FIREFOX_FILE),
            r#"{"policies": {"DisableTelemetry": true, "DNSOverHTTPS": {"Enabled": true},
                "ExtensionSettings": {"uBlock0@raymondhill.net": {"installation_mode": "normal_installed"}}}, "x": 1}"#,
        )
        .expect("test files");
        // another browser's own policy file stays too
        fs::create_dir_all(root.join("etc/opt/chrome/policies/managed")).expect("test files");
        fs::write(
            root.join("etc/opt/chrome/policies/managed/school.json"),
            "{}",
        )
        .expect("test files");

        apply(&root, &wanted).expect("test files");
        let policies = &firefox(&root)["policies"];
        assert_eq!(policies["DisableTelemetry"], true);
        assert_eq!(
            policies["DNSOverHTTPS"],
            json!({"Enabled": false, "Locked": true})
        );
        let settings = policies["ExtensionSettings"].as_object().expect("settings");
        assert_eq!(settings.len(), 2);
        assert!(settings.contains_key("uBlock0@raymondhill.net"));

        remove(&root).expect("test files");
        assert_eq!(
            firefox(&root),
            json!({"policies": {"DisableTelemetry": true,
                    "ExtensionSettings": {"uBlock0@raymondhill.net": {"installation_mode": "normal_installed"}}},
                   "x": 1})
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
        let changed = apply(&root, &Wanted::new(&root, true)).expect("test files");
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
