//! Which app a process belongs to.
//!
//! In order, the first that applies:
//! 1. the policy's **app catalog** (exe, comm, cmdline regex), e.g. Minecraft is `java … net.minecraft`;
//! 2. **Steam** (`reaper SteamLaunch AppId=N`, or a path in `steamapps/common/<game>/`) and **Wine** (`*.exe`);
//! 3. the **cgroup scope** desktops create for launched apps (`app-gnome-firefox-123.scope`,
//!    `app-org.kde.dolphin@x.service`, `app-flatpak-…`, `snap.<name>.…`);
//! 4. the **`.desktop` file** whose `Exec=` runs this executable;
//! 5. otherwise the app of the parent process (helpers of an app belong to it).
//!
//! Background services of the user (`session.slice`, `background.slice`) are never apps, and neither are
//! programs running hidden in the background ([`Identifier::is_background`]): a GNOME app started as a service
//! (`--gapplication-service`, e.g. GNOME Software's update checks at every login) or a login autostart entry
//! hidden from the menu (`NoDisplay=true` in `/etc/xdg/autostart`, `~/.config/autostart`). Autostart entries
//! that are apps (Steam, Discord) stay apps.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use familylinux_common::policy::{AppDefinition, MatchRule};
use regex::Regex;
use tracing::warn;

use crate::procfs::ProcInfo;

/// FamilyLinux's own program (the package's `familylinux`; root's, so a child cannot name a game like it).
const OWN_PROGRAM: &str = "/usr/bin/familylinux";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct App {
    /// e.g. `minecraft`, `steam:570`, `desktop:firefox`, `wine:game.exe`
    pub id: String,
    pub name: String,
    /// `game`, `browser`, `education`, `communication`, `media`, `productivity`, `system`, `other`
    pub category: String,
    pub source: Source,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Source {
    /// Weakest: the parent's app.
    Inherited,
    Desktop,
    Cgroup,
    Wine,
    Steam,
    Catalog,
}

pub struct Identifier {
    catalog: Vec<(AppDefinition, Vec<CompiledRule>)>,
    desktop: DesktopIndex,
}

struct CompiledRule {
    exe: Option<String>,
    comm: Option<String>,
    cmdline: Option<Regex>,
}

impl CompiledRule {
    fn compile(rule: &MatchRule, app: &str) -> Option<Self> {
        let cmdline = match &rule.cmdline_regex {
            Some(re) => match Regex::new(re) {
                Ok(re) => Some(re),
                Err(e) => {
                    warn!(app, "invalid cmdlineRegex, rule ignored: {e}");
                    return None;
                }
            },
            None => None,
        };
        if rule.exe.is_none() && rule.comm.is_none() && cmdline.is_none() {
            return None; // an empty rule would match everything
        }
        Some(Self {
            exe: rule.exe.clone(),
            comm: rule.comm.clone(),
            cmdline,
        })
    }

    fn matches(&self, p: &ProcInfo) -> bool {
        let exe_ok = self.exe.as_ref().is_none_or(|want| {
            p.exe.as_ref().is_some_and(|exe| {
                if want.contains('/') {
                    exe == Path::new(want)
                } else {
                    basename(exe) == want
                }
            })
        });
        let comm_ok = self.comm.as_ref().is_none_or(|want| &p.comm == want);
        let cmdline_ok = self
            .cmdline
            .as_ref()
            .is_none_or(|re| re.is_match(&p.cmdline.join(" ")));
        exe_ok && comm_ok && cmdline_ok
    }
}

impl Identifier {
    pub fn new(catalog: &[AppDefinition], desktop: DesktopIndex) -> Self {
        let catalog = catalog
            .iter()
            .map(|app| {
                let rules = app
                    .rules
                    .iter()
                    .filter_map(|r| CompiledRule::compile(r, &app.id))
                    .collect();
                (app.clone(), rules)
            })
            .collect();
        Self { catalog, desktop }
    }

    pub fn set_desktop_index(&mut self, desktop: DesktopIndex) {
        self.desktop = desktop;
    }

    /// A program running hidden in the background (see the module doc): not an app, and its children do not
    /// inherit one. A catalog rule of the parent still wins (checked by the caller).
    pub fn is_background(&self, p: &ProcInfo) -> bool {
        if p.cmdline
            .iter()
            .skip(1)
            .any(|a| a == "--gapplication-service")
        {
            return true;
        }
        if let Some(id) = autostart_id_from_cgroup(&p.cgroup) {
            if self.desktop.hidden_autostart.contains(&id) {
                return true;
            }
        }
        // desktops without systemd's autostart units (Cinnamon, MATE, XFCE): the autostart entry's command line
        self.desktop
            .hidden_autostart_commands
            .iter()
            .any(|command| same_command(command, &p.cmdline))
    }

    /// The process's own app, without looking at the parent. `None` also for user services and for FamilyLinux's
    /// own program running as the child (the tray icon, the code window, the browser extension's host): no app of
    /// its own, so the host counts for the browser that started it.
    pub fn identify(&self, p: &ProcInfo) -> Option<App> {
        if is_user_service(&p.cgroup) || p.exe.as_deref() == Some(Path::new(OWN_PROGRAM)) {
            return None;
        }
        if let Some((app, _)) = self
            .catalog
            .iter()
            .find(|(_, rules)| rules.iter().any(|r| r.matches(p)))
        {
            return Some(App {
                id: app.id.clone(),
                name: app.name.clone(),
                category: app.category.clone(),
                source: Source::Catalog,
            });
        }
        if let Some(app) = steam_game(p) {
            return Some(app);
        }
        if let Some(app) = wine_program(p) {
            return Some(app);
        }
        if let Some(id) = app_id_from_cgroup(&p.cgroup) {
            return Some(self.desktop_app(&id, Source::Cgroup));
        }
        let exe = p.exe.as_deref().map(basename)?;
        let id = self.desktop.by_exec.get(exe)?;
        Some(self.desktop_app(id, Source::Desktop))
    }

    fn desktop_app(&self, id: &str, source: Source) -> App {
        let entry = self.desktop.entries.get(id);
        App {
            id: format!("desktop:{id}"),
            // without a .desktop file: the last part of a reverse-DNS id (`com.vivaldi.Vivaldi` → `Vivaldi`)
            name: entry
                .map(|e| e.name.clone())
                .unwrap_or_else(|| id.rsplit('.').next().unwrap_or(id).to_owned()),
            category: entry
                .map(|e| e.category.clone())
                .unwrap_or_else(|| "other".into()),
            source,
        }
    }
}

/// The app of a process from its own identification and its parent's app.
/// Children of Steam games and catalog apps (launchers, Wine, Proton) stay in the parent's app unless
/// they match the catalog themselves. Otherwise the own identification wins, and the parent's app is the fallback.
pub fn resolve(own: Option<App>, parent: Option<&App>) -> Option<App> {
    let inherited = |p: &App| App {
        source: Source::Inherited,
        ..p.clone()
    };
    match (own, parent) {
        (Some(own), _) if own.source == Source::Catalog => Some(own),
        (_, Some(p)) if matches!(p.source, Source::Catalog | Source::Steam) => Some(inherited(p)),
        (Some(own), _) => Some(own),
        (None, Some(p)) => Some(inherited(p)),
        (None, None) => None,
    }
}

fn basename(path: &Path) -> &str {
    path.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
}

/// systemd user services (pipewire, portals, gvfs, …): never apps.
fn is_user_service(cgroup: &str) -> bool {
    cgroup.contains("/session.slice/")
        || cgroup.contains("/background.slice/")
        || cgroup.ends_with("/init.scope")
}

fn steam_game(p: &ProcInfo) -> Option<App> {
    let launched = p.cmdline.iter().any(|a| a == "SteamLaunch");
    if launched {
        if let Some(id) = p.cmdline.iter().find_map(|a| a.strip_prefix("AppId=")) {
            return Some(App {
                id: format!("steam:{id}"),
                name: format!("Steam game {id}"),
                category: "game".into(),
                source: Source::Steam,
            });
        }
    }
    let path = p.exe.as_deref()?.to_str()?;
    let (_, rest) = path.split_once("/steamapps/common/")?;
    let game = rest.split('/').next().filter(|g| !g.is_empty())?;
    Some(App {
        id: format!("steam-dir:{game}"),
        name: game.to_owned(),
        category: "game".into(),
        source: Source::Steam,
    })
}

fn wine_program(p: &ProcInfo) -> Option<App> {
    let exe = basename(p.exe.as_deref()?);
    if !exe.starts_with("wine") || exe == "wineserver" {
        return None;
    }
    let program = p.cmdline.first()?;
    let name = program.rsplit(['/', '\\']).next()?;
    if !name.to_ascii_lowercase().ends_with(".exe") {
        return None;
    }
    Some(App {
        id: format!("wine:{}", name.to_ascii_lowercase()),
        name: name.to_owned(),
        category: "other".into(),
        source: Source::Wine,
    })
}

/// The application id in a cgroup path made by a desktop or systemd-run, following the systemd
/// convention `app[-<launcher>]-<id>[@<random>].service`, `app[-<launcher>]-<id>-<random>.scope` or
/// `app[-<launcher>]-<id>.slice`; in ids, `-` is escaped as `\x2d`. Snap scopes are `snap.<name>.<app>-<uuid>.scope`.
pub fn app_id_from_cgroup(cgroup: &str) -> Option<String> {
    for part in cgroup.rsplit('/') {
        if let Some(rest) = part.strip_prefix("snap.") {
            return rest
                .split('.')
                .next()
                .filter(|n| !n.is_empty())
                .map(|n| format!("snap:{n}"));
        }
        let Some(rest) = part.strip_prefix("app-") else {
            continue;
        };
        let core = if let Some(s) = rest.strip_suffix(".scope") {
            // drop the random number at the end
            s.rsplit_once('-').map(|(id, _)| id)?
        } else if let Some(s) = rest.strip_suffix(".service") {
            s.split('@').next()?
        } else if let Some(s) = rest.strip_suffix(".slice") {
            s
        } else {
            continue;
        };
        // what remains is `<launcher>-<id>` or `<id>`; a dash inside the id is escaped
        let id = core.rsplit_once('-').map(|(_, id)| id).unwrap_or(core);
        let id = id.replace("\\x2d", "-");
        return (!id.is_empty()).then_some(id);
    }
    None
}

/// The desktop id of a systemd autostart unit (`app-org.gnome.Software@autostart.service`, made by
/// systemd-xdg-autostart-generator, used by GNOME and KDE).
fn autostart_id_from_cgroup(cgroup: &str) -> Option<String> {
    cgroup.rsplit('/').find_map(|part| {
        let id = part
            .strip_prefix("app-")?
            .strip_suffix("@autostart.service")?;
        Some(id.replace("\\x2d", "-"))
    })
}

/// A hidden autostart entry's command (with arguments) against a process's command line: the same program
/// (by its name) and the same arguments.
fn same_command(command: &[String], cmdline: &[String]) -> bool {
    let (Some(program), Some(running)) = (command.first(), cmdline.first()) else {
        return false;
    };
    basename_str(program) == basename_str(running) && command[1..] == cmdline[1..]
}

fn basename_str(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Applications from `.desktop` files.
#[derive(Debug, Default)]
pub struct DesktopIndex {
    /// By desktop file id (the file name without `.desktop`).
    pub entries: HashMap<String, DesktopEntry>,
    /// Executable basename → desktop id.
    pub by_exec: HashMap<String, String>,
    /// Ids of the login autostart entries hidden from the menu (`NoDisplay=true`): background services.
    pub hidden_autostart: HashSet<String>,
    /// Their commands, when they have arguments (a bare program name could also be the app started by hand).
    pub hidden_autostart_commands: Vec<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopEntry {
    pub name: String,
    pub exec: Option<String>,
    pub category: String,
    /// `false` for `NoDisplay=true`: helpers (applets, portals, Xwayland, interpreters) whose names are
    /// still used for cgroup ids, but which are not matched by their executable.
    pub visible: bool,
}

/// Interpreters and wrappers: an `Exec=` with them says nothing about which app a process is.
const GENERIC_EXECUTABLES: &[&str] = &[
    "env", "sh", "bash", "dash", "zsh", "flatpak", "snap", "gio", "xdg-open", "wine", "electron",
    "mono", "pkexec", "sudo",
];
/// Interpreters, also with a version in the name (`python3.13`, `node22`).
const GENERIC_PREFIXES: &[&str] = &[
    "python", "pypy", "perl", "ruby", "java", "node", "lua", "php",
];

fn is_generic(exec: &str) -> bool {
    GENERIC_EXECUTABLES.contains(&exec) || GENERIC_PREFIXES.iter().any(|p| exec.starts_with(p))
}

impl DesktopIndex {
    /// Reads the system's application directories and those in the given home directories.
    pub fn load(homes: &[PathBuf]) -> Self {
        let mut dirs: Vec<PathBuf> = [
            "/usr/share/applications",
            "/usr/local/share/applications",
            "/var/lib/flatpak/exports/share/applications",
            "/var/lib/snapd/desktop/applications",
        ]
        .iter()
        .map(PathBuf::from)
        .collect();
        for home in homes {
            dirs.push(home.join(".local/share/applications"));
            dirs.push(home.join(".local/share/flatpak/exports/share/applications"));
        }
        let mut index = Self::default();
        index.load_autostart(homes);
        for dir in dirs {
            let Ok(files) = std::fs::read_dir(&dir) else {
                continue;
            };
            for file in files.flatten() {
                let path = file.path();
                let Some(id) = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .and_then(|n| n.strip_suffix(".desktop"))
                else {
                    continue;
                };
                if let Ok(text) = std::fs::read_to_string(&path) {
                    if let Some(entry) = parse_desktop_entry(&text) {
                        index.add(id, entry);
                    }
                }
            }
        }
        index
    }

    /// The login autostart entries hidden from the menu; a user's own entry replaces the system's of the same id.
    fn load_autostart(&mut self, homes: &[PathBuf]) {
        let mut entries: HashMap<String, Option<Vec<String>>> = HashMap::new();
        let dirs = std::iter::once(PathBuf::from("/etc/xdg/autostart"))
            .chain(homes.iter().map(|h| h.join(".config/autostart")));
        for dir in dirs {
            let Ok(files) = std::fs::read_dir(&dir) else {
                continue;
            };
            for file in files.flatten() {
                let path = file.path();
                let Some(id) = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .and_then(|n| n.strip_suffix(".desktop"))
                else {
                    continue;
                };
                if let Ok(text) = std::fs::read_to_string(&path) {
                    entries.insert(id.to_owned(), hidden_autostart_command(&text));
                }
            }
        }
        for (id, command) in entries {
            if let Some(command) = command {
                self.add_hidden_autostart(&id, command);
            }
        }
    }

    pub fn add_hidden_autostart(&mut self, id: &str, command: Vec<String>) {
        if command.len() > 1 {
            self.hidden_autostart_commands.push(command);
        }
        self.hidden_autostart.insert(id.to_owned());
    }

    pub fn add(&mut self, id: &str, entry: DesktopEntry) {
        if let Some(exec) = entry.exec.as_ref().filter(|_| entry.visible) {
            if !is_generic(exec) {
                self.by_exec
                    .entry(exec.clone())
                    .or_insert_with(|| id.to_owned());
            }
        }
        self.entries.insert(id.to_owned(), entry);
    }
}

/// The `[Desktop Entry]` group of a `.desktop` file; `None` if it is not a visible application.
pub fn parse_desktop_entry(text: &str) -> Option<DesktopEntry> {
    let mut in_entry = false;
    let (mut name, mut exec, mut categories) = (None, None, String::new());
    let (mut application, mut visible) = (false, true);
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            in_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_entry {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key.trim() {
            "Type" => application = value.trim() == "Application",
            "Name" => name = Some(value.trim().to_owned()),
            "Exec" => exec = exec_basename(value),
            "Categories" => categories = value.to_owned(),
            "Hidden" if value.trim() == "true" => return None,
            "NoDisplay" => visible = value.trim() != "true",
            _ => {}
        }
    }
    if !application {
        return None;
    }
    Some(DesktopEntry {
        name: name?,
        exec,
        category: category_of(&categories).into(),
        visible,
    })
}

/// An autostart entry's command, split into words without the field codes (`%U`), if it is hidden from the menu
/// (`NoDisplay=true`) and enabled; `None` otherwise.
pub fn hidden_autostart_command(text: &str) -> Option<Vec<String>> {
    let mut in_entry = false;
    let (mut exec, mut hidden_from_menu) = (None, false);
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            in_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_entry {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key.trim() {
            "Exec" => exec = Some(value.trim().to_owned()),
            "NoDisplay" => hidden_from_menu = value.trim() == "true",
            "Hidden" if value.trim() == "true" => return None,
            _ => {}
        }
    }
    if !hidden_from_menu {
        return None;
    }
    let words: Vec<String> = exec?
        .split_whitespace()
        .filter(|w| !(w.len() == 2 && w.starts_with('%')))
        .map(|w| w.trim_matches('"').to_owned())
        .collect();
    (!words.is_empty()).then_some(words)
}

/// The program an `Exec=` line runs: the first word that is not `env` or a `VAR=value`.
fn exec_basename(exec: &str) -> Option<String> {
    exec.split_whitespace()
        .map(|w| w.trim_matches('"'))
        .find(|w| *w != "env" && !w.contains('='))
        .map(|w| w.rsplit('/').next().unwrap_or(w).to_owned())
        .filter(|w| !w.is_empty())
}

fn category_of(categories: &str) -> &'static str {
    let has = |c: &str| categories.split(';').any(|x| x == c);
    if has("Game") {
        "game"
    } else if has("WebBrowser") {
        "browser"
    } else if has("Education") || has("Science") {
        "education"
    } else if has("Chat") || has("InstantMessaging") || has("VideoConference") || has("Email") {
        "communication"
    } else if has("AudioVideo") || has("Audio") || has("Video") {
        "media"
    } else if has("Office") || has("Development") || has("Graphics") {
        "productivity"
    } else if has("System") || has("Settings") || has("Utility") {
        "system"
    } else {
        "other"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc(exe: &str, cmdline: &[&str], cgroup: &str) -> ProcInfo {
        ProcInfo {
            pid: 100,
            ppid: 1,
            uid: 1001,
            start: 1,
            comm: Path::new(exe)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .chars()
                .take(15)
                .collect(),
            exe: Some(PathBuf::from(exe)),
            cmdline: cmdline.iter().map(|s| s.to_string()).collect(),
            cgroup: cgroup.into(),
        }
    }

    const SESSION: &str = "/user.slice/user-1001.slice/session-2.scope";

    fn identifier() -> Identifier {
        let catalog: Vec<AppDefinition> = serde_json::from_str(
            r#"[{"id":"minecraft","name":"Minecraft","category":"game",
                "rules":[{"cmdlineRegex":"net\\.minecraft"}]}]"#,
        )
        .expect("catalog");
        let mut desktop = DesktopIndex::default();
        desktop.add(
            "firefox",
            DesktopEntry {
                name: "Firefox".into(),
                exec: Some("firefox".into()),
                category: "browser".into(),
                visible: true,
            },
        );
        desktop.add(
            "org.gnome.Terminal",
            DesktopEntry {
                name: "Terminal".into(),
                exec: Some("gnome-terminal".into()),
                category: "system".into(),
                visible: true,
            },
        );
        Identifier::new(&catalog, desktop)
    }

    #[test]
    fn familylinux_itself_is_no_app() {
        let mut desktop = DesktopIndex::default();
        desktop.add(
            "familylinux",
            DesktopEntry {
                name: "FamilyLinux".into(),
                exec: Some("familylinux".into()),
                category: "other".into(),
                visible: true,
            },
        );
        let id = Identifier::new(&[], desktop);
        // the browser extension's host, started by a browser that has no app scope
        let host = proc(
            "/usr/bin/familylinux",
            &["familylinux", "browser-host", "/usr/lib/mozilla/x.json"],
            SESSION,
        );
        assert_eq!(id.identify(&host), None);
        let firefox = identifier()
            .identify(&proc("/usr/bin/firefox", &["firefox"], SESSION))
            .expect("firefox");
        let resolved = resolve(id.identify(&host), Some(&firefox)).expect("inherited");
        assert_eq!(resolved.id, "desktop:firefox");
        // the tray icon: nothing
        let tray = proc("/usr/bin/familylinux", &["familylinux", "tray"], SESSION);
        assert_eq!(resolve(id.identify(&tray), None), None);
        // a program the child named like it is still an app
        let copy = proc("/home/kid/familylinux", &["familylinux"], SESSION);
        assert!(id.identify(&copy).is_some());
    }

    #[test]
    fn catalog_wins() {
        let p = proc(
            "/usr/lib/jvm/java-21/bin/java",
            &["java", "-cp", "x.jar", "net.minecraft.client.main.Main"],
            "/user.slice/user-1001.slice/user@1001.service/app.slice/app-org.gnome.Terminal.slice/vte-spawn-1.scope",
        );
        let app = identifier().identify(&p).expect("app");
        assert_eq!(
            (app.id.as_str(), app.source),
            ("minecraft", Source::Catalog)
        );
    }

    #[test]
    fn steam_and_wine() {
        let id = identifier();
        let reaper = proc(
            "/home/kid/.steam/reaper",
            &["reaper", "SteamLaunch", "AppId=570", "--", "dota"],
            SESSION,
        );
        assert_eq!(id.identify(&reaper).expect("app").id, "steam:570");
        let game = proc(
            "/home/kid/.steam/steam/steamapps/common/Terraria/Terraria.bin.x86_64",
            &["./Terraria"],
            SESSION,
        );
        assert_eq!(id.identify(&game).expect("app").id, "steam-dir:Terraria");
        let wine = proc(
            "/usr/lib/wine/wine64-preloader",
            &["C:\\Games\\Game.EXE"],
            SESSION,
        );
        assert_eq!(id.identify(&wine).expect("app").id, "wine:game.exe");
        let wineserver = proc("/usr/lib/wine/wineserver", &["wineserver"], SESSION);
        assert_eq!(id.identify(&wineserver), None);
    }

    #[test]
    fn cgroup_and_desktop() {
        let id = identifier();
        let chrome = proc(
            "/opt/google/chrome/chrome",
            &["chrome"],
            "/user.slice/user-1001.slice/user@1001.service/app.slice/app-com.google.Chrome-2689.scope",
        );
        let app = id.identify(&chrome).expect("app");
        assert_eq!(
            (app.id.as_str(), app.name.as_str()),
            ("desktop:com.google.Chrome", "Chrome")
        );
        let firefox = proc("/usr/lib/firefox/firefox", &["firefox"], SESSION);
        let app = id.identify(&firefox).expect("app");
        assert_eq!(
            (app.id.as_str(), app.name.as_str(), app.source),
            ("desktop:firefox", "Firefox", Source::Desktop)
        );
        let bash = proc("/usr/bin/bash", &["bash"], SESSION);
        assert_eq!(id.identify(&bash), None);
        let pipewire = proc(
            "/usr/bin/pipewire",
            &["pipewire"],
            "/user.slice/user-1001.slice/user@1001.service/session.slice/pipewire.service",
        );
        assert_eq!(id.identify(&pipewire), None);
    }

    #[test]
    fn cgroup_ids() {
        let c = |s: &str| app_id_from_cgroup(s);
        let base = "/user.slice/user-1001.slice/user@1001.service/app.slice/";
        assert_eq!(
            c(&format!("{base}app-gnome-firefox-1234.scope")).as_deref(),
            Some("firefox")
        );
        assert_eq!(
            c(&format!("{base}app-com.google.Chrome-2689.scope")).as_deref(),
            Some("com.google.Chrome")
        );
        assert_eq!(
            c(&format!("{base}app-gnome-gnome\\x2dcalculator-77.scope")).as_deref(),
            Some("gnome-calculator")
        );
        assert_eq!(
            c(&format!("{base}app-org.kde.dolphin@a1b2c3.service")).as_deref(),
            Some("org.kde.dolphin")
        );
        assert_eq!(
            c(&format!("{base}app-flatpak-org.mozilla.firefox-4321.scope")).as_deref(),
            Some("org.mozilla.firefox")
        );
        assert_eq!(
            c(&format!(
                "{base}app-org.gnome.Terminal.slice/vte-spawn-348e1da5.scope"
            ))
            .as_deref(),
            Some("org.gnome.Terminal")
        );
        assert_eq!(c("/user.slice/user-1001.slice/user@1001.service/app.slice/snap.firefox.firefox-0f3c.scope").as_deref(), Some("snap:firefox"));
        assert_eq!(c(SESSION), None);
        assert_eq!(c(&format!("{base}dbus.service")), None);
    }

    #[test]
    fn inheritance() {
        let app = |id: &str, source| App {
            id: id.into(),
            name: id.into(),
            category: "x".into(),
            source,
        };
        let steam = app("steam:570", Source::Steam);
        let wine = app("wine:game.exe", Source::Wine);
        let chrome = app("desktop:chrome", Source::Cgroup);
        let minecraft = app("minecraft", Source::Catalog);
        // a Proton game under a Steam launch stays the Steam game
        assert_eq!(
            resolve(Some(wine.clone()), Some(&steam)).map(|a| a.id),
            Some("steam:570".into())
        );
        // a catalog match always wins
        assert_eq!(
            resolve(Some(minecraft.clone()), Some(&chrome)).map(|a| a.id),
            Some("minecraft".into())
        );
        // a helper without its own app belongs to the parent's app
        assert_eq!(
            resolve(None, Some(&chrome)).map(|a| (a.id, a.source)),
            Some(("desktop:chrome".into(), Source::Inherited))
        );
        // a program started from a terminal is its own app
        assert_eq!(
            resolve(Some(wine), Some(&chrome)).map(|a| a.id),
            Some("wine:game.exe".into())
        );
        assert_eq!(resolve(None, None), None);
    }

    #[test]
    fn desktop_files() {
        let text = "[Desktop Entry]\nType=Application\nName=Minetest\nName[sk]=Minetest SK\nExec=env LANG=C /usr/bin/minetest %U\nCategories=Game;Simulation;\n\n[Desktop Action new]\nName=New\nExec=other\n";
        let e = parse_desktop_entry(text).expect("entry");
        assert_eq!(e.name, "Minetest");
        assert_eq!(e.exec.as_deref(), Some("minetest"));
        assert_eq!(e.category, "game");
        assert!(e.visible);
        let helper = parse_desktop_entry(
            "[Desktop Entry]\nType=Application\nName=Applet\nExec=nm-applet\nNoDisplay=true\n",
        )
        .expect("entry");
        assert!(!helper.visible);
        assert_eq!(
            parse_desktop_entry("[Desktop Entry]\nType=Link\nName=x\n"),
            None
        );
        assert_eq!(
            parse_desktop_entry("[Desktop Entry]\nType=Application\nName=x\nHidden=true\n"),
            None
        );
    }

    #[test]
    fn generic_execs_are_not_indexed() {
        let mut index = DesktopIndex::default();
        index.add(
            "some-java-app",
            DesktopEntry {
                name: "J".into(),
                exec: Some("java".into()),
                category: "other".into(),
                visible: true,
            },
        );
        index.add(
            "python3.13",
            DesktopEntry {
                name: "Python".into(),
                exec: Some("python3.13".into()),
                category: "other".into(),
                visible: true,
            },
        );
        index.add(
            "nm-applet",
            DesktopEntry {
                name: "Applet".into(),
                exec: Some("nm-applet".into()),
                category: "other".into(),
                visible: false,
            },
        );
        assert!(index.by_exec.is_empty());
        assert_eq!(
            index.entries.len(),
            3,
            "still known by id, for cgroup names"
        );
    }

    #[test]
    fn background_programs_are_no_apps() {
        let mut id = identifier();
        let mut desktop = DesktopIndex::default();
        desktop.add_hidden_autostart("org.gnome.Software", vec!["gnome-software".into()]);
        desktop.add_hidden_autostart(
            "update-notifier",
            vec!["/usr/bin/updater".into(), "--background".into()],
        );
        id.set_desktop_index(desktop);
        let user = "/user.slice/user-1001.slice/user@1001.service/app.slice";
        // a GNOME app started as a service, wherever it runs
        assert!(id.is_background(&proc(
            "/usr/bin/gnome-software",
            &["/usr/bin/gnome-software", "--gapplication-service"],
            SESSION,
        )));
        // systemd's autostart unit of a hidden entry (GNOME, KDE)
        assert!(id.is_background(&proc(
            "/usr/bin/gnome-software",
            &["/usr/bin/gnome-software"],
            &format!("{user}/app-org.gnome.Software@autostart.service"),
        )));
        // the hidden entry's command line (Cinnamon, MATE, XFCE start autostart entries themselves)
        assert!(id.is_background(&proc(
            "/usr/bin/updater",
            &["updater", "--background"],
            SESSION,
        )));
        // the same program started by hand, and a bare command: an app
        assert!(!id.is_background(&proc("/usr/bin/updater", &["updater"], SESSION)));
        assert!(!id.is_background(&proc(
            "/usr/bin/gnome-software",
            &["gnome-software"],
            &format!("{user}/app-gnome-org.gnome.Software-12.scope"),
        )));
        // the option only counts as an argument
        assert!(!id.is_background(&proc(
            "/usr/bin/firefox",
            &["firefox", "https://example.com/--gapplication-service"],
            SESSION,
        )));
    }

    #[test]
    fn autostart_entries() {
        let hidden = "[Desktop Entry]\nType=Application\nName=Software\n\
                      Exec=/usr/bin/gnome-software --gapplication-service %U\nNoDisplay=true\n";
        assert_eq!(
            hidden_autostart_command(hidden),
            Some(vec![
                "/usr/bin/gnome-software".to_string(),
                "--gapplication-service".to_string()
            ])
        );
        // an app that starts at login (shown in the menu) and a disabled entry: not background services
        assert_eq!(
            hidden_autostart_command(
                "[Desktop Entry]\nType=Application\nName=Steam\nExec=steam -silent\n"
            ),
            None
        );
        assert_eq!(
            hidden_autostart_command(&format!("{hidden}Hidden=true\n")),
            None
        );
        assert_eq!(
            autostart_id_from_cgroup(
                "/user.slice/user-1001.slice/user@1001.service/app.slice/app-org.gnome.Evolution\\x2dalarm\\x2dnotify@autostart.service"
            )
            .as_deref(),
            Some("org.gnome.Evolution-alarm-notify")
        );
        assert_eq!(
            autostart_id_from_cgroup("/user.slice/user-1001.slice/session-2.scope"),
            None
        );
    }
}
