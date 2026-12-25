//! `familylinux code`: a small window where a child sees the time left today and types an offline code from a
//! parent. Opened from the menu (`familylinux.desktop`) and from the button on the agent's notifications.
//!
//! The window is the desktop's own dialog tool: kdialog on KDE, zenity elsewhere (GNOME, Cinnamon, XFCE, MATE,
//! sway), so no toolkit is linked in. Without either, it asks in the terminal when there is one. Only one window at a
//! time per account (a lock in `$XDG_RUNTIME_DIR`): several notifications clicked open one window. The texts are in
//! the policy's language (what the children read, ADR-011).

use std::fs::OpenOptions;
use std::io::{BufRead, IsTerminal, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, bail};
use familylinux_common::duration;
use familylinux_common::ipc::{IpcRequest, IpcResponse, StatusReport};
use familylinux_common::messages::Message;

use crate::ask;

const TITLE: &str = "FamilyLinux";

/// The dialog program, or the terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tool {
    Zenity,
    Kdialog,
    Terminal,
}

pub fn run(socket: &Path) -> anyhow::Result<()> {
    let Some(_lock) = single_instance()? else {
        // a window is open already
        return Ok(());
    };
    let tool = tool().context("no dialog program: install zenity (or kdialog on KDE)")?;
    let uid = std::fs::metadata("/proc/self")
        .context("cannot tell who runs this")?
        .uid();
    loop {
        let status = match ask(socket, &IpcRequest::Status)? {
            IpcResponse::Status(report) => report,
            IpcResponse::Error { message, .. } => bail!("{message}"),
            other => bail!("unexpected answer: {other:?}"),
        };
        let locale = status.locale.clone();
        let Some(intro) = intro(&status, uid) else {
            show(tool, false, &Message::NotAChild.text(&locale))?;
            return Ok(());
        };
        let title = Message::EnterCode.text(&locale);
        let prompt = format!("{intro}\n\n{}", Message::CodePrompt.text(&locale));
        let Some(code) = ask_code(tool, &title, &prompt)? else {
            return Ok(());
        };
        if code.trim().is_empty() {
            return Ok(());
        }
        match ask(socket, &IpcRequest::Redeem { code })? {
            IpcResponse::Ok { message, .. } => {
                show(tool, false, &message)?;
                return Ok(());
            }
            IpcResponse::Error { message, .. } => {
                show(tool, true, &message)?;
                if message == Message::CodeTooMany.text(&locale) {
                    return Ok(());
                }
                // again, with the time left as it is now
            }
            other => bail!("unexpected answer: {other:?}"),
        }
    }
}

/// The line above the field: the child's time left today. `None`: the account is not a child's.
fn intro(status: &StatusReport, uid: u32) -> Option<String> {
    let child = status.children.iter().find(|c| c.uids.contains(&uid))?;
    let locale = status.locale.as_str();
    Some(match child.remaining_seconds {
        None => Message::NoLimitToday.text(locale),
        Some(0) => Message::NoTimeLeft.text(locale),
        Some(seconds) => Message::TimeLeftToday(&duration::format(seconds)).text(locale),
    })
}

/// Removes the lock file when the window closes.
struct Lock(PathBuf);

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// The lock while the window is open; `None` if another window of this account is open. The file holds the
/// window's process id: one left by a window that ended without closing (killed) is taken over.
fn single_instance() -> anyhow::Result<Option<Lock>> {
    let dir = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|d| d.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let path = dir.join("familylinux-code.lock");
    for _ in 0..2 {
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                write!(file, "{}", std::process::id()).context("cannot write the lock file")?;
                return Ok(Some(Lock(path)));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let holder = std::fs::read_to_string(&path).unwrap_or_default();
                if window_runs(holder.trim()) {
                    return Ok(None);
                }
                // left behind: take it over
                let _ = std::fs::remove_file(&path);
            }
            Err(e) => return Err(e).context("cannot create the lock file"),
        }
    }
    Ok(None)
}

/// Whether the process id is a running `familylinux code` (a reused id is another program, or the tray icon).
fn window_runs(pid: &str) -> bool {
    pid.parse::<u32>().is_ok_and(|pid| {
        std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|cmdline| {
            let mut args = cmdline.split(|b| *b == 0);
            let program = args.next().unwrap_or_default();
            program.ends_with(b"familylinux") && args.any(|arg| arg == b"code")
        })
    })
}

fn tool() -> Option<Tool> {
    let kde = std::env::var("XDG_CURRENT_DESKTOP")
        .unwrap_or_default()
        .to_ascii_uppercase()
        .contains("KDE");
    let graphical =
        std::env::var_os("WAYLAND_DISPLAY").is_some() || std::env::var_os("DISPLAY").is_some();
    choose(
        kde,
        graphical,
        installed("zenity"),
        installed("kdialog"),
        std::io::stdin().is_terminal(),
    )
}

fn choose(kde: bool, graphical: bool, zenity: bool, kdialog: bool, terminal: bool) -> Option<Tool> {
    if graphical {
        if kde && kdialog {
            return Some(Tool::Kdialog);
        }
        if zenity {
            return Some(Tool::Zenity);
        }
        if kdialog {
            return Some(Tool::Kdialog);
        }
    }
    terminal.then_some(Tool::Terminal)
}

/// The dialog program, with a UTF-8 locale when none is set (started without one, e.g. by the notification's
/// button, zenity cannot read the non-ASCII title and text and exits at once).
fn dialog(program: &str) -> Command {
    let mut command = Command::new(program);
    if !has_utf8_locale(|name| std::env::var(name).ok()) {
        command.env("LC_ALL", "C.UTF-8");
    }
    command
}

/// Whether the locale in effect (`LC_ALL`, then `LC_CTYPE`, then `LANG`) is a UTF-8 one.
fn has_utf8_locale(var: impl Fn(&str) -> Option<String>) -> bool {
    ["LC_ALL", "LC_CTYPE", "LANG"]
        .iter()
        .find_map(|name| var(name).filter(|v| !v.is_empty()))
        .is_some_and(|v| {
            let v = v.to_ascii_lowercase();
            v.contains("utf-8") || v.contains("utf8")
        })
}

fn installed(program: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|path| std::env::split_paths(&path).any(|dir| dir.join(program).is_file()))
}

/// The code typed, or `None` when the window was closed.
fn ask_code(tool: Tool, title: &str, prompt: &str) -> anyhow::Result<Option<String>> {
    let output = match tool {
        Tool::Terminal => {
            print!("{prompt} ");
            std::io::stdout().flush()?;
            let mut line = String::new();
            if std::io::stdin().lock().read_line(&mut line)? == 0 {
                return Ok(None);
            }
            return Ok(Some(line.trim().to_owned()));
        }
        Tool::Zenity => dialog("zenity")
            .args(["--entry", "--width=420", "--title", title, "--text"])
            .arg(escape_markup(prompt))
            .output(),
        Tool::Kdialog => dialog("kdialog")
            .args(["--title", title, "--inputbox", prompt])
            .output(),
    }
    .context("cannot open the window")?;
    // closing the window is exit status 1; what the tool says goes on (to a log when started by the button)
    if !output.stderr.is_empty() {
        eprint!("{}", String::from_utf8_lossy(&output.stderr));
    }
    if !output.status.success() {
        eprintln!("the window ended: {}", output.status);
        return Ok(None);
    }
    Ok(Some(
        String::from_utf8_lossy(&output.stdout).trim().to_owned(),
    ))
}

fn show(tool: Tool, error: bool, text: &str) -> anyhow::Result<()> {
    match tool {
        Tool::Terminal => {
            if error {
                eprintln!("{text}");
            } else {
                println!("{text}");
            }
            return Ok(());
        }
        Tool::Zenity => dialog("zenity")
            .args([
                if error { "--error" } else { "--info" },
                "--width=360",
                "--title",
                TITLE,
                "--text",
            ])
            .arg(escape_markup(text))
            .status(),
        Tool::Kdialog => dialog("kdialog")
            .args([
                "--title",
                TITLE,
                if error { "--error" } else { "--msgbox" },
                text,
            ])
            .status(),
    }
    .context("cannot open the window")?;
    Ok(())
}

/// zenity reads its text as Pango markup.
fn escape_markup(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use familylinux_common::ipc::ChildStatus;

    #[test]
    fn the_desktops_own_tool() {
        assert_eq!(choose(true, true, true, true, false), Some(Tool::Kdialog));
        assert_eq!(choose(false, true, true, true, false), Some(Tool::Zenity));
        assert_eq!(choose(true, true, true, false, false), Some(Tool::Zenity));
        assert_eq!(choose(false, true, false, true, false), Some(Tool::Kdialog));
        // no display: the terminal, or nothing
        assert_eq!(choose(false, false, true, true, true), Some(Tool::Terminal));
        assert_eq!(choose(false, true, false, false, false), None);
    }

    #[test]
    fn the_childs_time_in_the_policys_language() {
        let child = |remaining: Option<u64>| -> ChildStatus {
            let mut child: ChildStatus = serde_json::from_str(
                r#"{"child_id":"anna","uids":[1001],"logged_in":true,"remaining_seconds":null,
                "internet":true}"#,
            )
            .expect("test");
            child.remaining_seconds = remaining;
            child
        };
        let status = |remaining| {
            let mut report: StatusReport = serde_json::from_str(
                r#"{"agent_version":"0","server_url":null,"enrolled":false,
                "policy_version":null,"uptime_seconds":0,"children":[]}"#,
            )
            .expect("test");
            report.locale = "sk".into();
            report.children = vec![child(remaining)];
            report
        };
        assert_eq!(
            intro(&status(Some(25 * 60)), 1001).as_deref(),
            Some("Dnešný zostávajúci čas na počítači: 25 min")
        );
        assert_eq!(
            intro(&status(None), 1001).as_deref(),
            Some("Dnes nemáš časový limit.")
        );
        assert!(intro(&status(Some(0)), 1001).is_some());
        assert_eq!(intro(&status(Some(60)), 1000), None);
        assert_eq!(escape_markup("a<b & c>"), "a&lt;b &amp; c&gt;");
    }

    #[test]
    fn a_utf8_locale_is_needed_for_the_dialog() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == name)
                    .map(|(_, v)| (*v).to_owned())
            }
        };
        assert!(!has_utf8_locale(env(&[])));
        assert!(has_utf8_locale(env(&[("LANG", "sk_SK.UTF-8")])));
        assert!(has_utf8_locale(env(&[("LANG", "C"), ("LC_ALL", "C.utf8")])));
        assert!(!has_utf8_locale(env(&[
            ("LANG", "sk_SK.UTF-8"),
            ("LC_ALL", "C")
        ])));
        assert!(has_utf8_locale(env(&[
            ("LANG", ""),
            ("LC_CTYPE", "en_US.UTF-8")
        ])));
    }
}
