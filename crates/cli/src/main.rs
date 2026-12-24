//! `familylinux`: asks the local agent for the remaining time, redeems offline codes, enrolls the computer
//! and, in standalone mode, changes the policy.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::Context;
use clap::{Parser, Subcommand};
use familylinux_common::config::AgentConfig;
use familylinux_common::ipc::{self, IpcRequest, IpcResponse, StatusReport};
use familylinux_common::login::{self, Verdict};
use familylinux_common::policy::{InternetMode, Policy, local_now};
use familylinux_common::{CHILD_GROUP, accounts, paths};

#[derive(Parser)]
#[command(
    name = "familylinux",
    version,
    about = "FamilyLinux: remaining computer time and agent control"
)]
struct Cli {
    /// The agent's socket.
    #[arg(long, env = "FAMILYLINUX_SOCKET", default_value = paths::SOCKET, global = true)]
    socket: PathBuf,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Show the remaining time (the default).
    Status {
        /// Print the agent's answer as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Use a code from a parent to get more time without internet.
    Redeem { code: String },
    /// Connect this computer to a family (needs sudo). The code is shown on the website.
    Enroll {
        code: String,
        #[arg(long, default_value = "https://familylinux.org")]
        server: String,
    },
    /// Run by pam_exec (account stage): exit 0 allows the login, 1 refuses it and prints why.
    #[command(hide = true)]
    PamCheck {
        /// Used when the agent does not answer: the policy file named in this configuration.
        #[arg(long, default_value = paths::CONFIG_FILE)]
        config: PathBuf,
    },
    /// Standalone mode: turn a child's internet on or off, or back to the schedule (needs sudo).
    Internet {
        /// The child's id in the policy.
        child: String,
        #[arg(value_enum)]
        mode: Internet,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Internet {
    On,
    Off,
    Schedule,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Some(Command::PamCheck { config }) = &cli.command {
        return pam_check(&cli.socket, config);
    }
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("familylinux: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> anyhow::Result<()> {
    let (request, json) = match cli.command.unwrap_or(Command::Status { json: false }) {
        Command::Status { json } => (IpcRequest::Status, json),
        Command::Redeem { code } => (IpcRequest::Redeem { code }, false),
        Command::Enroll { code, server } => (IpcRequest::Enroll { code, server }, false),
        Command::PamCheck { .. } => unreachable!("handled in main"),
        Command::Internet { child, mode } => {
            let mode = match mode {
                Internet::On => InternetMode::On,
                Internet::Off => InternetMode::Off,
                Internet::Schedule => InternetMode::Schedule,
            };
            let request = IpcRequest::SetInternet {
                child_id: child,
                mode,
            };
            (request, false)
        }
    };
    let response = ask(&cli.socket, &request, Duration::from_secs(10))?;
    if json {
        println!("{}", serde_json::to_string_pretty(&response)?);
        return Ok(());
    }
    match response {
        IpcResponse::Status(report) => print_status(&report),
        IpcResponse::Ok { message } => println!("{message}"),
        IpcResponse::Error { message } => anyhow::bail!("{message}"),
        IpcResponse::Login { allowed, message } => {
            println!("allowed: {allowed} {}", message.unwrap_or_default());
        }
    }
    Ok(())
}

fn ask(socket: &Path, request: &IpcRequest, timeout: Duration) -> anyhow::Result<IpcResponse> {
    let mut stream = UnixStream::connect(socket).with_context(|| {
        format!(
            "cannot reach the agent at {} (is familylinux-agent running?)",
            socket.display()
        )
    })?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.write_all(ipc::encode(request).as_bytes())?;
    let mut line = String::new();
    BufReader::new(stream.take(ipc::MAX_LINE as u64)).read_line(&mut line)?;
    anyhow::ensure!(
        !line.is_empty(),
        "the agent closed the connection without answering"
    );
    serde_json::from_str(line.trim_end()).context("the agent's answer is not valid")
}

/// The PAM check (`docs/spikes/pam.md`). pam_exec passes the PAM items in the environment and shows stdout
/// to the user (option `stdout`). Only children reach this (the PAM line checks the child group first), but it
/// still lets in anyone who is not a child, whatever goes wrong.
fn pam_check(socket: &Path, config: &Path) -> ExitCode {
    let var = |name: &str| std::env::var(name).ok();
    if var("PAM_TYPE").as_deref() != Some("account") {
        return ExitCode::SUCCESS;
    }
    let Some(account) = var("PAM_USER").and_then(|user| accounts::by_name(&user)) else {
        return ExitCode::SUCCESS;
    };
    if account.uid == 0 {
        return ExitCode::SUCCESS;
    }
    let service = var("PAM_SERVICE").unwrap_or_default();
    let request = IpcRequest::LoginCheck {
        user: account.name.clone(),
        service: service.clone(),
    };
    let verdict = match ask(socket, &request, Duration::from_secs(3)) {
        Ok(IpcResponse::Login { allowed: true, .. }) => Verdict::Allow,
        Ok(IpcResponse::Login {
            allowed: false,
            message,
        }) => Verdict::Deny(message.unwrap_or_else(|| "Not allowed now.".into())),
        _ => without_agent(config, &account, &service),
    };
    match verdict {
        Verdict::Allow => ExitCode::SUCCESS,
        Verdict::Deny(message) => {
            println!("{message}");
            ExitCode::FAILURE
        }
    }
}

/// The agent did not answer: decide from the policy file. A child whose policy says fail closed is refused.
fn without_agent(config: &Path, account: &accounts::Account, service: &str) -> Verdict {
    if login::NOT_A_LOGIN.contains(&service) {
        return Verdict::Allow;
    }
    let policy = AgentConfig::load_or_default(config)
        .ok()
        .and_then(|(config, _)| config.policy_file)
        .and_then(|path| std::fs::read_to_string(path).ok())
        .and_then(|text| Policy::from_json(&text).ok());
    match policy {
        Some(policy) => match policy.child_of_uid(account.uid) {
            Some(child) if child.fail_closed => Verdict::Deny(login::AGENT_DOWN.into()),
            Some(_) => {
                let (day, time) = local_now();
                login::decide(&policy, account.uid, service, day, time)
            }
            None => Verdict::Allow,
        },
        None if accounts::in_group(account, CHILD_GROUP) => Verdict::Deny(login::AGENT_DOWN.into()),
        None => Verdict::Allow,
    }
}

fn print_status(report: &StatusReport) {
    let mode = match &report.server_url {
        Some(url) if report.enrolled => format!("connected to {url}"),
        Some(url) => format!("not enrolled yet with {url}"),
        None => "standalone".into(),
    };
    let policy = report
        .policy_version
        .map(|v| format!("policy version {v}"))
        .unwrap_or_else(|| "no policy".into());
    println!(
        "FamilyLinux agent {}, {mode}, {policy}",
        report.agent_version
    );
    if report.children.is_empty() {
        println!("No time limits for this account.");
    }
    for child in &report.children {
        let remaining = match child.remaining_seconds {
            Some(s) => format!("{} left today", format_duration(s)),
            None => "no limit today".into(),
        };
        let login = if child.logged_in {
            "logged in"
        } else {
            "not logged in"
        };
        let internet = if child.internet {
            "internet on"
        } else {
            "internet off"
        };
        println!("  {}: {remaining} ({login}, {internet})", child.child_id);
    }
    if let Some(input) = &report.input {
        let idle = match input.idle_seconds {
            Some(s) => format!("last activity {} ago", format_duration(s)),
            None => "no activity since the agent started".into(),
        };
        if input.access {
            println!("Input: {} devices, {idle}", input.devices);
        } else {
            println!("Input: the agent cannot read the input devices (it must run as root)");
        }
    }
    if !report.apps.is_empty() {
        println!("Apps:");
        for a in &report.apps {
            println!(
                "  uid {:<6} {:<28} {:<13} {} processes, running {}",
                a.uid,
                a.name,
                a.category,
                a.processes,
                format_duration(a.running_seconds)
            );
        }
    }
    if !report.sessions.is_empty() {
        println!("Sessions:");
        println!(
            "  {:<6} {:>6} {:<12} {:<8} {:<16} {:<6} {:<6} {:<6} {:<6} {:<6}",
            "ID", "UID", "USER", "TYPE", "CLASS", "SEAT", "ACTIVE", "LOCKED", "IDLE", "IN USE"
        );
        for s in &report.sessions {
            println!(
                "  {:<6} {:>6} {:<12} {:<8} {:<16} {:<6} {:<6} {:<6} {:<6} {:<6}",
                s.id,
                s.uid,
                s.user,
                s.kind,
                s.class,
                s.seat.as_deref().or(s.tty.as_deref()).unwrap_or("-"),
                yes_no(s.active),
                yes_no(s.locked),
                yes_no(s.idle),
                yes_no(s.in_use)
            );
        }
    }
}

fn yes_no(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

fn format_duration(seconds: u64) -> String {
    let (h, m) = (seconds / 3600, seconds % 3600 / 60);
    match (h, m) {
        (0, 0) => format!("{seconds} s"),
        (0, m) => format!("{m} min"),
        (h, m) => format!("{h} h {m} min"),
    }
}

#[cfg(test)]
mod tests {
    use super::format_duration;

    #[test]
    fn durations() {
        assert_eq!(format_duration(45), "45 s");
        assert_eq!(format_duration(300), "5 min");
        assert_eq!(format_duration(5400), "1 h 30 min");
    }
}
