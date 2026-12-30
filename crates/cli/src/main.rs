//! `familylinux`: the command line of FamilyLinux. Anyone can see their remaining time; root sets up children,
//! limits and the internet in standalone mode (ADR-015, `docs/cli.md`) and reads the daily summaries.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

mod browser_host;
mod code_window;
mod tray;

use anyhow::{Context, bail};
use chrono::{Local, NaiveDate, Weekday};
use clap::{Parser, Subcommand};
use familylinux_common::clock;
use familylinux_common::config::AgentConfig;
use familylinux_common::ipc::{
    self, ChildAction, IpcRequest, IpcResponse, LearnAction, StatusReport,
};
use familylinux_common::login::{self, Verdict};
use familylinux_common::messages::{LOCALES, Message};
use familylinux_common::policy::{
    AppMatch, AppRule, CATEGORIES, ChildPolicy, DailyQuota, DaySet, DnsPolicy, FilterMode,
    InternetMode, LimitAction, Policy, TimeWindow, day_name,
};
use familylinux_common::report::DailyReport;
use familylinux_common::{CHILD_GROUP, accounts, duration, paths};

/// `println!` that ends quietly when the reader is gone (`familylinux report | head`) instead of panicking.
macro_rules! out {
    () => {
        out!("")
    };
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        if writeln!(std::io::stdout(), $($arg)*).is_err() {
            std::process::exit(0);
        }
    }};
}

const WEEK: [Weekday; 7] = [
    Weekday::Mon,
    Weekday::Tue,
    Weekday::Wed,
    Weekday::Thu,
    Weekday::Fri,
    Weekday::Sat,
    Weekday::Sun,
];

#[derive(Parser)]
#[command(
    name = "familylinux",
    version,
    about = "FamilyLinux: computer time and internet for children",
    after_help = "Changing commands need sudo. Without a command: status."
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
    /// The daily summary: screen time, periods, apps, websites, events.
    Report {
        /// The child (default: every child you may see).
        child: Option<String>,
        /// today, yesterday or YYYY-MM-DD.
        #[arg(long, default_value = "today")]
        day: String,
        /// The 7 days up to --day, one line each.
        #[arg(long)]
        week: bool,
        #[arg(long)]
        json: bool,
    },
    /// Start standalone use: create the policy (needs sudo).
    Init {
        /// IANA time zone (default: the computer's).
        #[arg(long)]
        timezone: Option<String>,
        /// Language of the messages to children: en, sk, de, es, fr (default: from $LANG).
        #[arg(long)]
        locale: Option<String>,
    },
    /// The family's time zone, e.g. Europe/Bratislava (needs sudo). Days, allowed hours and reports follow it.
    Timezone { zone: String },
    /// Language of the messages to children: en, sk, de, es, fr (needs sudo).
    Language { code: String },
    /// Add, remove or list children (needs sudo).
    Child {
        #[command(subcommand)]
        action: ChildCommand,
    },
    /// Show, check or edit the whole policy (needs sudo, except check).
    Policy {
        #[command(subcommand)]
        action: PolicyCommand,
    },
    /// Daily screen time: `time anna 2h`, `time anna 3h --days sat-sun`, `time anna unlimited`.
    Time {
        child: String,
        /// A duration (2h, 1h30m, 90m) or `unlimited`.
        amount: String,
        /// Only these days (mon-fri, sat,sun, …); without it the amount is for every day.
        #[arg(long)]
        days: Option<String>,
    },
    /// When the computer may be used: `window anna add mon-fri 14:00-20:00`, `window anna clear`.
    Window {
        child: String,
        #[command(subcommand)]
        action: WindowCommand,
    },
    /// Extra time today: `grant anna 30m`; negative takes time away: `grant anna -15m`.
    Grant {
        child: String,
        #[arg(allow_hyphen_values = true)]
        amount: String,
    },
    /// Lock the child's screen now.
    Lock { child: String },
    /// Log the child out now.
    Logout { child: String },
    /// What happens when the time is up: logout (works everywhere) or lock (test it first with test-lock).
    LimitAction {
        child: String,
        #[arg(value_enum)]
        action: LimitActionArg,
    },
    /// Check whether locking works on this computer: locks the child's screen (the child must be logged in).
    TestLock { child: String },
    /// App rules: `app block anna app:roblox`, `app limit anna category:game 1h`, `app list`.
    App {
        #[command(subcommand)]
        action: AppCommand,
    },
    /// Internet: `internet anna off`, `internet anna on`, `internet anna window add mon-sun 07:00-20:30`.
    Internet {
        child: String,
        #[command(subcommand)]
        action: InternetCommand,
    },
    /// Web filtering: `dns anna block tiktok.com`, `dns anna allow wikipedia.org`, `dns anna mode whitelist`,
    /// `dns anna upstream adguard-family`, `dns anna safesearch off`, `dns anna show`.
    Dns {
        child: String,
        #[command(subcommand)]
        action: DnsCommand,
    },
    /// Show a message to the child as a notification: `message anna "Dinner is ready!"` (needs sudo).
    Message {
        child: String,
        #[arg(required = true)]
        text: Vec<String>,
    },
    /// Use a code from a parent to get more time without internet.
    Redeem { code: String },
    /// A window with the time left today and a field for a code from a parent (zenity or kdialog). Also in the
    /// menu ("FamilyLinux") and on the agent's notifications ("Enter a code").
    Code,
    /// A tray icon with the time left today; a click opens the code window. Started at login for children
    /// (not on GNOME yet).
    Tray,
    /// Connect this computer to the website (needs sudo). The code is shown on the website.
    Enroll {
        /// The pairing code, e.g. ABCD-EFGH
        code: String,
        /// The website (http only for localhost, in development)
        #[arg(long, default_value = "https://familylinux.org")]
        server: String,
    },
    /// Disconnect this computer from the website: it runs standalone again (needs sudo).
    Unenroll,
    /// Started by the browser as the native messaging host of the FamilyLinux extension (stdin/stdout).
    #[command(hide = true)]
    BrowserHost {
        /// What the browser passes (Firefox: the manifest and the extension id; Chrome: the extension's origin).
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        browser_args: Vec<String>,
    },
    /// Run by pam_exec (account stage): exit 0 allows the login, 1 refuses it and prints why.
    #[command(hide = true)]
    PamCheck {
        /// Used when the agent does not answer: the policy file named in this configuration.
        #[arg(long, default_value = paths::CONFIG_FILE)]
        config: PathBuf,
    },
}

#[derive(Subcommand)]
enum ChildCommand {
    /// Add a child with the default rules (no time limit yet, internet protection on).
    Add {
        /// A short id: letters, digits, - and _ (e.g. the child's name).
        id: String,
        /// The child's login on this computer (repeat for several accounts).
        #[arg(long = "user", required = true)]
        users: Vec<String>,
    },
    Remove {
        id: String,
    },
    List,
}

#[derive(Subcommand)]
enum PolicyCommand {
    Show {
        #[arg(long)]
        json: bool,
    },
    /// Check the policy file without the agent.
    Check {
        /// The file (default: the one in the agent's configuration).
        file: Option<PathBuf>,
        #[arg(long, default_value = paths::CONFIG_FILE)]
        config: PathBuf,
    },
    /// Edit the policy as JSON in $EDITOR; it is applied only if it is valid.
    Edit,
}

#[derive(Subcommand)]
enum AppCommand {
    /// Close the app (or every app of a category) whenever the child starts it.
    Block {
        child: String,
        /// `app:<id>` (ids: `familylinux app list`) or `category:<name>` (game, browser, …).
        rule: String,
    },
    /// Allow the app again (a daily time set with `limit` stays).
    Unblock { child: String, rule: String },
    /// Daily time for an app or a category: `app limit anna category:game 1h`, or `unlimited`.
    Limit {
        child: String,
        rule: String,
        amount: String,
    },
    /// The app rules of each child and the apps seen in the last 7 days (with their ids).
    List,
}

#[derive(Subcommand)]
enum WindowCommand {
    /// Add a time window: days (mon-fri, sat,sun) and hours (14:00-20:00).
    Add { days: String, hours: String },
    /// Remove all windows (any time allowed).
    Clear,
}

#[derive(Subcommand)]
enum InternetCommand {
    On,
    Off,
    /// Follow the internet windows.
    Schedule,
    /// Internet windows: `add mon-sun 07:00-20:30` (switches to the schedule) or `clear` (internet on).
    Window {
        #[command(subcommand)]
        action: WindowCommand,
    },
}

#[derive(Subcommand)]
enum DnsCommand {
    /// Block sites (with all their subdomains): `block tiktok.com roblox.com`.
    Block {
        #[arg(required = true)]
        domains: Vec<String>,
    },
    /// Allow sites: an exception from the blocking, or the sites of the whitelist mode.
    Allow {
        #[arg(required = true)]
        domains: Vec<String>,
    },
    /// Take sites off both lists.
    Unblock {
        #[arg(required = true)]
        domains: Vec<String>,
    },
    /// `blocklist`: everything except blocked sites; `whitelist`: only allowed sites.
    Mode { mode: FilterModeArg },
    /// Where allowed queries go: cloudflare-family (default), cleanbrowsing-family, adguard-family, system
    /// (no family filtering), or an address such as 192.168.1.2 (a Pi-hole).
    Upstream { upstream: String },
    /// Safe variants of Google, YouTube, Bing and DuckDuckGo.
    Safesearch { state: OnOff },
    /// The child's web filtering.
    Show,
    /// Whitelist learning: `learn start [--for 10m]`, open the sites as the child, then `learn stop` adds the
    /// sites they needed (or `learn cancel`; `learn status` shows them so far).
    Learn {
        #[command(subcommand)]
        action: LearnCommand,
    },
}

#[derive(Subcommand)]
enum LearnCommand {
    /// Let through and note everything the whitelist blocks, for a while (10 min by default, at most 1 h).
    Start {
        #[arg(long = "for", default_value = "10m")]
        length: String,
    },
    /// The names noted so far.
    Status,
    /// End learning and add the noted names to the whitelist.
    Stop,
    /// End learning without adding anything.
    Cancel,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum FilterModeArg {
    Blocklist,
    Whitelist,
}

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum OnOff {
    On,
    Off,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum LimitActionArg {
    Logout,
    Lock,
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
    let socket = cli.socket.as_path();
    match cli.command.unwrap_or(Command::Status { json: false }) {
        Command::Status { json } => {
            let report = match ask(socket, &IpcRequest::Status)? {
                IpcResponse::Status(report) => report,
                other => return unexpected(other),
            };
            if json {
                out!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_status(&report);
            }
        }
        Command::Report {
            child,
            day,
            week,
            json,
        } => report(socket, child, &day, week, json)?,
        Command::Init { timezone, locale } => init(socket, timezone, locale)?,
        Command::Timezone { zone } => {
            let zone = clock::parse_zone(&zone)
                .map_err(anyhow::Error::msg)?
                .name()
                .to_owned();
            edit(socket, |p| {
                p.timezone = zone.clone();
                clock::set_zone(Some(&zone));
                Ok(format!(
                    "The family's time zone is now {zone} (it is {} there)",
                    clock::now().format("%a %H:%M")
                ))
            })?
        }
        Command::Language { code } => {
            if !LOCALES.contains(&code.as_str()) {
                bail!(
                    "unknown language {code:?}: use one of {}",
                    LOCALES.join(", ")
                );
            }
            edit(socket, |p| {
                p.locale = code.clone();
                Ok(format!(
                    "Messages to children are now in {code}, e.g. \"{}\"",
                    Message::TimeIsOver.text(&code)
                ))
            })?
        }
        Command::Child { action } => child_command(socket, action)?,
        Command::Policy { action } => policy_command(socket, action)?,
        Command::Time {
            child,
            amount,
            days,
        } => set_time(socket, &child, &amount, days.as_deref())?,
        Command::Window { child, action } => edit(socket, |p| {
            let c = child_mut(p, &child)?;
            change_windows(&mut c.windows, &action, &child, "Computer time")
        })?,
        Command::Grant { child, amount } => {
            let seconds = duration::parse(&amount).map_err(anyhow::Error::msg)?;
            ok(ask(
                socket,
                &IpcRequest::Grant {
                    child_id: child,
                    seconds,
                },
            )?)?;
        }
        Command::Lock { child } => act(socket, child, ChildAction::Lock)?,
        Command::Logout { child } => act(socket, child, ChildAction::Logout)?,
        Command::LimitAction { child, action } => limit_action(socket, &child, action)?,
        Command::TestLock { child } => {
            out!(
                "Locking the screen of {child} and waiting up to 10 s for the desktop to confirm…"
            );
            ok(ask(socket, &IpcRequest::TestLock { child_id: child })?)?;
        }
        Command::App { action } => app_command(socket, action)?,
        Command::Internet { child, action } => {
            edit(socket, |p| internet(child_mut(p, &child)?, &child, action))?
        }
        Command::Dns {
            child,
            action: DnsCommand::Show,
        } => {
            let policy = get_policy(socket)?
                .context("there is no policy yet: run `sudo familylinux init`")?;
            let c = policy
                .child(&child)
                .with_context(|| format!("no child {child:?}: see `familylinux child list`"))?;
            for line in describe_dns(&c.dns) {
                out!("{line}");
            }
        }
        Command::Dns {
            child,
            action: DnsCommand::Learn { action },
        } => {
            let action = match action {
                LearnCommand::Start { length } => {
                    let seconds = duration::parse(&length).map_err(anyhow::Error::msg)?;
                    if !(60..=3600).contains(&seconds) {
                        bail!("learning lasts between 1 min and 1 h");
                    }
                    LearnAction::Start {
                        seconds: seconds as u64,
                    }
                }
                LearnCommand::Status => LearnAction::Status,
                LearnCommand::Stop => LearnAction::Stop,
                LearnCommand::Cancel => LearnAction::Cancel,
            };
            ok(ask(
                socket,
                &IpcRequest::Learn {
                    child_id: child,
                    action,
                },
            )?)?
        }
        Command::Message { child, text } => ok(ask(
            socket,
            &IpcRequest::Message {
                child_id: child,
                text: text.join(" "),
            },
        )?)?,
        Command::Dns { child, action } => {
            edit(socket, |p| dns(child_mut(p, &child)?, &child, action))?
        }
        Command::Redeem { code } => ok(ask(socket, &IpcRequest::Redeem { code })?)?,
        Command::Code => code_window::run(socket)?,
        Command::Tray => tray::run(socket)?,
        Command::Enroll { code, server } => ok(ask(socket, &IpcRequest::Enroll { code, server })?)?,
        Command::Unenroll => ok(ask(socket, &IpcRequest::Unenroll)?)?,
        Command::BrowserHost { .. } => browser_host::run(socket)?,
        Command::PamCheck { .. } => unreachable!("handled in main"),
    }
    Ok(())
}

fn ask(socket: &Path, request: &IpcRequest) -> anyhow::Result<IpcResponse> {
    ask_within(socket, request, Duration::from_secs(30))
}

fn ask_within(
    socket: &Path,
    request: &IpcRequest,
    timeout: Duration,
) -> anyhow::Result<IpcResponse> {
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

/// Prints an `Ok` answer; an error answer becomes an error.
fn ok(response: IpcResponse) -> anyhow::Result<()> {
    match response {
        IpcResponse::Ok { message, .. } => {
            out!("{message}");
            Ok(())
        }
        other => unexpected(other),
    }
}

fn unexpected<T>(response: IpcResponse) -> anyhow::Result<T> {
    match response {
        IpcResponse::Error { message, .. } => bail!("{message}"),
        other => bail!("unexpected answer from the agent: {other:?}"),
    }
}

fn get_policy(socket: &Path) -> anyhow::Result<Option<Policy>> {
    match ask(socket, &IpcRequest::GetPolicy)? {
        IpcResponse::Policy { policy } => {
            clock::set_zone(policy.as_ref().map(|p| p.timezone.as_str()));
            Ok(policy)
        }
        other => unexpected(other),
    }
}

/// The family's date today, from the agent (it follows the policy's time zone, which a child cannot read);
/// the computer's date if the agent does not say.
fn family_today(socket: &Path) -> NaiveDate {
    match ask(socket, &IpcRequest::Status) {
        Ok(IpcResponse::Status(s)) => NaiveDate::parse_from_str(&s.today, "%Y-%m-%d").ok(),
        _ => None,
    }
    .unwrap_or_else(|| Local::now().date_naive())
}

/// Reads the policy from the agent, changes it and sends it back; the agent refuses it if someone else changed
/// the policy in between.
fn edit(
    socket: &Path,
    change: impl FnOnce(&mut Policy) -> anyhow::Result<String>,
) -> anyhow::Result<()> {
    let mut policy =
        get_policy(socket)?.context("there is no policy yet: run `sudo familylinux init` first")?;
    let base_version = Some(policy.version);
    let message = change(&mut policy)?;
    set_policy(socket, policy, base_version)?;
    out!("{message}");
    Ok(())
}

fn set_policy(socket: &Path, policy: Policy, base_version: Option<u64>) -> anyhow::Result<()> {
    match ask(
        socket,
        &IpcRequest::SetPolicy {
            policy,
            base_version,
        },
    )? {
        IpcResponse::Ok { .. } => Ok(()),
        other => unexpected(other),
    }
}

fn child_mut<'a>(policy: &'a mut Policy, id: &str) -> anyhow::Result<&'a mut ChildPolicy> {
    let known: Vec<String> = policy.children.iter().map(|c| c.child_id.clone()).collect();
    policy.child_mut(id).with_context(|| {
        if known.is_empty() {
            format!("no child {id:?}: add one with `familylinux child add`")
        } else {
            format!("no child {id:?} (children: {})", known.join(", "))
        }
    })
}

fn act(socket: &Path, child: String, action: ChildAction) -> anyhow::Result<()> {
    ok(ask(
        socket,
        &IpcRequest::Act {
            child_id: child,
            action,
        },
    )?)
}

fn internet(child: &mut ChildPolicy, id: &str, action: InternetCommand) -> anyhow::Result<String> {
    let internet = &mut child.internet;
    let (mode, text) = match action {
        InternetCommand::On => (InternetMode::On, "on"),
        InternetCommand::Off => (InternetMode::Off, "off"),
        InternetCommand::Schedule => {
            if internet.windows.is_empty() {
                bail!("{id} has no internet windows: add one with `internet {id} window add …`");
            }
            (InternetMode::Schedule, "by the schedule")
        }
        InternetCommand::Window { action } => {
            let message = change_windows(&mut internet.windows, &action, id, "Internet")?;
            // windows mean a schedule; none means internet at any time
            internet.mode = if internet.windows.is_empty() {
                InternetMode::On
            } else {
                InternetMode::Schedule
            };
            return Ok(message);
        }
    };
    internet.mode = mode;
    Ok(format!("Internet of {id}: {text}"))
}

/// A domain as the DNS lists keep it: lowercase, without a scheme, path, port or `www.` (a rule covers the
/// subdomains anyway), e.g. `https://www.YouTube.com/watch?v=1` → `youtube.com`.
fn domain(text: &str) -> anyhow::Result<String> {
    let lower = text.trim().to_ascii_lowercase();
    let rest = lower.split_once("://").map_or(lower.as_str(), |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let d = host.split(':').next().unwrap_or_default().trim_matches('.');
    let d = d.strip_prefix("www.").unwrap_or(d);
    let valid_label = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    if d.len() > 253 || !d.contains('.') || !d.split('.').all(valid_label) {
        bail!("{text:?} is not a domain like youtube.com");
    }
    Ok(d.to_owned())
}

fn dns(child: &mut ChildPolicy, id: &str, action: DnsCommand) -> anyhow::Result<String> {
    let dns = &mut child.dns;
    let names = |domains: &[String]| -> anyhow::Result<Vec<String>> {
        domains.iter().map(|d| domain(d)).collect()
    };
    Ok(match action {
        DnsCommand::Block { domains } => {
            let domains = names(&domains)?;
            dns.allow.retain(|d| !domains.contains(d));
            for d in &domains {
                if !dns.block.contains(d) {
                    dns.block.push(d.clone());
                }
            }
            format!("Blocked for {id}: {} (with subdomains)", domains.join(", "))
        }
        DnsCommand::Allow { domains } => {
            let domains = names(&domains)?;
            dns.block.retain(|d| !domains.contains(d));
            for d in &domains {
                if !dns.allow.contains(d) {
                    dns.allow.push(d.clone());
                }
            }
            let mut text = format!("Allowed for {id}: {}", domains.join(", "));
            if dns.mode == FilterMode::Blocklist && dns.upstream != "system" {
                text.push_str(&format!(
                    "\n(the family DNS {} may still block a site it considers adult)",
                    dns.upstream
                ));
            }
            text
        }
        DnsCommand::Unblock { domains } => {
            let domains = names(&domains)?;
            let before = dns.block.len() + dns.allow.len();
            dns.block.retain(|d| !domains.contains(d));
            dns.allow.retain(|d| !domains.contains(d));
            if dns.block.len() + dns.allow.len() == before {
                bail!("{} is on neither list of {id}", domains.join(", "));
            }
            format!("Taken off the lists of {id}: {}", domains.join(", "))
        }
        DnsCommand::Mode { mode } => {
            dns.mode = match mode {
                FilterModeArg::Blocklist => FilterMode::Blocklist,
                FilterModeArg::Whitelist => FilterMode::Whitelist,
            };
            match dns.mode {
                FilterMode::Blocklist => {
                    format!("{id} can open every site except the blocked ones")
                }
                FilterMode::Whitelist if dns.allow.is_empty() => format!(
                    "{id} can open only allowed sites, and none is allowed yet: add them with \
                     `familylinux dns {id} allow wikipedia.org …`"
                ),
                FilterMode::Whitelist => format!(
                    "{id} can open only the allowed sites: {}",
                    dns.allow.join(", ")
                ),
            }
        }
        DnsCommand::Upstream { upstream } => {
            let old = std::mem::replace(&mut dns.upstream, upstream.trim().to_owned());
            if let Err(e) = dns.upstream() {
                dns.upstream = old;
                bail!(
                    "{e}: use cloudflare-family, cleanbrowsing-family, adguard-family, system or an address"
                );
            }
            let mut text = format!("DNS of {id} goes to {}", dns.upstream);
            if dns.upstream == "system" {
                text.push_str(" (the computer's resolvers: no filtering of adult sites)");
            }
            text
        }
        DnsCommand::Safesearch { state } => {
            dns.safe_search = state == OnOff::On;
            format!(
                "SafeSearch for {id}: {}",
                if dns.safe_search { "on" } else { "off" }
            )
        }
        DnsCommand::Show | DnsCommand::Learn { .. } => unreachable!("handled without editing"),
    })
}

fn describe_dns(dns: &DnsPolicy) -> Vec<String> {
    let list = |l: &[String]| {
        if l.is_empty() {
            "none".to_owned()
        } else {
            l.join(", ")
        }
    };
    vec![
        format!(
            "Mode:       {}",
            match dns.mode {
                FilterMode::Blocklist => "blocklist (everything except blocked sites)",
                FilterMode::Whitelist => "whitelist (only allowed sites)",
            }
        ),
        format!("Upstream:   {}", dns.upstream),
        format!("SafeSearch: {}", if dns.safe_search { "on" } else { "off" }),
        format!("Blocked:    {}", list(&dns.block)),
        format!("Allowed:    {}", list(&dns.allow)),
    ]
}

/// Parses `app:<id>` or `category:<name>`, with a hint for the usual mistakes.
fn app_rule(text: &str) -> anyhow::Result<AppMatch> {
    let matcher = AppMatch::try_from(text.to_string()).map_err(|_| {
        anyhow::anyhow!(
            "{text:?}: write app:<id> (see `familylinux app list`) or category:<name> ({})",
            CATEGORIES.join(", ")
        )
    })?;
    if let AppMatch::Category(c) = &matcher
        && !CATEGORIES.contains(&c.as_str())
    {
        bail!(
            "unknown category {c:?}: use one of {}",
            CATEGORIES.join(", ")
        );
    }
    if matcher == AppMatch::Category("system".into()) {
        bail!(
            "category:system holds parts of the desktop and cannot be blocked or limited; \
             use app:<id> for single apps (see `familylinux app list`)"
        );
    }
    Ok(matcher)
}

fn app_command(socket: &Path, action: AppCommand) -> anyhow::Result<()> {
    match action {
        AppCommand::Block { child, rule } => {
            let matcher = app_rule(&rule)?;
            edit(socket, |p| {
                let c = child_mut(p, &child)?;
                match c.apps.iter_mut().find(|r| r.matcher == matcher) {
                    Some(r) => r.blocked = true,
                    None => c.apps.push(AppRule {
                        matcher: matcher.clone(),
                        daily_quota: None,
                        blocked: true,
                    }),
                }
                Ok(format!("{matcher} is blocked for {child}"))
            })
        }
        AppCommand::Unblock { child, rule } => {
            let matcher = app_rule(&rule)?;
            edit(socket, |p| {
                let c = child_mut(p, &child)?;
                let Some(r) = c
                    .apps
                    .iter_mut()
                    .find(|r| r.matcher == matcher && r.blocked)
                else {
                    bail!("{matcher} is not blocked for {child}");
                };
                r.blocked = false;
                c.apps.retain(|r| r.blocked || r.daily_quota.is_some());
                Ok(format!("{matcher} is allowed for {child} again"))
            })
        }
        AppCommand::Limit {
            child,
            rule,
            amount,
        } => {
            let matcher = app_rule(&rule)?;
            let quota = if amount == "unlimited" {
                None
            } else {
                let s = duration::parse(&amount).map_err(anyhow::Error::msg)?;
                if !(0..=24 * 3600).contains(&s) {
                    bail!("the daily time is between 0 and 24 h");
                }
                Some(s as u32)
            };
            edit(socket, |p| {
                let c = child_mut(p, &child)?;
                match c.apps.iter_mut().find(|r| r.matcher == matcher) {
                    Some(r) => r.daily_quota = quota,
                    None if quota.is_some() => c.apps.push(AppRule {
                        matcher: matcher.clone(),
                        daily_quota: quota,
                        blocked: false,
                    }),
                    None => {}
                }
                c.apps.retain(|r| r.blocked || r.daily_quota.is_some());
                Ok(match quota {
                    Some(s) => format!(
                        "{matcher} for {child}: {} a day",
                        duration::format(u64::from(s))
                    ),
                    None => format!("{matcher} for {child}: no daily limit"),
                })
            })
        }
        AppCommand::List => {
            let policy = get_policy(socket)?
                .context("there is no policy yet: run `sudo familylinux init`")?;
            for c in &policy.children {
                out!("{} ({})", c.label(), logins(&c.uids));
                if c.apps.is_empty() {
                    out!("  no app rules");
                }
                for r in &c.apps {
                    out!("  {:<40} {}", r.matcher.to_string(), describe_rule(r));
                }
            }
            let today = clock::now().date();
            let request = IpcRequest::Report {
                child_id: None,
                from: (today - chrono::Days::new(6))
                    .format("%Y-%m-%d")
                    .to_string(),
                to: today.format("%Y-%m-%d").to_string(),
            };
            let reports = match ask(socket, &request)? {
                IpcResponse::Reports { reports } => reports,
                IpcResponse::Error { .. } => Vec::new(),
                other => return unexpected(other),
            };
            // id → (name, category, seconds in the week)
            let mut seen: std::collections::BTreeMap<String, (String, String, u64)> =
                std::collections::BTreeMap::new();
            for a in reports.iter().flat_map(|r| &r.apps) {
                let entry = seen
                    .entry(a.id.clone())
                    .or_insert_with(|| (a.name.clone(), a.category.clone(), 0));
                entry.2 += a.seconds;
            }
            out!();
            if seen.is_empty() {
                out!("No apps seen in the last 7 days.");
                return Ok(());
            }
            out!("Apps seen in the last 7 days (use the id with app:<id>):");
            let mut seen: Vec<_> = seen.into_iter().collect();
            seen.sort_by_key(|e| std::cmp::Reverse(e.1.2));
            for (id, (name, category, seconds)) in seen {
                out!(
                    "  {:<40} {:<28} {:<13} {:>10}",
                    id,
                    name,
                    category,
                    duration::format(seconds)
                );
            }
            Ok(())
        }
    }
}

fn describe_rule(rule: &AppRule) -> String {
    match (rule.blocked, rule.daily_quota) {
        (true, _) => "blocked".into(),
        (false, Some(s)) => format!("{} a day", duration::format(u64::from(s))),
        (false, None) => "no limit".into(),
    }
}

fn init(socket: &Path, timezone: Option<String>, locale: Option<String>) -> anyhow::Result<()> {
    if let Some(policy) = get_policy(socket)? {
        bail!(
            "there is a policy already (version {}, {} children): see `familylinux policy show`",
            policy.version,
            policy.children.len()
        );
    }
    let timezone = match timezone {
        Some(zone) => clock::parse_zone(&zone)
            .map_err(anyhow::Error::msg)?
            .name()
            .to_owned(),
        None => system_timezone()
            .filter(|zone| clock::parse_zone(zone).is_ok())
            .unwrap_or_else(|| "UTC".into()),
    };
    let locale = match locale {
        Some(l) if LOCALES.contains(&l.as_str()) => l,
        Some(l) => bail!("unknown language {l:?}: use one of {}", LOCALES.join(", ")),
        None => std::env::var("LANG")
            .ok()
            .map(|lang| lang.chars().take(2).collect::<String>())
            .filter(|l| LOCALES.contains(&l.as_str()))
            .unwrap_or_else(|| "en".into()),
    };
    set_policy(socket, Policy::new(timezone.clone(), locale.clone()), None)?;
    out!("Policy created (time zone {timezone}, language {locale}).");
    out!("Next: sudo familylinux child add <name> --user <login>");
    Ok(())
}

fn system_timezone() -> Option<String> {
    if let Ok(text) = std::fs::read_to_string("/etc/timezone") {
        let tz = text.trim();
        if !tz.is_empty() {
            return Some(tz.to_owned());
        }
    }
    let target = std::fs::read_link("/etc/localtime").ok()?;
    let target = target.to_string_lossy();
    target.split_once("zoneinfo/").map(|(_, tz)| tz.to_owned())
}

fn child_command(socket: &Path, action: ChildCommand) -> anyhow::Result<()> {
    match action {
        ChildCommand::Add { id, users } => {
            let mut uids = Vec::new();
            let mut warnings = Vec::new();
            for user in &users {
                let account = accounts::by_name(user)
                    .with_context(|| format!("there is no user {user:?} on this computer"))?;
                if account.uid < 1000 {
                    bail!(
                        "{user} is a system account (uid {}), not a person",
                        account.uid
                    );
                }
                for admin in ["sudo", "wheel", "admin"] {
                    if accounts::in_group(&account, admin) {
                        warnings.push(format!(
                            "warning: {user} is in the group {admin:?} and can turn FamilyLinux off; \
                             remove it with `sudo gpasswd -d {user} {admin}`"
                        ));
                    }
                }
                uids.push(account.uid);
            }
            edit(socket, |p| {
                if p.child(&id).is_some() {
                    bail!("there is a child {id:?} already");
                }
                if let Some(other) = p
                    .children
                    .iter()
                    .find(|c| c.uids.iter().any(|u| uids.contains(u)))
                {
                    bail!("that account belongs to {} already", other.child_id);
                }
                p.children.push(ChildPolicy::new(id.clone(), uids));
                Ok(format!(
                    "Added {id} ({}). Screen time: no limit yet (`familylinux time {id} 2h`); \
                     internet: filtered (family DNS, SafeSearch).",
                    users.join(", ")
                ))
            })?;
            for w in warnings {
                eprintln!("{w}");
            }
            Ok(())
        }
        ChildCommand::Remove { id } => edit(socket, |p| {
            child_mut(p, &id)?;
            p.children.retain(|c| c.child_id != id);
            Ok(format!(
                "Removed {id}: no limits for their accounts any more."
            ))
        }),
        ChildCommand::List => {
            let policy = get_policy(socket)?.context("there is no policy yet")?;
            if policy.children.is_empty() {
                out!("No children yet: sudo familylinux child add <name> --user <login>");
            }
            for c in &policy.children {
                out!("{:<16} {}", c.label(), logins(&c.uids));
            }
            Ok(())
        }
    }
}

fn logins(uids: &[u32]) -> String {
    uids.iter()
        .map(|uid| accounts::by_uid(*uid).map_or_else(|| format!("uid {uid}"), |a| a.name))
        .collect::<Vec<_>>()
        .join(", ")
}

fn policy_command(socket: &Path, action: PolicyCommand) -> anyhow::Result<()> {
    match action {
        PolicyCommand::Show { json } => {
            let policy = get_policy(socket)?
                .context("there is no policy yet: run `sudo familylinux init`")?;
            if json {
                out!("{}", policy.to_json());
            } else {
                print_policy(&policy);
            }
            Ok(())
        }
        PolicyCommand::Check { file, config } => {
            let path = match file {
                Some(file) => file,
                None => AgentConfig::load_or_default(&config)?.0.policy_path(),
            };
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("cannot read {}", path.display()))?;
            let policy = Policy::from_json(&text)?;
            out!(
                "{}: valid (version {}, {} children)",
                path.display(),
                policy.version,
                policy.children.len()
            );
            Ok(())
        }
        PolicyCommand::Edit => edit_in_editor(socket),
    }
}

/// Opens the policy in the editor; applies it only when it is valid, else offers to edit again.
fn edit_in_editor(socket: &Path) -> anyhow::Result<()> {
    let policy =
        get_policy(socket)?.context("there is no policy yet: run `sudo familylinux init`")?;
    let base_version = Some(policy.version);
    let original = policy.to_json();
    let path = std::env::temp_dir().join(format!("familylinux-policy-{}.json", std::process::id()));
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .and_then(|mut f| f.write_all(original.as_bytes()))
        .with_context(|| format!("cannot write {}", path.display()))?;
    let result = edit_loop(socket, &path, &original, base_version);
    let _ = std::fs::remove_file(&path);
    result
}

fn edit_loop(
    socket: &Path,
    path: &Path,
    original: &str,
    base_version: Option<u64>,
) -> anyhow::Result<()> {
    let editor = std::env::var("VISUAL")
        .or_else(|_| std::env::var("EDITOR"))
        .unwrap_or_else(|_| "editor".into());
    loop {
        // through the shell, so that EDITOR may hold arguments ("code --wait")
        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("{editor} \"$1\""))
            .arg("sh")
            .arg(path)
            .status()
            .with_context(|| format!("cannot start the editor {editor:?}"))?;
        anyhow::ensure!(status.success(), "the editor failed");
        let text = std::fs::read_to_string(path)?;
        if text.trim() == original.trim() {
            out!("No changes.");
            return Ok(());
        }
        match Policy::from_json(&text) {
            Ok(edited) => {
                set_policy(socket, edited, base_version)?;
                out!("Policy saved and applied.");
                return Ok(());
            }
            Err(e) => {
                eprintln!("{e}");
                eprint!("Edit again? [Y/n] ");
                let mut answer = String::new();
                std::io::stdin().read_line(&mut answer)?;
                if answer.trim().eq_ignore_ascii_case("n") {
                    bail!("not saved");
                }
            }
        }
    }
}

fn set_time(socket: &Path, child: &str, amount: &str, days: Option<&str>) -> anyhow::Result<()> {
    let seconds = if amount == "unlimited" {
        None
    } else {
        let s = duration::parse(amount).map_err(anyhow::Error::msg)?;
        if !(0..=24 * 3600).contains(&s) {
            bail!("the daily time is between 0 and 24 h");
        }
        Some(s as u32)
    };
    let days = days
        .map(|d| DaySet::try_from(d.to_string()).map_err(anyhow::Error::msg))
        .transpose()?;
    edit(socket, |p| {
        let quota = &mut child_mut(p, child)?.daily_quota;
        match days {
            None => {
                quota.0.clear();
                if let Some(s) = seconds {
                    quota.0.insert("default".into(), Some(s));
                }
            }
            Some(days) => {
                for day in WEEK.into_iter().filter(|d| days.contains(*d)) {
                    quota.0.insert(day_name(day).into(), seconds);
                }
            }
        }
        Ok(format!("Screen time of {child}: {}", describe_quota(quota)))
    })
}

fn change_windows(
    windows: &mut Vec<TimeWindow>,
    action: &WindowCommand,
    child: &str,
    what: &str,
) -> anyhow::Result<String> {
    match action {
        WindowCommand::Add { days, hours } => {
            windows.push(TimeWindow::parse(days, hours).map_err(anyhow::Error::msg)?);
            Ok(format!("{what} of {child}: {}", describe_windows(windows)))
        }
        WindowCommand::Clear => {
            windows.clear();
            Ok(format!("{what} of {child}: any time"))
        }
    }
}

fn limit_action(socket: &Path, child: &str, action: LimitActionArg) -> anyhow::Result<()> {
    let action = match action {
        LimitActionArg::Logout => LimitAction::Logout,
        LimitActionArg::Lock => LimitAction::Lock,
    };
    edit(socket, |p| {
        child_mut(p, child)?.limit_action = action;
        Ok(match action {
            LimitAction::Logout => format!("When the time is up, {child} is logged out."),
            LimitAction::Lock => format!(
                "When the time is up, the screen of {child} is locked (and {child} is logged out if \
                 locking does not work)."
            ),
        })
    })?;
    if action == LimitAction::Lock {
        if let IpcResponse::Status(status) = ask(socket, &IpcRequest::Status)? {
            let unconfirmed = status
                .children
                .iter()
                .find(|c| c.child_id == child)
                .is_some_and(|c| c.lock_works != Some(true));
            if unconfirmed {
                eprintln!(
                    "note: locking was not confirmed on this computer yet; check it with \
                     `familylinux lock {child}` (or `test-lock`) while {child} is logged in"
                );
            }
        }
    }
    Ok(())
}

fn report(
    socket: &Path,
    child: Option<String>,
    day: &str,
    week: bool,
    json: bool,
) -> anyhow::Result<()> {
    let today = family_today(socket);
    let last = match day {
        "today" => today,
        "yesterday" => today.pred_opt().unwrap_or(today),
        other => NaiveDate::parse_from_str(other, "%Y-%m-%d").with_context(|| {
            format!("invalid day {other:?}: use today, yesterday or YYYY-MM-DD")
        })?,
    };
    let first = if week {
        last - chrono::Days::new(6)
    } else {
        last
    };
    let request = IpcRequest::Report {
        child_id: child,
        from: first.format("%Y-%m-%d").to_string(),
        to: last.format("%Y-%m-%d").to_string(),
    };
    let reports = match ask(socket, &request)? {
        IpcResponse::Reports { reports } => reports,
        other => return unexpected(other),
    };
    if json {
        out!("{}", serde_json::to_string_pretty(&reports)?);
    } else if week {
        print_week(&reports);
    } else {
        for r in &reports {
            print_day(r);
        }
    }
    Ok(())
}

fn print_day(r: &DailyReport) {
    let weekday = NaiveDate::parse_from_str(&r.day, "%Y-%m-%d")
        .map(|d| format!("{} ", d.format("%A")))
        .unwrap_or_default();
    out!("{} — {weekday}{}", r.child_id, r.day);
    let limit = match r.limit_seconds {
        Some(l) => format!(" of {}", duration::format(l)),
        None => String::new(),
    };
    let granted = if r.granted_seconds != 0 {
        format!(" ({} granted)", duration::format_signed(r.granted_seconds))
    } else {
        String::new()
    };
    out!(
        "  Screen time: {}{limit}{granted}",
        duration::format(r.screen_seconds)
    );
    if !r.periods.is_empty() {
        let periods: Vec<String> = r
            .periods
            .iter()
            .map(|p| format!("{}–{}", p.from, p.to))
            .collect();
        out!("  When: {}", periods.join(", "));
    }
    if !r.app_limits.is_empty() {
        out!("  App limits:");
        for l in &r.app_limits {
            let limit = l
                .limit_seconds
                .map_or_else(String::new, |s| format!(" of {}", duration::format(s)));
            out!("    {:<30} {}{limit}", l.rule, duration::format(l.seconds));
        }
    }
    if !r.apps.is_empty() {
        out!("  Apps:");
        for a in &r.apps {
            out!(
                "    {:<30} {:<13} {:>10}",
                a.name,
                a.category,
                duration::format(a.seconds)
            );
            // a browser's websites (the browser extension)
            for s in &a.sites {
                out!("      {:<42} {:>10}", s.site, duration::format(s.seconds));
            }
        }
    }
    let visited: Vec<_> = r
        .domains
        .iter()
        .filter(|d| d.blocked < d.queries)
        .take(15)
        .collect();
    if !visited.is_empty() {
        out!("  Websites (DNS queries):");
        for d in visited {
            out!("    {:<40} {:>6}", d.domain, d.queries - d.blocked);
        }
    }
    let blocked: Vec<_> = r.domains.iter().filter(|d| d.blocked > 0).collect();
    if !blocked.is_empty() {
        out!("  Blocked:");
        for d in blocked {
            out!("    {:<40} {:>6}", d.domain, d.blocked);
        }
    }
    if !r.events.is_empty() {
        out!("  Events:");
        for e in &r.events {
            out!("    {}  {:<16} {}", e.time, e.kind, e.detail);
        }
    }
    out!();
}

fn print_week(reports: &[DailyReport]) {
    let mut child = "";
    for r in reports {
        if r.child_id != child {
            child = &r.child_id;
            out!("{child}");
        }
        let weekday = NaiveDate::parse_from_str(&r.day, "%Y-%m-%d")
            .map(|d| d.format("%a").to_string())
            .unwrap_or_default();
        let limit = r.limit_seconds.map_or_else(
            || "no limit".into(),
            |l| format!("of {}", duration::format(l)),
        );
        let top = r
            .apps
            .first()
            .map_or_else(String::new, |a| format!("  top: {}", a.name));
        out!(
            "  {weekday} {}  {:>12} {:<14}{top}",
            r.day,
            duration::format(r.screen_seconds),
            limit
        );
    }
}

fn print_policy(p: &Policy) {
    out!(
        "Policy version {} (time zone {}, language {})",
        p.version,
        p.timezone,
        p.locale
    );
    if p.children.is_empty() {
        out!("No children yet: sudo familylinux child add <name> --user <login>");
    }
    for c in &p.children {
        out!();
        out!("{} ({})", c.label(), logins(&c.uids));
        out!("  Screen time:   {}", describe_quota(&c.daily_quota));
        out!("  Allowed hours: {}", describe_windows(&c.windows));
        let action = match c.limit_action {
            LimitAction::Logout => format!("log out after {} s", c.grace_seconds),
            LimitAction::Lock => "lock the screen".into(),
        };
        let warnings: Vec<String> = c
            .warnings
            .iter()
            .map(|w| duration::format(u64::from(*w)))
            .collect();
        out!(
            "  At the limit:  {action}; warnings {} before",
            warnings.join(", ")
        );
        let internet = match c.internet.mode {
            InternetMode::On => "on".to_owned(),
            InternetMode::Off => "off".to_owned(),
            InternetMode::Schedule => describe_windows(&c.internet.windows),
        };
        out!("  Internet:      {internet}");
        let mut dns = format!(
            "{:?} mode, upstream {}, SafeSearch {}",
            c.dns.mode,
            c.dns.upstream,
            if c.dns.safe_search { "on" } else { "off" }
        )
        .to_lowercase();
        if !c.dns.block.is_empty() {
            dns.push_str(&format!("; blocked: {}", c.dns.block.join(", ")));
        }
        if !c.dns.allow.is_empty() {
            dns.push_str(&format!("; allowed: {}", c.dns.allow.join(", ")));
        }
        out!("  DNS:           {dns}");
        if !c.apps.is_empty() {
            out!("  App rules:     {}", c.apps.len());
        }
        out!(
            "  Agent down:    {}",
            if c.fail_closed {
                "no login"
            } else {
                "login allowed"
            }
        );
    }
}

fn describe_quota(quota: &DailyQuota) -> String {
    let amount = |v: Option<u32>| match v {
        None => "no limit".to_owned(),
        Some(0) => "no computer time".to_owned(),
        Some(s) => duration::format(u64::from(s)),
    };
    if quota.0.is_empty() {
        return "no limit".into();
    }
    // consecutive days with the same amount together
    let mut parts: Vec<(Vec<Weekday>, Option<u32>)> = Vec::new();
    for day in WEEK {
        let value = quota.for_day(day);
        match parts.last_mut() {
            Some((days, v)) if *v == value => days.push(day),
            _ => parts.push((vec![day], value)),
        }
    }
    if let [(_, value)] = parts.as_slice() {
        return match value {
            Some(0) | None => amount(*value),
            Some(_) => format!("{} a day", amount(*value)),
        };
    }
    parts
        .iter()
        .map(|(days, v)| {
            let range = match (days.first(), days.last()) {
                (Some(a), Some(b)) if a != b => format!("{}-{}", day_name(*a), day_name(*b)),
                (Some(a), _) => day_name(*a).to_owned(),
                _ => String::new(),
            };
            format!("{range} {}", amount(*v))
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn describe_windows(windows: &[TimeWindow]) -> String {
    if windows.is_empty() {
        return "any time".into();
    }
    windows
        .iter()
        .map(|w| format!("{} {}–{}", String::from(w.days), w.from, w.to))
        .collect::<Vec<_>>()
        .join("; ")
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
    let verdict = match ask_within(socket, &request, Duration::from_secs(3)) {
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
            out!("{message}");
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
        .map(|(config, _)| config.policy_path())
        .and_then(|path| std::fs::read_to_string(path).ok())
        .and_then(|text| Policy::from_json(&text).ok());
    match policy {
        Some(policy) => match policy.child_of_uid(account.uid) {
            Some(child) if child.fail_closed => {
                Verdict::Deny(Message::AgentDown.text(&policy.locale))
            }
            Some(_) => {
                clock::set_zone(Some(&policy.timezone));
                let (day, time) = clock::day_and_time();
                login::decide(&policy, account.uid, service, day, time, None)
            }
            None => Verdict::Allow,
        },
        None if accounts::in_group(account, CHILD_GROUP) => {
            Verdict::Deny(Message::AgentDown.text("en"))
        }
        None => Verdict::Allow,
    }
}

fn print_status(report: &StatusReport) {
    let mode = match &report.server_url {
        Some(url) if report.enrolled && report.server_connected => format!("connected to {url}"),
        Some(url) if report.enrolled => match &report.server_error {
            Some(error) => format!("enrolled with {url}, not connected ({error})"),
            None => format!("enrolled with {url}, connecting"),
        },
        Some(url) => format!("not enrolled yet with {url}"),
        None => "standalone".into(),
    };
    let policy = report
        .policy_version
        .map(|v| format!("policy version {v}"))
        .unwrap_or_else(|| "no policy (sudo familylinux init)".into());
    out!(
        "FamilyLinux agent {}, {mode}, {policy}",
        report.agent_version
    );
    if !report.today.is_empty() {
        out!("Today: {} (time zone {})", report.today, report.timezone);
    }
    if report.children.is_empty() {
        out!("No time limits for this account.");
    }
    for child in &report.children {
        let remaining = match (child.remaining_seconds, child.out_of_time.as_deref()) {
            (_, Some("window")) => "outside the allowed hours".to_owned(),
            (_, Some(_)) => "no time left today".to_owned(),
            (Some(s), None) => format!("{} left", duration::format(s)),
            (None, None) => "no limit today".into(),
        };
        let total = child.used_seconds + child.used_elsewhere_seconds;
        let mut used = match child.limit_seconds {
            Some(l) => format!(
                "used {} of {}",
                duration::format(total),
                duration::format(l)
            ),
            None => format!("used {}", duration::format(total)),
        };
        if child.used_elsewhere_seconds > 0 {
            used += &format!(
                " ({} here, {} on other computers)",
                duration::format(child.used_seconds),
                duration::format(child.used_elsewhere_seconds)
            );
        }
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
        out!(
            "  {}: {remaining} ({used}; {login}, {internet})",
            child.name.as_deref().unwrap_or(&child.child_id)
        );
        for l in &child.app_limits {
            let text = match (l.blocked, l.limit_seconds) {
                (true, _) => "blocked".to_owned(),
                (false, Some(limit)) => format!(
                    "{} left (used {} of {})",
                    duration::format(limit.saturating_sub(l.used_seconds)),
                    duration::format(l.used_seconds),
                    duration::format(limit)
                ),
                (false, None) => "no limit".to_owned(),
            };
            out!("    {}: {text}", l.rule);
        }
    }
    if let Some(input) = &report.input {
        let idle = match input.idle_seconds {
            Some(s) => format!("last activity {} ago", duration::format(s)),
            None => "no activity since the agent started".into(),
        };
        if input.access {
            out!("Input: {} devices, {idle}", input.devices);
        } else {
            out!("Input: the agent cannot read the input devices (it must run as root)");
        }
    }
    if !report.apps.is_empty() {
        out!("Apps:");
        for a in &report.apps {
            out!(
                "  uid {:<6} {:<28} {:<13} {} processes, running {}",
                a.uid,
                a.name,
                a.category,
                a.processes,
                duration::format(a.running_seconds)
            );
        }
    }
    if !report.sessions.is_empty() {
        out!("Sessions:");
        out!(
            "  {:<6} {:>6} {:<12} {:<8} {:<16} {:<6} {:<6} {:<6} {:<6} {:<6}",
            "ID",
            "UID",
            "USER",
            "TYPE",
            "CLASS",
            "SEAT",
            "ACTIVE",
            "LOCKED",
            "IDLE",
            "IN USE"
        );
        for s in &report.sessions {
            out!(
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

#[cfg(test)]
mod tests {
    use super::*;

    fn quota(pairs: &[(&str, Option<u32>)]) -> DailyQuota {
        DailyQuota(pairs.iter().map(|(k, v)| ((*k).to_string(), *v)).collect())
    }

    #[test]
    fn domains_are_cleaned() {
        for (input, expected) in [
            ("youtube.com", "youtube.com"),
            ("WWW.YouTube.com.", "youtube.com"),
            ("https://www.youtube.com/watch?v=1", "youtube.com"),
            ("http://user@m.tiktok.com:8080/x", "m.tiktok.com"),
            ("roblox.com#top", "roblox.com"),
            ("xn--bcher-kva.de", "xn--bcher-kva.de"),
        ] {
            assert_eq!(domain(input).expect(input), expected);
        }
        for bad in [
            "youtube",
            "",
            "-a.com",
            "a..com",
            "a b.com",
            "https://",
            "bücher.de",
        ] {
            assert!(domain(bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn dns_lists_stay_apart() {
        let mut c = ChildPolicy::new("anna", vec![1001]);
        let block = |d: &[&str]| DnsCommand::Block {
            domains: d.iter().map(|s| s.to_string()).collect(),
        };
        let allow = |d: &[&str]| DnsCommand::Allow {
            domains: d.iter().map(|s| s.to_string()).collect(),
        };
        dns(&mut c, "anna", block(&["tiktok.com", "www.tiktok.com"])).expect("blocked");
        assert_eq!(c.dns.block, vec!["tiktok.com"]);
        dns(&mut c, "anna", allow(&["tiktok.com"])).expect("allowed");
        assert!(c.dns.block.is_empty());
        assert_eq!(c.dns.allow, vec!["tiktok.com"]);
        let unblock = DnsCommand::Unblock {
            domains: vec!["tiktok.com".into()],
        };
        dns(&mut c, "anna", unblock).expect("taken off");
        assert!(c.dns.allow.is_empty());
        let again = DnsCommand::Unblock {
            domains: vec!["tiktok.com".into()],
        };
        assert!(dns(&mut c, "anna", again).is_err());
        let bad = DnsCommand::Upstream {
            upstream: "google".into(),
        };
        assert!(dns(&mut c, "anna", bad).is_err());
        assert_eq!(c.dns.upstream, "cloudflare-family");
    }

    #[test]
    fn app_rules_are_checked() {
        assert!(app_rule("category:game").is_ok());
        assert!(app_rule("app:desktop:firefox").is_ok());
        assert!(app_rule("category:games").is_err());
        assert!(app_rule("category:system").is_err());
        assert!(app_rule("roblox").is_err());
    }

    #[test]
    fn quota_descriptions() {
        assert_eq!(describe_quota(&quota(&[])), "no limit");
        assert_eq!(
            describe_quota(&quota(&[("default", Some(7200))])),
            "2 h a day"
        );
        assert_eq!(
            describe_quota(&quota(&[
                ("default", Some(7200)),
                ("sat", Some(10800)),
                ("sun", Some(10800))
            ])),
            "mon-fri 2 h, sat-sun 3 h"
        );
        assert_eq!(
            describe_quota(&quota(&[("default", Some(3600)), ("wed", None)])),
            "mon-tue 1 h, wed no limit, thu-sun 1 h"
        );
    }

    #[test]
    fn the_command_line_parses() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
        let parse = |args: &[&str]| {
            Cli::try_parse_from(std::iter::once("familylinux").chain(args.iter().copied()))
        };
        assert!(parse(&["window", "anna", "add", "mon-fri", "14:00-20:00"]).is_ok());
        assert!(parse(&["internet", "anna", "off"]).is_ok());
        assert!(
            parse(&[
                "internet",
                "anna",
                "window",
                "add",
                "mon-sun",
                "07:00-20:30"
            ])
            .is_ok()
        );
        assert!(parse(&["grant", "anna", "-15m"]).is_ok());
        assert!(parse(&["time", "anna", "3h", "--days", "sat-sun"]).is_ok());
        assert!(parse(&["child", "add", "anna", "--user", "anna", "--user", "anna2"]).is_ok());
        assert!(
            parse(&["child", "add", "anna"]).is_err(),
            "--user is required"
        );
        assert!(parse(&["report", "--week"]).is_ok());
        assert!(parse(&["language", "sk"]).is_ok());
        assert!(parse(&["timezone", "Europe/Bratislava"]).is_ok());
        assert!(parse(&["app", "block", "anna", "app:roblox"]).is_ok());
        assert!(parse(&["app", "limit", "anna", "category:game", "1h"]).is_ok());
        assert!(parse(&["app", "list"]).is_ok());
        assert!(parse(&["dns", "anna", "block", "tiktok.com", "roblox.com"]).is_ok());
        assert!(parse(&["dns", "anna", "block"]).is_err());
        assert!(parse(&["dns", "anna", "mode", "whitelist"]).is_ok());
        assert!(parse(&["dns", "anna", "safesearch", "off"]).is_ok());
        assert!(parse(&["dns", "anna", "learn", "start", "--for", "20m"]).is_ok());
        assert!(parse(&["dns", "anna", "learn", "stop"]).is_ok());
        assert!(parse(&["message", "anna", "Dinner", "is", "ready"]).is_ok());
        assert!(parse(&["message", "anna"]).is_err());
    }
}
