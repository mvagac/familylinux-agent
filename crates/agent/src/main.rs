//! FamilyLinux agent: runs as root on the child's computer, tracks sessions and apps,
//! counts screen time and enforces the policy. Design: `docs/agent.md`.

mod accounting;
mod apps;
mod browser;
mod browser_policies;
mod dns;
mod dnsmsg;
mod enforcer;
mod exec_guard;
mod groups;
mod input;
mod ipc;
mod learn;
mod logind;
mod network;
mod notifier;
mod offline_code;
mod proc_events;
mod processes;
mod procfs;
mod reports;
mod screen_locker;
mod sessions;
mod state;
mod store;
mod tamper;
mod uplink;

use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::Context;
use clap::Parser;
use familylinux_common::config::AgentConfig;
use familylinux_common::{VERSION, paths};
use tokio::signal::unix::{SignalKind, signal};
use tokio::task::JoinSet;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use crate::state::{AgentState, Shutdown};

#[derive(Parser)]
#[command(
    name = "familylinux-agent",
    version,
    about = "FamilyLinux agent (runs as root under systemd)"
)]
struct Args {
    /// The configuration file.
    #[arg(long, default_value = paths::CONFIG_FILE)]
    config: PathBuf,
    /// Check the configuration and the policy, then exit.
    #[arg(long)]
    check: bool,
    /// Development: follow only the input devices for this many seconds and print the activity (needs root).
    #[arg(long, value_name = "SECONDS")]
    probe_input: Option<u64>,
    /// Development: follow only the processes of every regular user for this many seconds and print
    /// apps starting and ending (root for kernel events, otherwise /proc is scanned).
    #[arg(long, value_name = "SECONDS")]
    probe_processes: Option<u64>,
    /// Development: show a test notification (a countdown that is replaced in place) on the desktop of this
    /// user (root, or the same user).
    #[arg(long, value_name = "UID")]
    test_notify: Option<u32>,
    /// Development: print the nftables rules for the policy (nft JSON), then exit.
    #[arg(long)]
    print_ruleset: bool,
    /// Take away the browser policies the agent wrote, then exit (the package's prerm; root).
    #[arg(long)]
    remove_browser_policies: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<ExitCode> {
    // the agent started again as a child user to send a notification (see notifier.rs)
    if std::env::args().nth(1).as_deref() == Some(notifier::HELPER_FLAG) {
        return Ok(notifier::helper_main().await);
    }
    // the agent started again as a child user to lock the screen with the desktop's locker (screen_locker.rs)
    if std::env::args().nth(1).as_deref() == Some(screen_locker::HELPER_FLAG) {
        return Ok(screen_locker::helper_main().await);
    }
    if std::env::args().nth(1).as_deref() == Some(screen_locker::CHECK_FLAG) {
        return Ok(screen_locker::check_main().await);
    }
    let args = Args::parse();
    if args.remove_browser_policies {
        let removed = browser_policies::remove(std::path::Path::new("/"))
            .context("cannot remove the browser policies")?;
        for file in removed {
            println!("removed FamilyLinux browser settings: {}", file.display());
        }
        return Ok(ExitCode::SUCCESS);
    }
    let (config, from_file) = AgentConfig::load_or_default(&args.config)?;
    init_logging(&config.log_level);
    if !from_file {
        warn!(path = %args.config.display(), "no configuration file, using the defaults");
    }
    notifier::set_socket(&config.socket);
    let policy = state::load_local_policy(&config)?;

    if args.check {
        println!("Configuration OK ({})", args.config.display());
        match &policy {
            Some(p) => println!(
                "Policy OK: version {}, {} children",
                p.version,
                p.children.len()
            ),
            None => println!("No policy yet (run `familylinux init`, or enroll with a server)"),
        }
        return Ok(ExitCode::SUCCESS);
    }
    if args.print_ruleset {
        let children = policy
            .as_ref()
            .map(network::child_rules)
            .unwrap_or_default();
        println!("{}", network::ruleset(&children));
        return Ok(ExitCode::SUCCESS);
    }

    info!(version = VERSION, server = ?config.server_url, "starting");
    if let Some(uid) = args.test_notify {
        test_notify(uid).await?;
        return Ok(ExitCode::SUCCESS);
    }
    if !running_as_root() {
        warn!("not running as root: tracking and enforcement will not work (fine for development)");
    }

    let state = Arc::new(AgentState::new(config, policy));
    // before any task starts: events of the first moments (an unclean stop) go to the outbox only with credentials
    if let Some(stored) = uplink::load_credentials(&state.config.state_dir) {
        state.uplink.credentials.send_replace(Some(stored));
    }
    match (args.probe_input, args.probe_processes) {
        (Some(seconds), _) => probe_input(state, seconds).await?,
        (_, Some(seconds)) => probe_processes(state, seconds).await?,
        _ => run(state).await?,
    }
    Ok(ExitCode::SUCCESS)
}

/// Shows "5 minutes left", then replaces it with a critical "1 minute left".
async fn test_notify(uid: u32) -> anyhow::Result<()> {
    let notifier = notifier::Notifier::default();
    let steps = [
        (5, notifier::Urgency::Normal),
        (1, notifier::Urgency::Critical),
    ];
    for (i, (minutes, urgency)) in steps.into_iter().enumerate() {
        if i > 0 {
            tokio::time::sleep(std::time::Duration::from_secs(4)).await;
        }
        let notice = notifier::Notice {
            summary: format!("{minutes} min of computer time left"),
            body: "FamilyLinux test notification <not markup> & more".into(),
            urgency,
            timeout_ms: None,
            replaces: 0,
            // the last one has the offline-code button
            code_button: (i == 1).then(|| "Enter a code".to_owned()),
        };
        let started = std::time::Instant::now();
        let d = notifier.show(uid, notice).await?;
        println!(
            "shown: id {} by {} in {} ms ({:?}), capabilities: {}",
            d.id,
            d.server,
            started.elapsed().as_millis(),
            urgency,
            d.capabilities.join(" ")
        );
    }
    if procfs::own_uid() == Some(uid) {
        // the button is listened to in this process (as root the helper stays by itself)
        println!("press \"Enter a code\" on the last notification within 60 s");
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
    }
    Ok(())
}

/// Runs only the process tracker for every regular user, then prints the running apps.
async fn probe_processes(state: Arc<AgentState>, seconds: u64) -> anyhow::Result<()> {
    let (shutdown_tx, shutdown) = Shutdown::channel();
    let task = tokio::spawn(processes::run_for(
        state.clone(),
        shutdown,
        processes::Users::AllRegular,
    ));
    tokio::time::sleep(std::time::Duration::from_secs(seconds)).await;
    let _ = shutdown_tx.send(true);
    task.await??;
    println!("Running apps after {seconds} s:");
    println!(
        "  {:>6}  {:<40} {:<28} {:<13} {:>5} {:>7}",
        "UID", "ID", "NAME", "CATEGORY", "PROCS", "RUNNING"
    );
    for a in state.app_statuses(|_| true) {
        println!(
            "  {:>6}  {:<40} {:<28} {:<13} {:>5} {:>6}s",
            a.uid, a.id, a.name, a.category, a.processes, a.running_seconds
        );
    }
    Ok(())
}

/// Runs only the input tracker and prints the activity once a second.
async fn probe_input(state: Arc<AgentState>, seconds: u64) -> anyhow::Result<()> {
    let (shutdown_tx, shutdown) = Shutdown::channel();
    let task = tokio::spawn(input::run(state.clone(), shutdown));
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
    tick.tick().await;
    for second in 1..=seconds {
        tick.tick().await;
        let s = state.input_status();
        let idle = s
            .idle_seconds
            .map(|i| format!("last input {i} s ago"))
            .unwrap_or_else(|| "no input yet".into());
        println!(
            "{second:>4} s  devices {:>2}  {idle}{}",
            s.devices,
            if s.access {
                ""
            } else {
                "  (no access: run as root)"
            }
        );
    }
    let _ = shutdown_tx.send(true);
    task.await??;
    Ok(())
}

/// Starts every part of the agent and runs until a signal or until a part fails.
async fn run(state: Arc<AgentState>) -> anyhow::Result<()> {
    let (shutdown_tx, shutdown) = Shutdown::channel();
    let mut tasks = JoinSet::new();
    tasks.spawn(named("ipc", ipc::run(state.clone(), shutdown.clone())));
    tasks.spawn(named(
        "sessions",
        sessions::run(state.clone(), shutdown.clone()),
    ));
    tasks.spawn(named(
        "processes",
        processes::run(state.clone(), shutdown.clone()),
    ));
    tasks.spawn(named("input", input::run(state.clone(), shutdown.clone())));
    tasks.spawn(named(
        "accounting",
        accounting::run(state.clone(), shutdown.clone()),
    ));
    tasks.spawn(named(
        "enforcer",
        enforcer::run(state.clone(), shutdown.clone()),
    ));
    tasks.spawn(named(
        "notifier",
        notifier::run(state.clone(), shutdown.clone()),
    ));
    tasks.spawn(named(
        "network",
        network::run(state.clone(), shutdown.clone()),
    ));
    tasks.spawn(named("dns", dns::run(state.clone(), shutdown.clone())));
    tasks.spawn(named("store", store::run(state.clone(), shutdown.clone())));
    tasks.spawn(named(
        "groups",
        groups::run(state.clone(), shutdown.clone()),
    ));
    tasks.spawn(named(
        "tamper",
        tamper::run(state.clone(), shutdown.clone()),
    ));
    tasks.spawn(named(
        "lock-check",
        screen_locker::run(state.clone(), shutdown.clone()),
    ));
    tasks.spawn(named(
        "browser-policies",
        browser_policies::run(state.clone(), shutdown.clone()),
    ));
    tasks.spawn(named(
        "exec-guard",
        exec_guard::run(state.clone(), shutdown.clone()),
    ));
    tasks.spawn(named(
        "uplink",
        uplink::run(state.clone(), shutdown.clone()),
    ));

    let mut sigterm = signal(SignalKind::terminate()).context("cannot listen for SIGTERM")?;
    let mut sigint = signal(SignalKind::interrupt()).context("cannot listen for SIGINT")?;

    // A part ending before shutdown is a failure: exit with an error so that systemd restarts the agent.
    let failure = tokio::select! {
        _ = sigterm.recv() => { info!("SIGTERM, stopping"); None }
        _ = sigint.recv() => { info!("SIGINT, stopping"); None }
        Some(result) = tasks.join_next() => Some(describe(result)),
    };

    let _ = shutdown_tx.send(true);
    while let Some(result) = tasks.join_next().await {
        if let Err(message) = check(result) {
            error!("{message}");
        }
    }

    match failure {
        None => {
            info!("stopped");
            Ok(())
        }
        Some(message) => anyhow::bail!("{message}"),
    }
}

type TaskResult = (&'static str, anyhow::Result<()>);

async fn named(name: &'static str, task: impl Future<Output = anyhow::Result<()>>) -> TaskResult {
    (name, task.await)
}

fn check(result: Result<TaskResult, tokio::task::JoinError>) -> Result<(), String> {
    match result {
        Ok((_, Ok(()))) => Ok(()),
        Ok((name, Err(e))) => Err(format!("{name} failed: {e:#}")),
        Err(e) => Err(format!("a task panicked: {e}")),
    }
}

fn describe(result: Result<TaskResult, tokio::task::JoinError>) -> String {
    match result {
        Ok((name, Ok(()))) => format!("{name} stopped unexpectedly"),
        other => check(other).err().unwrap_or_default(),
    }
}

fn init_logging(level: &str) {
    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(level))
        .unwrap_or_else(|_| EnvFilter::new("info"));
    // journald adds its own timestamps (elsewhere, as in a test's log file, they are ours); colours only on a terminal
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal());
    if std::env::var_os("JOURNAL_STREAM").is_some() {
        builder.without_time().init();
    } else {
        builder.init();
    }
}

fn running_as_root() -> bool {
    procfs::own_uid() == Some(0)
}
