use anyhow::{bail, Context, Result};
use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::{generate, Shell};
use owo_colors::OwoColorize;
use std::collections::{HashMap, HashSet};
use std::io::IsTerminal as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tabled::settings::Style;
use tabled::{Table, Tabled};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::ClientConfig;
use tokio_rustls::TlsConnector;

mod config;
mod dns;
mod error;
mod health;
mod ip_ranges;
mod iptables;
mod load_balancer;
mod metrics;
mod metrics_server;
mod output;
mod proxy;
mod routing;
mod state;
mod util;
mod validation;
mod watcher;

/// The User-Agent rust_proxy sends on its own requests (health probes,
/// provider IP-range feeds). It names this project; never borrow another
/// product's crawler or client User-Agent.
pub(crate) const USER_AGENT: &str = concat!(
    "rust_proxy/",
    env!("CARGO_PKG_VERSION"),
    " (+https://github.com/Dicklesworthstone/rust_proxy)"
);

use config::{infer_provider, AppConfig, Provider, ProxyAuth, ProxyConfig, Settings, TargetSpec};
use load_balancer::LoadBalancer;
use output::{OutputDispatcher, OutputFormat};
use routing::equivalent_route_entries;
use state::{HealthStatus, RuntimeState, State, StateStore};

#[derive(Parser)]
#[command(
    name = "rust_proxy",
    version,
    about = "Machine-wide proxy selector for targeted domains"
)]
struct Cli {
    /// Configuration file (overrides RUST_PROXY_CONFIG and the XDG default)
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,
    /// State directory (overrides RUST_PROXY_STATE_DIR and the XDG default)
    #[arg(long, global = true, value_name = "DIR")]
    state_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Create a default config if missing
    Init {
        #[arg(long)]
        force: bool,
        #[command(flatten)]
        output: OutputArgs,
    },
    /// Manage proxy entries
    Proxy {
        #[command(subcommand)]
        command: ProxyCmd,
    },
    /// Manage target domains
    Targets {
        #[command(subcommand)]
        command: TargetCmd,
    },
    /// Show proxy list with stats
    List(OutputArgs),
    /// Activate a proxy and optionally run the daemon
    Activate {
        id: Option<String>,
        #[arg(long)]
        select: bool,
        #[arg(long)]
        run: bool,
        #[command(flatten)]
        output: OutputArgs,
    },
    /// Deactivate proxy routing (requires firewall privileges to clear rules)
    Deactivate {
        /// Keep routing enabled as configured and preserve the selection required by Single mode
        #[arg(long)]
        keep_rules: bool,
        /// Inspect the selected configuration and owned firewall resources without modifying them
        #[arg(short = 'n', long)]
        dry_run: bool,
        #[command(flatten)]
        output: OutputArgs,
    },
    /// Clear stale firewall/pid state left by a crashed daemon
    CleanupStale {
        /// Recover only a recorded daemon; do not infer ownership from configuration
        #[arg(long)]
        recorded_only: bool,
        #[command(flatten)]
        output: OutputArgs,
    },
    /// Manage systemd service files
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
    /// Reload configuration of the running daemon (sends SIGHUP)
    Reload {
        /// Wait for the identified daemon to apply or reject the signaled reload
        #[arg(long)]
        wait: bool,
        /// Total seconds for identifying, signaling, and confirming the reload (default 30)
        #[arg(long, requires = "wait", value_parser = clap::value_parser!(u64).range(1..=3600))]
        timeout_secs: Option<u64>,
        #[command(flatten)]
        output: OutputArgs,
    },
    /// Run transparent proxy daemon (requires sudo)
    Daemon,
    /// Show current status
    Status(OutputArgs),
    /// Check system dependencies (deprecated, use doctor)
    Diagnose(OutputArgs),
    /// Comprehensive health check for rust_proxy
    Doctor {
        /// Output results in machine format (JSON/TOON)
        #[arg(long)]
        json: bool,
        /// Machine output format (json or toon)
        #[arg(long, value_enum)]
        format: Option<OutputFormatArg>,
        /// Only print failing checks; silence on success
        #[arg(long)]
        quiet: bool,
        /// Skip network connectivity tests
        #[arg(long)]
        offline: bool,
    },
    /// Validate configuration without side effects
    Check {
        /// Treat warnings as errors (exit code 2)
        #[arg(long)]
        strict: bool,
        /// Output validation results in machine format (JSON/TOON)
        #[arg(long)]
        json: bool,
        /// Machine output format (json or toon)
        #[arg(long, value_enum)]
        format: Option<OutputFormatArg>,
        /// Only output errors (no success messages)
        #[arg(long)]
        quiet: bool,
        /// Test actual network connectivity to proxies
        #[arg(long)]
        test_connectivity: bool,
        /// Validate health check target is reachable through proxies
        #[arg(long)]
        validate_health_target: bool,
    },
    /// Test how a URL would be routed (proxied or direct)
    Test {
        /// URL or domain to test (e.g., https://api.openai.com/v1/chat, api.openai.com)
        url: String,
        /// Output results in machine format (JSON/TOON)
        #[arg(long)]
        json: bool,
        /// Machine output format (json or toon)
        #[arg(long, value_enum)]
        format: Option<OutputFormatArg>,
        /// Show detailed routing decision process
        #[arg(short, long)]
        verbose: bool,
        /// Skip DNS resolution (only check config)
        #[arg(long)]
        no_dns: bool,
    },
    /// Trace full connection flow to a target through the proxy
    Trace {
        /// URL or domain to trace (e.g., https://api.openai.com, api.openai.com:443)
        target: String,
        /// Output results in machine format (JSON/TOON)
        #[arg(long)]
        json: bool,
        /// Machine output format (json or toon)
        #[arg(long, value_enum)]
        format: Option<OutputFormatArg>,
        /// Attempt TLS handshake after CONNECT
        #[arg(long)]
        tls: bool,
    },
    /// Ping a proxy and report latency statistics
    Ping {
        /// Proxy ID to ping (defaults to active proxy)
        proxy_id: Option<String>,
        /// Output results in machine format (JSON/TOON)
        #[arg(long)]
        json: bool,
        /// Machine output format (json or toon)
        #[arg(long, value_enum)]
        format: Option<OutputFormatArg>,
        /// Number of pings to send
        #[arg(long, default_value = "3")]
        count: u32,
        /// Interval between pings in milliseconds
        #[arg(long = "interval", default_value = "1000")]
        interval_ms: u64,
    },
    /// Generate, install, or remove shell completions
    #[command(args_conflicts_with_subcommands = true, arg_required_else_help = true)]
    Completions {
        /// Generate a script to stdout (also available as `completions generate`)
        #[arg(value_enum)]
        shell: Option<Shell>,
        #[command(subcommand)]
        action: Option<CompletionAction>,
    },
}

#[derive(Subcommand)]
enum CompletionAction {
    /// Generate a completion script to stdout
    Generate {
        #[arg(value_enum)]
        shell: Shell,
    },
    /// Install completions for the detected shell or an explicit override
    Install {
        #[arg(long, value_enum)]
        shell: Option<Shell>,
        /// Preview the destination without creating directories or files
        #[arg(long)]
        dry_run: bool,
        #[command(flatten)]
        output: OutputArgs,
    },
    /// Remove installed completions without modifying shell startup files
    Uninstall {
        #[arg(long, value_enum)]
        shell: Option<Shell>,
        /// Remove completions for every supported shell
        #[arg(long, conflicts_with = "shell")]
        all: bool,
        /// Preview removals without changing files
        #[arg(long)]
        dry_run: bool,
        #[command(flatten)]
        output: OutputArgs,
    },
}

#[derive(Args)]
struct OutputArgs {
    /// Output the result in machine format (JSON/TOON)
    #[arg(long)]
    json: bool,
    /// Machine output format (json or toon)
    #[arg(long, value_enum)]
    format: Option<OutputFormatArg>,
}

#[derive(Clone, Copy, ValueEnum)]
enum OutputFormatArg {
    Json,
    Toon,
}

impl From<OutputFormatArg> for OutputFormat {
    fn from(value: OutputFormatArg) -> Self {
        match value {
            OutputFormatArg::Json => OutputFormat::Json,
            OutputFormatArg::Toon => OutputFormat::Toon,
        }
    }
}

#[derive(Subcommand)]
enum ProxyCmd {
    /// Add a proxy
    Add {
        id: String,
        url: String,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        username_env: Option<String>,
        #[arg(long)]
        password_env: Option<String>,
        /// Failover priority (lower values are preferred)
        #[arg(long)]
        priority: Option<u32>,
        /// Relative share for weighted routing (default 100)
        #[arg(long, default_value_t = 100)]
        weight: u32,
        /// GET URL to use instead of the default health target
        #[arg(long)]
        health_check_url: Option<String>,
        #[command(flatten)]
        output: OutputArgs,
    },
    /// Update an existing proxy without clearing the active selection
    Update {
        id: String,
        /// Replace the upstream HTTP or HTTPS endpoint
        #[arg(long)]
        url: Option<String>,
        /// Replace the username and stop reading its environment source
        #[arg(long, conflicts_with = "username_env")]
        username: Option<String>,
        /// Replace the password and stop reading its environment source
        #[arg(long, conflicts_with = "password_env")]
        password: Option<String>,
        /// Read the username from this variable and discard its stored value
        #[arg(long)]
        username_env: Option<String>,
        /// Read the password from this variable and discard its stored value
        #[arg(long)]
        password_env: Option<String>,
        /// Remove all credentials, including URL userinfo
        #[arg(long, conflicts_with_all = ["username", "password", "username_env", "password_env"])]
        clear_auth: bool,
        /// Failover priority (lower values are preferred)
        #[arg(long, conflicts_with = "clear_priority")]
        priority: Option<u32>,
        /// Restore default failover priority
        #[arg(long)]
        clear_priority: bool,
        /// Relative share for weighted routing; zero excludes this proxy when positive weights exist
        #[arg(long)]
        weight: Option<u32>,
        /// GET URL to use instead of the default health target
        #[arg(long, conflicts_with = "clear_health_check_url")]
        health_check_url: Option<String>,
        /// Use the configured default health target again
        #[arg(long)]
        clear_health_check_url: bool,
        #[command(flatten)]
        output: OutputArgs,
    },
    /// Remove a proxy
    Remove {
        id: String,
        #[command(flatten)]
        output: OutputArgs,
    },
    /// List proxies (no stats)
    List(OutputArgs),
}

#[derive(Subcommand)]
enum TargetCmd {
    /// Add target domain
    Add {
        domain: String,
        #[arg(long)]
        provider: Option<ProviderArg>,
        #[command(flatten)]
        output: OutputArgs,
    },
    /// Remove target domain
    Remove {
        domain: String,
        #[command(flatten)]
        output: OutputArgs,
    },
    /// List target domains
    List(OutputArgs),
    /// Inspect the daemon's applied IPv4 routes, source provenance, and exclusions
    Routes {
        /// Explain these IPv4 addresses instead of listing the full inventory
        #[arg(long = "address", value_delimiter = ',')]
        addresses: Vec<std::net::Ipv4Addr>,
        #[command(flatten)]
        output: OutputArgs,
    },
    /// View or change whole-provider IPv4 range expansion (opt-in)
    Ranges {
        /// Provider feeds to enable, separated by commas
        #[arg(long, value_enum, value_delimiter = ',')]
        enable: Vec<RangeProviderArg>,
        /// Provider feeds to disable, separated by commas
        #[arg(long, value_enum, value_delimiter = ',')]
        disable: Vec<RangeProviderArg>,
        #[command(flatten)]
        output: OutputArgs,
    },
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum RangeProviderArg {
    Aws,
    Cloudflare,
    Google,
}

impl RangeProviderArg {
    const ALL: [Self; 3] = [Self::Aws, Self::Cloudflare, Self::Google];

    fn as_str(self) -> &'static str {
        match self {
            Self::Aws => "aws",
            Self::Cloudflare => "cloudflare",
            Self::Google => "google",
        }
    }

    fn enabled(self, settings: &Settings) -> bool {
        match self {
            Self::Aws => settings.include_aws_ip_ranges,
            Self::Cloudflare => settings.include_cloudflare_ip_ranges,
            Self::Google => settings.include_google_ip_ranges,
        }
    }

    fn set_enabled(self, settings: &mut Settings, enabled: bool) {
        match self {
            Self::Aws => settings.include_aws_ip_ranges = enabled,
            Self::Cloudflare => settings.include_cloudflare_ip_ranges = enabled,
            Self::Google => settings.include_google_ip_ranges = enabled,
        }
    }
}

#[derive(Subcommand)]
enum ServiceAction {
    /// Verify and install a hardened systemd unit, then reload systemd
    Install {
        /// Back up and replace a differing installed unit after validation
        #[arg(long)]
        replace: bool,
        /// Show the unit and installation steps without changing the system
        #[arg(long)]
        dry_run: bool,
        #[command(flatten)]
        output: OutputArgs,
    },
    /// Stop and disable the installed service, recover owned routing, and archive its unit
    Uninstall {
        /// Preview removal without contacting systemd or changing any files
        #[arg(long)]
        dry_run: bool,
        #[command(flatten)]
        output: OutputArgs,
    },
    /// Generate systemd service file
    Generate {
        /// Output path (default: /tmp/rust_proxy.service)
        #[arg(long, default_value = "/tmp/rust_proxy.service")]
        output: PathBuf,
        /// User to run service as
        #[arg(long, default_value = "root")]
        user: String,
        /// Group to run service as
        #[arg(long, default_value = "root")]
        group: String,
        /// Apply security hardening in the generated service
        #[arg(long)]
        hardened: bool,
        #[command(flatten)]
        machine: OutputArgs,
    },
}

#[derive(clap::ValueEnum, Clone, Debug)]
enum ProviderArg {
    Anthropic,
    Openai,
    Google,
    Amazon,
    Cloudflare,
    Vercel,
    Supabase,
}

impl From<ProviderArg> for Provider {
    fn from(value: ProviderArg) -> Self {
        match value {
            ProviderArg::Anthropic => Provider::Anthropic,
            ProviderArg::Openai => Provider::Openai,
            ProviderArg::Google => Provider::Google,
            ProviderArg::Amazon => Provider::Amazon,
            ProviderArg::Cloudflare => Provider::Cloudflare,
            ProviderArg::Vercel => Provider::Vercel,
            ProviderArg::Supabase => Provider::Supabase,
        }
    }
}

#[derive(Tabled)]
struct TargetRow {
    domain: String,
    provider: String,
}

#[derive(Tabled)]
struct ProxyRow {
    id: String,
    url: String,
    active: String,
    since: String,
    sent: String,
    received: String,
    ping: String,
    last_active: String,
}

fn main() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(async_main());
    // Each command awaits its required work. In particular, the daemon has
    // already drained tunnels, cleaned up routing and awaited its final flush.
    // A native read abandoned at its deadline can never contribute a result;
    // waiting for it here adds a second grace period to the stop signal.
    runtime.shutdown_background();
    result
}

async fn async_main() -> Result<()> {
    // Logs go to stderr: stdout stays clean for command output/piping, and
    // journald (the daemon's normal log sink) captures both streams.
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(std::io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none())
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let (command_name, output) = command_output(&cli.command);
    let result = async {
        // Select output first: an invalid explicit path is still a failure of
        // the parsed command and must honor its requested machine format.
        config::select_command_paths(cli.config, cli.state_dir)?;
        dispatch_command(cli.command, &output).await
    }
    .await;
    if let (Some(command_name), Err(error)) = (command_name, &result) {
        output.print_command_failure(command_name, error);
    }
    // Preserve the original failure and exit status. stderr retains its
    // diagnostic chain, including when a command already emitted its result.
    result
}

/// Choose one dispatcher for both the command and its failure boundary.
/// Daemon logs and raw completion scripts keep their existing stream contract.
fn command_output(command: &Commands) -> (Option<&'static str>, OutputDispatcher) {
    let operational = |name: &'static str, args: &OutputArgs| {
        (
            Some(name),
            OutputDispatcher::from_flags(args.json, false, args.format.map(Into::into)),
        )
    };
    match command {
        Commands::Init { output, .. } => operational("init", output),
        Commands::Proxy { command } => match command {
            ProxyCmd::Add { output, .. } => operational("proxy add", output),
            ProxyCmd::Update { output, .. } => operational("proxy update", output),
            ProxyCmd::Remove { output, .. } => operational("proxy remove", output),
            ProxyCmd::List(output) => operational("proxy list", output),
        },
        Commands::Targets { command } => match command {
            TargetCmd::Add { output, .. } => operational("targets add", output),
            TargetCmd::Remove { output, .. } => operational("targets remove", output),
            TargetCmd::List(output) => operational("targets list", output),
            TargetCmd::Ranges { output, .. } => operational("targets ranges", output),
            TargetCmd::Routes { output, .. } => operational("targets routes", output),
        },
        Commands::List(output) => operational("list", output),
        Commands::Activate { output, .. } => operational("activate", output),
        Commands::Deactivate { output, .. } => operational("deactivate", output),
        Commands::CleanupStale { output, .. } => operational("cleanup-stale", output),
        Commands::Service { action } => match action {
            ServiceAction::Install { output, .. } => operational("service install", output),
            ServiceAction::Uninstall { output, .. } => operational("service uninstall", output),
            ServiceAction::Generate { machine, .. } => operational("service generate", machine),
        },
        Commands::Reload { output, .. } => operational("reload", output),
        Commands::Status(output) => operational("status", output),
        Commands::Diagnose(output) => operational("diagnose", output),
        Commands::Doctor {
            json,
            format,
            quiet,
            ..
        } => (
            Some("doctor"),
            OutputDispatcher::from_flags(*json, *quiet, format.map(Into::into)),
        ),
        Commands::Check {
            json,
            format,
            quiet,
            ..
        } => (
            Some("check"),
            OutputDispatcher::from_flags(*json, *quiet, format.map(Into::into)),
        ),
        Commands::Test { json, format, .. } => (
            Some("test"),
            OutputDispatcher::from_flags(*json, false, format.map(Into::into)),
        ),
        Commands::Trace { json, format, .. } => (
            Some("trace"),
            OutputDispatcher::from_flags(*json, false, format.map(Into::into)),
        ),
        Commands::Ping { json, format, .. } => (
            Some("ping"),
            OutputDispatcher::from_flags(*json, false, format.map(Into::into)),
        ),
        Commands::Completions {
            action: Some(CompletionAction::Install { output, .. }),
            ..
        } => operational("completions install", output),
        Commands::Completions {
            action: Some(CompletionAction::Uninstall { output, .. }),
            ..
        } => operational("completions uninstall", output),
        Commands::Daemon
        | Commands::Completions {
            action: None | Some(CompletionAction::Generate { .. }),
            ..
        } => (None, OutputDispatcher::default()),
    }
}

async fn dispatch_command(command: Commands, output: &OutputDispatcher) -> Result<()> {
    match command {
        Commands::Init { force, .. } => init_config(force, output),
        Commands::Proxy { command } => proxy_cmd(command, output),
        Commands::Targets { command } => targets_cmd(command, output),
        Commands::List(_) => list_cmd(output),
        Commands::Activate {
            id, select, run, ..
        } => activate_cmd(id, select, run, output).await,
        Commands::Deactivate {
            keep_rules,
            dry_run,
            ..
        } => deactivate_cmd(keep_rules, dry_run, output),
        Commands::CleanupStale { recorded_only, .. } => cleanup_stale_cmd(recorded_only, output),
        Commands::Service { action } => service_cmd(action, output),
        Commands::Daemon => run_daemon().await,
        Commands::Reload {
            wait, timeout_secs, ..
        } => {
            reload_cmd(
                output,
                wait.then(|| Duration::from_secs(timeout_secs.unwrap_or(30))),
            )
            .await
        }
        Commands::Status(_) => status_cmd(output),
        Commands::Diagnose(_) => diagnose_cmd(output).await,
        Commands::Doctor { offline, .. } => doctor_cmd(output, offline).await,
        Commands::Check {
            strict,
            test_connectivity,
            validate_health_target,
            ..
        } => check_cmd(strict, test_connectivity, validate_health_target, output).await,
        Commands::Test {
            url,
            verbose,
            no_dns,
            ..
        } => test_cmd(&url, verbose, no_dns, output).await,
        Commands::Trace { target, tls, .. } => trace_cmd(&target, tls, output).await,
        Commands::Ping {
            proxy_id,
            count,
            interval_ms,
            ..
        } => ping_cmd(proxy_id, count, interval_ms, output).await,
        Commands::Completions { shell, action } => completions_cmd(shell, action, output),
    }
}

fn init_config(force: bool, output: &OutputDispatcher) -> Result<()> {
    let config_path = config::config_path()?;
    let mutation = util::PersistenceLock::acquire(&config_path)?;
    let state_path = state::state_path()?;

    // Check the same captured target that the transaction will publish.
    let already_exists = mutation.io_path().exists() && !force;

    if already_exists {
        // Config exists and --force not used
        if output.mode().is_json() {
            output.print_json(&serde_json::json!({
                "ok": true,
                "config_path": config_path.display().to_string(),
                "state_path": state_path.display().to_string(),
                "created": false,
                "message": "Config already exists"
            }));
        } else if output.mode().is_rich() {
            let content = format!(
                "[bold cyan]rust_proxy[/] is already initialized.\n\n\
                 [bold]Config:[/]  {}\n\
                 [bold]State:[/]   {}\n\n\
                 Use [dim]--force[/] to overwrite the existing configuration.",
                config_path.display(),
                state_path.display()
            );
            let panel = output::widgets::info_panel(&content, "Already Initialized");
            output.print_renderable(&panel);
        } else {
            output.print_plain(&format!(
                "Config already exists at {}",
                config_path.display()
            ));
        }
        return Ok(());
    }

    // Create the config
    config::write_config_template(&mutation)?;

    if output.mode().is_json() {
        output.print_json(&serde_json::json!({
            "ok": true,
            "config_path": config_path.display().to_string(),
            "state_path": state_path.display().to_string(),
            "created": true,
            "message": "Configuration initialized successfully"
        }));
    } else if output.mode().is_rich() {
        let content = format!(
            "[bold cyan]rust_proxy[/] initialized successfully!\n\n\
             [bold]Config:[/]  {}\n\
             [bold]State:[/]   {}\n\n\
             Repeat the selected [dim]--config[/] and [dim]--state-dir[/] options for every step below. \
             Pass both paths explicitly when using [dim]sudo[/].\n\n\
             [bold]Next steps:[/]\n\
             1. Add a proxy:    [dim]rust_proxy proxy add <id> <host:port>[/]\n\
             2. Add targets:    [dim]rust_proxy targets add <domain>[/]\n\
             3. Activate:       [dim]rust_proxy activate --select[/]\n\
             4. Start daemon:   [dim]sudo rust_proxy daemon[/]",
            config_path.display(),
            state_path.display()
        );
        let panel = output::widgets::success_panel(&content);
        output.print_renderable(&panel);
    } else {
        output.print_plain(&format!("Wrote config to {}", config_path.display()));
    }

    Ok(())
}

fn proxy_cmd(cmd: ProxyCmd, output: &OutputDispatcher) -> Result<()> {
    let path = config::config_path()?;
    let mutation = if matches!(&cmd, ProxyCmd::List(_)) {
        None
    } else {
        Some(util::PersistenceLock::acquire(&path)?)
    };
    let read_path = mutation
        .as_ref()
        .map_or(path.as_path(), |lock| lock.io_path());
    let mut config = AppConfig::load_from_location(read_path, &path)?;
    match cmd {
        ProxyCmd::Add {
            id,
            url,
            username,
            password,
            username_env,
            password_env,
            priority,
            weight,
            health_check_url,
            ..
        } => {
            if config.proxies.iter().any(|p| p.id == id) {
                bail!("Proxy ID already exists: {}", id);
            }
            let auth = ProxyAuth {
                username,
                password,
                username_env,
                password_env,
            };
            let proxy = ProxyConfig {
                id: id.clone(),
                url,
                auth,
                priority,
                health_check_url,
                weight,
            };
            validate_proxy_for_storage(&proxy)?;
            config.proxies.push(proxy);
            config.save(
                mutation
                    .as_ref()
                    .context("Missing configuration transaction")?,
            )?;
            if output.mode().is_json() {
                output.print_json(&serde_json::json!({"ok": true, "added": true, "id": id}));
            } else {
                output.print_plain("Proxy added.");
            }
        }
        ProxyCmd::Update {
            id,
            url,
            username,
            password,
            username_env,
            password_env,
            clear_auth,
            priority,
            clear_priority,
            weight,
            health_check_url,
            clear_health_check_url,
            ..
        } => {
            let proxy = config
                .proxies
                .iter_mut()
                .find(|proxy| proxy.id == id)
                .with_context(|| format!("Proxy not found: {id}"))?;
            anyhow::ensure!(
                url.is_some()
                    || username.is_some()
                    || password.is_some()
                    || username_env.is_some()
                    || password_env.is_some()
                    || clear_auth
                    || priority.is_some()
                    || clear_priority
                    || weight.is_some()
                    || health_check_url.is_some()
                    || clear_health_check_url,
                "No proxy changes requested; use --url, credential options, --priority, --weight, or --health-check-url"
            );
            let previous = proxy.clone();
            if let Some(url) = url {
                proxy.url = url;
            }
            if clear_auth {
                // Validate before removing userinfo so malformed URLs are not
                // silently repaired. The shared redactor retains host/scheme/port.
                util::parse_proxy_url(&proxy.url)?;
                proxy.url = util::redact_proxy_url(&proxy.url);
                proxy.auth = ProxyAuth::default();
            } else {
                if let Some(username) = username {
                    proxy.auth.username = Some(username);
                    proxy.auth.username_env = None;
                }
                if let Some(password) = password {
                    proxy.auth.password = Some(password);
                    proxy.auth.password_env = None;
                }
                if let Some(username_env) = username_env {
                    proxy.auth.username_env = Some(username_env);
                    proxy.auth.username = None;
                }
                if let Some(password_env) = password_env {
                    proxy.auth.password_env = Some(password_env);
                    proxy.auth.password = None;
                }
            }
            if clear_priority {
                proxy.priority = None;
            } else if let Some(priority) = priority {
                proxy.priority = Some(priority);
            }
            if let Some(weight) = weight {
                proxy.weight = weight;
            }
            if clear_health_check_url {
                proxy.health_check_url = None;
            } else if let Some(url) = health_check_url {
                proxy.health_check_url = Some(url);
            }
            validate_proxy_for_storage(proxy)?;
            let updated = *proxy != previous;
            if updated {
                config.save(
                    mutation
                        .as_ref()
                        .context("Missing configuration transaction")?,
                )?;
            }
            if output.mode().is_json() {
                output.print_json(&serde_json::json!({
                    "ok": true,
                    "updated": updated,
                    "id": id,
                    "routing_enabled": config.settings.routing_enabled,
                    "active_proxy": config.active_proxy,
                }));
            } else {
                output.print_plain(if updated {
                    "Proxy updated. A running daemon will apply the saved change on reload."
                } else {
                    "Proxy already has the requested configuration."
                });
            }
        }
        ProxyCmd::Remove { id, .. } => {
            let before = config.proxies.len();
            config.proxies.retain(|p| p.id != id);
            if config.proxies.len() == before {
                bail!("Proxy not found: {}", id);
            }
            if config.active_proxy.as_deref() == Some(&id) {
                config.active_proxy = None;
            }
            // Removing the selected upstream must not leave an enabled,
            // unusable generation that hot-reload rejects while continuing
            // to send traffic through the proxy the operator just removed.
            // Use the same explicit shutdown intent as `deactivate`; a
            // multi-proxy strategy can keep serving through its remaining peers.
            let disable_routing = config.proxies.is_empty()
                || (config.settings.load_balance_strategy == config::LoadBalanceStrategy::Single
                    && config.active_proxy.is_none());
            if disable_routing {
                config.settings.routing_enabled = false;
            }
            config.save(
                mutation
                    .as_ref()
                    .context("Missing configuration transaction")?,
            )?;
            if output.mode().is_json() {
                output.print_json(&serde_json::json!({
                    "ok": true,
                    "removed": true,
                    "id": id,
                    "routing_enabled": config.settings.routing_enabled,
                    "active_proxy": config.active_proxy,
                }));
            } else {
                output.print_plain("Proxy removed.");
                if disable_routing {
                    output.print_plain("Routing disabled because no usable proxy selection remains; a running daemon will stop when it applies this change.");
                }
            }
        }
        ProxyCmd::List(_) => {
            if output.mode().is_json() {
                let proxies: Vec<_> = config.proxies.iter().map(|proxy| {
                    serde_json::json!({"id": proxy.id, "url": util::redact_proxy_url(&proxy.url)})
                }).collect();
                output.print_json(&proxies);
            } else {
                for proxy in &config.proxies {
                    output.print_plain(&format!(
                        "{} -> {}",
                        proxy.id,
                        util::redact_proxy_url(&proxy.url)
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_proxy_for_storage(proxy: &ProxyConfig) -> Result<()> {
    let endpoint = util::parse_proxy_url(&proxy.url)?;
    proxy
        .auth
        .validate_for_storage(endpoint.username, endpoint.password)?;
    proxy.health_target(&config::HealthCheckTarget::default())?;
    Ok(())
}

fn targets_cmd(cmd: TargetCmd, output: &OutputDispatcher) -> Result<()> {
    // Applied routes remain inspectable even if an editor has left the on-disk
    // configuration invalid. This read path never locks or rewrites config.
    if let TargetCmd::Routes { addresses, .. } = &cmd {
        return targets_routes_cmd(addresses, output);
    }
    // Reject contradictory intent before acquiring a mutation lock or loading
    // a config. A view never creates lock files or rewrites configuration.
    let mutates = match &cmd {
        TargetCmd::List(_) | TargetCmd::Routes { .. } => false,
        TargetCmd::Ranges {
            enable, disable, ..
        } => {
            if let Some(provider) = enable.iter().find(|provider| disable.contains(provider)) {
                bail!(
                    "Provider range '{}' cannot be both enabled and disabled",
                    provider.as_str()
                );
            }
            !enable.is_empty() || !disable.is_empty()
        }
        _ => true,
    };
    let path = config::config_path()?;
    let mutation = if mutates {
        Some(util::PersistenceLock::acquire(&path)?)
    } else {
        None
    };
    let read_path = mutation
        .as_ref()
        .map_or(path.as_path(), |lock| lock.io_path());
    let mut config = AppConfig::load_from_location(read_path, &path)?;
    match cmd {
        TargetCmd::Add {
            domain, provider, ..
        } => {
            let domain = config::canonical_target_domain(&domain)?;
            if config.targets.iter().any(|d| {
                config::canonical_target_domain(d.domain()).ok().as_deref() == Some(domain.as_str())
            }) {
                bail!("Target already exists: {}", domain);
            }
            let provider = provider
                .map(Provider::from)
                .or_else(|| infer_provider(&domain));
            let target = match provider {
                Some(provider) => TargetSpec::Detailed {
                    domain: domain.clone(),
                    provider,
                },
                None => TargetSpec::Simple(domain.clone()),
            };
            config.targets.push(target);
            config.save(
                mutation
                    .as_ref()
                    .context("Missing configuration transaction")?,
            )?;
            if output.mode().is_json() {
                output.print_json(&serde_json::json!({"ok": true, "added": true, "domain": domain, "provider": provider.map(|p| p.as_str())}));
            } else {
                output.print_rich("[green]Target added.[/]");
            }
        }
        TargetCmd::Remove { domain, .. } => {
            let domain = config::canonical_target_domain(&domain)?;
            let before = config.targets.len();
            config.targets.retain(|d| {
                config::canonical_target_domain(d.domain()).ok().as_deref() != Some(domain.as_str())
            });
            if config.targets.len() == before {
                bail!("Target not found: {}", domain);
            }
            config.save(
                mutation
                    .as_ref()
                    .context("Missing configuration transaction")?,
            )?;
            if output.mode().is_json() {
                output.print_json(
                    &serde_json::json!({"ok": true, "removed": true, "domain": domain}),
                );
            } else {
                output.print_rich("[green]Target removed.[/]");
            }
        }
        TargetCmd::Ranges {
            enable, disable, ..
        } => {
            let changed = enable
                .iter()
                .any(|provider| !provider.enabled(&config.settings))
                || disable
                    .iter()
                    .any(|provider| provider.enabled(&config.settings));
            for provider in enable {
                provider.set_enabled(&mut config.settings, true);
            }
            for provider in disable {
                provider.set_enabled(&mut config.settings, false);
            }
            if changed {
                config.save(
                    mutation
                        .as_ref()
                        .context("Missing configuration transaction")?,
                )?;
            }
            let enabled: Vec<_> = RangeProviderArg::ALL
                .into_iter()
                .filter(|provider| provider.enabled(&config.settings))
                .map(RangeProviderArg::as_str)
                .collect();
            let scope_note = "Routing matches destination IPv4 addresses for TCP. Domains sharing matched addresses can also be routed. Enabled feeds add all advertised provider ranges, regardless of target provider hints.";
            if output.mode().is_json() {
                output.print_json(&serde_json::json!({
                    "ok": true,
                    "state": "configured",
                    "changed": changed,
                    "enabled_providers": enabled,
                    "providers": {
                        "aws": config.settings.include_aws_ip_ranges,
                        "cloudflare": config.settings.include_cloudflare_ip_ranges,
                        "google": config.settings.include_google_ip_ranges,
                    },
                    "routing_scope": "destination_ipv4_tcp",
                    "exact_hostname_isolation": false,
                    "scope_note": scope_note,
                }));
            } else {
                output.print_plain("Provider IPv4 range expansion (configured):");
                for provider in RangeProviderArg::ALL {
                    output.print_plain(&format!(
                        "  {}: {}",
                        provider.as_str(),
                        if provider.enabled(&config.settings) {
                            "enabled"
                        } else {
                            "disabled"
                        }
                    ));
                }
                if changed {
                    output.print_plain("Saved provider range settings. A running daemon will reconcile them on reload.");
                }
                output.print_plain(scope_note);
                output.print_plain(
                    "Use rust_proxy status to inspect the applied routing generation.",
                );
            }
        }
        TargetCmd::Routes { addresses, .. } => targets_routes_cmd(&addresses, output)?,
        TargetCmd::List(_) => {
            if output.mode().is_json() {
                let targets: Vec<_> = config
                    .targets
                    .iter()
                    .map(|target| {
                        serde_json::json!({
                            "domain": target.domain(),
                            "provider": target.provider().map(|p| p.as_str()),
                        })
                    })
                    .collect();
                output.print_json(&targets);
                return Ok(());
            }
            let mut rows = Vec::new();
            for target in &config.targets {
                rows.push(TargetRow {
                    domain: target.domain().to_string(),
                    provider: target
                        .provider()
                        .map_or("custom", |p| p.as_str())
                        .to_string(),
                });
            }
            let mut table = Table::new(rows);
            table.with(Style::ascii());
            println!("{table}");
        }
    }
    Ok(())
}

fn list_cmd(output: &OutputDispatcher) -> Result<()> {
    let config = AppConfig::load()?;
    let state_path = state::state_path()?;
    let state = State::load(&state_path)?;

    if output.mode().is_json() {
        let payload = serde_json::json!({
            "active_proxy": config.active_proxy,
            "proxies": config.proxies.iter().map(ProxyConfig::redacted).collect::<Vec<_>>(),
            "stats": state,
        });
        output.print_json(&payload);
        return Ok(());
    }

    let rows = build_proxy_rows(&config, &state);
    let mut table = Table::new(rows);
    table.with(Style::ascii());
    println!("{}", table);
    Ok(())
}

fn targets_routes_cmd(addresses: &[std::net::Ipv4Addr], output: &OutputDispatcher) -> Result<()> {
    let runtime = state::observe_runtime(&config::config_path()?);
    let observed = state::observe_routing_inventory(&runtime);
    let inventory = observed.snapshot.as_ref();
    let address_routes = inventory.map(|snapshot| snapshot.routes.inspect(addresses));
    if output.mode().is_json() {
        output.print_json(&serde_json::json!({
            "status": observed.status,
            "daemon_status": runtime.status,
            "inventory_available": inventory.is_some(),
            "basis": "published_applied_inventory",
            "kernel_verified": false,
            "routing_scope": "destination_ipv4_tcp",
            "exact_hostname_isolation": false,
            "config_generation": inventory.map(|snapshot| snapshot.config_generation),
            "routing_generation": inventory.map(|snapshot| snapshot.routing_generation),
            "published_at": inventory.map(|snapshot| snapshot.published_at),
            "summary": inventory.map(|snapshot| snapshot.routes.summary()),
            "sources": inventory.filter(|_| addresses.is_empty()).map(|snapshot| &snapshot.routes.sources),
            "addresses": address_routes,
        }));
        return Ok(());
    }
    let Some(inventory) = inventory else {
        output.print_plain(&format!(
            "Applied routing inventory unavailable: {} (daemon: {}).",
            observed.status, runtime.status
        ));
        return Ok(());
    };
    let summary = inventory.routes.summary();
    output.print_plain(&format!(
        "Applied routing generation {} (configuration {}), published {}",
        inventory.routing_generation, inventory.config_generation, inventory.published_at
    ));
    output.print_plain(&format!(
        "DNS entries: {}; provider entries: {}; upstream exclusions: {}; system exclusions: {}; stale sources: {}",
        summary.dns_entries,
        summary.provider_entries,
        summary.upstream_exclusion_entries,
        summary.system_exclusion_entries,
        summary.stale_sources
    ));
    if addresses.is_empty() {
        for source in &inventory.routes.sources {
            output.print_plain(&format!(
                "{}: {} entries; {}; last success {}",
                source.source,
                source.entries.len(),
                if source.stale {
                    "retained last-good data"
                } else {
                    "last refresh succeeded"
                },
                source
                    .last_success_at
                    .map_or_else(|| "never".into(), |at| at.to_rfc3339())
            ));
            for entry in &source.entries {
                output.print_plain(&format!("  {entry}"));
            }
        }
    } else if let Some(reports) = address_routes {
        for report in reports {
            output.print_plain(&format!(
                "{}: {}",
                report.address,
                if report.would_proxy {
                    "would match proxy routing"
                } else {
                    "would stay direct"
                }
            ));
            for matched in &report.matches {
                output.print_plain(&format!(
                    "  matched {} entry {}{}",
                    matched.source,
                    matched.entry,
                    if matched.stale {
                        " (retained last-good data)"
                    } else {
                        ""
                    }
                ));
            }
            for excluded in &report.exclusions {
                output.print_plain(&format!(
                    "  excluded by {} entry {}",
                    excluded.source, excluded.entry
                ));
            }
        }
    }
    output.print_plain("This is the daemon's published applied inventory; current kernel rules are not re-inspected. Matching is by destination IPv4 address for TCP, including other hostnames sharing that address.");
    Ok(())
}

fn status_cmd(output: &OutputDispatcher) -> Result<()> {
    let config_path = config::config_path()?;
    let observed = state::observe_runtime(&config_path);
    let configured = load_config_for_reload(&config_path);
    let configured_error = configured.as_ref().err().map(ToString::to_string);
    let configured = configured.ok();
    let live = observed.snapshot.as_ref().filter(|_| observed.ready());
    let config = live
        .map(|snapshot| snapshot.applied.config.clone())
        .or_else(|| configured.clone());
    let state_path = state::state_path()?;
    // The daemon publishes its observation independently of historical
    // counters. Never take a repair lock or discard that observation because
    // its separate history file cannot be read.
    let history = if observed.snapshot.is_some() {
        State::read_only(&state_path)
    } else {
        Ok(State::load(&state_path)?)
    };
    let history_error = history.as_ref().err().map(|error| {
        // Invalid JSON fields can contain operator data. Report the location
        // without including their values in diagnostics.
        if let Some(parse) = error.downcast_ref::<serde_json::Error>() {
            format!(
                "Invalid persisted statistics at line {} column {}",
                parse.line(),
                parse.column()
            )
        } else {
            format!("{error:#}")
        }
    });
    let history = history.ok();
    let inspected = observed
        .snapshot
        .as_ref()
        .map(|snapshot| &snapshot.applied.config)
        .or(config.as_ref());
    let rules_active = if observed
        .snapshot
        .as_ref()
        .is_some_and(|snapshot| snapshot.test_mode)
    {
        Some(false)
    } else {
        inspected.and_then(|inspected| {
            iptables::routing_rules_active(
                &inspected.settings.chain_name,
                &inspected.settings.ipset_name,
                inspected.settings.listen_port,
            )
            .ok()
        })
    };
    let Some(config) = config else {
        if output.mode().is_json() {
            output.print_json(&serde_json::json!({
                "active_proxy": null,
                "configured_proxy": null,
                "applied_proxy": null,
                "effective_proxy": null,
                "configured_config_error": configured_error,
                "daemon_running": false,
                "daemon": observed,
                "rules_active": rules_active,
                "targets": null,
                "proxy_health": [],
                "stats": history,
                "stats_error": history_error,
            }));
        } else {
            println!(
                "Configured file unavailable: {}",
                configured_error.as_deref().unwrap_or("not initialized")
            );
            print_daemon_observation(&observed);
            if let Some(error) = &history_error {
                println!("Persisted statistics unavailable: {error}");
            }
            println!(
                "Rules active: {}",
                match rules_active {
                    Some(true) => "yes",
                    Some(false) => "no",
                    None => "unavailable",
                }
            );
        }
        return Ok(());
    };

    // Missing observations in a ready daemon are unknown for this generation.
    // Persisted health describes a previous observation of the same proxy ID.
    let health = live
        .map(|snapshot| &snapshot.proxy_health)
        .or_else(|| history.as_ref().map(|state| &state.proxies));
    let health_source = if live.is_some() {
        "live_runtime"
    } else if history.is_some() {
        "persisted_history"
    } else {
        "unavailable"
    };

    if output.mode().is_json() {
        // Build health info for JSON output
        let proxy_health: Vec<_> = config
            .proxies
            .iter()
            .map(|p| {
                let stats = health.and_then(|health| health.get(&p.id));
                serde_json::json!({
                    "id": p.id,
                    "status": stats.map(|s| s.health_status.to_string()).unwrap_or_else(|| "unknown".to_string()),
                    "priority": p.priority,
                    "weight": p.weight,
                    "latency_ms": stats.and_then(|s| s.ping_avg_ms),
                    "last_check": stats.and_then(|s| s.last_health_check),
                    "consecutive_failures": health.map(|_| stats.map_or(0, |s| s.consecutive_failures)),
                    "last_healthy": stats.and_then(|s| s.last_healthy),
                    "last_failure_reason": stats.and_then(|s| s.last_failure_reason.clone()),
                })
            })
            .collect();

        let active_health = config.active_proxy.as_ref().and_then(|id| {
            health.and_then(|health| health.get(id)).map(|stats| {
                serde_json::json!({
                    "status": stats.health_status.to_string(),
                    "last_check": stats.last_health_check,
                    "latency_ms": stats.ping_avg_ms,
                    "consecutive_failures": stats.consecutive_failures,
                })
            })
        });

        // Build load balancing info
        let load_balancing = serde_json::json!({
            "strategy": format!("{:?}", config.settings.load_balance_strategy).to_lowercase(),
            "selections": live.map(|snapshot| &snapshot.selections),
        });

        // Build degradation policy info
        let degradation = serde_json::json!({
            "policy": format!("{:?}", config.settings.degradation_policy).to_lowercase(),
            "delay_secs": config.settings.degradation_delay_secs,
            "allow_direct_fallback": config.settings.allow_direct_fallback,
            "active": live.map(|snapshot| snapshot.runtime.degradation_active),
        });

        let payload = serde_json::json!({
            "active_proxy": config.active_proxy,
            "active_proxy_source": if live.is_some() { "applied" } else { "configured" },
            "configured_proxy": configured.as_ref().and_then(|config| config.active_proxy.as_ref()),
            "configured_config_error": configured_error,
            "applied_proxy": live.and_then(|snapshot| snapshot.applied.config.active_proxy.as_ref()),
            "effective_proxy": live.and_then(|snapshot| snapshot.runtime.effective_proxy.as_ref()),
            "daemon_running": observed.ready(),
            "daemon": observed,
            "active_proxy_health": active_health,
            "proxy_health_source": health_source,
            "rules_active": rules_active,
            "health_check_enabled": config.settings.health_check_enabled,
            "auto_failover": config.settings.auto_failover,
            "auto_failback": config.settings.auto_failback,
            "targets": config.targets.len(),
            "load_balancing": load_balancing,
            "degradation": degradation,
            "proxy_health": proxy_health,
            "stats": history,
            "stats_error": history_error,
        });
        output.print_json(&payload);
        return Ok(());
    }

    // Human-readable output
    let active = config
        .active_proxy
        .clone()
        .unwrap_or_else(|| "-".to_string());
    println!(
        "Configured proxy: {}",
        configured
            .as_ref()
            .and_then(|config| config.active_proxy.as_deref())
            .unwrap_or("-")
    );
    println!(
        "Applied proxy: {}",
        if live.is_some() {
            active.as_str()
        } else {
            "unavailable"
        }
    );
    print_daemon_observation(&observed);
    if let Some(snapshot) = live {
        println!(
            "Effective proxy: {}",
            snapshot.runtime.effective_proxy.as_deref().unwrap_or("-")
        );
        println!(
            "Applied configuration generation: {}",
            snapshot.applied.config_generation
        );
        println!(
            "Routing generation: {} ({} ipset entries)",
            snapshot.applied.routing_generation, snapshot.applied.ipset_entry_count
        );
        println!("Last reload: {}", snapshot.applied.last_reload_result);
        for source in &snapshot.applied.sources {
            println!(
                "Source {}: {} entries, {}, last success {}",
                source.source,
                source.entry_count,
                if source.stale { "stale" } else { "fresh" },
                source
                    .last_success_at
                    .map_or_else(|| "unavailable".into(), |time| time.to_rfc3339())
            );
        }
        if !snapshot.applied.pending_restart_fields.is_empty() {
            println!(
                "Pending restart: {}",
                snapshot.applied.pending_restart_fields.join(", ")
            );
        }
    }
    if let Some(error) = configured_error {
        println!("Configured file unavailable: {error}");
    }
    if let Some(error) = history_error {
        println!("Persisted statistics unavailable: {error}");
    }

    println!(
        "Proxy health source: {}",
        match health_source {
            "live_runtime" => "running daemon",
            "persisted_history" => "persisted history",
            _ => "unavailable",
        }
    );
    if let Some(stats) = config
        .active_proxy
        .as_ref()
        .and_then(|id| health.and_then(|health| health.get(id)))
    {
        let health_str = format_health_status(stats.health_status);
        let last_check = format_time_ago(stats.last_health_check);
        let latency = stats
            .ping_avg_ms
            .map(|ms| format!("{:.0}ms", ms))
            .unwrap_or_else(|| "-".to_string());
        println!("Health of {active}: {health_str} (last check: {last_check}, latency: {latency})");
    }

    println!(
        "Rules active: {}",
        match rules_active {
            Some(true) => "yes",
            Some(false) => "no",
            None => "unavailable",
        }
    );
    println!("Targets: {}", config.targets.len());

    // Show load balancing configuration
    let strategy_str = match config.settings.load_balance_strategy {
        config::LoadBalanceStrategy::Single => "single".to_string(),
        config::LoadBalanceStrategy::RoundRobin => "round_robin".cyan().to_string(),
        config::LoadBalanceStrategy::LeastLatency => "least_latency".cyan().to_string(),
        config::LoadBalanceStrategy::Weighted => "weighted".cyan().to_string(),
    };
    println!("Load balancing: {}", strategy_str);

    // Show degradation policy configuration
    let degradation_str = match config.settings.degradation_policy {
        config::DegradationPolicy::FailClosed => "fail_closed".to_string(),
        config::DegradationPolicy::TryAll => "try_all".cyan().to_string(),
        config::DegradationPolicy::UseLast => "use_last".cyan().to_string(),
        config::DegradationPolicy::Direct => {
            if config.settings.allow_direct_fallback {
                "direct".yellow().to_string()
            } else {
                "direct (disabled)".red().to_string()
            }
        }
    };
    println!(
        "Degradation: {} (delay: {}s)",
        degradation_str, config.settings.degradation_delay_secs
    );
    println!(
        "Degradation active: {}",
        live.map_or("unavailable", |snapshot| {
            if snapshot.runtime.degradation_active {
                "yes"
            } else {
                "no"
            }
        })
    );

    // Show health summary if health checks are enabled and there are proxies
    let show_weight =
        config.settings.load_balance_strategy == config::LoadBalanceStrategy::Weighted;
    if config.settings.health_check_enabled && !config.proxies.is_empty() {
        println!();
        println!("Proxy Health Summary:");
        if show_weight {
            println!(
                "  {:<12} {:<12} {:<10} {:<8} {:<10} {:<12} Failures",
                "ID", "Status", "Priority", "Weight", "Latency", "Last Check"
            );
        } else {
            println!(
                "  {:<12} {:<12} {:<10} {:<10} {:<12} Failures",
                "ID", "Status", "Priority", "Latency", "Last Check"
            );
        }
        for proxy in &config.proxies {
            let stats = health.and_then(|health| health.get(&proxy.id));
            let status = stats
                .map(|s| format_health_status(s.health_status))
                .unwrap_or_else(|| "? Unknown".dimmed().to_string());
            let priority = proxy
                .priority
                .map(|p| p.to_string())
                .unwrap_or_else(|| "-".to_string());
            let latency = stats
                .and_then(|s| s.ping_avg_ms)
                .map(|ms| format!("{:.0}ms", ms))
                .unwrap_or_else(|| "-".to_string());
            let last_check = stats
                .and_then(|s| s.last_health_check)
                .map(|t| format_time_ago(Some(t)))
                .unwrap_or_else(|| "never".to_string());
            let failures = health.map_or_else(
                || "-".to_owned(),
                |_| stats.map_or(0, |s| s.consecutive_failures).to_string(),
            );

            if show_weight {
                println!(
                    "  {:<12} {:<12} {:<10} {:<8} {:<10} {:<12} {}",
                    proxy.id, status, priority, proxy.weight, latency, last_check, failures
                );
            } else {
                println!(
                    "  {:<12} {:<12} {:<10} {:<10} {:<12} {}",
                    proxy.id, status, priority, latency, last_check, failures
                );
            }
        }
    } else if !config.settings.health_check_enabled {
        println!();
        println!("Health checks: {}", "disabled".dimmed());
    }

    Ok(())
}

/// Format health status with color
fn format_health_status(status: HealthStatus) -> String {
    match status {
        HealthStatus::Healthy => "✓ Healthy".green().to_string(),
        HealthStatus::Degraded => "⚠ Degraded".yellow().to_string(),
        HealthStatus::Unhealthy => "✗ Unhealthy".red().to_string(),
        HealthStatus::Unknown => "? Unknown".dimmed().to_string(),
    }
}

/// Format a timestamp as relative time (e.g., "5s ago")
fn format_time_ago(dt: Option<chrono::DateTime<chrono::Utc>>) -> String {
    dt.map(|t| {
        let ago = chrono::Utc::now().signed_duration_since(t);
        if ago.num_seconds() < 60 {
            format!("{}s ago", ago.num_seconds())
        } else if ago.num_minutes() < 60 {
            format!("{}m ago", ago.num_minutes())
        } else if ago.num_hours() < 24 {
            format!("{}h ago", ago.num_hours())
        } else {
            format!("{}d ago", ago.num_days())
        }
    })
    .unwrap_or_else(|| "never".to_string())
}

async fn activate_cmd(
    id: Option<String>,
    select: bool,
    run: bool,
    output: &OutputDispatcher,
) -> Result<()> {
    let config = AppConfig::load()?;
    if config.proxies.is_empty() {
        bail!("No proxies configured. Add one first.");
    }

    let target_id = match id {
        Some(id) => id,
        None => {
            if !select {
                bail!("Missing proxy id. Use --select for interactive mode.");
            }
            anyhow::ensure!(
                !output.mode().is_json() && std::io::stdin().is_terminal(),
                "Interactive selection requires a terminal and human output; pass a proxy ID when piping or using --json/--format"
            );
            let choices: Vec<String> = config.proxies.iter().map(|p| p.id.clone()).collect();
            let selection = inquire::Select::new("Select proxy", choices).prompt()?;
            selection
        }
    };

    // Selection can wait for a person. Re-read under the mutation lock only
    // after it completes, so another CLI operation is never overwritten.
    let mutation = util::PersistenceLock::acquire(&config::config_path()?)?;
    let mut config = AppConfig::load_from_location(mutation.io_path(), mutation.path())?;
    let previous_proxy = config.active_proxy.clone();
    let config_path = mutation.path().to_path_buf();
    config.request_activation(&target_id)?;
    config.save(&mutation)?;
    drop(mutation); // Config/state may share a directory; never nest its flock.

    let state_path = state::state_path()?;
    let now = chrono::Utc::now();
    State::update(&state_path, |state| {
        let stats = state.proxies.entry(target_id.clone()).or_default();
        stats.activated_at = stats.activated_at.max(Some(now));
        stats.last_active = stats.last_active.max(Some(now));
    })?;

    if output.mode().is_json() {
        // Saving an activation request does not establish that a daemon has
        // applied it. --run emits this same single result before entering the
        // foreground daemon, whose readiness and failures remain on stderr.
        output.print_json(&serde_json::json!({
            "ok": true,
            "operation": "activate",
            "result": "saved",
            "saved": true,
            "config_path": config_path.display().to_string(),
            "state_path": state_path.display().to_string(),
            "previous_proxy": previous_proxy,
            "active_proxy": target_id,
            "routing_enabled": config.settings.routing_enabled,
            "daemon_requested": run,
            "message": "Activation request saved; daemon reconciliation is required before it governs new connections",
        }));
    } else {
        output.print_plain(&format!("Activated proxy {}", target_id.green()));
    }

    if run {
        run_daemon().await?;
    } else if !output.mode().is_json() {
        output.print_plain("To apply machine-wide routing, run `sudo rust_proxy daemon` with both selected path options passed explicitly:");
        output.print_plain(&format!("  --config: {}", config_path.display()));
        output.print_plain(&format!(
            "  --state-dir: {}",
            config::state_dir()?.display()
        ));
    }

    Ok(())
}

fn print_daemon_observation(observed: &state::RuntimeObservation) {
    println!("Daemon: {}", observed.status);
    if observed.status != "permission_limited" {
        return;
    }
    let Some(snapshot) = &observed.snapshot else {
        return;
    };
    println!("Published daemon state (listener ownership could not be verified):");
    println!("  Process: {}", snapshot.identity.pid);
    if let Some(age) = observed.age_ms {
        println!("  Snapshot age: {age}ms");
    }
    println!(
        "  Reported effective proxy: {}",
        snapshot.runtime.effective_proxy.as_deref().unwrap_or("-")
    );
    println!(
        "  Configuration generation: {}",
        snapshot.applied.config_generation
    );
    println!(
        "  Routing generation: {}",
        snapshot.applied.routing_generation
    );
    println!("  Last reload: {}", snapshot.applied.last_reload_result);
    println!("  This account cannot inspect the daemon's /proc socket ownership.");
}

fn deactivate_cmd(keep_rules: bool, dry_run: bool, output: &OutputDispatcher) -> Result<()> {
    let config_path = config::config_path()?;
    let receipt_path = std::path::Path::new(state::DEFAULT_FIREWALL_RECEIPT_PATH);
    let firewall_authorized = iptables::require_firewall_privileges().is_ok();
    if dry_run {
        // Taking the writer lock can create directories and a lock file.
        // A preview is a read-only observation; execution inspects again.
        let config = AppConfig::load()?;
        let _deadline = iptables::OperationDeadline::cleanup();
        let plan = inspect_deactivation(&config, &config_path, receipt_path, keep_rules, firewall_authorized)
            .with_context(|| {
                format!(
                    "Could not preview deactivation for {}. Reading the installed firewall state may require sudo",
                    config_path.display()
                )
            })?;
        if let Some(removal) = &plan.removal {
            removal.validate_chain(&plan.chain_name, &plan.ipset_name)?;
        }
        plan.print_preview(&config, &config_path, output);
        return Ok(());
    }

    let mutation = util::PersistenceLock::acquire(&config_path)?;
    let mut config = AppConfig::load_from_location(mutation.io_path(), mutation.path())?;
    mutation.verify_selected_directory()?;
    let previous_proxy = config.active_proxy.clone();
    let previous_routing_enabled = config.settings.routing_enabled;
    let (action, chain_name, ipset_name) = deactivate_config_routing(
        &mut config,
        mutation.path(),
        receipt_path,
        keep_rules,
        firewall_authorized,
    )?;

    let saved = match action {
        DeactivateAction::ProceedClear => {
            config.save(&mutation)?;
            if !output.mode().is_json() {
                output.print_plain("Proxy routing deactivated.");
            }
            true
        }
        DeactivateAction::WarnRemains => {
            output.print_json(&serde_json::json!({
                "ok": false,
                "operation": "deactivate",
                "dry_run": false,
                "result": "blocked",
                "saved": false,
                "config_path": config_path.display().to_string(),
                "active_proxy": config.active_proxy,
                "routing_enabled": config.settings.routing_enabled,
                "firewall": {"action": "not_removed", "chain": chain_name, "ipset": ipset_name},
                "reason": "Firewall privileges are required; routing rules and configuration were preserved",
            }));
            output.eprint_plain(
                "Warning: missing firewall privileges; routing rules were NOT removed and remain active."
            );
            output.eprint_plain(&format!(
                "Remaining: iptables chain '{}' and ipset '{}'.",
                chain_name, ipset_name
            ));
            output.eprint_plain("Re-run `sudo rust_proxy deactivate` with both selected path options passed explicitly:");
            output.eprint_plain(&format!("  --config: {}", config_path.display()));
            output.eprint_plain(&format!(
                "  --state-dir: {}",
                config::state_dir()?.display()
            ));
            bail!("Routing rules remain; the configuration was preserved");
        }
        DeactivateAction::NoteKept => {
            if config.active_proxy != previous_proxy {
                config.save(&mutation)?;
                if !output.mode().is_json() {
                    output.print_plain(
                        "Cleared the preferred proxy. Firewall rules and routing mode were kept.",
                    );
                }
                true
            } else {
                if !output.mode().is_json() {
                    output
                        .print_plain("Kept the current routing configuration and firewall rules.");
                }
                false
            }
        }
    };

    output.print_json(&serde_json::json!({
        "ok": true,
        "operation": "deactivate",
        "dry_run": false,
        "result": if keep_rules { "kept" } else { "deactivated" },
        "saved": saved,
        "config_path": config_path.display().to_string(),
        "before": {"active_proxy": previous_proxy, "routing_enabled": previous_routing_enabled},
        "after": {"active_proxy": config.active_proxy, "routing_enabled": config.settings.routing_enabled},
        "firewall": {
            "action": if keep_rules { "kept" } else { "confirmed_absent" },
            "inspected": !keep_rules,
            "chain": chain_name,
            "ipset": ipset_name,
        },
    }));

    Ok(())
}

/// Clear the applied firewall generation before changing routing intent. The
/// caller holds the configuration mutation lock through the subsequent save,
/// excluding periodic refresh and reload publication during this transition.
fn deactivate_config_routing(
    config: &mut AppConfig,
    config_path: &std::path::Path,
    receipt_path: &std::path::Path,
    keep_rules: bool,
    firewall_authorized: bool,
) -> Result<(DeactivateAction, String, String)> {
    let _deadline = iptables::OperationDeadline::cleanup();
    let plan = inspect_deactivation(
        config,
        config_path,
        receipt_path,
        keep_rules,
        firewall_authorized,
    )?;
    if plan.action == DeactivateAction::ProceedClear && plan.removal.is_some() {
        iptables::clear_rules(&plan.chain_name, &plan.ipset_name)?;
    }
    if let Some(backend) = &plan.backend {
        backend.verify()?;
    }
    (config.active_proxy, config.settings.routing_enabled) = plan.intent_after(config);
    Ok((plan.action, plan.chain_name, plan.ipset_name))
}

struct DeactivationPlan {
    action: DeactivateAction,
    chain_name: String,
    ipset_name: String,
    receipt: Option<state::FirewallReceipt>,
    removal: Option<iptables::RuleRemoval>,
    backend: Option<iptables::RecordedBackendGuard>,
}

fn inspect_deactivation(
    config: &AppConfig,
    config_path: &std::path::Path,
    receipt_path: &std::path::Path,
    keep_rules: bool,
    firewall_authorized: bool,
) -> Result<DeactivationPlan> {
    if keep_rules {
        // An explicit keep-rules request never inspects or adopts kernel state.
        return Ok(DeactivationPlan {
            action: DeactivateAction::NoteKept,
            chain_name: config.settings.chain_name.clone(),
            ipset_name: config.settings.ipset_name.clone(),
            receipt: None,
            removal: None,
            backend: None,
        });
    }
    let receipt = state::FirewallReceipt::load(receipt_path)?;
    let (chain_name, ipset_name) = deactivation_firewall_names(
        &config.settings,
        config_path,
        receipt.as_ref(),
        &state::observe_runtime(config_path),
    )?;
    let backend = iptables::RecordedBackendGuard::enter(
        receipt
            .as_ref()
            .and_then(|receipt| receipt.firewall_backend),
    )?;
    let removal = iptables::inspect_rule_removal(&chain_name, &ipset_name, None)?;
    backend.verify()?;
    Ok(DeactivationPlan {
        action: deactivate_action(removal.is_some(), firewall_authorized, false),
        chain_name,
        ipset_name,
        receipt,
        removal,
        backend: Some(backend),
    })
}

impl DeactivationPlan {
    fn intent_after(&self, config: &AppConfig) -> (Option<String>, bool) {
        match self.action {
            DeactivateAction::ProceedClear => (None, false),
            DeactivateAction::NoteKept
                if !config.settings.routing_enabled
                    || config.settings.load_balance_strategy
                        != config::LoadBalanceStrategy::Single =>
            {
                (None, config.settings.routing_enabled)
            }
            DeactivateAction::NoteKept | DeactivateAction::WarnRemains => {
                (config.active_proxy.clone(), config.settings.routing_enabled)
            }
        }
    }

    fn print_preview(&self, config: &AppConfig, path: &std::path::Path, output: &OutputDispatcher) {
        let (active_after, routing_after) = self.intent_after(config);
        let would_save_config = match self.action {
            DeactivateAction::ProceedClear => true,
            DeactivateAction::WarnRemains => false,
            DeactivateAction::NoteKept => config.active_proxy != active_after,
        };
        let mut actions = Vec::new();
        if self.action == DeactivateAction::WarnRemains {
            actions.push(
                "Root or the service firewall capabilities are required to remove these rules. The configuration would be preserved."
                    .into(),
            );
        } else {
            if let Some(removal) = &self.removal {
                actions.push(format!(
                    "Detach matching NAT OUTPUT jumps and remove chain {}.",
                    self.chain_name
                ));
                if removal.primary_present {
                    actions.push(format!("Remove ipset {}.", self.ipset_name));
                }
                if removal.temporary_present {
                    actions.push(format!("Remove ipset {}_tmp.", self.ipset_name));
                }
            } else if self.action == DeactivateAction::NoteKept {
                actions.push("Keep firewall rules without inspecting them.".into());
            } else {
                actions.push("No selected firewall resources are present.".into());
            }
            if would_save_config {
                actions.push(format!(
                    "Save {} with active_proxy unset and routing_enabled = {routing_after}.",
                    path.display()
                ));
            } else {
                actions.push("Keep the current routing configuration.".into());
            }
        }

        if output.mode().is_json() {
            let firewall = (self.action != DeactivateAction::NoteKept).then(|| {
                serde_json::json!({
                    "name_source": if self.receipt.is_some() { "ownership_receipt" } else { "configuration" },
                    "recorded_owner_pid": self.receipt.as_ref().map(|receipt| receipt.identity.pid),
                    "recorded_owner_config": self.receipt.as_ref().map(|receipt| &receipt.config_path),
                    "chain": self.chain_name,
                    "chain_present": self.removal.is_some(),
                    "ipset": self.ipset_name,
                    "ipset_present": self.removal.as_ref().is_some_and(|r| r.primary_present),
                    "temporary_ipset": (self.ipset_name.len() <= 27).then(|| format!("{}_tmp", self.ipset_name)),
                    "temporary_ipset_present": self.removal.as_ref().is_some_and(|r| r.temporary_present),
                })
            });
            output.print_json(&serde_json::json!({
                "dry_run": true,
                "blocked_by_privileges": self.action == DeactivateAction::WarnRemains,
                "would_save_config": would_save_config,
                "config_path": path,
                "before": {"active_proxy": config.active_proxy, "routing_enabled": config.settings.routing_enabled},
                "after": {"active_proxy": active_after, "routing_enabled": routing_after},
                "firewall": firewall,
                "actions": actions,
            }));
        } else {
            println!("Deactivation preview for {}", path.display());
            println!(
                "Current active proxy: {} (routing_enabled = {})",
                config.active_proxy.as_deref().unwrap_or("none"),
                config.settings.routing_enabled
            );
            if self.action != DeactivateAction::NoteKept {
                println!(
                    "Selected NAT chain {} and ipset {}",
                    self.chain_name, self.ipset_name
                );
                if let Some(receipt) = &self.receipt {
                    println!(
                        "Recorded owner PID {} using {}",
                        receipt.identity.pid,
                        receipt.config_path.display()
                    );
                } else {
                    println!(
                        "Resource names come from the configuration. No owner PID is recorded."
                    );
                }
            }
            for action in actions {
                println!("{action}");
            }
        }
    }
}

fn deactivation_firewall_names(
    requested: &Settings,
    config_path: &std::path::Path,
    receipt: Option<&state::FirewallReceipt>,
    observation: &state::RuntimeObservation,
) -> Result<(String, String)> {
    let Some(receipt) = receipt else {
        // Older daemons did not publish a receipt. clear_rules still requires
        // an ownership marker and refuses unrelated same-name kernel objects.
        return Ok((requested.chain_name.clone(), requested.ipset_name.clone()));
    };
    anyhow::ensure!(
        receipt.is_current_boot()?,
        "Firewall ownership record belongs to another boot; run cleanup-stale before deactivating current rules"
    );
    receipt.require_network_namespace()?;
    let canonical_config = std::fs::canonicalize(config_path)
        .context("Failed resolving the configuration selected for deactivation")?;
    // A watched symlink may have been retargeted after startup. Only a fresh,
    // config-bound observation of the same owner can establish that new path;
    // a matching PID or requested chain name alone is never sufficient.
    let live_owner_matches = observation.ready()
        && observation.snapshot.as_ref().is_some_and(|live| {
            !live.test_mode
                && live.identity == receipt.identity
                && std::fs::canonicalize(&live.config_path)
                    .is_ok_and(|path| path == canonical_config)
                && live.applied.config.settings.chain_name == receipt.chain_name
                && live.applied.config.settings.ipset_name == receipt.ipset_name
                && live.applied.config.settings.listen_port == receipt.listen_port
        });
    anyhow::ensure!(
        receipt.config_path == canonical_config || live_owner_matches,
        "Firewall resources belong to configuration {}; refusing deactivation from {}. Use the owning configuration, or cleanup-stale after its daemon stops",
        receipt.config_path.display(),
        config_path.display()
    );
    Ok((receipt.chain_name.clone(), receipt.ipset_name.clone()))
}

/// Pure decision helper for `deactivate`: what should the command do about rules?
fn deactivate_action(
    rules_present: bool,
    firewall_authorized: bool,
    keep_rules: bool,
) -> DeactivateAction {
    if keep_rules {
        return DeactivateAction::NoteKept;
    }
    if !rules_present || firewall_authorized {
        return DeactivateAction::ProceedClear;
    }
    DeactivateAction::WarnRemains
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeactivateAction {
    /// Rules absent or firewall authority available: clear them and report success.
    ProceedClear,
    /// Rules present but privileges are insufficient: warn and exit non-zero.
    WarnRemains,
    /// --keep-rules: no removal attempted; success with an explicit note.
    NoteKept,
}

/// What `cleanup-stale` should do given what it found. Pure for tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CleanupAction {
    /// A live daemon owns the rules: refuse to touch anything.
    RefuseLive(u32),
    /// No chain remnants and no (dead) pidfile owner: nothing to do.
    NothingStale,
    /// Crash leftovers present: clear rules and/or remove the stale pidfile.
    ClearStale {
        had_chain: bool,
        had_ipset: bool,
        had_temporary_ipset: bool,
        stale_pid: Option<u32>,
    },
}

fn cleanup_action(
    pidfile_pid: Option<u32>,
    is_alive: impl Fn(u32) -> bool,
    chain_present: bool,
    ipset_present: bool,
    temporary_ipset_present: bool,
) -> CleanupAction {
    let stale_pid = match state::decide_pidfile_action(pidfile_pid, is_alive) {
        state::PidfileDecision::Start => None,
        state::PidfileDecision::Refuse(pid) => return CleanupAction::RefuseLive(pid),
        state::PidfileDecision::TakeOver(pid) => Some(pid),
    };
    if chain_present || ipset_present || temporary_ipset_present || stale_pid.is_some() {
        CleanupAction::ClearStale {
            had_chain: chain_present,
            had_ipset: ipset_present,
            had_temporary_ipset: temporary_ipset_present,
            stale_pid,
        }
    } else {
        CleanupAction::NothingStale
    }
}

async fn reload_cmd(output: &OutputDispatcher, wait: Option<Duration>) -> Result<()> {
    let started = tokio::time::Instant::now();
    let deadline = started + wait.unwrap_or(Duration::from_secs(2));
    let preparation_deadline = deadline.min(started + Duration::from_secs(2));
    let path = config::config_path()?;
    let request = match state::request_runtime_reload(&path, preparation_deadline).await {
        Ok(request) => request,
        Err(error) => {
            output.print_json(&serde_json::json!({
                "signal_sent": false,
                "result": if reload_timed_out(&error) { "timeout" } else { "unconfirmed" },
                "reason": error.to_string(),
            }));
            return Err(error);
        }
    };
    let pid = request.identity.pid;
    let Some(_) = wait else {
        output.print_json(&serde_json::json!({
            "signal_sent": true,
            "pid": pid,
            "message": "Reload signal sent; check status for the reload result",
        }));
        if !output.mode().is_json() {
            output.print_plain(&format!(
                "Reload signal sent to daemon (PID {pid}); check status for the reload result."
            ));
        }
        return Ok(());
    };
    let response = tokio::time::timeout_at(deadline, request.wait(&path))
        .await
        .context("Timed out waiting for reload acknowledgement")
        .and_then(|response| response);
    match response {
        Ok(ack) => {
            output.print_json(&serde_json::json!({
                "signal_sent": true,
                "pid": pid,
                "result": if ack.applied { "applied" } else { "rejected" },
                "received_boot_nanos": ack.received_boot_nanos,
                "config_generation": ack.config_generation,
                "routing_generation": ack.routing_generation,
                "pending_restart_fields": ack.pending_restart_fields,
            }));
            if !output.mode().is_json() {
                output.print_plain(&format!(
                    "Daemon (PID {pid}) {} the reload; configuration generation {}, routing generation {}.",
                    if ack.applied { "applied" } else { "rejected" },
                    ack.config_generation,
                    ack.routing_generation,
                ));
                if !ack.pending_restart_fields.is_empty() {
                    output.print_plain(&format!(
                        "Restart required for: {}",
                        ack.pending_restart_fields.join(", "),
                    ));
                }
            }
            anyhow::ensure!(ack.applied, "Daemon rejected the requested configuration");
            Ok(())
        }
        Err(error) => {
            let result = if reload_timed_out(&error) {
                "timeout"
            } else {
                "unconfirmed"
            };
            output.print_json(&serde_json::json!({
                "signal_sent": true,
                "pid": pid,
                "result": result,
                "reason": error.to_string(),
            }));
            Err(error)
        }
    }
}

fn reload_timed_out(error: &anyhow::Error) -> bool {
    error.is::<tokio::time::error::Elapsed>()
        || error
            .downcast_ref::<std::io::Error>()
            .is_some_and(|error| error.kind() == std::io::ErrorKind::TimedOut)
}

fn cleanup_stale_cmd(recorded_only: bool, output: &OutputDispatcher) -> Result<()> {
    iptables::require_firewall_privileges()?;
    cleanup_stale_owned(
        None,
        std::path::Path::new(state::DEFAULT_PID_PATH),
        std::path::Path::new(state::DEFAULT_LOCK_PATH),
        std::path::Path::new(state::DEFAULT_FIREWALL_RECEIPT_PATH),
        recorded_only,
        output,
    )
}

fn cleanup_stale_owned(
    config: Option<&AppConfig>,
    pid_path: &std::path::Path,
    lock_path: &std::path::Path,
    receipt_path: &std::path::Path,
    recorded_only: bool,
    output: &OutputDispatcher,
) -> Result<()> {
    // Hold the same process-lifetime lock as daemon startup before inspecting
    // any ownership or kernel state, through the final removal. A pidfile
    // check alone races a new daemon between its lock acquisition and write.
    let ownership = state::DaemonOwnership::acquire(lock_path)?;
    cleanup_stale_locked(
        config,
        pid_path,
        receipt_path,
        &ownership,
        recorded_only,
        Some(output),
    )
}

fn cleanup_stale_locked(
    config: Option<&AppConfig>,
    pid_path: &std::path::Path,
    receipt_path: &std::path::Path,
    ownership: &state::DaemonOwnership,
    recorded_only: bool,
    output: Option<&OutputDispatcher>,
) -> Result<()> {
    let receipt = state::FirewallReceipt::load(receipt_path)?;
    if recorded_only && receipt.is_none() {
        // A service stop can follow failed admission or successful cleanup.
        // Neither case authorizes interpreting a subsequently edited config,
        // adopting legacy resources, or removing an unrelated PID record.
        // The lifetime lock and strict receipt read still precede this no-op.
        if let Some(output) = output {
            output.print_json(&serde_json::json!({
                "cleared": false,
                "recorded_only": true,
                "ownership_source": null,
                "reason": "No recorded firewall ownership to recover",
            }));
        }
        return Ok(());
    }
    // A crashed owner's config may have been renamed, deleted or made invalid.
    // Its private receipt is sufficient for recovery; read a configuration
    // only when upgrading a predecessor that did not publish a receipt.
    let fallback_config = if receipt.is_none() && config.is_none() {
        Some(AppConfig::load()?)
    } else {
        None
    };
    let config = config.or(fallback_config.as_ref());
    let pidfile_pid = if receipt.is_some() {
        // The receipt identifies the owner. A readable live disagreement
        // vetoes recovery; the strict final check still protects the PID.
        state::read_pidfile(pid_path)
    } else {
        state::inspect_pidfile(pid_path)?
    };
    let (chain_name, ipset_name, owner_pid, owner_alive, inspect_kernel) =
        if let Some(receipt) = &receipt {
            let current_boot = receipt.is_current_boot()?;
            if current_boot {
                // Absence in a sibling network namespace says nothing about
                // the owner's redirects. Keep its receipt and PID for retry.
                receipt.require_network_namespace()?;
            }
            // A recycled PID does not turn a crashed predecessor into a live
            // owner. Conversely, a receipt must not hide a disagreeing live
            // legacy pidfile while an operator investigates ownership.
            if let Some(pid) = pidfile_pid {
                anyhow::ensure!(
                    pid == receipt.identity.pid || !state::process_alive(pid),
                    "Live pidfile disagrees with recorded firewall ownership; refusing cleanup"
                );
            }
            (
                receipt.chain_name.as_str(),
                receipt.ipset_name.as_str(),
                Some(receipt.identity.pid),
                receipt.owner_is_live()?,
                current_boot,
            )
        } else {
            // Upgrade recovery for older daemons, which recorded only a PID.
            // Use configured names to locate resources; clear_rules still
            // requires a matching kernel ownership marker before mutation.
            let config = config.context("No firewall ownership record or configuration")?;
            (
                config.settings.chain_name.as_str(),
                config.settings.ipset_name.as_str(),
                pidfile_pid,
                pidfile_pid.is_some_and(state::process_alive),
                true,
            )
        };
    let emit = |value: serde_json::Value| {
        if let Some(output) = output {
            output.print_json(&value);
        }
    };
    if let Some(pid) = owner_pid.filter(|_| owner_alive) {
        emit(serde_json::json!({
            "cleared": false,
            "live_daemon_pid": pid,
            "stale_pid_removed": null,
        }));
        bail!("Daemon is alive (pid {pid}); refusing to clear state it owns.");
    }
    // ExecStopPost must also bound the probes before removal and the final
    // backend verification, even when no kernel resources remain.
    let _deadline = iptables::OperationDeadline::cleanup();
    let backend = iptables::RecordedBackendGuard::enter(
        receipt
            .as_ref()
            .filter(|_| inspect_kernel)
            .and_then(|receipt| receipt.firewall_backend),
    )?;
    let had_chain = inspect_kernel && iptables::chain_snapshot(chain_name)?.present;
    let had_ipset = inspect_kernel && iptables::ipset_present(ipset_name)?;
    let had_temporary_ipset = inspect_kernel
        && ipset_name.len() <= 27
        && iptables::ipset_present(&format!("{ipset_name}_tmp"))?;

    match cleanup_action(
        owner_pid,
        |_| owner_alive,
        had_chain,
        had_ipset,
        had_temporary_ipset,
    ) {
        CleanupAction::RefuseLive(pid) => {
            bail!("Daemon is alive (pid {pid}); refusing to clear state it owns.");
        }
        CleanupAction::NothingStale => {
            emit(serde_json::json!({
                "cleared": false,
                "live_daemon_pid": null,
                "had_chain": false,
                "had_ipset": false,
                "had_temporary_ipset": false,
                "stale_pid_removed": null,
            }));
            Ok(())
        }
        CleanupAction::ClearStale {
            had_chain,
            had_ipset,
            had_temporary_ipset,
            stale_pid: _,
        } => {
            if had_chain || had_ipset || had_temporary_ipset {
                iptables::clear_recorded_rules(
                    chain_name,
                    ipset_name,
                    receipt.as_ref().and_then(|receipt| receipt.acquisition),
                )?;
            }
            // Release the receipt last. If the PID changed or cannot be
            // removed after kernel teardown, retain the names and owner needed
            // for a receipt-only retry with missing or invalid configuration.
            backend.verify()?;
            if let Some(pid) = owner_pid {
                state::remove_owned_pidfile(pid_path, pid)?;
            }
            if let Some(receipt) = &receipt {
                receipt.remove(receipt_path, ownership)?;
            }
            tracing::info!(chain_name, ipset_name, "Recovered stale firewall ownership");
            emit(serde_json::json!({
                "cleared": true,
                "live_daemon_pid": null,
                "had_chain": had_chain,
                "had_ipset": had_ipset,
                "had_temporary_ipset": had_temporary_ipset,
                "stale_pid_removed": pidfile_pid,
                "chain_name": chain_name,
                "ipset_name": ipset_name,
                "ownership_source": if receipt.is_some() { "receipt" } else { "configuration" },
                "previous_boot": !inspect_kernel,
            }));
            Ok(())
        }
    }
}

async fn diagnose_cmd(output: &OutputDispatcher) -> Result<()> {
    // The deprecated command keeps its informational exit status, but shares
    // doctor's bounded subprocess probes and reports missing tools explicitly.
    let checks = check_system_dependencies().await;
    if output.mode().is_json() {
        output.print_json(&serde_json::json!({
            "dependencies_available": checks.iter().all(|check| check.status == DoctorStatus::Ok),
            "checks": checks,
        }));
    } else {
        for check in checks {
            let available = check.status == DoctorStatus::Ok;
            if check.name == "nft" {
                output.print_plain(&format!(
                    "nft:      {} (required for atomic nf_tables acquisition)",
                    if available {
                        "ok"
                    } else {
                        "missing; install nftables"
                    },
                ));
            } else {
                output.print_plain(&format!(
                    "{}: {}",
                    check.name,
                    if available { "ok" } else { "missing" },
                ));
            }
        }
    }
    Ok(())
}

// ============================================================================
// Doctor Command - Comprehensive Health Check
// ============================================================================

/// Individual check result for doctor command
#[derive(Debug, Clone, serde::Serialize)]
struct DoctorCheck {
    name: String,
    status: DoctorStatus,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    suggestion: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
enum DoctorStatus {
    Ok,
    Warning,
    Error,
}

/// Overall doctor report
#[derive(Debug, Clone, serde::Serialize)]
struct DoctorReport {
    healthy: bool,
    checks: Vec<DoctorCheck>,
    summary: DoctorSummary,
}

#[derive(Debug, Clone, serde::Serialize)]
struct DoctorSummary {
    total: usize,
    passed: usize,
    warnings: usize,
    errors: usize,
}

impl DoctorCheck {
    fn ok(name: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: DoctorStatus::Ok,
            message: message.into(),
            suggestion: None,
        }
    }

    fn warning(
        name: impl Into<String>,
        message: impl Into<String>,
        suggestion: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            status: DoctorStatus::Warning,
            message: message.into(),
            suggestion: Some(suggestion.into()),
        }
    }

    fn error(
        name: impl Into<String>,
        message: impl Into<String>,
        suggestion: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            status: DoctorStatus::Error,
            message: message.into(),
            suggestion: Some(suggestion.into()),
        }
    }
}

/// Comprehensive health check command
async fn doctor_cmd(output: &OutputDispatcher, offline: bool) -> Result<()> {
    let mut checks = Vec::new();

    // 1. Check config file
    checks.push(check_config_file().await);

    // 2. Check config validity (if file exists)
    let config = check_config_validity(&mut checks).await;

    // 3. Check state directory
    checks.push(check_state_directory().await);

    // 4. Check firewall tools, including nft for the nf_tables backend.
    checks.extend(check_system_dependencies().await);

    // 5. Check listen port availability (if config loaded)
    if let Some(ref cfg) = config {
        checks.push(check_listen_port(cfg.settings.listen_port).await);
    }

    // 6. Network checks (unless offline)
    if !offline {
        if let Some(ref cfg) = config {
            // Check proxy connectivity
            checks.extend(check_proxy_connectivity(cfg).await);

            // Check DNS resolution for a sample domain
            checks.push(check_dns_resolution().await);
        }
    } else {
        checks.push(DoctorCheck::ok("Network Tests", "Skipped (--offline mode)"));
    }

    // Build report
    let passed = checks
        .iter()
        .filter(|c| c.status == DoctorStatus::Ok)
        .count();
    let warnings = checks
        .iter()
        .filter(|c| c.status == DoctorStatus::Warning)
        .count();
    let errors = checks
        .iter()
        .filter(|c| c.status == DoctorStatus::Error)
        .count();

    let report = DoctorReport {
        healthy: errors == 0,
        checks: checks.clone(),
        summary: DoctorSummary {
            total: checks.len(),
            passed,
            warnings,
            errors,
        },
    };

    // Output based on mode
    if output.mode().is_json() {
        output.print_json(&report);
    } else {
        print_doctor_report(output, &report);
    }

    // Exit with error code if unhealthy
    if !report.healthy {
        std::process::exit(1);
    }

    Ok(())
}

fn print_doctor_report(output: &OutputDispatcher, report: &DoctorReport) {
    if output.mode().is_quiet() {
        // Quiet contract: only failing checks, plain text on stdout, one per line,
        // no ANSI; a fully healthy report prints nothing. `print_plain` is a no-op
        // in Quiet mode, so write straight to stdout here.
        for line in doctor_quiet_lines(report) {
            println!("{line}");
        }
        return;
    }

    output.print_rich("\n[bold]rust_proxy doctor[/]\n");

    for check in &report.checks {
        let (icon, color) = match check.status {
            DoctorStatus::Ok => ("✓", "green"),
            DoctorStatus::Warning => ("!", "yellow"),
            DoctorStatus::Error => ("✗", "red"),
        };

        output.print_rich(&format!(
            "[{color}]{icon}[/] [bold]{}[/]: {}",
            check.name, check.message
        ));

        if let Some(ref suggestion) = check.suggestion {
            output.print_rich(&format!("  [dim]→ {}[/]", suggestion));
        }
    }

    output.newline();

    // Summary line
    let summary = &report.summary;
    let status_text = if report.healthy {
        "[bold green]All checks passed[/]"
    } else {
        "[bold red]Issues detected[/]"
    };

    output.print_rich(&format!(
        "{} ({} passed, {} warnings, {} errors)",
        status_text, summary.passed, summary.warnings, summary.errors
    ));
    output.newline();
}

/// Pure helper: lines to emit for `doctor --quiet` (non-Ok checks, plain text).
fn doctor_quiet_lines(report: &DoctorReport) -> Vec<String> {
    report
        .checks
        .iter()
        .filter(|check| check.status != DoctorStatus::Ok)
        .map(|check| match check.suggestion.as_deref() {
            Some(suggestion) => format!("{}: {} (fix: {})", check.name, check.message, suggestion),
            None => format!("{}: {}", check.name, check.message),
        })
        .collect()
}

async fn check_config_file() -> DoctorCheck {
    match config::config_path() {
        Ok(path) => {
            if path.exists() {
                DoctorCheck::ok("Config File", format!("Found at {}", path.display()))
            } else {
                DoctorCheck::error(
                    "Config File",
                    format!("Not found at {}", path.display()),
                    "Run 'rp init' to create a default configuration",
                )
            }
        }
        Err(e) => DoctorCheck::error(
            "Config File",
            format!("Cannot determine path: {}", e),
            "Check your home directory permissions",
        ),
    }
}

async fn check_config_validity(checks: &mut Vec<DoctorCheck>) -> Option<AppConfig> {
    // Diagnostics must inspect the selected file, never a default snapshot
    // silently substituted for a missing configuration.
    let loaded = config::config_path()
        .and_then(|path| load_config_for_reload(&path).map(|config| (config, path)));
    match loaded {
        Ok((config, path)) => {
            let report = validation::validate_config(&config, &path);
            let details = report
                .results
                .iter()
                .filter(|result| result.severity != validation::ValidationSeverity::Info)
                .map(|result| {
                    format!(
                        "{}: {}",
                        result.id.as_deref().unwrap_or(result.category),
                        result.message
                    )
                })
                .collect::<Vec<_>>()
                .join("; ");
            if report.has_errors() {
                checks.push(DoctorCheck::error(
                    "Config Validation",
                    details,
                    "Run 'rust_proxy check' and correct the reported configuration errors",
                ));
                // Invalid timeouts, ports, targets, or credentials must not
                // become inputs to later connection and bind probes.
                return None;
            }
            if report.has_warnings() {
                checks.push(DoctorCheck::warning(
                    "Config Validation",
                    details,
                    "Run 'rust_proxy check' for configuration suggestions",
                ));
            } else {
                checks.push(DoctorCheck::ok(
                    "Config Validation",
                    format!(
                        "{} proxies, {} targets configured",
                        config.proxies.len(),
                        config.targets.len()
                    ),
                ));
            }

            if let Some(ref active) = config.active_proxy {
                checks.push(DoctorCheck::ok(
                    "Active Proxy",
                    format!("'{}' is configured", active),
                ));
            }

            Some(config)
        }
        Err(error) => {
            checks.push(DoctorCheck::error(
                "Config Validation",
                format!("Failed to load: {error:#}"),
                "Check the selected path and config syntax with 'rust_proxy check'",
            ));
            None
        }
    }
}

async fn check_state_directory() -> DoctorCheck {
    let probe = tokio::task::spawn_blocking(|| -> Result<PathBuf> {
        let dir = config::state_dir()?;
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("Cannot create state directory {}", dir.display()))?;
        // An anonymous, exclusively created file cannot overwrite or follow
        // an operator's .doctor_test entry. Probe actual writes and durability,
        // including a newly created directory and a full filesystem.
        let mut file = tempfile::tempfile_in(&dir)
            .with_context(|| format!("Cannot create a private probe in {}", dir.display()))?;
        std::io::Write::write_all(&mut file, b"rust_proxy doctor\n")
            .context("Cannot write state-directory probe")?;
        file.sync_all()
            .context("Cannot sync state-directory probe")?;
        Ok(dir)
    });
    match tokio::time::timeout(Duration::from_secs(5), probe).await {
        Ok(Ok(Ok(dir))) => {
            DoctorCheck::ok("State Directory", format!("Writable at {}", dir.display()))
        }
        Ok(Ok(Err(error))) => DoctorCheck::error(
            "State Directory",
            format!("Write probe failed: {error:#}"),
            "Check state-directory permissions, free disk space, and filesystem health",
        ),
        Ok(Err(error)) => DoctorCheck::error(
            "State Directory",
            format!("Write probe worker failed: {error}"),
            "Retry doctor and inspect the filesystem if the problem persists",
        ),
        Err(_) => DoctorCheck::error(
            "State Directory",
            "Write probe timed out after 5 seconds",
            "Check for a stalled or unavailable state filesystem",
        ),
    }
}

async fn doctor_tool_version(program: &'static str) -> Result<String> {
    tokio::task::spawn_blocking(move || iptables::diagnostic_tool_version(program))
        .await
        .with_context(|| format!("Failed running {program} version probe"))?
}

async fn check_system_dependencies() -> Vec<DoctorCheck> {
    let mut checks = Vec::new();
    let iptables_version = doctor_tool_version("iptables").await;
    let nft_required = iptables_version
        .as_ref()
        .is_ok_and(|version| version.contains("(nf_tables)"));
    checks.push(match iptables_version {
        Ok(_) => DoctorCheck::ok("iptables", "Available"),
        Err(error) => DoctorCheck::error(
            "iptables",
            format!("Version probe failed: {error:#}"),
            "Install iptables and verify that 'iptables --version' completes successfully",
        ),
    });

    checks.push(match doctor_tool_version("iptables-restore").await {
        Ok(_) => DoctorCheck::ok("iptables-restore", "Available for atomic routing reload"),
        Err(error) => DoctorCheck::error(
            "iptables-restore",
            format!("Version probe failed: {error:#}"),
            "Install the iptables package and verify 'iptables-restore --version'",
        ),
    });

    if nft_required {
        checks.push(match doctor_tool_version("nft").await {
            Ok(_) => DoctorCheck::ok(
                "nft",
                "Available for exclusive, atomic nf_tables acquisition",
            ),
            Err(error) => DoctorCheck::error(
                "nft",
                format!("Required nf_tables version probe failed: {error:#}"),
                "Install nftables and verify that 'nft --version' completes successfully",
            ),
        });
    }

    checks.push(match doctor_tool_version("ipset").await {
        Ok(_) => DoctorCheck::ok("ipset", "Available"),
        Err(error) => DoctorCheck::error(
            "ipset",
            format!("Version probe failed: {error:#}"),
            "Install ipset and verify that 'ipset --version' completes successfully",
        ),
    });
    checks
}

async fn check_listen_port(port: u16) -> DoctorCheck {
    use tokio::net::TcpListener;

    match TcpListener::bind(format!("127.0.0.1:{}", port)).await {
        Ok(_) => DoctorCheck::ok("Listen Port", format!("Port {} is available", port)),
        Err(e) => {
            if e.kind() == std::io::ErrorKind::AddrInUse {
                // Check if it's our daemon
                DoctorCheck::warning(
                    "Listen Port",
                    format!("Port {} is in use", port),
                    "This may be the rust_proxy daemon or another process",
                )
            } else if e.kind() == std::io::ErrorKind::PermissionDenied {
                DoctorCheck::warning(
                    "Listen Port",
                    format!("Port {} requires elevated privileges", port),
                    "Run with sudo or use a port >= 1024",
                )
            } else {
                DoctorCheck::error(
                    "Listen Port",
                    format!("Cannot bind to port {}: {}", port, e),
                    "Check if port is in use or try a different port",
                )
            }
        }
    }
}

async fn check_proxy_connectivity(config: &AppConfig) -> Vec<DoctorCheck> {
    let mut checks = Vec::new();

    if config.proxies.is_empty() {
        return checks;
    }

    let timeout_ms = config.settings.health_check_timeout_ms;

    for proxy in &config.proxies {
        let result =
            test_proxy_connectivity(proxy, timeout_ms, &config.settings.health_check_target).await;
        checks.push(doctor_proxy_result(&result, timeout_ms));
    }

    checks
}

fn doctor_proxy_result(result: &ConnectivityResult, timeout_ms: u64) -> DoctorCheck {
    use health::ProbeOutcome;
    let name = format!("Proxy '{}'", result.proxy_id);
    match result.status {
        ProbeOutcome::Success => DoctorCheck::ok(
            name,
            format!("Reachable ({}ms)", result.latency_ms.unwrap_or(0)),
        ),
        ProbeOutcome::Timeout => DoctorCheck::warning(
            name,
            format!("Timeout after {}ms", timeout_ms.min(10_000)),
            "Check proxy URL and network connectivity",
        ),
        ProbeOutcome::AuthRequired => DoctorCheck::error(
            name,
            "Authentication required (407)",
            "Configure proxy credentials with --username/--password",
        ),
        ProbeOutcome::Deferred => DoctorCheck::warning(
            name,
            "Local DNS capacity is occupied; proxy probe deferred",
            "Retry after existing resolver work completes",
        ),
        ProbeOutcome::ConnectFailure => DoctorCheck::error(
            name,
            format!(
                "Connection failed: {}",
                result.error.as_deref().unwrap_or("Unknown")
            ),
            "Verify the proxy URL, proxy service and configured health target",
        ),
    }
}

async fn check_dns_resolution() -> DoctorCheck {
    // Test DNS resolution with a reliable domain
    let test_domain = "www.google.com";

    match tokio::time::timeout(
        Duration::from_secs(5),
        dns::lookup_probe_socket_addrs(test_domain, 80),
    )
    .await
    {
        Ok(Ok(addrs)) => {
            let count = addrs.len();
            if count > 0 {
                DoctorCheck::ok(
                    "DNS Resolution",
                    format!("{} resolved ({} addresses)", test_domain, count),
                )
            } else {
                DoctorCheck::warning(
                    "DNS Resolution",
                    format!("{} returned no addresses", test_domain),
                    "Check your DNS configuration",
                )
            }
        }
        Ok(Err(error)) if error.is::<dns::ProbeDnsCapacityUnavailable>() => DoctorCheck::warning(
            "DNS Resolution",
            "Local DNS capacity is occupied; resolution probe deferred",
            "Retry after existing resolver work completes",
        ),
        Ok(Err(e)) => DoctorCheck::error(
            "DNS Resolution",
            format!("Failed to resolve {}: {}", test_domain, e),
            "Check your network and DNS settings",
        ),
        Err(_) => DoctorCheck::error(
            "DNS Resolution",
            "DNS lookup timed out after 5 seconds",
            "Check your network connectivity and DNS settings",
        ),
    }
}

/// Result of testing connectivity to a proxy
#[derive(Debug, Clone, serde::Serialize)]
struct ConnectivityResult {
    proxy_id: String,
    status: health::ProbeOutcome,
    latency_ms: Option<u64>,
    error: Option<String>,
}

impl ConnectivityResult {
    fn from_probe(id: &str, result: health::HealthCheckResult) -> Self {
        Self {
            proxy_id: id.to_owned(),
            status: result.outcome,
            latency_ms: result.success().then_some(result.latency_ms as u64),
            error: result.failure_reason,
        }
    }
}

/// Test connectivity to a single proxy
async fn test_proxy_connectivity(
    proxy: &config::ProxyConfig,
    timeout_ms: u64,
    target: &config::HealthCheckTarget,
) -> ConnectivityResult {
    use health::check_proxy_health;

    let result = check_proxy_health(proxy, timeout_ms, target).await;

    ConnectivityResult::from_probe(&proxy.id, result)
}

async fn check_cmd(
    strict: bool,
    test_connectivity: bool,
    validate_health_target: bool,
    output: &OutputDispatcher,
) -> Result<()> {
    use futures::StreamExt;
    use validation::{validate_config, ValidationResult, ValidationSeverity};

    let config_path = config::config_path()?;

    // Try to load config
    let config = match load_config_for_reload(&config_path) {
        Ok(config) => config,
        Err(err) => {
            if output.mode().is_json() {
                let json_output = serde_json::json!({
                    "valid": false,
                    "config_path": config_path.display().to_string(),
                    "errors": [{
                        "category": "file",
                        "message": format!("Failed to load configuration: {}", err),
                    }],
                    "warnings": [],
                });
                output.print_json(&json_output);
            } else if output.mode().is_quiet() {
                eprintln!("Failed to load configuration: {err}");
            } else {
                eprintln!("{} Failed to load configuration: {}", "✗".red(), err);
            }
            std::process::exit(3);
        }
    };

    let mut report = validate_config(&config, &config_path);
    let probe_proxies = (test_connectivity || validate_health_target) && !report.has_errors();
    let probe_direct = validate_health_target && !report.has_errors();

    // Both flags exercise the daemon's authenticated, finite health probe,
    // including each proxy's target override. Share a single bounded round
    // when both flags are present and restore config order for stable output.
    let proxy_checks = async {
        if !probe_proxies {
            return Vec::new();
        }
        let timeout_ms = config.settings.health_check_timeout_ms;
        let target = &config.settings.health_check_target;
        let mut results = futures::stream::iter(config.proxies.iter().enumerate())
            .map(|(index, proxy)| async move {
                (
                    index,
                    test_proxy_connectivity(proxy, timeout_ms, target).await,
                )
            })
            .buffer_unordered(health::MAX_CONCURRENT_HEALTH_CHECKS)
            .collect::<Vec<_>>()
            .await;
        results.sort_unstable_by_key(|(index, _)| *index);
        results
            .into_iter()
            .map(|(_, result)| result)
            .collect::<Vec<_>>()
    };
    // This is separate, TCP-only evidence about the default target from this
    // machine. A proxy may reach a target that is inaccessible directly, and
    // an open direct port does not prove a usable authenticated proxy path.
    let direct_check = async {
        if probe_direct {
            Some(
                health::check_target_reachable(
                    config.settings.health_check_timeout_ms.min(10_000),
                    &config.settings.health_check_target,
                )
                .await,
            )
        } else {
            None
        }
    };
    let (connectivity_results, target_probe) = tokio::join!(proxy_checks, direct_check);
    let successful_proxies = connectivity_results
        .iter()
        .filter(|result| result.status == health::ProbeOutcome::Success)
        .count();
    if validate_health_target && !report.has_errors() {
        if config.proxies.is_empty() {
            report.results.push(
                ValidationResult::warning(
                    "health_target",
                    "No configured proxy is available to validate health check targets",
                )
                .with_suggestion("Add a proxy, then run check --validate-health-target again"),
            );
        }
        for result in &connectivity_results {
            if result.status == health::ProbeOutcome::Deferred {
                report.results.push(
                    ValidationResult::warning(
                        "health_target",
                        "Local DNS capacity deferred the proxy probe",
                    )
                    .with_id(&result.proxy_id)
                    .with_suggestion("Retry after existing resolver work completes"),
                );
            } else if result.status != health::ProbeOutcome::Success {
                report.results.push(
                    ValidationResult::warning(
                        "health_target",
                        format!(
                            "Configured health check failed through proxy: {}",
                            result.error.as_deref().unwrap_or("probe failed")
                        ),
                    )
                    .with_id(&result.proxy_id)
                    .with_suggestion(
                        if result.status == health::ProbeOutcome::AuthRequired {
                            "Check the credentials configured for this proxy"
                        } else {
                            "Choose a health target this proxy can reach and serve"
                        },
                    ),
                );
            }
        }
    }

    if output.mode().is_json() {
        let errors: Vec<serde_json::Value> = report
            .results
            .iter()
            .filter(|r| r.severity == ValidationSeverity::Error)
            .map(|r| {
                let mut obj = serde_json::json!({
                    "category": r.category,
                    "message": r.message,
                });
                if let Some(ref id) = r.id {
                    obj["id"] = serde_json::Value::String(id.clone());
                }
                if let Some(ref suggestion) = r.suggestion {
                    obj["suggestion"] = serde_json::Value::String(suggestion.clone());
                }
                obj
            })
            .collect();

        let warnings: Vec<serde_json::Value> = report
            .results
            .iter()
            .filter(|r| r.severity == ValidationSeverity::Warning)
            .map(|r| {
                let mut obj = serde_json::json!({
                    "category": r.category,
                    "message": r.message,
                });
                if let Some(ref id) = r.id {
                    obj["id"] = serde_json::Value::String(id.clone());
                }
                if let Some(ref suggestion) = r.suggestion {
                    obj["suggestion"] = serde_json::Value::String(suggestion.clone());
                }
                obj
            })
            .collect();

        let mut json_output = serde_json::json!({
            "valid": !report.has_errors(),
            "config_path": config_path.display().to_string(),
            "errors": errors,
            "warnings": warnings,
            "summary": {
                "error_count": report.error_count(),
                "warning_count": report.warning_count(),
            }
        });

        // Add connectivity results if tested
        if test_connectivity {
            json_output["connectivity"] = serde_json::json!(connectivity_results);
        }

        if validate_health_target {
            let reachable = if successful_proxies > 0 {
                Some(true)
            } else if connectivity_results.is_empty()
                || connectivity_results
                    .iter()
                    .any(|result| result.status == health::ProbeOutcome::Deferred)
            {
                None
            } else {
                Some(false)
            };
            let mut target_report = serde_json::json!({
                "reachable_through_proxy": reachable,
                "tested_proxies": connectivity_results.len(),
                "successful_proxies": successful_proxies,
                "results": connectivity_results,
                "direct_probe_kind": "tcp_only_default_target",
            });
            if let Some(probe) = &target_probe {
                target_report["directly_reachable"] =
                    serde_json::json!((!probe.deferred()).then_some(probe.success()));
                target_report["latency_ms"] = serde_json::json!(probe.latency_ms);
                target_report["error"] = serde_json::json!(probe.failure_reason);
            }
            json_output["health_target"] = target_report;
        }

        output.print_json(&json_output);
    } else if output.mode().is_quiet() {
        for result in &report.results {
            if result.severity == ValidationSeverity::Error
                || result.severity == ValidationSeverity::Warning
                    && (strict || result.category == "health_target")
            {
                let id = result
                    .id
                    .as_deref()
                    .map(|id| format!(" [{id}]"))
                    .unwrap_or_default();
                println!("{}{}: {}", result.category, id, result.message);
                if let Some(suggestion) = &result.suggestion {
                    println!("  Fix: {suggestion}");
                }
            }
        }
        for result in &connectivity_results {
            if test_connectivity
                && !validate_health_target
                && result.status != health::ProbeOutcome::Success
            {
                println!(
                    "proxy [{}]: {} ({})",
                    result.proxy_id,
                    result.status.label(),
                    result.error.as_deref().unwrap_or("probe failed")
                );
            }
        }
    } else {
        println!("Configuration: {}", config_path.display());
        println!();

        // Group results by category
        let mut by_category: std::collections::HashMap<&str, Vec<_>> =
            std::collections::HashMap::new();
        for result in &report.results {
            by_category.entry(result.category).or_default().push(result);
        }

        // Display by category
        for category in [
            "file",
            "proxy",
            "target",
            "settings",
            "active",
            "health_target",
        ] {
            if let Some(results) = by_category.get(category) {
                let category_name = match category {
                    "file" => "File Access",
                    "proxy" => "Proxies",
                    "target" => "Targets",
                    "settings" => "Settings",
                    "active" => "Active Proxy",
                    "health_target" => "Health Target Validation",
                    _ => category,
                };

                let has_errors = results
                    .iter()
                    .any(|r| r.severity == ValidationSeverity::Error);
                let has_warnings = results
                    .iter()
                    .any(|r| r.severity == ValidationSeverity::Warning);

                if has_errors || has_warnings {
                    println!("{}:", category_name);
                    for result in results {
                        let prefix = match result.severity {
                            ValidationSeverity::Error => "✗".red().to_string(),
                            ValidationSeverity::Warning => "⚠".yellow().to_string(),
                            ValidationSeverity::Info => "ℹ".blue().to_string(),
                        };
                        let id_str = result
                            .id
                            .as_deref()
                            .map(|id| format!(" [{}]", id))
                            .unwrap_or_default();
                        println!("  {}{} {}", prefix, id_str, result.message);
                        if let Some(ref suggestion) = result.suggestion {
                            println!("    → {}", suggestion);
                        }
                    }
                    println!();
                }
            }
        }

        if (test_connectivity || validate_health_target) && !connectivity_results.is_empty() {
            if validate_health_target {
                println!("Health Check Targets Through Proxies:");
            } else {
                println!("Connectivity Tests:");
            }
            for result in &connectivity_results {
                let (prefix, status_text) = match result.status {
                    health::ProbeOutcome::Success => (
                        "✓".green().to_string(),
                        format!("reachable ({}ms)", result.latency_ms.unwrap_or(0)),
                    ),
                    health::ProbeOutcome::AuthRequired => (
                        "⚠".yellow().to_string(),
                        "unusable (authentication failed, 407)".to_string(),
                    ),
                    health::ProbeOutcome::Timeout => ("✗".red().to_string(), "timeout".to_string()),
                    health::ProbeOutcome::Deferred => (
                        "⚠".yellow().to_string(),
                        "deferred (local DNS capacity)".to_string(),
                    ),
                    health::ProbeOutcome::ConnectFailure => (
                        "✗".red().to_string(),
                        result
                            .error
                            .clone()
                            .unwrap_or_else(|| "connection failed".to_string()),
                    ),
                };
                println!("  {} [{}] {}", prefix, result.proxy_id, status_text);
            }
            println!();
        }

        if validate_health_target {
            println!(
                "Health checks succeeded through {successful_proxies}/{} configured proxies.",
                connectivity_results.len()
            );
            if connectivity_results.is_empty() {
                println!("  No proxy health check was performed.");
            }
        }
        // Direct TCP reachability is informational, never proxy validation.
        if let Some(probe) = &target_probe {
            println!("Default Target Direct TCP Probe:");
            if probe.success() {
                println!(
                    "  {} directly reachable ({}ms)",
                    "✓".green(),
                    probe.latency_ms as u64
                );
            } else if probe.deferred() {
                println!("  Direct probe deferred: local DNS capacity is occupied");
            } else {
                println!(
                    "  {} Not directly reachable from this machine ({}); \
                     proxy reachability is reported separately",
                    "⚠".yellow(),
                    probe.failure_reason.clone().unwrap_or_default()
                );
            }
            println!();
        }

        // Summary
        if report.has_errors() {
            println!(
                "Configuration {}: {} error(s), {} warning(s)",
                "invalid".red(),
                report.error_count(),
                report.warning_count()
            );
        } else if report.has_warnings() {
            println!(
                "Configuration {}: {} warning(s)",
                "valid".green(),
                report.warning_count()
            );
        } else {
            println!("Configuration {}.", "valid".green());
        }
    }

    // Exit codes
    if report.has_errors() {
        std::process::exit(1);
    } else if strict && report.has_warnings() {
        std::process::exit(2);
    }

    Ok(())
}

/// Routing decision result for a URL/domain
#[derive(Debug)]
struct RoutingDecision {
    input: String,
    domain: String,
    resolved_ips: Vec<String>,
    dns_error: Option<String>,
    would_proxy: Option<bool>,
    domain_in_targets: bool,
    target_provider: Option<String>,
    provider_range_matches: Vec<ProviderMatch>,
    known_exclusion: bool,
    daemon_running: bool,
    active_proxy: Option<(String, String)>, // (id, url)
}

#[derive(Debug)]
struct ProviderMatch {
    ip: String,
    provider: String,
    cidr: String,
}

#[derive(Debug)]
struct TraceTarget {
    input: String,
    host: String,
    port: u16,
    scheme: Option<String>,
}

#[derive(Debug, serde::Serialize)]
struct TraceTargetInfo {
    host: String,
    port: u16,
    scheme: Option<String>,
}

#[derive(Debug, serde::Serialize)]
struct TraceProxyInfo {
    id: String,
    url: String,
    host: String,
    port: u16,
}

#[derive(Debug, serde::Serialize)]
struct TraceReport {
    success: bool,
    input: String,
    target: TraceTargetInfo,
    resolved_ips: Vec<String>,
    dns_error: Option<String>,
    selection: TraceSelectionInfo,
    proxy: Option<TraceProxyInfo>,
    steps: Vec<TraceStep>,
    total_ms: u64,
}

#[derive(Debug, serde::Serialize)]
struct TraceSelectionInfo {
    source: &'static str,
    runtime_status: String,
    config_generation: Option<u64>,
    routing_generation: Option<u64>,
    effective_proxy: Option<String>,
    credentials_source: &'static str,
    scheduler: &'static str,
}

#[derive(Debug, serde::Serialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum TraceStatus {
    Ok,
    Failed,
    Skipped,
}

#[derive(Debug, serde::Serialize)]
struct TraceStep {
    name: String,
    status: TraceStatus,
    duration_ms: Option<u64>,
    detail: Option<String>,
}

#[derive(Debug, serde::Serialize)]
struct PingAttempt {
    seq: u32,
    success: bool,
    latency_ms: Option<f64>,
    error: Option<String>,
}

#[derive(Debug, serde::Serialize)]
struct PingSummary {
    sent: u32,
    received: u32,
    loss_pct: f64,
    min_ms: Option<f64>,
    avg_ms: Option<f64>,
    max_ms: Option<f64>,
}

#[derive(Debug, serde::Serialize)]
struct PingReport {
    proxy_id: String,
    proxy_url: String,
    proxy_host: String,
    proxy_port: u16,
    count: u32,
    interval_ms: u64,
    results: Vec<PingAttempt>,
    summary: PingSummary,
}

/// Parse a URL or domain input and extract the domain
fn extract_domain(input: &str) -> Result<String> {
    let input = input.trim();

    // If it looks like a URL, parse it
    if input.contains("://") {
        let url = url::Url::parse(input)
            .map_err(|_| anyhow::anyhow!("Invalid target domain: malformed HTTP(S) URL"))?;
        if !matches!(url.scheme(), "http" | "https") {
            bail!("Invalid target domain: use an HTTP(S) URL or bare domain");
        }
        return url
            .host_str()
            .map(str::to_owned)
            .ok_or_else(|| anyhow::anyhow!("Invalid target domain: URL has no host"));
    }

    // Try adding https:// and parsing
    if let Ok(url) = url::Url::parse(&format!("https://{}", input)) {
        if let Some(host) = url.host_str() {
            return Ok(host.to_string());
        }
    }

    // Fall back to treating as domain (strip path if present)
    Ok(input.split('/').next().unwrap_or(input).to_string())
}

/// Parse a trace target into host/port with sensible defaults.
fn parse_trace_target(input: &str) -> Result<TraceTarget> {
    let trimmed = input.trim();
    let url = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        url::Url::parse(trimmed)
    } else {
        url::Url::parse(&format!("https://{}", trimmed))
    }
    .with_context(|| format!("Invalid target: {}", util::redact_target_input(trimmed)))?;

    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("Target missing host"))?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| anyhow::anyhow!("Target missing port"))?;

    Ok(TraceTarget {
        input: util::redact_target_input(input),
        host: host.to_string(),
        port,
        scheme: Some(url.scheme().to_string()),
    })
}

/// A configuration-only prediction can lack either membership or exclusion evidence.
#[derive(serde::Serialize)]
struct ConfiguredAddressRoute {
    address: std::net::Ipv4Addr,
    would_proxy: Option<bool>,
    matches: Vec<routing::RouteMatch>,
    exclusions: Vec<routing::RouteMatch>,
}

#[derive(serde::Serialize)]
struct ConfiguredPrediction {
    addresses: Vec<ConfiguredAddressRoute>,
    unavailable_sources: Vec<String>,
}

impl ConfiguredPrediction {
    fn would_proxy(&self) -> Option<bool> {
        if self
            .addresses
            .iter()
            .any(|row| row.would_proxy == Some(true))
        {
            Some(true)
        } else if self
            .addresses
            .iter()
            .all(|row| row.would_proxy == Some(false))
        {
            Some(false)
        } else {
            None
        }
    }

    fn from_sources(
        addresses: &[std::net::Ipv4Addr],
        targets: impl Into<SourceOutcomes>,
        upstreams: impl Into<SourceOutcomes>,
        mut unavailable_targets: Vec<String>,
        mut unavailable_upstreams: Vec<String>,
    ) -> Self {
        let targets = targets.into();
        let upstreams = upstreams.into();
        let missing = |outcomes: &[SourceOutcome]| -> Vec<String> {
            outcomes
                .iter()
                .filter(|(_, result)| result.is_err())
                .map(|(source, _)| source.label())
                .collect()
        };
        unavailable_targets.extend(missing(&targets.outcomes));
        unavailable_upstreams.extend(missing(&upstreams.outcomes));
        let mut target_routes = RouteInventory::default();
        let mut upstream_routes = RouteInventory::default();
        target_routes.apply(targets);
        upstream_routes.apply(upstreams);
        let addresses = target_routes
            .snapshot_inventory(&upstream_routes)
            .inspect(addresses)
            .into_iter()
            .map(|row| {
                let would_proxy = if !row.exclusions.is_empty() {
                    Some(false)
                } else if row.matches.is_empty() {
                    unavailable_targets.is_empty().then_some(false)
                } else {
                    unavailable_upstreams.is_empty().then_some(true)
                };
                ConfiguredAddressRoute {
                    address: row.address,
                    would_proxy,
                    matches: row.matches,
                    exclusions: row.exclusions,
                }
            })
            .collect();
        unavailable_targets.extend(unavailable_upstreams);
        unavailable_targets.sort();
        unavailable_targets.dedup();
        Self {
            addresses,
            unavailable_sources: unavailable_targets,
        }
    }
}

async fn predict_configured_addresses(
    config: &AppConfig,
    domain: &str,
    addresses: &[std::net::Ipv4Addr],
    domain_in_targets: bool,
) -> ConfiguredPrediction {
    // Reuse the query's result on both sides. Two independent CDN lookups can
    // return different addresses for the same name within one prediction.
    let queried_at = routing::SourceObservation::now();
    let resolve = |hosts: Vec<String>| async move {
        let (known, rest): (Vec<_>, Vec<_>) = hosts
            .into_iter()
            .partition(|host| host.trim_end_matches('.').eq_ignore_ascii_case(domain));
        let mut report = dns::resolve_parallel(&rest).await;
        report.total_domains += known.len();
        for host in known {
            let ips = addresses
                .iter()
                .copied()
                .map(std::net::IpAddr::V4)
                .collect();
            report.resolved.push((host, ips));
            report.observations.push(queried_at);
        }
        report
    };
    let exclusions = async {
        // Firewall exclusions depend on endpoint addresses. The CLI can
        // resolve these even when only the service account has credentials.
        let mut hosts = Vec::new();
        let mut missing = Vec::new();
        for proxy in &config.proxies {
            match util::parse_proxy_url(&proxy.url) {
                Ok(endpoint) => hosts.push(endpoint.host),
                Err(_) => missing.push("invalid upstream endpoint".to_owned()),
            }
        }
        hosts.sort();
        hosts.dedup();
        let report = resolve(hosts.clone()).await;
        (upstream_outcomes_from_report(hosts, &report), missing)
    };
    let mut checked = config.clone();
    checked
        .targets
        .retain(|entry| config::canonical_target_domain(entry.domain()).is_ok());
    let invalid_targets = checked.targets.len() != config.targets.len();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let discovery = target_source_outcomes_with_resolver(&checked, resolve);
    let (targets, upstreams) = tokio::join!(
        tokio::time::timeout_at(deadline, discovery),
        tokio::time::timeout_at(deadline, exclusions),
    );
    let (targets, mut missing_targets) = match targets {
        Ok(outcomes) => (outcomes, Vec::new()),
        Err(_) => {
            let mut queried = SourceOutcomes::default();
            if domain_in_targets {
                let entries = addresses.iter().map(ToString::to_string).collect();
                queried.push(
                    RouteSource::Domain(domain.to_owned()),
                    Ok(entries),
                    Some(queried_at),
                );
            }
            (
                queried,
                vec!["target and provider discovery deadline".into()],
            )
        }
    };
    if invalid_targets {
        missing_targets.push("invalid target hostname".into());
    }
    let (upstreams, missing_upstreams) = match upstreams {
        Ok(complete) => complete,
        Err(_) => (
            SourceOutcomes::default(),
            vec!["upstream exclusions".into()],
        ),
    };
    ConfiguredPrediction::from_sources(
        addresses,
        targets,
        upstreams,
        missing_targets,
        missing_upstreams,
    )
}

async fn test_cmd(url: &str, verbose: bool, no_dns: bool, output: &OutputDispatcher) -> Result<()> {
    let config_path = config::config_path()?;
    let domain = config::canonical_target_domain(&extract_domain(url)?)?;
    let verbose = verbose && !output.mode().is_json();
    let displayed_input = util::redact_target_input(url);

    if verbose {
        println!("[1/5] Parsing URL...");
        println!("      Input: {}", displayed_input);
        println!("      Extracted domain: {}", domain);
        println!();
    }

    // Resolve DNS
    let (resolved_ips, dns_error) = if no_dns {
        if verbose {
            println!("[2/5] Resolving DNS...");
            println!("      Skipped (--no-dns flag)");
            println!();
        }
        (Vec::new(), None)
    } else {
        if verbose {
            println!("[2/5] Resolving DNS...");
            println!("      Query: {} A", domain);
        }
        let start = std::time::Instant::now();
        match dns::resolve_ipv4(std::slice::from_ref(&domain)).await {
            Ok(ips) => {
                let ips: Vec<String> = ips.into_iter().collect();
                if verbose {
                    println!(
                        "      Response: {} ({:.0}ms)",
                        if ips.is_empty() {
                            "no results".to_string()
                        } else {
                            ips.join(", ")
                        },
                        start.elapsed().as_millis()
                    );
                    println!();
                }
                (ips, None)
            }
            Err(err) => {
                if verbose {
                    println!("      {} Error: {}", "✗".red(), err);
                    println!();
                }
                (Vec::new(), Some(err.to_string()))
            }
        }
    };

    // Observe after DNS: a lookup can outlive a heartbeat or an entire daemon
    // process. All routing evidence below must use this fresh applied context.
    let observed = state::observe_runtime(&config_path);
    let live = observed.snapshot.as_ref().filter(|_| observed.ready());
    let config = if let Some(snapshot) = live {
        snapshot.applied.config.clone()
    } else {
        load_config_for_reload(&config_path)?
    };
    let (domain_in_targets, target_provider) = {
        let mut found = false;
        let mut provider: Option<String> = None;
        for target in &config.targets {
            if config::canonical_target_domain(target.domain())
                .ok()
                .as_deref()
                == Some(domain.as_str())
            {
                found = true;
                provider = target.provider().map(|p| p.as_str().to_string());
                break;
            }
        }
        (found, provider)
    };
    if verbose {
        println!("[3/5] Checking targets list...");
        println!(
            "      Searching {} configured targets",
            config.targets.len()
        );
        if domain_in_targets {
            println!(
                "      {} Found: {} (provider: {})",
                "✓".green(),
                domain,
                target_provider.as_deref().unwrap_or("unknown")
            );
        } else {
            println!("      {} Not found: {}", "✗".red(), domain);
        }
        println!();
    }

    // Check daemon status
    let daemon_running = observed.ready();

    if verbose {
        println!("[4/5] Checking daemon status...");
        if daemon_running {
            println!("      {} Daemon is running", "✓".green());
        } else {
            println!("      Daemon observation: {}", observed.status);
        }
        println!();
    }

    // Use the generation that the daemon actually published. Fresh provider
    // fetches cannot reconstruct retained last-good routes or shared-IP DNS
    // matches, and a generation mismatch is unavailable evidence.
    let applied_inventory = state::observe_routing_inventory(&observed);
    let addresses: Vec<std::net::Ipv4Addr> = resolved_ips
        .iter()
        .filter_map(|ip| ip.parse().ok())
        .collect();
    let address_routes = applied_inventory
        .snapshot
        .as_ref()
        .filter(|_| !addresses.is_empty())
        .map(|inventory| inventory.routes.inspect(&addresses));
    let applied_inventory_match = address_routes
        .as_ref()
        .map(|reports| reports.iter().any(|report| report.would_proxy));
    let mut provider_range_matches: Vec<_> = address_routes
        .iter()
        .flatten()
        .flat_map(|report| {
            report
                .matches
                .iter()
                .filter(|matched| matched.kind == routing::RouteSourceKind::Provider)
                .map(move |matched| ProviderMatch {
                    ip: report.address.to_string(),
                    provider: matched
                        .source
                        .strip_prefix("provider:")
                        .unwrap_or(&matched.source)
                        .into(),
                    cidr: matched.entry.clone(),
                })
        })
        .collect();
    let configured_prediction = if live.is_none() && !addresses.is_empty() {
        if verbose {
            println!(
                "[5/5] Resolving configured targets, provider ranges and upstream exclusions..."
            );
        }
        let prediction =
            predict_configured_addresses(&config, &domain, &addresses, domain_in_targets).await;
        for row in &prediction.addresses {
            for matched in &row.matches {
                if matched.kind == routing::RouteSourceKind::Provider {
                    provider_range_matches.push(ProviderMatch {
                        ip: row.address.to_string(),
                        provider: matched.source.trim_start_matches("provider:").to_owned(),
                        cidr: matched.entry.clone(),
                    });
                }
            }
        }
        Some(prediction)
    } else {
        None
    };

    // Get active proxy info
    let selected_id = live
        .and_then(|snapshot| snapshot.runtime.effective_proxy.as_ref())
        .or(config.active_proxy.as_ref());
    let active_proxy = selected_id.and_then(|id| {
        config
            .proxies
            .iter()
            .find(|p| &p.id == id)
            .map(|p| (p.id.clone(), util::redact_proxy_url(&p.url)))
    });

    // Determine final routing decision
    let live_ipset_match = live
        .filter(|snapshot| !snapshot.test_mode && !resolved_ips.is_empty())
        .and_then(|snapshot| {
            let settings = &snapshot.applied.config.settings;
            let generation = iptables::diagnostic_routing_generation(
                &settings.chain_name,
                &settings.ipset_name,
                settings.listen_port,
            )
            .ok()??;
            Some(
                addresses
                    .iter()
                    .any(|address| generation.would_proxy(*address)),
            )
        });
    let (would_proxy, prediction_basis) = if let Some(matched) = live_ipset_match {
        (Some(matched), "live_ipset")
    } else if let Some(matched) = applied_inventory_match {
        (Some(matched), "applied_inventory")
    } else if no_dns {
        (
            Some(domain_in_targets),
            if daemon_running {
                "applied_config_prediction"
            } else {
                "configured_config_prediction"
            },
        )
    } else if let Some(prediction) = &configured_prediction {
        let matched = prediction.would_proxy();
        (
            matched,
            if matched.is_some() {
                "configured_config_prediction"
            } else {
                "unknown"
            },
        )
    } else {
        // In particular, a live daemon with inaccessible kernel/retained
        // inventory cannot certify an unlisted shared-IP destination as direct.
        (None, "unknown")
    };

    let decision = RoutingDecision {
        input: displayed_input,
        domain: domain.clone(),
        resolved_ips: resolved_ips.clone(),
        dns_error,
        would_proxy,
        domain_in_targets,
        target_provider,
        provider_range_matches,
        known_exclusion: configured_prediction
            .as_ref()
            .is_some_and(|p| p.addresses.iter().any(|row| !row.exclusions.is_empty()))
            || address_routes
                .as_ref()
                .is_some_and(|rows| rows.iter().any(|row| !row.exclusions.is_empty())),
        daemon_running,
        active_proxy,
    };

    // Output
    if output.mode().is_json() {
        let mut payload = test_decision_payload(&decision);
        payload["daemon"] = serde_json::to_value(&observed)?;
        payload["prediction_basis"] = prediction_basis.into();
        payload["live_ipset_match"] = serde_json::json!(live_ipset_match);
        payload["applied_inventory_match"] = serde_json::json!(applied_inventory_match);
        payload["inventory_status"] = applied_inventory.status.clone().into();
        payload["address_routes"] = serde_json::json!(address_routes);
        payload["configured_prediction"] = serde_json::to_value(&configured_prediction)?;
        payload["kernel_verified"] = live_ipset_match.is_some().into();
        payload["exact_hostname_isolation"] = false.into();
        payload["applied_proxy"] = serde_json::json!(live.and_then(|snapshot| snapshot
            .applied
            .config
            .active_proxy
            .as_ref()));
        payload["effective_proxy"] =
            serde_json::json!(live.and_then(|snapshot| snapshot.runtime.effective_proxy.as_ref()));
        output.print_json(&payload);
    } else {
        output_test_standard(&decision, verbose);
        println!("Routing basis: {prediction_basis}");
        println!("Daemon observation: {}", observed.status);
        println!("Applied inventory: {}", applied_inventory.status);
        if let Some(prediction) = &configured_prediction {
            for row in &prediction.addresses {
                for matched in row.matches.iter().chain(&row.exclusions) {
                    println!(
                        "  {} matches {} entry {}",
                        row.address, matched.source, matched.entry
                    );
                }
            }
            if !prediction.unavailable_sources.is_empty() {
                println!(
                    "Unavailable routing sources: {}",
                    prediction.unavailable_sources.join(", ")
                );
            }
        }
        if let Some(reports) = address_routes {
            for report in reports {
                for matched in &report.matches {
                    println!(
                        "  {} matches {} entry {}{}",
                        report.address,
                        matched.source,
                        matched.entry,
                        if matched.stale {
                            " (retained last-good data)"
                        } else {
                            ""
                        }
                    );
                }
                for excluded in &report.exclusions {
                    println!(
                        "  {} excluded by {} entry {}",
                        report.address, excluded.source, excluded.entry
                    );
                }
            }
        }
    }

    Ok(())
}

fn test_decision_payload(decision: &RoutingDecision) -> serde_json::Value {
    serde_json::json!({
        "input": decision.input.clone(),
        "domain": decision.domain.clone(),
        "resolved_ips": decision.resolved_ips.clone(),
        "dns_error": decision.dns_error.clone(),
        "would_proxy": decision.would_proxy,
        "active_proxy": decision.active_proxy.as_ref().map(|(id, url)| {
            serde_json::json!({
                "id": id,
                "url": url
            })
        }),
        "routing_decision": {
            "domain_in_targets": decision.domain_in_targets,
            "target_provider": decision.target_provider.clone(),
            "provider_range_matches": decision.provider_range_matches.iter().map(|m| {
                serde_json::json!({
                    "ip": m.ip,
                    "provider": m.provider,
                    "cidr": m.cidr
                })
            }).collect::<Vec<_>>()
        },
        "daemon_running": decision.daemon_running,
        "suggestions": build_suggestions(decision)
    })
}

fn output_test_standard(decision: &RoutingDecision, verbose: bool) {
    if verbose {
        println!("─────────────────────────────────────────────────");
    }

    println!("URL: {}", decision.input);
    println!("Domain: {}", decision.domain);

    if !decision.resolved_ips.is_empty() {
        println!("Resolved IPs: {}", decision.resolved_ips.join(", "));
    } else if let Some(ref err) = decision.dns_error {
        println!("DNS Error: {}", err.red());
    }
    println!();

    // Main result
    match (&decision.active_proxy, decision.would_proxy) {
        (_, None) => {
            println!(
                "{} ROUTING UNKNOWN: no usable address-level observation",
                "⚠".yellow()
            );
        }
        (None, Some(true)) => {
            println!("{} NO ACTIVE PROXY CONFIGURED", "⚠".yellow());
            println!();
            println!("The domain matches routing rules, but no proxy is activated.");
            println!(
                "Run '{}' to choose a proxy.",
                "rust_proxy activate --select".cyan()
            );
        }
        (Some((id, _url)), Some(true)) => {
            if decision.daemon_running {
                println!("{} WOULD BE PROXIED via '{}'", "✓".green(), id.green());
            } else {
                println!(
                    "{} WOULD BE PROXIED via '{}' (when daemon is running)",
                    "✓".green(),
                    id.green()
                );
            }
        }
        (_, Some(false)) => {
            println!("{} WOULD NOT BE PROXIED (direct connection)", "✗".red());
        }
    }

    println!();
    println!("Routing Decision:");

    // Domain in targets
    if decision.domain_in_targets {
        println!(
            "  {} Domain '{}' is in targets list",
            "✓".green(),
            decision.domain
        );
        if let Some(ref provider) = decision.target_provider {
            println!("    └─ Provider hint: {}", provider);
        }
    } else {
        println!(
            "  {} Domain '{}' is not in targets list",
            "✗".red(),
            decision.domain
        );
    }

    // Provider range matches
    if !decision.provider_range_matches.is_empty() {
        for m in &decision.provider_range_matches {
            println!("  {} IP {} matches {} range", "✓".green(), m.ip, m.provider);
            println!("    └─ Matched range: {}", m.cidr);
        }
    } else if !decision.resolved_ips.is_empty() {
        println!("  {} No provider range matches observed", "✗".red());
    }

    // Suggestions
    let suggestions = build_suggestions(decision);
    if !suggestions.is_empty() {
        for suggestion in suggestions {
            match suggestion.split_once(": ") {
                Some((label, command)) => println!("  • {}: {}", label, command.cyan()),
                None => println!("  • {}", suggestion),
            }
        }
    }

    // Notes
    if !decision.daemon_running && decision.would_proxy == Some(true) {
        println!();
        println!(
            "Note: Daemon is not running. Run '{}' to activate routing.",
            "sudo rust_proxy daemon".cyan()
        );
    }
}

fn build_suggestions(decision: &RoutingDecision) -> Vec<String> {
    let mut suggestions = Vec::new();

    if decision.would_proxy == Some(false) && !decision.known_exclusion {
        suggestions.push(format!(
            "Add domain to targets: rust_proxy targets add {}",
            decision.domain
        ));
    }

    if decision.active_proxy.is_none()
        && (decision.domain_in_targets || decision.would_proxy == Some(true))
    {
        suggestions.push("Activate a proxy: rust_proxy activate --select".to_string());
    }

    suggestions
}

fn push_trace_step(
    steps: &mut Vec<TraceStep>,
    name: &str,
    status: TraceStatus,
    duration: Option<Duration>,
    detail: Option<String>,
) {
    steps.push(TraceStep {
        name: name.to_string(),
        status,
        duration_ms: duration.map(|elapsed| elapsed.as_millis() as u64),
        detail,
    });
}

fn push_trace_skip(steps: &mut Vec<TraceStep>, name: &str, reason: &str) {
    push_trace_step(
        steps,
        name,
        TraceStatus::Skipped,
        None,
        Some(reason.to_string()),
    );
}

/// Native observation includes filesystem and /proc work. Keep it off the
/// async runtime and discard all live evidence if it misses this deadline.
async fn observe_trace_runtime(config_path: PathBuf) -> state::RuntimeObservation {
    let probe = tokio::task::spawn_blocking(move || state::observe_runtime(&config_path));
    let mut observation = match tokio::time::timeout(Duration::from_secs(2), probe).await {
        Ok(Ok(observation)) => observation,
        result => state::RuntimeObservation {
            status: if result.is_err() {
                "observation_timeout"
            } else {
                "unavailable"
            }
            .into(),
            age_ms: None,
            snapshot: None,
        },
    };
    if observation.ready() {
        // Listener ownership verification can itself take time. Recheck
        // freshness after the worker completes, not before its /proc scans.
        let age = observation.snapshot.as_ref().and_then(|snapshot| {
            state::boot_time_nanos()
                .ok()?
                .checked_sub(snapshot.captured_boot_nanos)
        });
        observation.age_ms = age.map(|age| age / 1_000_000);
        if age.is_none_or(|age| age > 5_000_000_000) {
            observation.status = "stale".into();
        }
    }
    observation
}

/// Runtime snapshots deliberately omit credentials. Use this invocation's
/// configuration/environment only after proving that its endpoint still
/// matches the applied endpoint selected from the live routing generation.
fn trace_upstream(configured: &AppConfig, applied: &ProxyConfig) -> Result<proxy::UpstreamProxy> {
    let requested = configured
        .proxies
        .iter()
        .find(|proxy| proxy.id == applied.id)
        .with_context(|| {
            format!(
                "Proxy '{}' is absent from the current configuration; credentials are unavailable",
                applied.id
            )
        })?;
    let actual = util::parse_proxy_url(&requested.url)
        .with_context(|| format!("Invalid current endpoint for proxy '{}'", applied.id))?;
    let expected = util::parse_proxy_url(&applied.url)
        .with_context(|| format!("Invalid applied endpoint for proxy '{}'", applied.id))?;
    anyhow::ensure!(
        actual.host == expected.host
            && actual.port == expected.port
            && actual.tls == expected.tls,
        "Current endpoint for proxy '{}' differs from the daemon's applied endpoint; apply or correct the configuration before tracing",
        applied.id
    );
    proxy::UpstreamProxy::from_config(requested)
        .with_context(|| format!("Cannot load current credentials for proxy '{}'", applied.id))
}

#[derive(Debug, Default, Clone, Copy)]
struct TraceConnectProgress {
    address: Option<std::net::SocketAddr>,
    connected: Option<Instant>,
    sent: Option<Instant>,
}

impl TraceConnectProgress {
    fn phase(self) -> usize {
        usize::from(self.connected.is_some()) + usize::from(self.sent.is_some())
    }
}

struct TraceConnectObservation {
    progress: TraceConnectProgress,
    ended: Instant,
    error: Option<String>,
    auth_rejected: bool,
}

struct TraceAddressRace<'a> {
    upstream: &'a proxy::UpstreamProxy,
    request: String,
    // Keep the furthest observed phase from one address for a failed trace.
    // A successful trace always returns the winning address's own timings.
    observation: parking_lot::Mutex<Option<TraceConnectObservation>>,
}

impl TraceAddressRace<'_> {
    fn observe(&self, progress: TraceConnectProgress, error: Option<&anyhow::Error>) {
        let auth_rejected = error.is_some_and(|e| e.is::<proxy::ProxyAuthenticationRejected>());
        let mut best = self.observation.lock();
        if auth_rejected
            || best.as_ref().is_none_or(|old| {
                !old.auth_rejected
                    && (progress.phase() > old.progress.phase()
                        || progress.phase() == old.progress.phase()
                            && (error.is_some() || old.error.is_none()))
            })
        {
            *best = Some(TraceConnectObservation {
                progress,
                ended: Instant::now(),
                error: error.map(ToString::to_string),
                auth_rejected,
            });
        }
    }

    async fn attempt(
        &self,
        socket: TcpStream,
    ) -> Result<(proxy::UpstreamStream, Vec<u8>, u16, TraceConnectProgress)> {
        let mut progress = TraceConnectProgress {
            address: socket.peer_addr().ok(),
            ..Default::default()
        };
        self.observe(progress, None);
        let result = async {
            let mut socket = proxy::upgrade_proxy_socket(socket, self.upstream).await?;
            progress.connected = Some(Instant::now());
            self.observe(progress, None);
            socket.write_all(self.request.as_bytes()).await?;
            socket.flush().await?;
            progress.sent = Some(Instant::now());
            self.observe(progress, None);
            let (status, early) = proxy::read_response_head(&mut socket).await?;
            proxy::require_connect_success(status)?;
            Ok((socket, early, status, progress))
        }
        .await;
        if let Err(error) = &result {
            self.observe(progress, Some(error));
        }
        result
    }
}

fn trace_connect_steps(
    steps: &mut Vec<TraceStep>,
    started: Instant,
    observation: TraceConnectObservation,
    status: Option<u16>,
    target: &TraceTarget,
    upstream: &proxy::UpstreamProxy,
) {
    let progress = observation.progress;
    let peer = progress
        .address
        .map_or_else(|| upstream.host.clone(), |addr| addr.to_string());
    let phases = [
        (
            "Proxy connect",
            progress.connected,
            format!(
                "Connected to {peer}{}",
                if upstream.tls { " (TLS verified)" } else { "" }
            ),
        ),
        (
            "CONNECT request",
            progress.sent,
            format!(
                "Sent CONNECT for {}:{}{}",
                target.host,
                target.port,
                if upstream.username.is_some() {
                    " (with auth)"
                } else {
                    ""
                }
            ),
        ),
        (
            "Proxy response",
            status.map(|_| observation.ended),
            format!("HTTP status {}", status.unwrap_or_default()),
        ),
    ];
    let mut error = observation.error;
    let mut since = started;
    for (name, completed, detail) in phases {
        if let Some(at) = completed {
            push_trace_step(steps, name, TraceStatus::Ok, Some(at - since), Some(detail));
            since = at;
        } else if let Some(reason) = error.take() {
            push_trace_step(
                steps,
                name,
                TraceStatus::Failed,
                Some(observation.ended - since),
                Some(reason),
            );
        } else {
            push_trace_skip(steps, name, "Skipped due to prior establishment failure");
        }
    }
}

async fn trace_cmd(target: &str, tls: bool, output: &OutputDispatcher) -> Result<()> {
    let config_path = config::config_path()?;
    let configured = load_config_for_reload(&config_path)?;
    let target = parse_trace_target(target)?;

    let mut steps = Vec::new();
    let overall_start = Instant::now();

    // Step 1: DNS resolution
    let dns_start = Instant::now();
    // URL hosts keep IPv6 brackets for the CONNECT authority. The resolver
    // needs the literal without those brackets to report IPv6-only coverage.
    let dns_host = target
        .host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(&target.host)
        .to_string();
    let dns_result = dns::resolve_ipv4(std::slice::from_ref(&dns_host)).await;
    let dns_duration = dns_start.elapsed();
    let (resolved_ips, dns_error) = match dns_result {
        Ok(ips) => {
            let mut list: Vec<String> = ips.into_iter().collect();
            list.sort();
            push_trace_step(
                &mut steps,
                "DNS resolution",
                TraceStatus::Ok,
                Some(dns_duration),
                Some(format!(
                    "Resolved {} IPv4 address(es): {}",
                    list.len(),
                    list.join(", ")
                )),
            );
            (list, None)
        }
        Err(err) => {
            let msg = err.to_string();
            push_trace_step(
                &mut steps,
                "DNS resolution",
                TraceStatus::Failed,
                Some(dns_duration),
                Some(msg.clone()),
            );
            (Vec::new(), Some(msg))
        }
    };

    // Step 2: Proxy selection. Observe after DNS so a slow lookup cannot
    // silently age the daemon's failover and health inputs before selection.
    let selection_start = Instant::now();
    let observation = observe_trace_runtime(config_path).await;
    let live = observation
        .snapshot
        .as_ref()
        .filter(|_| observation.ready());
    let config = live
        .map(|snapshot| &snapshot.applied.config)
        .unwrap_or(&configured);
    let preferred = live
        .map(|snapshot| snapshot.runtime.effective_proxy.clone())
        .unwrap_or_else(|| config.active_proxy.clone());
    let selection = TraceSelectionInfo {
        source: if live.is_some() {
            "live_runtime"
        } else {
            "configuration"
        },
        runtime_status: observation.status.clone(),
        config_generation: live.map(|snapshot| snapshot.applied.config_generation),
        routing_generation: live.map(|snapshot| snapshot.applied.routing_generation),
        effective_proxy: preferred.clone(),
        credentials_source: "current_configuration_and_environment",
        // The daemon does not publish round-robin position or weighted
        // credits. This probe chooses independently from observed candidates.
        scheduler: "independent_diagnostic",
    };
    let state = StateStore::from_live_observation(live);
    let load_balancer = LoadBalancer::new();
    // Match the daemon's strict Single policy when failover is disabled.
    let strict_unhealthy = config.settings.load_balance_strategy
        == config::LoadBalanceStrategy::Single
        && !config.settings.auto_failover
        && match preferred.as_deref() {
            Some(id) => state.get_health_status(id).await == HealthStatus::Unhealthy,
            None => false,
        };
    let selected_proxy = if strict_unhealthy {
        None
    } else {
        load_balancer
            .select_proxy(
                config.settings.load_balance_strategy,
                &config.proxies,
                &state,
                preferred.as_deref(),
            )
            .await
    };
    let selection_duration = selection_start.elapsed();

    let proxy_id = match selected_proxy {
        Some(id) => id,
        None => {
            push_trace_step(
                &mut steps,
                "Proxy selection",
                TraceStatus::Failed,
                Some(selection_duration),
                Some("No healthy proxy available".to_string()),
            );
            push_trace_skip(
                &mut steps,
                "Proxy connect",
                "Skipped due to proxy selection failure",
            );
            push_trace_skip(
                &mut steps,
                "CONNECT request",
                "Skipped due to proxy selection failure",
            );
            push_trace_skip(
                &mut steps,
                "Proxy response",
                "Skipped due to proxy selection failure",
            );
            push_trace_skip(
                &mut steps,
                "TLS handshake",
                "Skipped due to proxy selection failure",
            );

            let report = TraceReport {
                success: false,
                input: target.input.clone(),
                target: TraceTargetInfo {
                    host: target.host.clone(),
                    port: target.port,
                    scheme: target.scheme.clone(),
                },
                resolved_ips,
                dns_error,
                selection,
                proxy: None,
                steps,
                total_ms: overall_start.elapsed().as_millis() as u64,
            };
            return finish_trace_report(&report, output);
        }
    };

    let resolved_proxy = config
        .proxies
        .iter()
        .find(|proxy| proxy.id == proxy_id)
        .with_context(|| format!("Proxy '{proxy_id}' not found in the selected configuration"))
        .and_then(|applied| {
            let upstream = trace_upstream(&configured, applied)?;
            let timeout =
                util::format_timeout(config.settings.health_check_timeout_ms.min(10_000))?;
            Ok((upstream, util::redact_proxy_url(&applied.url), timeout))
        });
    let (upstream, proxy_url, timeout) = match resolved_proxy {
        Ok(resolved) => {
            push_trace_step(
                &mut steps,
                "Proxy selection",
                TraceStatus::Ok,
                Some(selection_start.elapsed()),
                Some(format!(
                    "Selected {proxy_id} (strategy: {:?}; source: {})",
                    config.settings.load_balance_strategy, selection.source
                )),
            );
            resolved
        }
        Err(error) => {
            push_trace_step(
                &mut steps,
                "Proxy selection",
                TraceStatus::Failed,
                Some(selection_start.elapsed()),
                Some(format!("{error:#}")),
            );
            push_trace_skip(
                &mut steps,
                "Proxy connect",
                "Skipped due to proxy selection failure",
            );
            push_trace_skip(
                &mut steps,
                "CONNECT request",
                "Skipped due to proxy selection failure",
            );
            push_trace_skip(
                &mut steps,
                "Proxy response",
                "Skipped due to proxy selection failure",
            );
            push_trace_skip(
                &mut steps,
                "TLS handshake",
                "Skipped due to proxy selection failure",
            );

            let report = TraceReport {
                success: false,
                input: target.input.clone(),
                target: TraceTargetInfo {
                    host: target.host.clone(),
                    port: target.port,
                    scheme: target.scheme.clone(),
                },
                resolved_ips,
                dns_error,
                selection,
                proxy: None,
                steps,
                total_ms: overall_start.elapsed().as_millis() as u64,
            };
            return finish_trace_report(&report, output);
        }
    };

    let proxy_info = TraceProxyInfo {
        id: upstream.id.clone(),
        url: proxy_url,
        host: upstream.host.clone(),
        port: upstream.port,
    };

    // Race complete CONNECT operations for this selected proxy, retaining
    // one overall establishment deadline and the exact winning trace.
    let started = Instant::now();
    let race = TraceAddressRace {
        upstream: &upstream,
        request: proxy::connect_request(&upstream, &target.host, target.port),
        observation: parking_lot::Mutex::new(None),
    };
    let result = proxy::probe_upstream_addresses(&upstream, started + timeout, |socket| {
        race.attempt(socket)
    })
    .await;
    let (upstream_socket, early_bytes) = match result {
        Ok((socket, early, status, progress)) => {
            trace_connect_steps(
                &mut steps,
                started,
                TraceConnectObservation {
                    progress,
                    ended: Instant::now(),
                    error: None,
                    auth_rejected: false,
                },
                Some(status),
                &target,
                &upstream,
            );
            (socket, early)
        }
        Err(error) => {
            let now = Instant::now();
            let mut observed = race
                .observation
                .into_inner()
                .unwrap_or(TraceConnectObservation {
                    progress: TraceConnectProgress::default(),
                    ended: now,
                    error: None,
                    auth_rejected: false,
                });
            if observed.error.is_none() {
                observed.ended = now;
                let detail = if observed.progress.address.is_none() {
                    error.to_string()
                } else if proxy::is_timeout(&error) {
                    "Timed out waiting for a usable CONNECT tunnel across the proxy's addresses"
                        .to_owned()
                } else {
                    "No address completed CONNECT; this was the furthest observed phase".to_owned()
                };
                observed.error = Some(detail);
            }
            trace_connect_steps(&mut steps, started, observed, None, &target, &upstream);
            push_trace_skip(
                &mut steps,
                "TLS handshake",
                "Skipped due to CONNECT failure",
            );
            return finish_trace_report(
                &TraceReport {
                    success: false,
                    input: target.input.clone(),
                    target: TraceTargetInfo {
                        host: target.host.clone(),
                        port: target.port,
                        scheme: target.scheme.clone(),
                    },
                    resolved_ips,
                    dns_error,
                    selection,
                    proxy: Some(proxy_info),
                    steps,
                    total_ms: overall_start.elapsed().as_millis() as u64,
                },
                output,
            );
        }
    };

    // Step 6: Optional origin TLS is performed only on the committed tunnel.
    if !tls {
        push_trace_step(
            &mut steps,
            "TLS handshake",
            TraceStatus::Skipped,
            None,
            Some("Use --tls to enable".to_string()),
        );
    } else if !early_bytes.is_empty() {
        push_trace_step(
            &mut steps,
            "TLS handshake",
            TraceStatus::Failed,
            None,
            Some("Unexpected tunnel bytes before TLS ClientHello".to_string()),
        );
    } else {
        let tls_start = Instant::now();
        let tls_result = tokio::time::timeout(
            timeout,
            perform_tls_handshake(upstream_socket, &target.host),
        )
        .await;
        let tls_duration = tls_start.elapsed();
        match tls_result {
            Ok(Ok(())) => {
                push_trace_step(
                    &mut steps,
                    "TLS handshake",
                    TraceStatus::Ok,
                    Some(tls_duration),
                    Some("Handshake completed".to_string()),
                );
            }
            Ok(Err(err)) => {
                push_trace_step(
                    &mut steps,
                    "TLS handshake",
                    TraceStatus::Failed,
                    Some(tls_duration),
                    Some(err.to_string()),
                );
            }
            Err(_) => {
                push_trace_step(
                    &mut steps,
                    "TLS handshake",
                    TraceStatus::Failed,
                    Some(tls_duration),
                    Some("TLS handshake timed out".to_string()),
                );
            }
        }
    }

    let report = TraceReport {
        success: steps
            .iter()
            .all(|step| !matches!(step.status, TraceStatus::Failed)),
        input: target.input.clone(),
        target: TraceTargetInfo {
            host: target.host.clone(),
            port: target.port,
            scheme: target.scheme.clone(),
        },
        resolved_ips,
        dns_error,
        selection,
        proxy: Some(proxy_info),
        steps,
        total_ms: overall_start.elapsed().as_millis() as u64,
    };

    finish_trace_report(&report, output)
}

/// A complete diagnostic report belongs on stdout even when a phase failed.
/// The process status must still let callers distinguish failure from success.
fn finish_trace_report(report: &TraceReport, output: &OutputDispatcher) -> Result<()> {
    output_trace_report(report, output);
    if !report.success {
        let phase = report
            .steps
            .iter()
            .find(|step| matches!(step.status, TraceStatus::Failed))
            .map_or("unknown phase", |step| step.name.as_str());
        bail!("Trace failed at {phase}; inspect the diagnostic report");
    }
    Ok(())
}

fn output_trace_report(report: &TraceReport, output: &OutputDispatcher) {
    if output.mode().is_json() {
        output.print_json(report);
        return;
    }

    println!(
        "Trace target: {} ({}:{})",
        report.input, report.target.host, report.target.port
    );
    if let Some(proxy) = &report.proxy {
        println!("Proxy: {} ({})", proxy.id, proxy.url);
    } else {
        println!("Proxy: -");
    }
    println!(
        "Selection: {} (runtime: {}; independent diagnostic)",
        report.selection.source, report.selection.runtime_status
    );
    if let (Some(config), Some(routing)) = (
        report.selection.config_generation,
        report.selection.routing_generation,
    ) {
        println!("Applied generations: config {config}, routing {routing}");
    }
    println!("Credentials: current command configuration and environment");
    println!();

    let total_steps = report.steps.len();
    for (idx, step) in report.steps.iter().enumerate() {
        let status = match step.status {
            TraceStatus::Ok => "OK".green().to_string(),
            TraceStatus::Failed => "FAIL".red().to_string(),
            TraceStatus::Skipped => "SKIP".yellow().to_string(),
        };
        let duration = step
            .duration_ms
            .map(|ms| format!("{ms}ms"))
            .unwrap_or_else(|| "-".to_string());
        println!(
            "[{}/{}] {:<16} {} ({})",
            idx + 1,
            total_steps,
            step.name,
            status,
            duration
        );
        if let Some(detail) = &step.detail {
            println!("         {}", detail);
        }
    }

    println!();
    println!("Total: {}ms", report.total_ms);
}

async fn perform_tls_handshake<S>(stream: S, host: &str) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    perform_tls_handshake_with_config(stream, host, health::native_tls_config()).await
}

async fn perform_tls_handshake_with_config<S>(
    stream: S,
    host: &str,
    config: impl std::future::Future<Output = Result<Arc<ClientConfig>>>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    // URI authorities may bracket IPv6 literals; rustls expects the address
    // itself. Validate before waiting for native trust initialization.
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    let server_name = ServerName::try_from(host)
        .map_err(|_| anyhow::anyhow!("Invalid server name for TLS: {host}"))?
        .to_owned();
    // Native certificate I/O runs outside the async runtime. Await the same
    // cached loader as health checks so the caller's timeout remains effective.
    let connector = TlsConnector::from(config.await.context("Failed to load native TLS trust")?);

    connector
        .connect(server_name, stream)
        .await
        .context("TLS handshake failed")?;
    Ok(())
}

async fn ping_cmd(
    proxy_id: Option<String>,
    count: u32,
    interval_ms: u64,
    output: &OutputDispatcher,
) -> Result<()> {
    if count == 0 {
        bail!("count must be greater than 0");
    }

    let config = AppConfig::load()?;
    let selected_id = match proxy_id {
        Some(id) => id,
        None => config
            .active_proxy
            .clone()
            .context("No proxy ID provided and no active proxy configured")?,
    };

    let proxy_cfg = config
        .proxies
        .iter()
        .find(|p| p.id == selected_id)
        .context("Proxy ID not found in config")?;
    let upstream = proxy::UpstreamProxy::from_config(proxy_cfg)?;

    let timeout_ms = config.settings.health_check_timeout_ms;
    let mut results = Vec::with_capacity(count as usize);
    let mut latencies = Vec::new();

    if !output.mode().is_json() {
        println!(
            "PING {} ({}:{})",
            proxy_cfg.id, upstream.host, upstream.port
        );
    }

    for seq in 1..=count {
        let result =
            health::check_proxy_health(proxy_cfg, timeout_ms, &config.settings.health_check_target)
                .await;
        if result.success() {
            latencies.push(result.latency_ms);
            results.push(PingAttempt {
                seq,
                success: true,
                latency_ms: Some(result.latency_ms),
                error: None,
            });
            if !output.mode().is_json() {
                println!("Response {}: time={:.0}ms", seq, result.latency_ms);
            }
        } else {
            let error = result
                .failure_reason
                .clone()
                .unwrap_or_else(|| "failed".to_string());
            results.push(PingAttempt {
                seq,
                success: false,
                latency_ms: None,
                error: Some(error.clone()),
            });
            if !output.mode().is_json() {
                println!("Response {}: FAIL ({})", seq, error);
            }
        }

        if seq < count {
            tokio::time::sleep(Duration::from_millis(interval_ms)).await;
        }
    }

    let sent = count;
    let received = latencies.len() as u32;
    let loss_pct = if sent == 0 {
        0.0
    } else {
        ((sent - received) as f64 / sent as f64) * 100.0
    };
    let (min_ms, max_ms, avg_ms) = if latencies.is_empty() {
        (None, None, None)
    } else {
        let min = latencies.iter().cloned().fold(f64::INFINITY, f64::min);
        let max = latencies.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
        let avg = latencies.iter().sum::<f64>() / latencies.len() as f64;
        (Some(min), Some(max), Some(avg))
    };

    let summary = PingSummary {
        sent,
        received,
        loss_pct,
        min_ms,
        avg_ms,
        max_ms,
    };

    let report = PingReport {
        proxy_id: proxy_cfg.id.clone(),
        proxy_url: util::redact_proxy_url(&proxy_cfg.url),
        proxy_host: upstream.host,
        proxy_port: upstream.port,
        count,
        interval_ms,
        results,
        summary,
    };

    if output.mode().is_json() {
        output.print_json(&report);
        return Ok(());
    }

    println!("--- {} statistics ---", report.proxy_id);
    println!(
        "{} requests, {} responses, {:.0}% loss",
        report.summary.sent, report.summary.received, report.summary.loss_pct
    );
    if let (Some(min), Some(avg), Some(max)) = (
        report.summary.min_ms,
        report.summary.avg_ms,
        report.summary.max_ms,
    ) {
        println!("min/avg/max = {:.0}/{:.1}/{:.0} ms", min, avg, max);
    } else {
        println!("No successful responses");
    }

    Ok(())
}

fn completions_cmd(
    shell: Option<Shell>,
    action: Option<CompletionAction>,
    output: &OutputDispatcher,
) -> Result<()> {
    match (shell, action) {
        (Some(shell), None) | (None, Some(CompletionAction::Generate { shell })) => {
            let mut cmd = Cli::command();
            generate(shell, &mut cmd, "rust_proxy", &mut std::io::stdout());
        }
        (None, Some(CompletionAction::Install { shell, dry_run, .. })) => {
            let shell = completion_shell(shell)?;
            let result =
                util::install_completions(shell, &mut Cli::command(), "rust_proxy", dry_run)?;
            let activation_hint = match shell {
                util::Shell::Bash => format!(
                    "Load now: source '{}'",
                    result.path.display().to_string().replace('\'', "'\\''")
                ),
                util::Shell::PowerShell => format!(
                    "Add to your PowerShell profile: . '{}'",
                    result.path.display().to_string().replace('\'', "''")
                ),
                util::Shell::Elvish => format!(
                    "Add to {}: use rust_proxy",
                    result
                        .path
                        .parent()
                        .and_then(std::path::Path::parent)
                        .context("Missing Elvish configuration directory")?
                        .join("rc.elv")
                        .display()
                ),
                _ => shell.activation_hint().to_string(),
            };
            if output.mode().is_json() {
                output.print_json(&serde_json::json!({
                    "ok": true,
                    "operation": "completions_install",
                    "dry_run": dry_run,
                    "shell": shell.name(),
                    "path": result.path.display().to_string(),
                    "installed": !dry_run,
                    "created_dir": result.created_dir,
                    "activation_hint": activation_hint,
                    "warning": result.warning,
                }));
            } else {
                output.print_plain(&format!(
                    "{} {} completions to {}",
                    if dry_run {
                        "Would install"
                    } else {
                        "Installed"
                    },
                    shell.display_name(),
                    result.path.display()
                ));
                if !dry_run {
                    output.print_plain(&activation_hint);
                }
                if let Some(warning) = result.warning {
                    output.eprint_plain(&format!("Note: {warning}"));
                }
            }
        }
        (
            None,
            Some(CompletionAction::Uninstall {
                shell,
                all,
                dry_run,
                ..
            }),
        ) => {
            let shells = if all {
                vec![
                    util::Shell::Bash,
                    util::Shell::Zsh,
                    util::Shell::Fish,
                    util::Shell::PowerShell,
                    util::Shell::Elvish,
                ]
            } else {
                vec![completion_shell(shell)?]
            };
            let mut errors = Vec::new();
            let mut removals = Vec::new();
            for shell in shells {
                match util::uninstall_completions(shell, dry_run) {
                    Ok(result) => {
                        if output.mode().is_json() {
                            removals.push(serde_json::json!({
                                "shell": shell.name(),
                                "path": result.path.display().to_string(),
                                "removed": result.removed,
                            }));
                        } else if dry_run {
                            output.print_plain(&format!(
                                "Would remove {} completions from {} if present",
                                shell.display_name(),
                                result.path.display()
                            ));
                        } else {
                            output.print_plain(&format!(
                                "{} {}",
                                if result.removed {
                                    "Removed"
                                } else {
                                    "No completion file at"
                                },
                                result.path.display()
                            ));
                        }
                    }
                    Err(error) => errors.push(format!("{}: {error:#}", shell.display_name())),
                }
            }
            output.print_json(&serde_json::json!({
                "ok": errors.is_empty(),
                "operation": "completions_uninstall",
                "dry_run": dry_run,
                "results": removals,
                "errors": errors,
            }));
            if !errors.is_empty() {
                bail!("Completion removal failed: {}", errors.join("; "));
            }
        }
        _ => bail!(
            "Choose a shell to generate, or use `completions install` or `completions uninstall`"
        ),
    }
    Ok(())
}

fn completion_shell(shell: Option<Shell>) -> Result<util::Shell> {
    let shell = match shell {
        Some(Shell::Bash) => util::Shell::Bash,
        Some(Shell::Zsh) => util::Shell::Zsh,
        Some(Shell::Fish) => util::Shell::Fish,
        Some(Shell::PowerShell) => util::Shell::PowerShell,
        Some(Shell::Elvish) => util::Shell::Elvish,
        Some(other) => bail!("Unsupported completion shell: {other}"),
        None => util::detect_shell(),
    };
    if !shell.is_known() {
        bail!("Could not detect a supported shell; use --shell bash, zsh, fish, powershell, or elvish");
    }
    Ok(shell)
}

fn service_cmd(action: ServiceAction, output: &OutputDispatcher) -> Result<()> {
    match action {
        ServiceAction::Install {
            replace, dry_run, ..
        } => {
            let unit_dir = std::path::Path::new("/etc/systemd/system");
            let unit_path = unit_dir.join("rust_proxy.service");
            let unit = render_service("root", "root", true)?;
            if dry_run {
                let publication = if replace {
                    "Preserve a backup of any differing regular unit and atomically replace it."
                } else {
                    "Install the verified unit, preserving any differing existing unit."
                };
                if output.mode().is_json() {
                    output.print_json(&serde_json::json!({
                        "ok": true,
                        "operation": "service_install",
                        "dry_run": true,
                        "unit_path": unit_path.display().to_string(),
                        "replace": replace,
                        "unit": unit,
                        "actions": [
                            "Verify the generated unit with systemd-analyze verify.",
                            publication,
                            "Run systemctl daemon-reload.",
                        ],
                        "changes_service_enablement": false,
                        "starts_service": false,
                    }));
                } else {
                    output.print_plain(&unit);
                    output.print_plain(&format!(
                        "Would verify {}. {publication} Then run systemctl daemon-reload.",
                        unit_path.display()
                    ));
                }
                return Ok(());
            }
            iptables::require_root().context("Service installation requires root (use sudo)")?;
            let installed = util::install_service_unit(&unit, unit_dir, replace)?;
            if output.mode().is_json() {
                output.print_json(&serde_json::json!({
                    "ok": true,
                    "operation": "service_install",
                    "dry_run": false,
                    "unit_path": installed.unit_path.display().to_string(),
                    "backup_path": installed.backup_path.as_ref().map(|path| path.display().to_string()),
                    "changed": installed.changed,
                    "systemd_reloaded": true,
                    "changes_service_enablement": false,
                    "starts_service": false,
                }));
            } else {
                output.print_plain(&format!(
                    "{} {} and reloaded systemd.",
                    if installed.changed {
                        "Installed"
                    } else {
                        "Verified existing"
                    },
                    installed.unit_path.display(),
                ));
                if let Some(backup) = installed.backup_path {
                    output.print_plain(&format!("Previous unit preserved at {}", backup.display()));
                }
                output
                    .print_plain("To enable and start it: sudo systemctl enable --now rust_proxy");
            }
            Ok(())
        }
        ServiceAction::Uninstall { dry_run, .. } => {
            let unit_dir = std::path::Path::new("/etc/systemd/system");
            if dry_run {
                let actions = [
                    "Inspect the local regular unit and verify systemd loaded that same unit",
                    "Run systemctl stop rust_proxy.service and verify the service has no live processes",
                    "Acquire daemon ownership and recover only recorded firewall resources",
                    "Run systemctl disable rust_proxy.service",
                    "Archive the unchanged local unit to a unique retained backup",
                    "Run systemctl daemon-reload and report any remaining vendor unit",
                ];
                if output.mode().is_json() {
                    output.print_json(&serde_json::json!({
                        "ok": true,
                        "operation": "service_uninstall",
                        "dry_run": true,
                        "unit_path": unit_dir.join("rust_proxy.service").display().to_string(),
                        "actions": actions,
                    }));
                } else {
                    output.print_plain(&format!(
                        "Removal plan for {}:",
                        unit_dir.join("rust_proxy.service").display()
                    ));
                    for action in actions {
                        output.print_plain(&format!("Would: {action}"));
                    }
                    output.print_plain("Configuration, state, credentials, and systemd drop-ins are retained. A missing local unit is inspected before treating removal as complete.");
                    output.print_plain("No changes made (dry-run mode).");
                }
                return Ok(());
            }
            iptables::require_root().context("Service removal requires root (use sudo)")?;
            // A running daemon owns this lock until stop and its post-stop hook
            // finish. Acquire it in the recovery callback, then keep it across
            // disable, archival and manager reload so a new daemon cannot race
            // removal. Receipt-only recovery never reads the CLI's config.
            let mut _recovery_ownership = None;
            let removed = util::uninstall_service_unit(unit_dir, || {
                let ownership = state::DaemonOwnership::acquire(std::path::Path::new(
                    state::DEFAULT_LOCK_PATH,
                ))?;
                cleanup_stale_locked(
                    None,
                    std::path::Path::new(state::DEFAULT_PID_PATH),
                    std::path::Path::new(state::DEFAULT_FIREWALL_RECEIPT_PATH),
                    &ownership,
                    true,
                    None,
                )?;
                _recovery_ownership = Some(ownership);
                Ok(())
            })?;
            if output.mode().is_json() {
                output.print_json(&serde_json::json!({
                    "ok": true,
                    "operation": "service_uninstall",
                    "dry_run": false,
                    "unit_path": removed.unit_path.display().to_string(),
                    "archive_path": removed.archive_path.as_ref().map(|path| path.display().to_string()),
                    "changed": removed.changed,
                    "remaining_fragment_path": removed.remaining_fragment_path.as_ref().map(|path| path.display().to_string()),
                    "systemd_reloaded": true,
                }));
            } else {
                if let Some(archive) = &removed.archive_path {
                    output.print_plain(&format!(
                        "Stopped and disabled rust_proxy; archived {} at {} and reloaded systemd.",
                        removed.unit_path.display(),
                        archive.display()
                    ));
                } else {
                    output.print_plain("No local service unit remained; verified stopped state and reloaded systemd.");
                }
                if let Some(fragment) = &removed.remaining_fragment_path {
                    output.print_plain(&format!(
                        "A separate service unit remains available at {}.",
                        fragment.display()
                    ));
                }
                output.print_plain(
                    "Configuration, state, credentials, and systemd drop-ins were retained.",
                );
            }
            Ok(())
        }
        ServiceAction::Generate {
            output: output_path,
            user,
            group,
            hardened,
            ..
        } => service_generate(output_path, user, group, hardened, output),
    }
}

fn render_service(user: &str, group: &str, hardened: bool) -> Result<String> {
    let binary_path =
        std::env::current_exe().context("Failed to resolve current executable path")?;
    let config_path = config::config_path()?;

    util::generate_service_file(&binary_path, &config_path, user, group, hardened)
}

fn service_generate(
    output_path: PathBuf,
    user: String,
    group: String,
    hardened: bool,
    output: &OutputDispatcher,
) -> Result<()> {
    let service_content = render_service(&user, &group, hardened)?;
    std::fs::write(&output_path, service_content)
        .with_context(|| format!("Failed to write {}", output_path.display()))?;

    if output.mode().is_json() {
        output.print_json(&serde_json::json!({
            "ok": true,
            "operation": "service_generate",
            "unit_path": output_path.display().to_string(),
            "user": user,
            "group": group,
            "hardened": hardened,
            "installed": false,
        }));
    } else {
        output.print_plain(&format!(
            "Generated systemd service file: {}",
            output_path.display()
        ));
        output.print_plain("");
        output.print_plain("To install:");
        output.print_plain(&format!(
            "  sudo cp {} /etc/systemd/system/rust_proxy.service",
            output_path.display()
        ));
        output.print_plain("  sudo systemctl daemon-reload");
        output.print_plain("  sudo systemctl enable --now rust_proxy");
    }

    Ok(())
}

// ============================================================================
// Config Hot-Reload
// ============================================================================

/// Settings that only take effect at daemon start: the listen socket, firewall
/// chain/ipset names, and metrics bind coordinates are captured once by their
/// long-lived tasks and cannot be swapped live.
const RESTART_REQUIRED_SETTINGS: &[&str] = &[
    "listen_port",
    "chain_name",
    "ipset_name",
    "metrics_bind",
    "metrics_port",
    "metrics_path",
    "metrics_enabled",
];

/// Pure helper: which restart-required settings differ between two snapshots,
/// in [`RESTART_REQUIRED_SETTINGS`] order.
fn changed_restart_required_settings(old: &Settings, new: &Settings) -> Vec<&'static str> {
    RESTART_REQUIRED_SETTINGS
        .iter()
        .copied()
        .filter(|&name| match name {
            "listen_port" => old.listen_port != new.listen_port,
            "chain_name" => old.chain_name != new.chain_name,
            "ipset_name" => old.ipset_name != new.ipset_name,
            "metrics_bind" => old.metrics_bind != new.metrics_bind,
            "metrics_port" => old.metrics_port != new.metrics_port,
            "metrics_path" => old.metrics_path != new.metrics_path,
            "metrics_enabled" => old.metrics_enabled != new.metrics_enabled,
            _ => false,
        })
        .collect()
}

/// Load an existing config from an explicit path. Checking and reloads must
/// report a missing file rather than silently validating a default config.
fn load_config_for_reload(path: &std::path::Path) -> Result<AppConfig> {
    load_config_for_reload_at(path, path)
}

fn load_config_for_reload_at(
    io_path: &std::path::Path,
    path: &std::path::Path,
) -> Result<AppConfig> {
    let content = config::read_config_text(io_path)
        .with_context(|| format!("Failed reading config {}", path.display()))?;
    config::parse_config_text(&content, path)
}

/// A saved config can be a work in progress. Every enabled configuration
/// admitted by the daemon needs an upstream and, in single mode, an explicit
/// active proxy. The common config validator already checks referenced IDs.
fn validate_daemon_proxy_selection(config: &AppConfig) -> Result<()> {
    // An explicit disable requests shutdown and needs no usable upstream.
    if !config.settings.routing_enabled {
        return Ok(());
    }
    if config.settings.load_balance_strategy == config::LoadBalanceStrategy::Single
        && config.active_proxy.is_none()
    {
        bail!("No active proxy configured (required for Single strategy)");
    }
    if config.proxies.is_empty() {
        bail!("No proxies configured");
    }
    Ok(())
}

fn retryable_config_io(error: &anyhow::Error) -> bool {
    use std::io::ErrorKind;
    error.is::<tokio::time::error::Elapsed>()
        || error.downcast_ref::<std::io::Error>().is_some_and(|io| {
            matches!(
                io.kind(),
                ErrorKind::WouldBlock | ErrorKind::Interrupted | ErrorKind::TimedOut
            ) || matches!(io.raw_os_error(), Some(libc::ESTALE | libc::EIO))
        })
}

/// Load and validate a requested reload without publishing it. Pin settings
/// tied to process-owned sockets and firewall objects until the next restart.
///
/// Invalid configs are rejected with a warning and the last-known-good
/// snapshot stays live.
fn prepare_config_reload(
    old: &AppConfig,
    io_path: &std::path::Path,
    path: &std::path::Path,
) -> Result<Option<(AppConfig, Vec<String>)>> {
    let mut new_config = match load_config_for_reload_at(io_path, path) {
        Ok(config) => config,
        Err(err) if retryable_config_io(&err) => return Err(err),
        Err(err) => {
            tracing::warn!(
                error = %format_args!("{err:#}"),
                path = %path.display(),
                "Config reload could not read/parse file; keeping last-known-good configuration"
            );
            return Ok(None);
        }
    };

    // A typed disable request must remain usable even when other pending
    // settings are invalid. The routing owner confirms that intent under the
    // mutation lock and exits before DNS, firewall, or config publication.
    if new_config.settings.routing_enabled {
        let report = validation::validate_config(&new_config, path);
        if report.has_errors() {
            tracing::warn!(
                errors = report.error_count(),
                warnings = report.warning_count(),
                "Rejected invalid config on hot-reload; keeping last-known-good configuration"
            );
            return Ok(None);
        }

        if let Err(error) = validate_daemon_proxy_selection(&new_config) {
            tracing::warn!(
                %error,
                "Rejected unusable proxy selection on hot-reload; keeping last-known-good configuration"
            );
            return Ok(None);
        }
    }

    let pending = changed_restart_required_settings(&old.settings, &new_config.settings);
    for field in &pending {
        tracing::warn!(
            setting = field,
            "setting '{field}' requires daemon restart to take effect"
        );
    }
    // Keep the published snapshot consistent with the sockets and firewall
    // objects this process actually owns. Requested restart values remain on
    // disk and are picked up by the next daemon; refresh must not use them now.
    new_config.settings.listen_port = old.settings.listen_port;
    new_config
        .settings
        .chain_name
        .clone_from(&old.settings.chain_name);
    new_config
        .settings
        .ipset_name
        .clone_from(&old.settings.ipset_name);
    new_config
        .settings
        .metrics_bind
        .clone_from(&old.settings.metrics_bind);
    new_config.settings.metrics_port = old.settings.metrics_port;
    new_config
        .settings
        .metrics_path
        .clone_from(&old.settings.metrics_path);
    new_config.settings.metrics_enabled = old.settings.metrics_enabled;

    Ok(Some((
        new_config,
        pending.into_iter().map(str::to_owned).collect(),
    )))
}

/// One owner serializes watcher/HUP reloads and periodic routing refresh.
/// Requested configurations become visible only after their kernel routing
/// generation succeeds. Ordinary source failures retain prior source entries.
#[derive(Debug)]
enum RoutingOwnerExit {
    Deactivated,
}

struct RoutingOwnerContext {
    state: Arc<StateStore>,
    runtime: RuntimeState,
    self_exempt: Option<iptables::SelfExemption>,
    firewall_backend: Option<iptables::FirewallBackend>,
    test_mode: bool,
    config_reader: DaemonConfigReader,
}

impl RoutingOwnerContext {
    fn commit_routes(
        &self,
        config: &AppConfig,
        targets: &mut RouteInventory,
        upstreams: &mut RouteInventory,
        target_outcomes: impl Into<SourceOutcomes>,
        upstream_outcomes: impl Into<SourceOutcomes>,
    ) -> Result<()> {
        let backend = self
            .firewall_backend
            .context("Missing acquired firewall backend")?;
        // Hand Tokio's worker to other tasks while this owner runs synchronous
        // kernel helpers. The config lock and transaction stay on this stack:
        // aborting the owner still joins the mutation before firewall cleanup.
        tokio::task::block_in_place(|| {
            on_acquired_firewall(backend, |budget| {
                commit_owned_routing_generation_with_budget(
                    config,
                    targets,
                    upstreams,
                    target_outcomes,
                    upstream_outcomes,
                    self.self_exempt,
                    budget,
                )
            })
        })
    }
}

/// A regular configuration file can stall inside native filesystem I/O even
/// after a nonblocking open. Keep that work off the runtime and retain its
/// admission permit until the worker actually exits: retries must not create
/// an unbounded collection of readers when the filesystem stays unavailable.
#[derive(Clone)]
struct DaemonConfigReader {
    capacity: Arc<tokio::sync::Semaphore>,
}

impl DaemonConfigReader {
    fn new() -> Self {
        Self {
            capacity: Arc::new(tokio::sync::Semaphore::new(1)),
        }
    }

    async fn read<T: Send + 'static>(
        &self,
        operation: &'static str,
        read: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        tokio::time::timeout(Duration::from_secs(10), async {
            let permit = self
                .capacity
                .clone()
                .acquire_owned()
                .await
                .context("Configuration reader admission closed")?;
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                read()
            })
            .await
            .context("Configuration reader worker failed")?
        })
        .await
        .with_context(|| format!("{operation} exceeded its ten-second configuration I/O budget"))?
    }

    async fn prepare_reload(
        &self,
        old: Arc<AppConfig>,
        path: PathBuf,
        captured: Option<util::LockedDirectoryPath>,
    ) -> Result<Option<(AppConfig, Vec<String>)>> {
        self.read("Config reload", move || {
            let io_path = captured.as_ref().map_or(path.as_path(), AsRef::as_ref);
            let prepared = prepare_config_reload(&old, io_path, &path)?;
            if let Some(captured) = captured {
                if prepared.is_some() {
                    captured.verify_config_selection(&path)?;
                } else {
                    // Keep refreshing applied routes during invalid edits,
                    // including a temporarily missing configuration file.
                    captured.verify_selected_directory()?;
                }
            }
            Ok(prepared)
        })
        .await
        .inspect_err(|error| {
            tracing::warn!(
                error = %format_args!("{error:#}"),
                "Config reload could not finish reading; keeping last-known-good configuration"
            );
        })
    }
}

fn changed_observation_ids(old: &AppConfig, new: &AppConfig) -> Vec<String> {
    let health_changed = old.settings.health_check_enabled != new.settings.health_check_enabled
        || old.settings.health_check_target != new.settings.health_check_target
        || old.settings.health_check_timeout_ms != new.settings.health_check_timeout_ms
        || old.settings.consecutive_failures_threshold
            != new.settings.consecutive_failures_threshold;
    let mut changed: HashSet<_> = old
        .proxies
        .iter()
        .filter(|previous| {
            health_changed
                || !new.proxies.iter().any(|next| {
                    next.id == previous.id
                        && next.url == previous.url
                        && next.auth == previous.auth
                        && next.health_check_url == previous.health_check_url
                })
        })
        .map(|proxy| proxy.id.clone())
        .collect();
    for proxy in &new.proxies {
        if health_changed || !old.proxies.iter().any(|previous| previous.id == proxy.id) {
            changed.insert(proxy.id.clone());
        }
    }
    let mut changed: Vec<_> = changed.into_iter().collect();
    changed.sort();
    changed
}

/// A reload supersedes any uncommitted DNS and provider fetches. In particular,
/// an explicit disable must not wait for every domain in an obsolete batch.
async fn stage_until_reload<T>(
    requests: &mut tokio::sync::mpsc::Receiver<()>,
    stage: impl std::future::Future<Output = T>,
) -> Result<Option<T>> {
    tokio::select! {
        biased;
        request = requests.recv() => {
            request.context("Reload request channel closed unexpectedly")?;
            Ok(None)
        }
        result = stage => Ok(Some(result)),
    }
}

async fn routing_owner_loop(
    config_tx: tokio::sync::watch::Sender<Arc<AppConfig>>,
    mut reload_requests: tokio::sync::mpsc::Receiver<()>,
    path: PathBuf,
    mut targets: RouteInventory,
    mut upstreams: RouteInventory,
    context: RoutingOwnerContext,
) -> Result<RoutingOwnerExit> {
    let mut pending_reload = false;
    // A watcher event is consumed before I/O begins. Keep one retry for a
    // transient failure even if the file never changes again. Never retain
    // the abandoned read's bytes, DNS results, or writer lock for the retry.
    let mut retry_at = None;
    let retry_delay = Duration::from_secs(1);
    let mut last_refresh = Instant::now();
    let mut rejected: Option<Arc<AppConfig>> = None;
    loop {
        let old = config_tx.borrow().clone();
        let delay = if context.test_mode {
            Duration::from_secs(3600)
        } else {
            Duration::from_secs(old.settings.dns_refresh_secs)
        };
        let reload = if pending_reload {
            pending_reload = false;
            true
        } else {
            tokio::select! {
                request = reload_requests.recv() => {
                    if request.is_none() { bail!("Reload request channel closed unexpectedly"); }
                    true
                }
                _ = async {
                    if let Some(at) = retry_at {
                        tokio::time::sleep_until(at).await;
                        // A detached native worker may still own the permit.
                        // Wait without starting more workers or logging a
                        // new timeout every ten seconds during an outage.
                        let _idle = context.config_reader.capacity.acquire().await;
                    }
                }, if retry_at.is_some() => true,
                // Rejected edits must not buy another full refresh interval.
                _ = tokio::time::sleep(delay.saturating_sub(last_refresh.elapsed())) => false,
            }
        };
        let cfg = if reload {
            retry_at = None;
            context.runtime.begin_reload().await;
            let prepared = context
                .config_reader
                .prepare_reload(old.clone(), path.clone(), None)
                .await;
            let Ok(Some((requested, _))) = prepared else {
                if prepared.as_ref().is_err_and(retryable_config_io) {
                    retry_at = Some(Instant::now() + retry_delay);
                }
                metrics::record_config_reload(false);
                context.runtime.record_reload_rejected().await;
                continue;
            };
            Arc::new(requested)
        } else {
            // Rate-limit failed periodic attempts as well as successful ones.
            last_refresh = Instant::now();
            old.clone()
        };
        // A disabled stage needs no DNS/feed work. Confirm it under the
        // config mutation lock before committing the irreversible shutdown.
        let outcomes = if context.test_mode || !cfg.settings.routing_enabled {
            None
        } else {
            let stage = async {
                tokio::join!(target_source_outcomes(&cfg), upstream_source_outcomes(&cfg))
            };
            let Some(staged) = stage_until_reload(&mut reload_requests, stage).await? else {
                pending_reload = true;
                continue;
            };
            Some(staged)
        };
        // A coalesced request arriving during network work supersedes it.
        if reload_requests.try_recv().is_ok() {
            pending_reload = true;
            continue;
        }
        let mutation_path = path.clone();
        let mutation = match context
            .config_reader
            .read("Routing publication lock", move || {
                util::PersistenceLock::acquire(&mutation_path)
            })
            .await
        {
            Ok(lock) => lock,
            Err(error) => {
                tracing::warn!(%error, "Routing publication waiting for config mutation");
                if reload && retryable_config_io(&error) {
                    retry_at = Some(Instant::now() + retry_delay);
                } else if reload {
                    metrics::record_config_reload(false);
                    context.runtime.record_reload_rejected().await;
                }
                continue;
            }
        };
        // The caller retains the mutation lock until this read is accepted or
        // rejected. A timed-out worker only owns its captured inputs and can
        // never publish a late result or retain the transaction lock.
        let latest = context
            .config_reader
            .prepare_reload(
                old.clone(),
                path.clone(),
                Some(mutation.detached_read_path()),
            )
            .await;
        let Ok(latest) = latest else {
            if reload {
                if latest.as_ref().is_err_and(retryable_config_io) {
                    retry_at = Some(Instant::now() + retry_delay);
                }
                metrics::record_config_reload(false);
                context.runtime.record_reload_rejected().await;
            }
            continue;
        };
        if latest
            .as_ref()
            .is_some_and(|(latest, _)| !latest.settings.routing_enabled)
        {
            tracing::info!("Routing explicitly deactivated; shutting down daemon normally");
            return Ok(RoutingOwnerExit::Deactivated);
        }
        let pending_restart = if let Some((latest, pending)) = latest {
            if latest != *cfg {
                pending_reload = true;
                // A new edit always supersedes a staged generation. But if
                // this exact candidate already failed publication, keep DNS,
                // provider ranges and kernel verification alive for the
                // applied config before retrying the request on disk.
                if reload || rejected.as_deref() != Some(&latest) {
                    continue;
                }
                context.runtime.pending_restart_fields().await
            } else {
                pending
            }
        } else if reload {
            metrics::record_config_reload(false);
            context.runtime.record_reload_rejected().await;
            continue; // requested stage was superseded by an invalid edit
        } else {
            context.runtime.pending_restart_fields().await
        };
        let generation = context.runtime.configuration_gate().write_owned().await;
        // Only a validated request confirmed under the writer lock is
        // eligible for a later refresh alongside a rejected edit. Clear it
        // on commit. A periodic refresh never promotes it to applied state.
        if reload {
            rejected = Some(cfg.clone());
        }
        let (firewall_active, mark) = context.runtime.firewall_context().await;
        if firewall_active
            && mark.is_none()
            && cfg.settings.allow_direct_fallback
            && matches!(
                cfg.settings.degradation_policy,
                config::DegradationPolicy::Direct
            )
        {
            tracing::warn!("Direct fallback reload requires SO_MARK; keeping applied generation");
            if reload {
                metrics::record_config_reload(false);
                context.runtime.record_reload_rejected().await;
            }
            continue;
        }
        if let Some((target_outcomes, upstream_outcomes)) = outcomes {
            // deactivate holds this same directory lock through clear+save.
            // Exclude its deliberate removal from the publication-failure
            // path; never race a CLI mutation halfway through that transaction.
            // Explicit intent works for load balancing too, where an absent
            // active_proxy can be a valid running configuration. Kernel
            // absence alone must never be mislabeled intentional shutdown.
            let mut upstream_outcomes = match upstream_outcomes {
                Ok(outcomes) => outcomes,
                Err(error) => {
                    tracing::warn!(%error, "Routing refresh rejected; keeping applied configuration");
                    if reload {
                        metrics::record_config_reload(false);
                        context.runtime.record_reload_rejected().await;
                    }
                    continue;
                }
            };
            let upstream_dns = std::mem::take(&mut upstream_outcomes.upstream_dns);
            if let Err(error) = context.commit_routes(
                &cfg,
                &mut targets,
                &mut upstreams,
                target_outcomes,
                upstream_outcomes,
            ) {
                if reload {
                    metrics::record_config_reload(false);
                    context.runtime.record_reload_rejected().await;
                }
                if error.is::<RoutingCommitFatal>() {
                    return Err(error);
                }
                tracing::warn!(%error, "Routing refresh rejected; keeping applied configuration and kernel generation");
                continue;
            }
            // A no-mark upstream connection may dial only addresses covered
            // by the generation just verified in the kernel. Publish this
            // policy before exposing the matching configuration to consumers.
            proxy::set_daemon_firewall_context(mark, &upstreams.entries()).map_err(|error| {
                RoutingCommitFatal(format!(
                    "Cannot publish the committed daemon socket policy: {error}"
                ))
            })?;
            // Rejected or superseded stages never populate fallback. This
            // accepted native observation keeps its original age, and its
            // addresses are now covered by the committed socket policy.
            upstream_dns.publish();
        }
        let sources = targets
            .snapshot_sources()
            .into_iter()
            .chain(upstreams.snapshot_sources())
            .collect();
        context
            .runtime
            .record_applied_config(
                &cfg,
                pending_restart,
                sources,
                targets.entries().len(),
                reload,
                (!context.test_mode).then(|| targets.snapshot_inventory(&upstreams)),
            )
            .await;
        last_refresh = Instant::now();
        if reload {
            rejected = None;
            let changed = changed_observation_ids(&old, &cfg);
            context.state.invalidate_observations(&changed).await;
            metrics::clear_health_observations(&changed);
            let effective = context.runtime.get_effective_proxy().await;
            let original = context.runtime.get_original_proxy().await;
            if cfg.activation_requested_since(&old)
                || old.settings.load_balance_strategy != cfg.settings.load_balance_strategy
                || old.settings.health_check_enabled != cfg.settings.health_check_enabled
                || changed
                    .iter()
                    .any(|id| Some(id) == effective.as_ref() || Some(id) == original.as_ref())
            {
                context.runtime.rebase(cfg.active_proxy.clone()).await;
                tracing::info!(active_proxy = ?cfg.active_proxy, "Runtime proxy preference rebased");
            }
            if old.settings.auto_failback != cfg.settings.auto_failback
                || old.settings.failback_delay_secs != cfg.settings.failback_delay_secs
            {
                context.runtime.clear_recovery_detected().await;
            }
            if cfg.settings.health_check_enabled {
                let available = health::available_proxy_ids(&cfg, &context.state).await;
                let available = health::normal_route_available(
                    &cfg,
                    &context.state,
                    &context.runtime,
                    !available.is_empty(),
                )
                .await;
                context
                    .runtime
                    .update_degradation_availability(available, cfg.settings.degradation_delay_secs)
                    .await;
            }
            metrics::set_effective_proxy(old.proxies.iter().map(|proxy| proxy.id.as_str()), None);
            metrics::set_effective_proxy(
                cfg.proxies.iter().map(|proxy| proxy.id.as_str()),
                context.runtime.get_effective_proxy().await.as_deref(),
            );
            metrics::set_target_proxy_counts(cfg.targets.len(), cfg.proxies.len());
            config_tx.send_replace(cfg);
            metrics::record_config_reload(true);
            tracing::info!(path = %path.display(), "Configuration hot-reloaded");
        }
        drop(generation);
        drop(mutation);
    }
}

async fn capture_live_runtime(
    runtime: &RuntimeState,
    state: &StateStore,
    balancer: &load_balancer::LoadBalancer,
    identity: &state::ProcessIdentity,
    config_path: &std::path::Path,
    test_mode: bool,
    identity_reader: &DaemonConfigReader,
) -> Result<state::LiveRuntimeSnapshot> {
    // Resolve aliases before taking the generation gate. Filesystem metadata
    // can stall just like file contents, and must not freeze routing admission
    // or prevent the observation task from being cancelled during shutdown.
    let expected_generation = runtime.configuration_generation().await?;
    let requested = config_path.to_path_buf();
    let config_identity = identity_reader
        .read("Runtime configuration identity", move || {
            state::configuration_identity(&requested)
        })
        .await?;
    let generation = runtime.configuration_gate().read_owned().await;
    // A reload can finish while the native resolver is running. Never pair
    // its old alias identity with a newly applied configuration; the next
    // heartbeat can resolve and capture that generation together.
    anyhow::ensure!(
        runtime.configuration_generation().await? == expected_generation,
        "Configuration changed while resolving runtime identity; retry observation"
    );
    let snapshot = runtime
        .capture_live_snapshot(
            identity.clone(),
            // Follow the configured alias just as status/reload readers do.
            // Freezing its startup target makes a live retarget look foreign.
            config_identity,
            state,
            balancer.get_stats(),
            test_mode,
        )
        .await?;
    drop(generation);
    Ok(snapshot)
}

async fn publish_live_runtime(
    runtime: &RuntimeState,
    state: &StateStore,
    balancer: &load_balancer::LoadBalancer,
    identity: &state::ProcessIdentity,
    config_path: &std::path::Path,
    test_mode: bool,
    identity_reader: &DaemonConfigReader,
) -> Result<()> {
    let snapshot = capture_live_runtime(
        runtime,
        state,
        balancer,
        identity,
        config_path,
        test_mode,
        identity_reader,
    )
    .await?;
    let path = state::runtime_snapshot_path()?;
    tokio::task::spawn_blocking(move || state::publish_runtime_snapshot(&path, &snapshot))
        .await??;
    Ok(())
}

/// Resources acquired by this daemon only. Kept outside spawned tasks so an
/// early startup error also rolls back while the exclusive owner lock is held.
struct DaemonResources {
    ownership: Option<state::DaemonOwnership>,
    firewall: Option<state::FirewallReceipt>,
    firewall_started: bool,
    firewall_withdrawn: bool,
    receipt_path: PathBuf,
    pid_path: PathBuf,
    pid_written: bool,
}

impl DaemonResources {
    fn prepare_firewall(
        &mut self,
        mut receipt: state::FirewallReceipt,
    ) -> Result<iptables::FirewallBackend> {
        // Matching configured names are not ownership. Preparation refuses
        // foreign objects and rolls back its own partial acquisition before
        // this guard is allowed to clean anything up.
        let chain_name = receipt.chain_name.clone();
        let ipset_name = receipt.ipset_name.clone();
        iptables::prepare_owned_routing(&chain_name, &ipset_name, |acquisition, backend| {
            let ownership = self
                .ownership
                .as_ref()
                .context("Missing daemon ownership lock")?;
            if acquisition == iptables::RoutingAcquisition::Reserved {
                receipt.bind_backend(backend);
                receipt.publish(&self.receipt_path, ownership)?;
                // The receipt becomes recovery evidence only after ownership
                // preflight. A refused foreign name must not pin future
                // startups to resources this process never tried to acquire.
                self.firewall = Some(receipt.clone());
            } else {
                self.firewall
                    .as_mut()
                    .context("Missing firewall acquisition receipt")?
                    .record_acquisition(&self.receipt_path, acquisition, ownership)?;
            }
            Ok(())
        })?;
        self.firewall_started = true;
        self.firewall
            .as_ref()
            .and_then(|receipt| receipt.firewall_backend)
            .context("Acquired firewall receipt is missing its backend")
    }

    /// Stop redirecting new flows while retaining the PID, receipt and lifetime
    /// lock. Existing conntrack entries and accepted sockets can finish before
    /// another daemon is allowed to acquire this routing namespace.
    fn withdraw_routing(&mut self) -> Result<()> {
        if self.firewall_withdrawn {
            return Ok(());
        }
        // Consume the in-memory attempt so Drop does not repeat a failed,
        // potentially slow cleanup. Its on-disk receipt survives every error
        // until a later owner successfully removes the recorded resources.
        let pid_written = std::mem::take(&mut self.pid_written);
        let receipt = self.firewall.take();
        if let Some(receipt) = &receipt {
            anyhow::ensure!(
                std::mem::take(&mut self.firewall_started),
                "Firewall preparation did not establish ownership; retaining receipt {} and PID file {} for inspection and cleanup-stale recovery",
                self.receipt_path.display(),
                self.pid_path.display()
            );
            receipt.require_network_namespace()?;
            let _deadline = iptables::OperationDeadline::cleanup();
            let backend = iptables::RecordedBackendGuard::enter(receipt.firewall_backend)?;
            iptables::clear_rules(&receipt.chain_name, &receipt.ipset_name)?;
            backend.verify()?;
        }
        // Retain ownership evidence through draining and the final flush.
        // Finalization must not reclaim kernel names already released here.
        self.pid_written = pid_written;
        self.firewall = receipt;
        self.firewall_withdrawn = true;
        Ok(())
    }

    fn cleanup(&mut self) -> Result<()> {
        self.withdraw_routing()?;
        let pid_written = std::mem::take(&mut self.pid_written);
        let receipt = self.firewall.take();
        if pid_written {
            state::remove_owned_pidfile(&self.pid_path, std::process::id())?;
        }
        // Keep recovery evidence until every owned resource is finalized.
        // Both in-memory fields were already consumed, so Drop cannot repeat
        // a failed cleanup while the next owner retains an on-disk receipt.
        if let Some(receipt) = receipt {
            let ownership = self
                .ownership
                .as_ref()
                .context("Missing firewall ownership lock")?;
            receipt.remove(&self.receipt_path, ownership)?;
        }
        Ok(())
    }
}

impl Drop for DaemonResources {
    fn drop(&mut self) {
        if let Err(err) = self.cleanup() {
            tracing::error!(error = %err, "Failed to roll back owned daemon resources");
        }
    }
}

/// DNS and provider requests may outlive a CLI mutation made during startup.
/// Admit the captured generation only while holding the same transaction lock
/// as those writers, and retain that lock through its firewall publication.
fn startup_publication_lock(
    config: &AppConfig,
    config_path: &std::path::Path,
) -> Result<Option<util::PersistenceLock>> {
    let mutation = util::PersistenceLock::acquire(config_path)?;
    let latest = load_config_for_reload_at(mutation.io_path(), mutation.path())?;
    mutation
        .detached_read_path()
        .verify_config_selection(config_path)
        .context("Configuration changed during startup; refusing to publish stale routing")?;
    if !latest.settings.routing_enabled {
        return Ok(None);
    }
    anyhow::ensure!(
        &latest == config,
        "Configuration changed during startup; refusing to publish stale routing. Retry starting the daemon with the updated configuration"
    );
    Ok(Some(mutation))
}

struct DaemonStartup {
    config: AppConfig,
    config_watcher: watcher::ConfigWatcher,
}

/// A crashed predecessor's routing must be recovered before the next run can
/// fail on a missing config directory, invalid edit, or broken notify socket.
/// Its private receipt names the actual resources independently of the newly
/// requested configuration. Legacy recovery still needs a valid configuration.
fn recover_startup_receipt(resources: &DaemonResources) -> Result<bool> {
    if let Some(ownership) = resources.ownership.as_ref() {
        if state::FirewallReceipt::load(&resources.receipt_path)?.is_some() {
            cleanup_stale_locked(
                None,
                &resources.pid_path,
                &resources.receipt_path,
                ownership,
                false,
                None,
            )?;
            return Ok(true);
        }
    }
    Ok(false)
}

/// This preparation is read-only apart from native watcher subscriptions. It
/// can outlive a cancelled await without acquiring or changing firewall state.
fn read_daemon_startup(config_path: &std::path::Path) -> Result<DaemonStartup> {
    // Subscribe before reading the startup snapshot. Otherwise an edit made
    // during startup can be lost before the watcher task begins polling.
    let config_watcher = watcher::ConfigWatcher::new(config_path).with_context(|| {
        format!(
            "Failed watching configuration before startup: {}",
            config_path.display()
        )
    })?;
    let config = load_config_for_reload(config_path)?;
    let report = validation::validate_config(&config, config_path);
    if report.has_errors() {
        bail!(
            "Invalid daemon configuration ({} errors); run `rust_proxy check` for details",
            report.error_count()
        );
    }
    Ok(DaemonStartup {
        config,
        config_watcher,
    })
}

fn finish_daemon_startup(
    resources: &DaemonResources,
    config: &AppConfig,
    recovered_receipt: bool,
    readiness_address: Option<&std::ffi::OsStr>,
) -> Result<Option<std::os::unix::net::UnixDatagram>> {
    if !recovered_receipt {
        if let Some(ownership) = resources.ownership.as_ref() {
            cleanup_stale_locked(
                Some(config),
                &resources.pid_path,
                &resources.receipt_path,
                ownership,
                false,
                None,
            )?;
        }
    }
    if !config.settings.routing_enabled {
        bail!("Routing is disabled; run `rust_proxy activate <id>` before starting the daemon");
    }
    util::service_readiness_socket(readiness_address)
        .context("Could not connect to the systemd readiness socket")
}

/// Synchronous composition for the command-capture recovery tests. Production
/// awaits only the read-only middle stage, with stop signals and a deadline.
#[cfg(test)]
fn prepare_daemon_startup(
    resources: &DaemonResources,
    config_path: &std::path::Path,
    readiness_address: Option<&std::ffi::OsStr>,
) -> Result<DaemonStartup> {
    let recovered = recover_startup_receipt(resources)?;
    let startup = read_daemon_startup(config_path)?;
    finish_daemon_startup(resources, &startup.config, recovered, readiness_address)?;
    Ok(startup)
}

async fn run_daemon() -> Result<()> {
    // Runtime-gated test mode: the production binary behaves identically unless
    // the operator explicitly opts in via RUST_PROXY_TEST_MODE=1.
    let test_mode = std::env::var("RUST_PROXY_TEST_MODE").as_deref() == Ok("1");
    if !test_mode {
        iptables::require_firewall_privileges()?;
    } else {
        tracing::info!("test mode: skipping firewall privilege requirement");
    }
    // Register stop/reload handlers before acquiring ownership or recovering
    // a crashed predecessor's routing, including when admission later fails.
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let mut resources = DaemonResources {
        ownership: if test_mode {
            None
        } else {
            Some(state::DaemonOwnership::acquire(std::path::Path::new(
                state::DEFAULT_LOCK_PATH,
            ))?)
        },
        firewall: None,
        firewall_started: false,
        firewall_withdrawn: false,
        receipt_path: PathBuf::from(state::DEFAULT_FIREWALL_RECEIPT_PATH),
        pid_path: PathBuf::from(state::DEFAULT_PID_PATH),
        pid_written: false,
    };
    let watch_config_path = config::config_path()?;
    // Recovery retains the exclusive owner and the firewall command budget.
    // Only the subsequent read-only work is permitted to outlive cancellation.
    let recovered_receipt = recover_startup_receipt(&resources)?;
    let config_reader = DaemonConfigReader::new();
    let startup_path = watch_config_path.clone();
    let DaemonStartup {
        config,
        mut config_watcher,
    } = tokio::select! {
        result = config_reader.read("Initial config preparation", move || {
            read_daemon_startup(&startup_path)
        }) => result?,
        _ = sigint.recv() => return Ok(()),
        _ = sigterm.recv() => return Ok(()),
    };
    let readiness_socket = finish_daemon_startup(
        &resources,
        &config,
        recovered_receipt,
        std::env::var_os("NOTIFY_SOCKET").as_deref(),
    )?;

    // Initialize metrics registry (safe to call even if already initialized)
    if let Err(e) = metrics::init_metrics() {
        tracing::warn!(error = %e, "Failed to initialize metrics (continuing without metrics)");
    }

    // Config hot-reload bus. Consumers hold a receiver and borrow+clone the
    // latest validated snapshot per tick / per accept instead of pinning a
    // static Arc<AppConfig>.
    let (config_tx, config_rx) = tokio::sync::watch::channel(Arc::new(config.clone()));
    tracing::info!(
        path = %watch_config_path.display(),
        "config hot-reload enabled: watching configuration file for changes (SIGHUP forces a reload)"
    );

    validate_daemon_proxy_selection(&config)?;
    let active_id = config.active_proxy.clone();

    metrics::set_target_proxy_counts(config.targets.len(), config.proxies.len());
    metrics::set_effective_proxy(
        config.proxies.iter().map(|p| p.id.as_str()),
        active_id.as_deref(),
    );

    // Establish the socket safety mechanism before deciding whether partial
    // upstream discovery can be admitted. A marked daemon does not need an
    // unresolved backup's IPv4 exclusions to keep its own sockets out of NAT.
    // Keep this exact capability decision for installation and every refresh.
    let (routing_self_exempt, bypass_mark) = if test_mode {
        (None, None)
    } else if proxy::can_set_so_mark() {
        tracing::info!(
            mark = format_args!("{:#x}", iptables::DIRECT_BYPASS_MARK),
            "SO_MARK capability verified: daemon sockets will bypass the REDIRECT rule"
        );
        (
            Some(iptables::SelfExemption::Mark(iptables::DIRECT_BYPASS_MARK)),
            Some(iptables::DIRECT_BYPASS_MARK),
        )
    } else if matches!(
        config.settings.degradation_policy,
        config::DegradationPolicy::Direct
    ) && config.settings.allow_direct_fallback
    {
        bail!(
            "Direct degradation policy requires the SO_MARK capability \
             (CAP_NET_ADMIN) to exempt the daemon's own connections from \
             the REDIRECT rule. Without it, direct fallback would be \
             re-redirected into this proxy in an unbounded loop. Refusing \
             to install live firewall rules."
        );
    } else {
        tracing::warn!(
            "SO_MARK unavailable: all upstreams require known exclusions; the Direct \
             degradation policy will be refused if it is ever triggered"
        );
        (None, None)
    };

    // Unmarked production sockets still require every upstream exclusion.
    // An independently exempt daemon can retain a failed backup as stale,
    // provided at least one upstream has a known route for usable startup.
    let mut upstream_outcomes = tokio::select! {
        outcomes = upstream_source_outcomes(&config) => outcomes?,
        _ = sigint.recv() => return Ok(()),
        _ = sigterm.recv() => return Ok(()),
    };

    // A native state reader can outlive cancellation (for example on a
    // stalled filesystem). Keep startup responsive before any listener or
    // firewall resources exist, just as during network discovery.
    let initial_state = tokio::select! {
        result = tokio::time::timeout(Duration::from_secs(10), StateStore::load()) => {
            result.context("Initial state load exceeded its ten-second startup budget")??
        }
        _ = sigint.recv() => return Ok(()),
        _ = sigterm.recv() => return Ok(()),
    };
    let state = Arc::new(initial_state);
    if let Some(ref id) = active_id {
        state.record_activated(id, chrono::Utc::now()).await;
    }

    // Create load balancer
    let load_balancer = Arc::new(LoadBalancer::new());

    // Create runtime state for dynamic proxy management
    let runtime_state = RuntimeState::new(config.active_proxy.clone());

    // Validate the same endpoint/auth contract used by forwarding and health.
    // Failure remains before listener and firewall admission.
    for proxy_cfg in &config.proxies {
        proxy::UpstreamProxy::from_config(proxy_cfg)?;
    }
    // Prepare enabled metrics before the proxy listener or firewall admission.
    // The rootless seam keeps metrics disabled unless a test explicitly opts
    // in; that opt-in never bypasses the production root/firewall checks.
    let prepared_metrics = if config.settings.metrics_enabled
        && (!test_mode || std::env::var("RUST_PROXY_TEST_METRICS").as_deref() == Ok("1"))
    {
        let prepare = async {
            let addr = tokio::time::timeout(
                Duration::from_secs(5),
                dns::lookup_socket_addrs(
                    config.settings.metrics_bind.as_str(),
                    config.settings.metrics_port,
                ),
            )
            .await
            .context("Metrics bind resolution timed out")??
            .into_iter()
            .next()
            .context("Metrics bind resolved to no addresses")?;
            metrics_server::prepare_metrics_server(addr, &config.settings.metrics_path).await
        };
        tokio::select! {
            result = prepare => Some(result?),
            _ = sigint.recv() => return Ok(()),
            _ = sigterm.recv() => return Ok(()),
        }
    } else {
        None
    };
    // Complete all network discovery before taking the configuration lock.
    // A disable or proxy/target edit during these awaits must win admission;
    // no new receipt or firewall resource exists yet that could be recreated
    // after a successful concurrent deactivate command.
    let target_outcomes = if test_mode {
        None
    } else {
        Some(tokio::select! {
            outcomes = target_source_outcomes(&config) => outcomes,
            _ = sigint.recv() => return Ok(()),
            _ = sigterm.recv() => return Ok(()),
        })
    };
    // Fresh discovery has no dependency on historical persistence. Only read
    // optional source evidence after a real failure, while lifetime ownership
    // still excludes another daemon and before our first runtime publication.
    // Keep this bounded read outside mandatory configuration admission so a
    // stop or a newer routing intent can win before firewall acquisition.
    let restart_history = if test_mode {
        None
    } else {
        let history_path = watch_config_path.clone();
        let recovered = tokio::select! {
            result = read_restart_history_for_failures(
                upstream_outcomes.iter().chain(target_outcomes.iter().flatten()),
                state::load_restart_routing_inventory(&history_path),
            ) => result,
            _ = sigint.recv() => return Ok(()),
            _ = sigterm.recv() => return Ok(()),
        };
        match recovered {
            Ok(history) => history,
            Err(error) => {
                tracing::warn!(%error, "Ignoring unusable historical routing inventory; startup requires fresh source answers");
                None
            }
        }
    };
    // Binding is an awaited startup step: a live REDIRECT can never precede a
    // successfully bound local listener. OUTPUT interception needs loopback only.
    let listen_addr = std::net::SocketAddr::from(([127, 0, 0, 1], config.settings.listen_port));
    let listener = tokio::net::TcpListener::bind(listen_addr)
        .await
        .with_context(|| format!("Failed to bind to {listen_addr}"))?;
    let admission_path = watch_config_path.clone();
    let admission_config = config.clone();
    let admission = config_reader.read("Startup configuration admission", move || {
        startup_publication_lock(&admission_config, &admission_path)
    });
    let publication = tokio::select! {
        result = admission => result?,
        _ = sigint.recv() => return Ok(()),
        _ = sigterm.recv() => return Ok(()),
    };
    let Some(publication) = publication else {
        tracing::info!("Routing deactivated during startup; no new routing generation published");
        return Ok(());
    };
    // Recheck historical age after all awaited discovery and publication-lock
    // acquisition. A slow startup cannot grant old answers a new lifetime.
    // Only actual source errors may retain history; a fresh answer, including
    // an empty IPv4 answer, never restores an older routing generation.
    let failed_sources: HashSet<_> = upstream_outcomes
        .iter()
        .chain(target_outcomes.iter().flatten())
        .filter(|(_, outcome)| restart_source_failed(outcome))
        .map(|(source, _)| source.clone())
        .collect();
    let recovered = restart_history.as_ref().map(|history| {
        restore_restart_sources(
            &config,
            &history.prior_config,
            &history.routes,
            &failed_sources,
            |success| history.source_age(success),
            |success| history.source_boot_nanos(success),
        )
    });
    let (mut target_inventory, mut recovered_upstreams) = match recovered {
        Some(Ok(inventories)) => inventories,
        Some(Err(error)) => {
            tracing::warn!(%error, "Ignoring invalid historical source members; startup requires fresh source answers");
            (RouteInventory::default(), RouteInventory::default())
        }
        None => (RouteInventory::default(), RouteInventory::default()),
    };
    let mut upstream_dns = std::mem::take(&mut upstream_outcomes.upstream_dns);
    let mut restart_seeds = match restart_history.as_ref() {
        Some(history) => restart_dns_seeds(
            &config,
            &history.prior_config,
            &recovered_upstreams,
            |success| history.source_age(success),
        )?,
        None => Vec::new(),
    };
    reserve_startup_upstream_dns(
        &config,
        &mut upstream_dns,
        &mut recovered_upstreams,
        &mut restart_seeds,
    )?;
    let (upstream_inventory, upstream_excludes) = stage_upstream_outcomes(
        &recovered_upstreams,
        upstream_outcomes,
        routing_self_exempt,
        test_mode,
    )
    .context("Refusing to start without known upstream routes. Fix name resolution, then retry")?;
    let firewall_backend = if test_mode {
        tracing::info!("test mode: skipping firewall mutations (ipset/iptables)");
        None
    } else {
        // Use the path resolved and checked during bounded admission. A
        // second lookup here could hang startup or follow a newer alias.
        let receipt = state::FirewallReceipt::new(publication.path(), &config.settings)?;
        state::write_pidfile(&resources.pid_path, std::process::id())?;
        resources.pid_written = true;
        let backend = resources.prepare_firewall(receipt)?;
        on_acquired_firewall(backend, |_| {
            commit_target_outcomes(
                &config,
                &mut target_inventory,
                target_outcomes.context("Target outcomes missing during firewall publication")?,
            )?;
            install_verified_startup_rules(
                &config,
                &target_inventory.entries(),
                &upstream_excludes,
                routing_self_exempt,
            )
        })?;
        runtime_state.set_firewall_context(true, bypass_mark).await;
        proxy::set_daemon_firewall_context(bypass_mark, &upstream_excludes)?;
        upstream_inventory.publish_metrics(&RouteInventory::default());
        Some(backend)
    };
    if let Some(history) = restart_history.as_ref() {
        for routes in target_inventory
            .sources
            .values()
            .chain(upstream_inventory.sources.values())
            .filter(|routes| routes.last_error.is_some())
        {
            if let Some(success) = routes.last_success_at {
                anyhow::ensure!(
                    history
                        .source_age(success)
                        .is_some_and(|age| age < MAX_RESTART_SOURCE_AGE),
                    "Historical routing source expired during firewall admission"
                );
            }
        }
        // A restored exclusion alone cannot make a hostname dialable during
        // DNS failure. Seed only matching old/current endpoints after the
        // current firewall generation and socket policy have been verified.
        // Any failure still unwinds through DaemonResources before readiness.
        for seed in restart_seeds {
            anyhow::ensure!(
                history
                    .source_age(seed.succeeded_at)
                    .is_some_and(|age| age < MAX_RESTART_SOURCE_AGE),
                "Historical upstream DNS answer expired before cache insertion"
            );
            anyhow::ensure!(
                dns::seed_upstream_dns(
                    &seed.host,
                    seed.port,
                    seed.addresses,
                    seed.succeeded_at,
                    seed.minimum_age,
                    seed.age_observed_at,
                ),
                "Historical upstream DNS answer expired or could not be retained before startup admission"
            );
            tracing::warn!(host = %seed.host, port = seed.port, age_secs = seed.minimum_age.as_secs(), "Restart retained a recent upstream DNS answer after fresh resolution failed");
        }
    }
    // Startup discovery must help the first connection, even with probes
    // disabled. Publish only after admission and all historical age checks;
    // the shared endpoint budget reserved capacity for these native answers.
    upstream_dns.publish();
    let initial_sources = target_inventory
        .snapshot_sources()
        .into_iter()
        .chain(upstream_inventory.snapshot_sources())
        .collect();
    runtime_state
        .record_applied_config(
            &config,
            Vec::new(),
            initial_sources,
            target_inventory.entries().len(),
            false,
            (!test_mode).then(|| target_inventory.snapshot_inventory(&upstream_inventory)),
        )
        .await;
    // No network work occurs under this lock. A subsequent CLI transaction
    // observes the published receipt and can remove this generation normally.
    drop(publication);
    let identity = state::ProcessIdentity::current()?;
    // Identity lookups stay independent of configuration-content reads so a
    // rejected reload does not suppress observations of the applied generation.
    let identity_reader = DaemonConfigReader::new();
    runtime_state.set_ready(true).await;
    // Admission can serve the committed generation immediately. Hold reloads
    // and ordinary heartbeats until its required startup snapshot is durable.
    let managed = readiness_socket.is_some();
    let (startup_published, mut observe_after_startup) = tokio::sync::watch::channel(!managed);
    let mut route_after_startup = observe_after_startup.clone();
    let observation_config_path = watch_config_path.clone();
    let flush_task = state.clone().start_flush_loop(Duration::from_secs(5));
    let (reload_requests, reload_rx) = tokio::sync::mpsc::channel(1);
    let routing_owner = routing_owner_loop(
        config_tx.clone(),
        reload_rx,
        watch_config_path.clone(),
        target_inventory,
        upstream_inventory,
        RoutingOwnerContext {
            state: state.clone(),
            runtime: runtime_state.clone(),
            self_exempt: routing_self_exempt,
            firewall_backend,
            test_mode,
            config_reader,
        },
    );
    let mut routing_task = tokio::spawn(async move {
        route_after_startup.wait_for(|published| *published).await?;
        routing_owner.await
    });

    let ping_task = if test_mode && std::env::var("RUST_PROXY_TEST_PING").as_deref() != Ok("1") {
        tracing::info!("test mode: skipping proxy ping task");
        None
    } else {
        Some(tokio::spawn(ping_loop(
            config_rx.clone(),
            state.clone(),
            runtime_state.clone(),
        )))
    };

    // Health check task (only if enabled). Consumes the config bus so
    // health_check_* settings and the proxy set update live on reload.
    let mut health_task = {
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let health_config_rx = config_rx.clone();
        let health_state = state.clone();
        let health_runtime = runtime_state.clone();
        Some((
            tokio::spawn(health::health_check_loop(
                health_config_rx,
                health_state,
                health_runtime,
                shutdown_rx,
            )),
            shutdown_tx,
        ))
    };

    // Proxy task: consumes the config bus; each accepted connection
    // snapshots the latest validated config (hot-reload pickup).
    let runtime_arc = Arc::new(runtime_state.clone());
    let (proxy_shutdown_tx, proxy_shutdown_rx) = tokio::sync::watch::channel(None);
    let mut proxy_task = tokio::spawn(proxy::run_proxy_with_load_balancing(
        listener,
        config_rx.clone(),
        state.clone(),
        runtime_arc,
        load_balancer.clone(),
        proxy_shutdown_rx,
    ));

    // The metrics task takes ownership of the endpoint prepared at startup.
    let mut metrics_task = if let Some(server) = prepared_metrics {
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        Some((
            tokio::spawn(metrics_server::run_metrics_server(server, shutdown_rx)),
            shutdown_tx,
        ))
    } else {
        None
    };

    // Reload source: fs-event watcher drives the same validated reload path
    // as SIGHUP. Poll cadence bounds worst-case reload latency; debounce is
    // handled inside ConfigWatcher::poll.
    let watcher_requests = reload_requests.clone();
    let mut watcher_task: tokio::task::JoinHandle<Result<()>> = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(500)).await;
            // Metadata and symlink resolution can also block on a filesystem.
            // Move the watcher into one owned poll at a time; cancellation
            // detaches only read-only work, never the routing owner or a lock.
            let (next, changed) = tokio::task::spawn_blocking(move || {
                let changed = config_watcher.poll();
                (config_watcher, changed)
            })
            .await
            .context("Configuration watcher worker failed")?;
            config_watcher = next;
            if changed {
                let _ = watcher_requests.try_send(());
            }
        }
    });

    let observed_runtime = runtime_state.clone();
    let observed_state = state.clone();
    let observed_balancer = load_balancer.clone();
    let observed_identity = identity.clone();
    let observed_path = observation_config_path.clone();
    let observed_identity_reader = identity_reader.clone();
    let observation_task = tokio::spawn(async move {
        if observe_after_startup
            .wait_for(|published| *published)
            .await
            .is_err()
        {
            return;
        }
        if managed {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        loop {
            if let Err(error) = publish_live_runtime(
                &observed_runtime,
                &observed_state,
                &observed_balancer,
                &observed_identity,
                &observed_path,
                test_mode,
                &observed_identity_reader,
            )
            .await
            {
                tracing::warn!(%error, "Live runtime observation unavailable");
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });

    // Serve while publishing the first heartbeat and while the manager's
    // datagram queue is full. Supervision cancels either wait on stop/failure.
    let mut notification_pending = managed;
    let mut notify_manager = Box::pin(async {
        if let Some(socket) = readiness_socket {
            let publication = publish_live_runtime(
                &runtime_state,
                &state,
                &load_balancer,
                &identity,
                &observation_config_path,
                test_mode,
                &identity_reader,
            );
            tokio::time::timeout(Duration::from_secs(10), publication)
                .await
                .context("Initial service status exceeded its ten-second startup budget")?
                .context("Could not publish initial service status")?;
            startup_published.send_replace(true);
            let socket = tokio::net::UnixDatagram::from_std(socket)?;
            tokio::time::timeout(Duration::from_secs(10), socket.send(b"READY=1"))
                .await
                .context("Systemd readiness notification exceeded its ten-second startup budget")?
                .context("Failed to notify systemd of daemon readiness")?;
        }
        Ok::<(), anyhow::Error>(())
    });
    let mut proxy_finished = false;
    let mut health_finished = false;
    let mut metrics_finished = false;
    let mut routing_finished = false;
    let mut watcher_finished = false;
    let outcome = loop {
        tokio::select! {
            // A pending stop or already-finished worker wins over sending
            // READY when the manager's socket becomes writable in this poll.
            biased;
            _ = sigint.recv() => {
                tracing::info!("SIGINT received: shutting down");
                break Ok(());
            }
            _ = sigterm.recv() => {
                tracing::info!("SIGTERM received: shutting down");
                break Ok(());
            }
            result = &mut routing_task => {
                routing_finished = true;
                break match result {
                    Ok(Ok(RoutingOwnerExit::Deactivated)) => Ok(()),
                    Ok(Err(error)) => Err(error.context("Routing owner failed")),
                    Err(error) => Err(anyhow::anyhow!("Routing owner task failed: {error}")),
                };
            }
            result = &mut watcher_task => {
                watcher_finished = true;
                break Err(anyhow::anyhow!("Configuration watcher stopped unexpectedly: {result:?}"));
            }
            result = &mut proxy_task => {
                proxy_finished = true;
                break match result {
                    Ok(Ok(())) => Err(anyhow::anyhow!("Proxy listener stopped unexpectedly")),
                    Ok(Err(err)) => Err(err.context("Proxy listener failed")),
                    Err(err) => Err(anyhow::anyhow!("Proxy task failed: {err}")),
                };
            }
            result = async {
                if let Some((task, _)) = &mut health_task { task.await }
                else { std::future::pending().await }
            } => {
                health_finished = true;
                break Err(anyhow::anyhow!("Health task stopped unexpectedly: {result:?}"));
            }
            result = async {
                if let Some((task, _)) = &mut metrics_task { task.await }
                else { std::future::pending().await }
            } => {
                metrics_finished = true;
                break match result {
                    Ok(Ok(())) => Err(anyhow::anyhow!("Metrics server stopped unexpectedly")),
                    Ok(Err(error)) => Err(error.context("Metrics server failed")),
                    Err(error) => Err(anyhow::anyhow!("Metrics task failed: {error}")),
                };
            }
            result = &mut notify_manager, if notification_pending => {
                if let Err(error) = result {
                    break Err(error);
                }
                notification_pending = false;
            }
            _ = sighup.recv() => {
                tracing::info!("SIGHUP received: reloading configuration");
                match state::boot_time_nanos() {
                    Ok(received) => runtime_state.queue_sighup(received).await,
                    Err(error) => tracing::warn!(%error, "Cannot timestamp reload request"),
                }
                let _ = reload_requests.try_send(());
            }
        }
    };
    // Release any in-progress snapshot and generation guards before teardown.
    drop(notify_manager);
    observation_task.abort();
    let _ = observation_task.await;
    runtime_state.set_ready(false).await;
    if !watcher_finished {
        watcher_task.abort();
        let _ = watcher_task.await;
    }
    if !routing_finished {
        routing_task.abort();
        let _ = routing_task.await;
    }
    if let Some(ping_task) = ping_task {
        ping_task.abort();
        let _ = ping_task.await;
    }
    if let Some((task, shutdown_tx)) = health_task {
        let _ = shutdown_tx.send(true);
        if !health_finished {
            task.abort();
            let _ = task.await;
        }
    }
    if let Some((task, shutdown_tx)) = metrics_task {
        let _ = shutdown_tx.send(true);
        if !metrics_finished {
            task.abort();
            let _ = task.await;
        }
    }
    // No routing/configuration publisher survives this point. Remove owned
    // REDIRECT while the listener can still serve traffic already sent to it;
    // new connections then use normal routing throughout the maintenance drain.
    let withdrawal_result = resources.withdraw_routing();
    let configured_drain_secs = config_rx.borrow().settings.shutdown_drain_timeout_secs;
    let drain_secs = if let Err(error) = &withdrawal_result {
        tracing::error!(
            %error,
            "Routing withdrawal failed; cancelling tunnels and retaining recovery evidence"
        );
        0
    } else if outcome.is_ok() && !notification_pending {
        configured_drain_secs
    } else {
        // Failed workers and incomplete service startup are not maintenance
        // windows. Preserve the existing short shutdown bound.
        configured_drain_secs.min(2)
    };
    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(drain_secs);
    let _ = proxy_shutdown_tx.send(Some(drain_deadline));
    let proxy_stop = if proxy_finished {
        Ok(())
    } else {
        // The owner uses exactly drain_deadline, with one extra second here
        // only to collect connection cancellation and final traffic accounting.
        match tokio::time::timeout_at(drain_deadline + Duration::from_secs(1), &mut proxy_task)
            .await
        {
            Ok(Ok(result)) => result,
            Ok(Err(err)) => Err(anyhow::anyhow!("Proxy task failed during shutdown: {err}")),
            Err(_) => {
                proxy_task.abort();
                let _ = proxy_task.await;
                Err(anyhow::anyhow!(
                    "Proxy shutdown exceeded its {drain_secs}-second drain and one-second cancellation budget"
                ))
            }
        }
    };
    flush_task.abort();
    let _ = flush_task.await;
    // A cancelled flush caller leaves its owned persistence worker intact.
    // Bound shutdown even if that worker is stuck in native filesystem I/O;
    // main exits after the final publication without waiting for detached I/O.
    let final_flush = async {
        // An interrupted, unpublished startup previously needed only rollback.
        // A tunnel accepted during that interval also owns durable byte counts.
        if *startup_published.borrow() || state.has_established_tunnel() {
            state.flush().await?;
        }
        Ok(())
    };
    let flush_result = match tokio::time::timeout(Duration::from_secs(3), final_flush).await {
        Ok(result) => result,
        Err(error) => {
            let error = anyhow::Error::new(error)
                .context("Final state flush exceeded its three-second shutdown budget");
            tracing::warn!(%error, "State persistence exceeded the shutdown budget");
            Err(error)
        }
    };
    // Withdrawal failures consumed the in-memory cleanup attempt, so retain
    // their original error even when finalization correctly has nothing to do.
    let cleanup_result = withdrawal_result.and(resources.cleanup());
    let cleanup_result = if notification_pending && outcome.is_ok() {
        cleanup_result.context("Interrupted service startup could not finish cleanup")
    } else {
        cleanup_result
    };
    if !test_mode && cleanup_result.is_ok() {
        tracing::info!("Owned firewall and pidfile cleanup completed");
    } else if test_mode {
        tracing::info!("test mode: skipping iptables cleanup");
    }
    let stopped_publication = publish_live_runtime(
        &runtime_state,
        &state,
        &load_balancer,
        &identity,
        &observation_config_path,
        test_mode,
        &identity_reader,
    );
    match tokio::time::timeout(Duration::from_secs(1), stopped_publication).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::warn!(%error, "Stopped runtime observation unavailable"),
        Err(_) => tracing::warn!("Stopped runtime observation exceeded its one-second budget"),
    }
    outcome
        .and(proxy_stop)
        .and(cleanup_result)
        .and(flush_result)
}

const MAX_CONCURRENT_PINGS: usize = 4;
const DEFERRED_PING_RETRY: Duration = Duration::from_secs(1);

async fn ping_loop(
    config_rx: tokio::sync::watch::Receiver<Arc<AppConfig>>,
    state: Arc<StateStore>,
    runtime: RuntimeState,
) {
    ping_loop_with_probe(config_rx, state, runtime, |proxy, timeout_ms| async move {
        let endpoint = util::parse_proxy_url(&proxy.url)?;
        ping_proxy(&endpoint.host, endpoint.port, timeout_ms).await
    })
    .await;
}

/// Each endpoint has its own cadence. Probes stay owned by the selected
/// generation so reload and task cancellation close every outstanding socket.
async fn ping_loop_with_probe<P, F>(
    mut config_rx: tokio::sync::watch::Receiver<Arc<AppConfig>>,
    state: Arc<StateStore>,
    runtime: RuntimeState,
    probe: P,
) where
    P: Fn(ProxyConfig, u64) -> F + Send + Sync,
    F: std::future::Future<Output = Result<f64>> + Send,
{
    loop {
        let config = config_rx.borrow_and_update().clone();
        let observed = config_rx.clone();
        tokio::select! {
            biased;
            changed = config_rx.changed() => {
                if changed.is_err() { break; }
            }
            _ = ping_generation(&config, &observed, &state, &runtime, &probe) => {}
        }
    }
}

struct PingSchedule {
    next_due: Option<Instant>,
    in_flight: bool,
}

async fn ping_generation<P, F>(
    config: &Arc<AppConfig>,
    observed: &tokio::sync::watch::Receiver<Arc<AppConfig>>,
    state: &StateStore,
    runtime: &RuntimeState,
    probe: &P,
) where
    P: Fn(ProxyConfig, u64) -> F + Send + Sync,
    F: std::future::Future<Output = Result<f64>> + Send,
{
    use futures::StreamExt;

    let now = Instant::now();
    let mut schedules: Vec<_> = config
        .proxies
        .iter()
        .map(|_| PingSchedule {
            next_due: Some(now),
            in_flight: false,
        })
        .collect();
    let mut probes = futures::stream::FuturesUnordered::new();
    loop {
        let now = Instant::now();
        while probes.len() < MAX_CONCURRENT_PINGS {
            let next = schedules
                .iter()
                .enumerate()
                .filter(|(_, schedule)| {
                    !schedule.in_flight && schedule.next_due.is_some_and(|due| due <= now)
                })
                .min_by_key(|(index, schedule)| (schedule.next_due, *index))
                .map(|(index, _)| index);
            let Some(index) = next else { break };
            schedules[index].in_flight = true;
            let next = probe(
                config.proxies[index].clone(),
                config.settings.ping_timeout_ms,
            );
            probes.push(async move { (index, next.await) });
        }
        // Oldest-due admission prevents fast peers from overtaking endpoints
        // still waiting for their first slot. A full pool waits for completion.
        let wake = (probes.len() < MAX_CONCURRENT_PINGS)
            .then(|| {
                schedules
                    .iter()
                    .filter(|schedule| !schedule.in_flight)
                    .filter_map(|schedule| schedule.next_due)
                    .min()
            })
            .flatten();
        let completed = tokio::select! {
            result = probes.next(), if !probes.is_empty() => result,
            _ = async {
                if let Some(due) = wake {
                    tokio::time::sleep_until(due).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => None,
        };
        let Some((index, result)) = completed else {
            continue;
        };
        let deferred = result
            .as_ref()
            .is_err_and(|error| error.is::<dns::ProbeDnsCapacityUnavailable>());
        schedules[index] = PingSchedule {
            // An unrepresentable interval disables timed repetition; the
            // config watcher still wakes the task. Validation rejects zero,
            // and the floor also prevents a malformed snapshot from spinning.
            next_due: Instant::now().checked_add(if deferred {
                DEFERRED_PING_RETRY
            } else {
                Duration::from_secs(config.settings.ping_interval_secs.max(1))
            }),
            in_flight: false,
        };
        let generation = runtime.configuration_gate().read_owned().await;
        if !Arc::ptr_eq(config, &observed.borrow()) {
            return;
        }
        let proxy = &config.proxies[index];
        match result {
            Ok(ms) => state.record_ping(&proxy.id, ms).await,
            Err(error) if deferred => tracing::debug!(
                proxy_id = %proxy.id,
                %error,
                "Ping deferred because local DNS capacity is occupied"
            ),
            Err(error) => tracing::warn!(proxy_id = %proxy.id, %error, "Ping failed"),
        }
        drop(generation);
    }
}

async fn ping_proxy(host: &str, port: u16, timeout_ms: u64) -> Result<f64> {
    let timeout = util::format_timeout(timeout_ms)?;
    let start = Instant::now();
    let deadline = start.checked_add(timeout).context("Invalid ping timeout")?;
    let connect = proxy::connect_latency_tcp_until(host, port, deadline);
    let stream = tokio::time::timeout_at(deadline, connect)
        .await
        .context("Ping timed out")??;
    drop(stream);
    Ok(start.elapsed().as_secs_f64() * 1000.0)
}

fn build_proxy_rows(config: &AppConfig, state: &State) -> Vec<ProxyRow> {
    let mut rows = Vec::new();
    for proxy in &config.proxies {
        let stats = state.proxies.get(&proxy.id).cloned().unwrap_or_default();
        let active = if config.active_proxy.as_deref() == Some(proxy.id.as_str()) {
            "ACTIVE".green().to_string()
        } else {
            "-".to_string()
        };
        let since = util::format_duration_since(stats.activated_at);
        let sent = util::format_bytes(stats.bytes_sent);
        let received = util::format_bytes(stats.bytes_received);
        let ping = stats
            .ping_avg_ms
            .map(|ms| format!("{:.0}ms", ms))
            .unwrap_or_else(|| "-".to_string());
        let last_active = util::format_since_label(stats.last_active);

        rows.push(ProxyRow {
            id: proxy.id.clone(),
            url: util::redact_proxy_url(&proxy.url),
            active,
            since,
            sent,
            received,
            ping,
            last_active,
        });
    }
    rows
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum RouteSource {
    Domain(String),
    Provider(&'static str),
    Upstream(String),
}

impl RouteSource {
    fn label(&self) -> String {
        match self {
            Self::Domain(domain) => format!("dns:{domain}"),
            Self::Provider(provider) => format!("provider:{provider}"),
            Self::Upstream(host) => format!("upstream:{host}"),
        }
    }
}

#[derive(Clone, Default)]
struct SourceRoutes {
    entries: HashSet<String>,
    last_success_at: Option<chrono::DateTime<chrono::Utc>>,
    last_success_boot_nanos: Option<u64>,
    last_error: Option<String>,
}

#[derive(Clone, Default)]
struct RouteInventory {
    sources: HashMap<RouteSource, SourceRoutes>,
}

type SourceOutcome = (RouteSource, Result<HashSet<String>>);

/// Discovery answers carry their own observation clocks across slower peers,
/// configuration I/O and firewall publication. A generation is not a new
/// observation of every source merely because it was committed successfully.
#[derive(Default)]
struct SourceOutcomes {
    outcomes: Vec<SourceOutcome>,
    observations: HashMap<RouteSource, routing::SourceObservation>,
    upstream_dns: dns::UpstreamDnsPublication,
}

impl SourceOutcomes {
    fn push(
        &mut self,
        source: RouteSource,
        outcome: Result<HashSet<String>>,
        observation: Option<routing::SourceObservation>,
    ) {
        if outcome.is_ok() {
            if let Some(observation) = observation {
                self.observations
                    .entry(source.clone())
                    .or_insert(observation);
            }
        }
        self.outcomes.push((source, outcome));
    }

    fn iter(&self) -> std::slice::Iter<'_, SourceOutcome> {
        self.outcomes.iter()
    }
}

impl<'a> IntoIterator for &'a SourceOutcomes {
    type Item = &'a SourceOutcome;
    type IntoIter = std::slice::Iter<'a, SourceOutcome>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

#[cfg(test)]
impl From<Vec<SourceOutcome>> for SourceOutcomes {
    fn from(outcomes: Vec<SourceOutcome>) -> Self {
        let mut observed = Self::default();
        for (source, outcome) in outcomes {
            observed.push(source, outcome, Some(routing::SourceObservation::now()));
        }
        observed
    }
}

const MAX_RESTART_SOURCE_AGE: Duration = Duration::from_secs(300);

#[derive(Debug)]
struct EmptyUpstreamResolution;

impl std::fmt::Display for EmptyUpstreamResolution {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Upstream DNS returned no socket addresses")
    }
}

impl std::error::Error for EmptyUpstreamResolution {}

fn restart_source_failed(outcome: &Result<HashSet<String>>) -> bool {
    outcome
        .as_ref()
        .err()
        .is_some_and(|error| !error.is::<EmptyUpstreamResolution>())
}

/// Successful discovery, including an authoritative empty answer, cannot use
/// old source data. Decide before scheduling native I/O: even acquiring the
/// optional history's persistence lock must not delay a fresh generation.
async fn read_restart_history_for_failures<'a, T: Send + 'static>(
    outcomes: impl IntoIterator<Item = &'a SourceOutcome>,
    read: impl std::future::Future<Output = Result<Option<T>>>,
) -> Result<Option<T>> {
    if !outcomes
        .into_iter()
        .any(|(_, outcome)| restart_source_failed(outcome))
    {
        return Ok(None);
    }
    // The reader keeps its transaction in this cancellable future and sends
    // only captured paths into native workers. Never move the lock into a
    // detached worker which could prevent mandatory startup publication.
    tokio::time::timeout(Duration::from_secs(10), read)
        .await
        .context("Historical routing inventory exceeded its ten-second configuration I/O budget")?
}

fn restart_endpoint_identities(config: &AppConfig) -> Result<HashSet<(String, u16)>> {
    config
        .proxies
        .iter()
        .map(|proxy| {
            util::parse_proxy_url(&proxy.url).map(|endpoint| (endpoint.host, endpoint.port))
        })
        .collect()
}

fn restart_enabled_sources(config: &AppConfig) -> Result<HashSet<RouteSource>> {
    let mut sources = HashSet::new();
    for target in &config.targets {
        sources.insert(RouteSource::Domain(config::canonical_target_domain(
            target.domain(),
        )?));
    }
    for (enabled, name) in [
        (config.settings.include_aws_ip_ranges, "aws"),
        (config.settings.include_cloudflare_ip_ranges, "cloudflare"),
        (config.settings.include_google_ip_ranges, "google"),
    ] {
        if enabled {
            sources.insert(RouteSource::Provider(name));
        }
    }
    for (host, _) in restart_endpoint_identities(config)? {
        sources.insert(RouteSource::Upstream(host));
    }
    Ok(sources)
}

fn valid_restart_member(source: &RouteSource, entry: &str) -> bool {
    if matches!(source, RouteSource::Provider(_)) {
        let Some((network, prefix)) = entry.split_once('/') else {
            return false;
        };
        let (Ok(network), Ok(prefix)) =
            (network.parse::<std::net::Ipv4Addr>(), prefix.parse::<u32>())
        else {
            return false;
        };
        if !(1..=32).contains(&prefix) {
            return false;
        }
        let mask = u32::MAX << (32 - prefix);
        return entry
            == format!(
                "{}/{}",
                std::net::Ipv4Addr::from(u32::from(network) & mask),
                prefix
            );
    }
    entry
        .parse::<std::net::Ipv4Addr>()
        .is_ok_and(|address| address.to_string() == entry)
}

/// Historical configuration provides membership evidence only. All current
/// settings, credentials and routing intent come from the validated config.
/// Successful current outcomes, removed sources and changed endpoint ports
/// cannot adopt saved answers. No saved system exclusion is ever installed.
fn restore_restart_sources(
    config: &AppConfig,
    prior_config: &AppConfig,
    history: &routing::AppliedRouteInventory,
    failed_sources: &HashSet<RouteSource>,
    mut source_age: impl FnMut(chrono::DateTime<chrono::Utc>) -> Option<Duration>,
    mut source_boot_nanos: impl FnMut(chrono::DateTime<chrono::Utc>) -> Option<u64>,
) -> Result<(RouteInventory, RouteInventory)> {
    let prior_sources = restart_enabled_sources(prior_config)?;
    let old_endpoints = restart_endpoint_identities(prior_config)?;
    let common_hosts: HashSet<_> = restart_endpoint_identities(config)?
        .intersection(&old_endpoints)
        .map(|(host, _)| host.clone())
        .collect();
    let eligible: HashMap<_, _> = restart_enabled_sources(config)?
        .into_iter()
        .filter(|source| prior_sources.contains(source) && failed_sources.contains(source))
        .filter(|source| match source {
            RouteSource::Upstream(host) => common_hosts.contains(host),
            _ => true,
        })
        .map(|source| (source.label(), source))
        .collect();
    let mut targets = RouteInventory::default();
    let mut upstreams = RouteInventory::default();
    let mut seen = HashSet::new();
    for saved in &history.sources {
        anyhow::ensure!(
            seen.insert(saved.source.as_str()),
            "Historical routing inventory contains duplicate source identities"
        );
        let Some(source) = eligible.get(&saved.source) else {
            continue;
        };
        let expected_kind = match source {
            RouteSource::Domain(_) => routing::RouteSourceKind::Dns,
            RouteSource::Provider(_) => routing::RouteSourceKind::Provider,
            RouteSource::Upstream(_) => routing::RouteSourceKind::Upstream,
        };
        anyhow::ensure!(
            saved.kind == expected_kind,
            "Historical routing source kind does not match its configured identity"
        );
        let Some(succeeded_at) = saved.last_success_at else {
            continue;
        };
        if !source_age(succeeded_at).is_some_and(|age| age < MAX_RESTART_SOURCE_AGE)
            || saved.entries.is_empty()
        {
            continue;
        }
        let Some(success_boot_nanos) = source_boot_nanos(succeeded_at) else {
            continue;
        };
        // Historical upstreams must also be usable by the bounded connector
        // cache. An IPv6-only inventory has no saved socket address here.
        if matches!(source, RouteSource::Upstream(_))
            && saved.entries.len() > dns::MAX_CACHED_UPSTREAM_ADDRESSES
        {
            continue;
        }
        let mut entries = HashSet::new();
        for member in &saved.entries {
            anyhow::ensure!(
                valid_restart_member(source, member) && entries.insert(member.clone()),
                "Historical routing source contains an invalid or duplicate IPv4 member"
            );
        }
        let routes = SourceRoutes {
            entries,
            last_success_at: Some(succeeded_at),
            last_success_boot_nanos: Some(success_boot_nanos),
            last_error: Some("Retained from a recent previous daemon after source failure".into()),
        };
        match source {
            RouteSource::Upstream(_) => upstreams.sources.insert(source.clone(), routes),
            _ => targets.sources.insert(source.clone(), routes),
        };
    }
    // A restored route is useful only if the connector can retain at least
    // one exact endpoint for that host. Bound optional recovery before normal
    // startup admission, so an oversized backup pool cannot reject fresh
    // usable upstreams merely because the outage cache has finite capacity.
    let retained_hosts: HashSet<_> = restart_dns_endpoints(config, prior_config, &upstreams)?
        .into_iter()
        .map(|(host, _)| host)
        .collect();
    upstreams.sources.retain(|source, _| match source {
        RouteSource::Upstream(host) => retained_hosts.contains(host),
        _ => false,
    });
    Ok((targets, upstreams))
}

fn restart_dns_endpoints(
    config: &AppConfig,
    prior_config: &AppConfig,
    retained: &RouteInventory,
) -> Result<Vec<(String, u16)>> {
    if retained.sources.is_empty() {
        return Ok(Vec::new());
    }
    let old_endpoints = restart_endpoint_identities(prior_config)?;
    let active = config.active_proxy.as_deref();
    let preferred = config
        .proxies
        .iter()
        .filter(|proxy| Some(proxy.id.as_str()) == active);
    let remaining = config
        .proxies
        .iter()
        .filter(|proxy| Some(proxy.id.as_str()) != active);
    let mut selected = Vec::new();
    let mut seen = HashSet::new();
    for proxy in preferred.chain(remaining) {
        let endpoint = util::parse_proxy_url(&proxy.url)?;
        let key = (endpoint.host, endpoint.port);
        if !dns::upstream_cache_key_supported(&key.0, key.1)
            || !old_endpoints.contains(&key)
            || !retained
                .sources
                .get(&RouteSource::Upstream(key.0.clone()))
                .is_some_and(|routes| routes.last_error.is_some())
            || !seen.insert(key.clone())
        {
            continue;
        }
        selected.push(key);
        if selected.len() == dns::MAX_CACHED_UPSTREAMS {
            break;
        }
    }
    Ok(selected)
}

struct RestartDnsSeed {
    host: String,
    port: u16,
    addresses: Vec<std::net::SocketAddr>,
    succeeded_at: chrono::DateTime<chrono::Utc>,
    minimum_age: Duration,
    age_observed_at: std::time::Instant,
}

fn restart_dns_seeds(
    config: &AppConfig,
    prior_config: &AppConfig,
    retained: &RouteInventory,
    mut source_age: impl FnMut(chrono::DateTime<chrono::Utc>) -> Option<Duration>,
) -> Result<Vec<RestartDnsSeed>> {
    let mut seeds = Vec::new();
    for (host, port) in restart_dns_endpoints(config, prior_config, retained)? {
        let Some(saved) = retained.sources.get(&RouteSource::Upstream(host.clone())) else {
            continue;
        };
        if saved.last_error.is_none() || host.parse::<std::net::IpAddr>().is_ok() {
            continue;
        }
        let succeeded_at = saved
            .last_success_at
            .context("Retained upstream source has no successful observation")?;
        // Anchor before measuring proven age so time spent preparing other
        // endpoints or waiting to run cannot extend this source's allowance.
        let age_observed_at = std::time::Instant::now();
        let minimum_age = source_age(succeeded_at)
            .filter(|age| *age < MAX_RESTART_SOURCE_AGE)
            .context("Historical upstream answer expired before startup admission")?;
        let mut addresses: Vec<_> = saved
            .entries
            .iter()
            .map(|entry| {
                entry
                    .parse::<std::net::Ipv4Addr>()
                    .map(|address| std::net::SocketAddr::from((address, port)))
            })
            .collect::<std::result::Result<_, _>>()?;
        addresses.sort_unstable();
        anyhow::ensure!(
            !addresses.is_empty() && addresses.len() <= dns::MAX_CACHED_UPSTREAM_ADDRESSES,
            "Historical upstream answer exceeds the connector cache bounds"
        );
        seeds.push(RestartDnsSeed {
            host,
            port,
            addresses,
            succeeded_at,
            minimum_age,
            age_observed_at,
        });
    }
    Ok(seeds)
}

fn select_startup_dns_endpoints(
    config: &AppConfig,
    eligible: &HashSet<(String, u16)>,
) -> Result<HashSet<(String, u16)>> {
    Ok(upstream_source_endpoints(config)?
        .into_iter()
        .filter(|endpoint| eligible.contains(endpoint))
        .take(dns::MAX_CACHED_UPSTREAMS)
        .collect())
}

/// Native discovery and optional restart history share one cache. Reserve
/// exact endpoints together, with the active proxy first, before admitting
/// recovered routes. Otherwise backup history could consume every slot and
/// either reject a usable startup or leave its freshly resolved active proxy
/// unable to serve the first connection during a subsequent DNS outage.
fn reserve_startup_upstream_dns(
    config: &AppConfig,
    native: &mut dns::UpstreamDnsPublication,
    recovered: &mut RouteInventory,
    seeds: &mut Vec<RestartDnsSeed>,
) -> Result<()> {
    let mut eligible = native.cacheable_endpoints();
    eligible.extend(seeds.iter().map(|seed| (seed.host.clone(), seed.port)));
    let selected = select_startup_dns_endpoints(config, &eligible)?;
    native.retain_endpoints(&selected);
    seeds.retain(|seed| selected.contains(&(seed.host.clone(), seed.port)));
    let retained_hosts: HashSet<_> = seeds.iter().map(|seed| seed.host.as_str()).collect();
    recovered.sources.retain(|source, _| match source {
        RouteSource::Upstream(host) => retained_hosts.contains(host.as_str()),
        _ => false,
    });
    Ok(())
}

impl RouteInventory {
    fn snapshot_inventory(&self, upstreams: &Self) -> routing::AppliedRouteInventory {
        let mut sources: Vec<_> = self
            .sources
            .iter()
            .chain(upstreams.sources.iter())
            .map(|(source, cached)| {
                let mut entries: Vec<_> = cached.entries.iter().cloned().collect();
                entries.sort();
                routing::RouteSourceInventory {
                    source: source.label(),
                    kind: match source {
                        RouteSource::Domain(_) => routing::RouteSourceKind::Dns,
                        RouteSource::Provider(_) => routing::RouteSourceKind::Provider,
                        RouteSource::Upstream(_) => routing::RouteSourceKind::Upstream,
                    },
                    entries,
                    last_success_at: cached.last_success_at,
                    stale: cached.last_error.is_some(),
                }
            })
            .collect();
        sources.push(routing::RouteSourceInventory {
            source: "system:loopback".into(),
            kind: routing::RouteSourceKind::System,
            entries: vec![iptables::LOOPBACK_EXCLUSION.into()],
            last_success_at: None,
            stale: false,
        });
        sources.sort_by(|left, right| left.source.cmp(&right.source));
        routing::AppliedRouteInventory { sources }
    }

    fn snapshot_sources(&self) -> Vec<state::RoutingSourceSnapshot> {
        let mut sources: Vec<_> = self
            .sources
            .iter()
            .map(|(source, cached)| state::RoutingSourceSnapshot {
                source: source.label(),
                entry_count: cached.entries.len(),
                last_success_at: cached.last_success_at,
                last_success_boot_nanos: cached.last_success_boot_nanos,
                stale: cached.last_error.is_some(),
            })
            .collect();
        sources.sort_by(|a, b| a.source.cmp(&b.source));
        sources
    }

    fn apply(&mut self, outcomes: impl Into<SourceOutcomes>) -> HashSet<String> {
        let outcomes = outcomes.into();
        let enabled: HashSet<_> = outcomes.iter().map(|(source, _)| source.clone()).collect();
        self.sources.retain(|source, _| enabled.contains(source));
        for (source, outcome) in outcomes.outcomes {
            let label = source.label();
            // A successfully resolved IPv6-only upstream needs no IPv4 NAT
            // exclusion. Target/provider sources still require usable IPv4.
            let upstream = matches!(source, RouteSource::Upstream(_));
            let observed = outcomes.observations.get(&source);
            let cached = self.sources.entry(source).or_default();
            match outcome {
                Ok(entries) if !entries.is_empty() || upstream => {
                    cached.entries = entries;
                    cached.last_success_at = observed.map(|time| time.at);
                    cached.last_success_boot_nanos = observed.and_then(|time| time.boot_nanos);
                    cached.last_error = None;
                }
                outcome => {
                    let error = outcome.err().map_or_else(
                        || "No usable IPv4 addresses".to_string(),
                        |err| err.to_string(),
                    );
                    tracing::warn!(source = %label, error = %error, kept = cached.entries.len(), last_success_at = ?cached.last_success_at, "Routing source failed; retaining its last-good entries");
                    cached.last_error = Some(error);
                }
            }
        }
        self.entries()
    }

    fn entries(&self) -> HashSet<String> {
        self.sources
            .values()
            .flat_map(|source| &source.entries)
            .map(|entry| routing::canonical_member(entry).to_owned())
            .collect()
    }

    /// Publish freshness only after the corresponding routing generation is
    /// installed. A failed ipset swap must not advertise an unapplied recovery
    /// or remove the metrics for sources still present in the live inventory.
    fn publish_metrics(&self, previous: &Self) {
        for source in previous.sources.keys() {
            if !self.sources.contains_key(source) {
                let _ = metrics::ROUTE_SOURCE_STALE.remove_label_values(&[&source.label()]);
            }
        }
        for (source, routes) in &self.sources {
            metrics::ROUTE_SOURCE_STALE
                .with_label_values(&[&source.label()])
                .set(if routes.last_error.is_some() {
                    1.0
                } else {
                    0.0
                });
        }
    }
}

fn upstream_source_endpoints(config: &AppConfig) -> Result<Vec<(String, u16)>> {
    let active = config.active_proxy.as_deref();
    let preferred = config
        .proxies
        .iter()
        .filter(|proxy| Some(proxy.id.as_str()) == active);
    let remaining = config
        .proxies
        .iter()
        .filter(|proxy| Some(proxy.id.as_str()) != active);
    let mut seen = HashSet::new();
    let mut endpoints = Vec::new();
    for configured in preferred.chain(remaining) {
        let proxy = proxy::UpstreamProxy::from_config(configured)?;
        let endpoint = (proxy.host, proxy.port);
        if seen.insert(endpoint.clone()) {
            endpoints.push(endpoint);
        }
    }
    Ok(endpoints)
}

async fn upstream_source_outcomes(config: &AppConfig) -> Result<SourceOutcomes> {
    let endpoints = upstream_source_endpoints(config)?;
    let (report, upstream_dns) = dns::resolve_upstream_endpoints(&endpoints).await;
    tracing::info!(
        success_ratio = report.success_ratio(),
        total_failure = report.total_failure(),
        "Upstream DNS generation resolved"
    );
    let mut seen = HashSet::new();
    let hosts = endpoints
        .into_iter()
        .map(|(host, _)| host)
        .filter(|host| seen.insert(host.clone()))
        .collect();
    let mut outcomes = upstream_outcomes_from_report(hosts, &report);
    outcomes.upstream_dns = upstream_dns;
    Ok(outcomes)
}

fn upstream_outcomes_from_report(
    hosts: Vec<String>,
    report: &dns::DnsResolutionReport,
) -> SourceOutcomes {
    let by_host = report.outcomes_by_host(|addresses| !addresses.is_empty());
    let mut outcomes = SourceOutcomes::default();
    for host in hosts {
        let (outcome, observation) = match by_host.get(host.as_str()) {
            Some(Ok((addresses, observed))) => {
                (Ok(dns::ipv4_route_entries(addresses).collect()), *observed)
            }
            _ if report
                .resolved
                .iter()
                .any(|(resolved, addresses)| resolved == &host && addresses.is_empty()) =>
            {
                (Err(EmptyUpstreamResolution.into()), None)
            }
            _ => (
                Err(anyhow::anyhow!("Upstream DNS lookup failed for {host}")),
                None,
            ),
        };
        outcomes.push(RouteSource::Upstream(host), outcome, observation);
    }
    outcomes
}

fn stage_upstream_outcomes(
    previous: &RouteInventory,
    outcomes: impl Into<SourceOutcomes>,
    self_exempt: Option<iptables::SelfExemption>,
    test_mode: bool,
) -> Result<(RouteInventory, HashSet<String>)> {
    let mut candidate = previous.clone();
    let entries = candidate.apply(outcomes);
    // A verified mark bypasses NAT independently of destination DNS. Preserve
    // an unresolved backup's empty/stale source instead of rejecting working
    // peers and unrelated target edits. The rootless seam has no NAT at all.
    // An entirely unresolved pool is still unusable, and unmarked production
    // must never publish an endpoint without a known exclusion generation.
    let allow_partial = (test_mode
        || matches!(self_exempt, Some(iptables::SelfExemption::Mark(mark)) if mark != 0))
        && candidate
            .sources
            .values()
            .any(|routes| routes.last_success_at.is_some());
    for (source, routes) in &candidate.sources {
        if routes.last_success_at.is_none() && !allow_partial {
            bail!("No known route for {}; refusing configuration without a safe upstream exclusion generation", source.label());
        }
    }
    Ok((candidate, entries))
}

#[derive(Debug)]
struct RoutingCommitFatal(String);

impl std::fmt::Display for RoutingCommitFatal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}
impl std::error::Error for RoutingCommitFatal {}

/// Both alternatives may switch together while unqualified command names
/// continue to report a matching pair. A lookalike chain on the new backend
/// cannot authorize writes to its rules or to the shared kernel ipsets.
fn on_acquired_firewall<T>(
    backend: iptables::FirewallBackend,
    operation: impl FnOnce(&mut iptables::RoutingTransactionBudget) -> Result<T>,
) -> Result<T> {
    let mut budget = iptables::RoutingTransactionBudget::new();
    let guard = iptables::RecordedBackendGuard::enter(Some(backend))
        .map_err(|error| RoutingCommitFatal(format!("Cannot use acquired firewall: {error}")))?;
    let result = operation(&mut budget);
    if let Err(cause) = &result {
        // An ordinary rejection may keep the old generation only if its
        // backend is still selected. Otherwise the owner must stop.
        budget.begin_recovery();
        guard.verify().map_err(|error| {
            RoutingCommitFatal(format!(
                "Cannot retain routing on acquired firewall after {cause:#}: {error}"
            ))
        })?;
    }
    // Successful publication already verified the backend in the final
    // generation read, before updating the applied inventory and metrics.
    result
}

/// Publishing an applied generation requires its complete live kernel state,
/// even when DNS returned the same addresses and no NAT command was needed.
/// Unknown drift is fatal: the supervisor must clean up and recover through
/// startup instead of leaving a ready daemon attached to missing/changed rules.
fn verify_owned_routing_generation(
    config: &AppConfig,
    target_entries: &HashSet<String>,
    upstream_exclusions: &HashSet<String>,
    self_exempt: Option<iptables::SelfExemption>,
) -> Result<()> {
    let observed = iptables::owned_routing_generation(
        &config.settings.chain_name,
        &config.settings.ipset_name,
        config.settings.listen_port,
        self_exempt,
    )
    .map_err(|error| {
        RoutingCommitFatal(format!(
            "Cannot verify the complete live routing generation: {error}"
        ))
    })?;
    let Some(observed) = observed else {
        return Err(RoutingCommitFatal(
            "Live routing no longer has its complete owned chain, reserved sets, and OUTPUT link"
                .into(),
        )
        .into());
    };
    if observed.upstream_exclusions != *upstream_exclusions
        || !equivalent_route_entries(&observed.target_entries, target_entries)
    {
        return Err(RoutingCommitFatal(
            "Live routing exclusions or target members differ from the known generation".into(),
        )
        .into());
    }
    Ok(())
}

/// The listener is already bound. Before enabling marked sockets or reporting
/// readiness, read back the initial NAT chain, OUTPUT link and owned sets under
/// the same publication lock as installation. Startup failure unwinds through
/// DaemonResources, which retains recovery evidence if teardown fails.
fn install_verified_startup_rules(
    config: &AppConfig,
    target_entries: &HashSet<String>,
    upstream_exclusions: &HashSet<String>,
    self_exempt: Option<iptables::SelfExemption>,
) -> Result<()> {
    iptables::apply_rules(
        &config.settings.chain_name,
        &config.settings.ipset_name,
        config.settings.listen_port,
        self_exempt,
        upstream_exclusions,
    )?;
    verify_owned_routing_generation(config, target_entries, upstream_exclusions, self_exempt)
        .context("Initial firewall generation failed verification before daemon readiness")
}

#[cfg(test)]
fn commit_owned_routing_generation(
    config: &AppConfig,
    targets: &mut RouteInventory,
    upstreams: &mut RouteInventory,
    target_outcomes: impl Into<SourceOutcomes>,
    upstream_outcomes: impl Into<SourceOutcomes>,
    self_exempt: Option<iptables::SelfExemption>,
) -> Result<()> {
    on_acquired_firewall(iptables::FirewallBackend::Legacy, |budget| {
        commit_owned_routing_generation_with_budget(
            config,
            targets,
            upstreams,
            target_outcomes,
            upstream_outcomes,
            self_exempt,
            budget,
        )
    })
}

fn commit_owned_routing_generation_with_budget(
    config: &AppConfig,
    targets: &mut RouteInventory,
    upstreams: &mut RouteInventory,
    target_outcomes: impl Into<SourceOutcomes>,
    upstream_outcomes: impl Into<SourceOutcomes>,
    self_exempt: Option<iptables::SelfExemption>,
    budget: &mut iptables::RoutingTransactionBudget,
) -> Result<()> {
    let old_entries = targets.entries();
    let old_excluded = upstreams.entries();
    // A firewall manager can detach OUTPUT or remove a REDIRECT while leaving
    // our ownership marker and sets intact. Check before any writes, including
    // refreshes whose unchanged source results would otherwise short-circuit.
    verify_owned_routing_generation(config, &old_entries, &old_excluded, self_exempt)?;
    let (next_targets, entries) = stage_target_outcomes(config, targets, target_outcomes)?;
    let (next_upstreams, excluded) =
        stage_upstream_outcomes(upstreams, upstream_outcomes, self_exempt, false)?;
    let changed_exclusions = excluded != old_excluded;
    if changed_exclusions && self_exempt.is_none() && !old_excluded.is_subset(&excluded) {
        bail!("Removing upstream exclusions requires SO_MARK for in-flight configurations; restart the daemon with that capability");
    }
    if changed_exclusions {
        if let Err(error) = iptables::replace_owned_chain(
            &config.settings.chain_name,
            &config.settings.ipset_name,
            config.settings.listen_port,
            self_exempt,
            &excluded,
        ) {
            budget.begin_recovery();
            // A helper can time out or fail after COMMIT. Keep the old
            // generation only when its complete live chain is still proven;
            // a changed exemption list with the old published config is unsafe.
            let observed = iptables::owned_routing_generation(
                &config.settings.chain_name,
                &config.settings.ipset_name,
                config.settings.listen_port,
                self_exempt,
            )
            .map_err(|inspection| {
                RoutingCommitFatal(format!(
                    "Cannot establish NAT publication state after {error}: {inspection}"
                ))
            })?;
            match observed {
                Some(observed) if observed.upstream_exclusions == excluded => {
                    tracing::warn!(%error, "NAT generation committed despite command failure");
                }
                Some(observed)
                    if observed.upstream_exclusions == old_excluded
                        && equivalent_route_entries(&observed.target_entries, &old_entries) =>
                {
                    return Err(error);
                }
                _ => {
                    return Err(RoutingCommitFatal(format!(
                        "Live NAT chain differs from both complete known generations after {error}"
                    ))
                    .into());
                }
            }
        }
    }
    if let Err(error) = iptables::sync_ipset(
        &config.settings.chain_name,
        &config.settings.ipset_name,
        &entries,
    ) {
        budget.begin_recovery();
        // A command timeout can arrive after swap committed. Inspect the
        // actual set before deciding whether this generation needs rollback.
        let settings = &config.settings;
        let members = iptables::owned_ipset_members(&settings.chain_name, &settings.ipset_name);
        let observed = members.map_err(|inspection| {
            RoutingCommitFatal(format!(
                "Cannot establish owned ipset publication state after {error}: {inspection}"
            ))
        })?;
        if equivalent_route_entries(&observed, &entries) {
            tracing::warn!(%error, "Owned routing set contains the requested generation despite the sync error");
        } else {
            if !equivalent_route_entries(&observed, &old_entries) {
                return Err(RoutingCommitFatal(format!(
                    "Live ipset differs from both known generations after {error}"
                ))
                .into());
            }
            if changed_exclusions {
                if let Err(rollback) = iptables::replace_owned_chain(
                    &config.settings.chain_name,
                    &config.settings.ipset_name,
                    config.settings.listen_port,
                    self_exempt,
                    &old_excluded,
                ) {
                    let restored = iptables::owned_routing_generation(
                        &config.settings.chain_name,
                        &config.settings.ipset_name,
                        config.settings.listen_port,
                        self_exempt,
                    )
                    .map_err(|inspection| {
                        RoutingCommitFatal(format!(
                            "Routing publication failed: {error}; exclusion rollback failed: {rollback}; cannot inspect rollback: {inspection}"
                        ))
                    })?;
                    if !restored.as_ref().is_some_and(|restored| {
                        restored.upstream_exclusions == old_excluded
                            && equivalent_route_entries(&restored.target_entries, &old_entries)
                    }) {
                        return Err(RoutingCommitFatal(format!(
                            "Routing publication failed: {error}; exclusion rollback did not restore the complete previous generation: {rollback}"
                        ))
                        .into());
                    }
                    tracing::warn!(%rollback, "NAT rollback committed despite command failure");
                }
            }
            // A rejected target swap may retain the previous generation only
            // if its full routing path survived the failed command/rollback.
            verify_owned_routing_generation(config, &old_entries, &old_excluded, self_exempt)?;
            return Err(error);
        }
    }
    // Successful helper exit status is not proof that another firewall writer
    // left the committed generation intact. Verify before exposing new config,
    // freshness metrics, or inventory to the rest of the daemon.
    if let Err(error) = verify_owned_routing_generation(config, &entries, &excluded, self_exempt) {
        // Successful mutations may exhaust the primary budget before read-back.
        // Reconcile once under the reserved scope; never publish unverifiable
        // state or start a fresh recovery timer after an earlier helper error.
        budget.begin_recovery();
        verify_owned_routing_generation(config, &entries, &excluded, self_exempt).map_err(
            |inspection| {
                RoutingCommitFatal(format!(
                    "Cannot verify committed routing within its recovery budget after {error}: {inspection}"
                ))
            },
        )?;
        tracing::warn!(%error, "Routing generation verified during bounded recovery");
    }
    next_targets.publish_metrics(targets);
    next_upstreams.publish_metrics(upstreams);
    metrics::IPSET_SIZE.set(entries.len() as f64);
    *targets = next_targets;
    *upstreams = next_upstreams;
    tracing::info!(
        entries = entries.len(),
        upstream_exclusions = excluded.len(),
        "Routing generation applied"
    );
    Ok(())
}

/// All source outcomes belong to one generation; a nonempty feed cannot hide
/// a target lookup failure, and a second DNS lookup cannot change its meaning.
async fn target_source_outcomes(config: &AppConfig) -> SourceOutcomes {
    target_source_outcomes_with_resolver(config, |domains| async move {
        dns::resolve_parallel(&domains).await
    })
    .await
}

async fn target_source_outcomes_with_resolver<F, R>(
    config: &AppConfig,
    resolver: R,
) -> SourceOutcomes
where
    R: FnOnce(Vec<String>) -> F,
    F: std::future::Future<Output = dns::DnsResolutionReport>,
{
    target_source_outcomes_with_fetchers(config, resolver, |provider| async move {
        match provider {
            "aws" => ip_ranges::fetch_aws_ipv4().await,
            "cloudflare" => ip_ranges::fetch_cloudflare_ipv4().await,
            "google" => ip_ranges::fetch_google_ipv4().await,
            _ => bail!("Unknown provider route source: {provider}"),
        }
    })
    .await
}

async fn target_source_outcomes_with_fetchers<F, R, P, PF>(
    config: &AppConfig,
    resolver: R,
    fetch_provider: P,
) -> SourceOutcomes
where
    R: FnOnce(Vec<String>) -> F,
    F: std::future::Future<Output = dns::DnsResolutionReport>,
    P: Fn(&'static str) -> PF,
    PF: std::future::Future<Output = Result<HashSet<String>>>,
{
    let domains: Vec<_> = config
        .targets
        .iter()
        .map(|target| {
            config::canonical_target_domain(target.domain())
                .unwrap_or_else(|_| target.domain().to_string())
        })
        .collect();
    // Each source gets one DNS answer per generation, even when several
    // target specifications canonicalize to the same domain. Preserve the
    // requested order both for lookup admission and for returned outcomes.
    let mut seen = HashSet::new();
    let lookups = domains
        .iter()
        .map(String::as_str)
        .filter(|&domain| seen.insert(domain))
        .map(str::to_owned)
        .collect();
    let (report, aws, cloudflare, google) = tokio::join!(
        resolver(lookups),
        async {
            if config.settings.include_aws_ip_ranges {
                Some(observe_source(fetch_provider("aws")).await)
            } else {
                None
            }
        },
        async {
            if config.settings.include_cloudflare_ip_ranges {
                Some(observe_source(fetch_provider("cloudflare")).await)
            } else {
                None
            }
        },
        async {
            if config.settings.include_google_ip_ranges {
                Some(observe_source(fetch_provider("google")).await)
            } else {
                None
            }
        },
    );
    let by_host = report.outcomes_by_host(|_| true);
    let mut outcomes = SourceOutcomes::default();
    for domain in domains {
        let (outcome, observed) = match by_host
            .get(domain.as_str())
            .copied()
            .unwrap_or(Err("missing resolution outcome"))
        {
            Ok((addresses, observed)) => {
                (Ok(dns::ipv4_route_entries(addresses).collect()), observed)
            }
            Err(error) => (
                Err(anyhow::anyhow!("DNS lookup failed for {domain}: {error}")),
                None,
            ),
        };
        outcomes.push(RouteSource::Domain(domain), outcome, observed);
    }
    for (name, result) in [("aws", aws), ("cloudflare", cloudflare), ("google", google)] {
        if let Some((result, observed)) = result {
            outcomes.push(RouteSource::Provider(name), result, observed);
        }
    }
    outcomes
}

async fn observe_source<T>(
    source: impl std::future::Future<Output = Result<T>>,
) -> (Result<T>, Option<routing::SourceObservation>) {
    let result = source.await;
    let observed = result.is_ok().then(routing::SourceObservation::now);
    (result, observed)
}

fn stage_target_outcomes(
    config: &AppConfig,
    inventory: &RouteInventory,
    outcomes: impl Into<SourceOutcomes>,
) -> Result<(RouteInventory, HashSet<String>)> {
    let mut candidate = inventory.clone();
    let entries = candidate.apply(outcomes);
    // A deliberate removal may withdraw the last usable domain or feed while
    // an already-configured source still has no usable addresses. Do not keep
    // routing the removed source merely to satisfy the startup coverage gate.
    // Subsequent refreshes of that intentionally empty generation are valid
    // too. Startup and wholly unresolved new sources still require coverage.
    let only_applied_sources = !inventory.sources.is_empty()
        && candidate
            .sources
            .keys()
            .all(|source| inventory.sources.contains_key(source));
    if !config.targets.is_empty()
        && !candidate.sources.iter().any(|(source, routes)| {
            matches!(source, RouteSource::Domain(_)) && !routes.entries.is_empty()
        })
        && !only_applied_sources
    {
        bail!("No configured target has usable IPv4 coverage; refusing to publish provider-only routing");
    }
    // An empty domain list explicitly selects provider-only or idle routing.
    // Failed enabled feeds must not masquerade as an intentional idle config;
    // at least one needs coverage when this generation has no applied history.
    let provider_ranges_enabled = config.settings.include_aws_ip_ranges
        || config.settings.include_cloudflare_ip_ranges
        || config.settings.include_google_ip_ranges;
    if config.targets.is_empty()
        && provider_ranges_enabled
        && entries.is_empty()
        && !only_applied_sources
    {
        bail!("No enabled provider feed has usable IPv4 coverage; refusing to publish empty provider routing");
    }
    Ok((candidate, entries))
}

fn commit_target_outcomes(
    config: &AppConfig,
    inventory: &mut RouteInventory,
    outcomes: impl Into<SourceOutcomes>,
) -> Result<usize> {
    let (candidate, entries) = stage_target_outcomes(config, inventory, outcomes)?;
    iptables::sync_ipset(
        &config.settings.chain_name,
        &config.settings.ipset_name,
        &entries,
    )?;
    candidate.publish_metrics(inventory);
    metrics::IPSET_SIZE.set(entries.len() as f64);
    *inventory = candidate;
    Ok(entries.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ping_schedule_config(count: usize) -> AppConfig {
        AppConfig {
            proxies: (0..count)
                .map(|index| ProxyConfig {
                    id: format!("latency-{index}"),
                    url: "http://127.0.0.1:9".into(),
                    auth: ProxyAuth::default(),
                    priority: None,
                    health_check_url: None,
                    weight: 100,
                })
                .collect(),
            settings: Settings {
                ping_interval_secs: u64::MAX,
                ping_timeout_ms: 10_000,
                health_check_enabled: false,
                load_balance_strategy: config::LoadBalanceStrategy::LeastLatency,
                ..Settings::default()
            },
            ..AppConfig::default()
        }
    }

    #[tokio::test]
    async fn ping_scheduler_refills_capacity_fairly_and_publishes_before_slow_peers() -> Result<()>
    {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct ActiveProbe(Arc<AtomicUsize>);
        impl Drop for ActiveProbe {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }

        let count = MAX_CONCURRENT_PINGS + 5;
        let config = Arc::new(ping_schedule_config(count));
        let (config_tx, config_rx) = tokio::sync::watch::channel(config.clone());
        let state = Arc::new(StateStore::new_for_testing());
        state.record_ping("latency-0", 200.0).await;
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let (started, mut starts) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(ping_loop_with_probe(
            config_rx,
            state.clone(),
            RuntimeState::new(None),
            {
                let active = active.clone();
                let peak = peak.clone();
                move |proxy: ProxyConfig, _| {
                    let active = active.clone();
                    let peak = peak.clone();
                    let started = started.clone();
                    async move {
                        let index = proxy
                            .id
                            .strip_prefix("latency-")
                            .unwrap()
                            .parse::<usize>()?;
                        let concurrent = active.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(concurrent, Ordering::SeqCst);
                        let _active = ActiveProbe(active);
                        let (release, result) = tokio::sync::oneshot::channel();
                        started.send((index, release))?;
                        result.await.context("controlled ping was not released")
                    }
                }
            },
        ));
        let mut waiting = HashMap::new();
        for _ in 0..MAX_CONCURRENT_PINGS {
            let (index, release) = tokio::time::timeout(Duration::from_secs(1), starts.recv())
                .await?
                .context("ping scheduler stopped")?;
            waiting.insert(index, release);
        }
        assert_eq!(
            waiting.keys().copied().collect::<HashSet<_>>(),
            (0..MAX_CONCURRENT_PINGS).collect()
        );
        assert_eq!(active.load(Ordering::SeqCst), MAX_CONCURRENT_PINGS);
        // Leave the first endpoint pending throughout. Each completion must
        // refill its slot with the oldest still-waiting endpoint immediately.
        for expected in MAX_CONCURRENT_PINGS..count {
            let completed = *waiting.keys().filter(|&&index| index != 0).min().unwrap();
            waiting
                .remove(&completed)
                .unwrap()
                .send(5.0 + completed as f64)
                .unwrap();
            let (index, release) = tokio::time::timeout(Duration::from_secs(1), starts.recv())
                .await?
                .context("ping scheduler did not refill its free slot")?;
            assert_eq!(index, expected);
            waiting.insert(index, release);
        }
        // Keep the first sender alive until task cancellation, so a synthetic
        // channel failure cannot end the slow probe before the assertions.
        let slow_release = waiting.remove(&0).unwrap();
        for (index, release) in waiting {
            release.send(5.0 + index as f64).unwrap();
        }
        tokio::time::timeout(Duration::from_secs(1), async {
            while state.get_all_stats().await.len() != count {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        assert_eq!(state.get_all_stats().await["latency-0"].ping_samples, 1);
        assert_eq!(active.load(Ordering::SeqCst), 1);
        assert_eq!(peak.load(Ordering::SeqCst), MAX_CONCURRENT_PINGS);
        assert_eq!(
            LoadBalancer::new()
                .select_proxy(
                    config.settings.load_balance_strategy,
                    &config.proxies,
                    &state,
                    None
                )
                .await
                .as_deref(),
            Some("latency-1"),
            "least-latency routing must see a completed peer before the first probe finishes"
        );
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(active.load(Ordering::SeqCst), 0);
        drop(slow_release);
        drop(config_tx);
        Ok(())
    }

    #[tokio::test]
    async fn ping_scheduler_reload_and_shutdown_close_sockets_and_update_cadence() -> Result<()> {
        use tokio::io::AsyncReadExt;

        let old = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let current = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let mut config = ping_schedule_config(1);
        config.proxies[0].url = format!("http://{}", old.local_addr()?);
        let (config_tx, config_rx) = tokio::sync::watch::channel(Arc::new(config.clone()));
        let state = Arc::new(StateStore::new_for_testing());
        let task = tokio::spawn(ping_loop_with_probe(
            config_rx,
            state.clone(),
            RuntimeState::new(None),
            |proxy, _| async move {
                let endpoint = util::parse_proxy_url(&proxy.url)?;
                let mut stream =
                    TcpStream::connect((endpoint.host.as_str(), endpoint.port)).await?;
                // Keep a real socket owned by the pending operation until the
                // peer permits completion, reload cancels it, or shutdown wins.
                let mut byte = [0];
                stream.read_exact(&mut byte).await?;
                Ok(10.0)
            },
        ));
        let (mut initial, _) = tokio::time::timeout(Duration::from_secs(1), old.accept()).await??;
        initial.write_all(&[1]).await?;
        tokio::time::timeout(Duration::from_secs(1), async {
            while state
                .get_all_stats()
                .await
                .get("latency-0")
                .map(|s| s.ping_samples)
                != Some(1)
            {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        assert!(
            tokio::time::timeout(Duration::from_millis(50), old.accept())
                .await
                .is_err()
        );

        // An overflow-sized interval remains interruptible by a new generation.
        config_tx.send_replace(Arc::new(config.clone()));
        let (mut obsolete, _) =
            tokio::time::timeout(Duration::from_secs(1), old.accept()).await??;
        config.proxies[0].url = format!("http://{}", current.local_addr()?);
        config.settings.ping_interval_secs = 1;
        config_tx.send_replace(Arc::new(config));
        let mut byte = [0];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), obsolete.read(&mut byte)).await??,
            0
        );
        let (mut fresh, _) =
            tokio::time::timeout(Duration::from_secs(1), current.accept()).await??;
        fresh.write_all(&[1]).await?;
        let (mut next, _) =
            tokio::time::timeout(Duration::from_secs(2), current.accept()).await??;
        assert_eq!(state.get_all_stats().await["latency-0"].ping_samples, 2);
        assert!(
            tokio::time::timeout(Duration::from_millis(1100), current.accept())
                .await
                .is_err(),
            "a pending endpoint must not acquire a second overlapping probe"
        );
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), next.read(&mut byte)).await??,
            0
        );
        Ok(())
    }

    #[tokio::test]
    async fn ping_scheduler_defers_local_dns_saturation_without_changing_remote_history(
    ) -> Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (config_tx, config_rx) = tokio::sync::watch::channel(Arc::new(ping_schedule_config(1)));
        let state = Arc::new(StateStore::new_for_testing());
        state.record_ping("latency-0", 42.0).await;
        state
            .record_health_check("latency-0", true, None, None, 3)
            .await;
        state
            .record_health_check(
                "latency-0",
                false,
                None,
                Some("prior remote failure".into()),
                3,
            )
            .await;
        let attempts = Arc::new(AtomicUsize::new(0));
        let (started, mut starts) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(ping_loop_with_probe(
            config_rx,
            state.clone(),
            RuntimeState::new(None),
            {
                let attempts = attempts.clone();
                move |_, _| {
                    let attempt = attempts.fetch_add(1, Ordering::SeqCst);
                    let started = started.clone();
                    async move {
                        started.send(attempt)?;
                        if attempt == 0 {
                            Err(anyhow::Error::new(dns::ProbeDnsCapacityUnavailable)
                                .context("controlled local latency admission"))
                        } else {
                            Ok(8.0)
                        }
                    }
                }
            },
        ));
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), starts.recv()).await?,
            Some(0)
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(100), starts.recv())
                .await
                .is_err()
        );
        let deferred = &state.get_all_stats().await["latency-0"];
        assert_eq!(deferred.ping_samples, 1);
        assert_eq!(deferred.consecutive_failures, 1);
        assert_eq!(
            deferred.last_failure_reason.as_deref(),
            Some("prior remote failure")
        );
        assert_eq!(state.get_latency("latency-0").await, Some(42.0));
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), starts.recv()).await?,
            Some(1)
        );
        tokio::time::timeout(Duration::from_secs(1), async {
            while state.get_all_stats().await["latency-0"].ping_samples != 2 {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        assert_eq!(
            state.get_all_stats().await["latency-0"].consecutive_failures,
            1
        );
        assert_eq!(
            state.get_health_status("latency-0").await,
            HealthStatus::Healthy
        );
        drop(config_tx);
        tokio::time::timeout(Duration::from_secs(1), task).await??;
        Ok(())
    }

    #[test]
    fn trace_credentials_require_the_same_applied_endpoint() -> Result<()> {
        let mut configured = AppConfig {
            proxies: vec![ProxyConfig {
                id: "authenticated".into(),
                url: "http://trace-user:trace-password@[2001:0db8::1]:8080".into(),
                auth: ProxyAuth::default(),
                health_check_url: None,
                priority: None,
                weight: 100,
            }],
            ..AppConfig::default()
        };
        let mut applied = configured.proxies[0].clone();
        applied.url = "http://[2001:db8::1]:8080".into();
        let upstream = trace_upstream(&configured, &applied)?;
        assert_eq!(upstream.host, "2001:db8::1");
        assert_eq!(upstream.username.as_deref(), Some("trace-user"));
        assert_eq!(upstream.password.as_deref(), Some("trace-password"));

        configured.proxies[0].url = "http://trace-user:trace-password@[2001:db8::2]:8080".into();
        let error = trace_upstream(&configured, &applied).unwrap_err();
        assert!(error
            .to_string()
            .contains("differs from the daemon's applied endpoint"));
        assert!(!format!("{error:#}").contains("trace-password"));

        // A same-host/port scheme change is a different endpoint contract.
        // In particular, diagnostics must not send a TLS proxy's credentials
        // over plaintext because an unapplied configuration changed its URL.
        for (applied_scheme, configured_scheme) in [("https", "http"), ("http", "https")] {
            applied.url = format!("{applied_scheme}://[2001:db8::1]:8080");
            configured.proxies[0].url =
                format!("{configured_scheme}://trace-user:trace-password@[2001:db8::1]:8080");
            let error = trace_upstream(&configured, &applied).unwrap_err();
            assert!(error
                .to_string()
                .contains("differs from the daemon's applied endpoint"));
            assert!(!format!("{error:#}").contains("trace-password"));
        }

        configured.proxies[0].url = applied.url.clone();
        configured.proxies[0].auth.username = Some("invalid\r\nusername".into());
        configured.proxies[0].auth.password = Some("trace-password".into());
        let error = trace_upstream(&configured, &applied).unwrap_err();
        assert!(error
            .to_string()
            .contains("Cannot load current credentials"));
        assert!(!format!("{error:#}").contains("trace-password"));

        configured.proxies.clear();
        let error = trace_upstream(&configured, &applied).unwrap_err();
        assert!(error
            .to_string()
            .contains("absent from the current configuration"));
        Ok(())
    }

    #[tokio::test]
    async fn trace_address_race_reports_the_winning_peer_and_stops_on_407() -> Result<()> {
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        for rejected in [false, true] {
            let silent = TcpListener::bind("127.0.0.1:0").await?;
            let responding = TcpListener::bind("127.0.0.1:0").await?;
            let untouched = TcpListener::bind("127.0.0.1:0").await?;
            let responding_address = responding.local_addr()?;
            let addresses = vec![
                silent.local_addr()?,
                responding_address,
                untouched.local_addr()?,
            ];
            let target = parse_trace_target("https://example.test:8443")?;
            let upstream = proxy::UpstreamProxy {
                id: "trace-fixture".into(),
                host: "fixture.invalid".into(),
                port: 3128,
                tls: false,
                username: Some("user".into()),
                password: Some("pass".into()),
            };
            let race = TraceAddressRace {
                upstream: &upstream,
                request: proxy::connect_request(&upstream, &target.host, target.port),
                observation: parking_lot::Mutex::new(None),
            };
            let started = Instant::now();
            let silent_peer = async {
                let (mut socket, _) = silent.accept().await?;
                let mut bytes = Vec::new();
                socket.read_to_end(&mut bytes).await?;
                assert_eq!(
                    bytes,
                    race.request.as_bytes(),
                    "losing address received application data"
                );
                Ok::<_, anyhow::Error>(())
            };
            let responding_peer = async {
                let (mut socket, _) = responding.accept().await?;
                let mut request = vec![0; race.request.len()];
                socket.read_exact(&mut request).await?;
                assert_eq!(request, race.request.as_bytes());
                let response = if rejected {
                    b"HTTP/1.1 407 ignored-secret\r\n\r\n".as_slice()
                } else {
                    b"HTTP/1.1 201 Established\r\n\r\nTRACE-WINNER".as_slice()
                };
                socket.write_all(response).await?;
                Ok::<_, anyhow::Error>(())
            };
            let probe = proxy::probe_resolved_upstream_addresses(
                addresses,
                started + Duration::from_secs(2),
                |socket| race.attempt(socket),
            );
            let (silent_result, responding_result, outcome) =
                tokio::time::timeout(Duration::from_secs(3), async {
                    tokio::join!(silent_peer, responding_peer, probe)
                })
                .await?;
            silent_result?;
            responding_result?;
            let mut steps = Vec::new();
            if rejected {
                assert!(outcome
                    .unwrap_err()
                    .is::<proxy::ProxyAuthenticationRejected>());
                let observed = race
                    .observation
                    .into_inner()
                    .context("missing trace failure")?;
                assert_eq!(observed.progress.address, Some(responding_address));
                trace_connect_steps(&mut steps, started, observed, None, &target, &upstream);
                assert!(matches!(steps[2].status, TraceStatus::Failed));
                assert!(steps[2].detail.as_deref().unwrap().contains("407"));
                assert!(!steps[2]
                    .detail
                    .as_deref()
                    .unwrap()
                    .contains("ignored-secret"));
            } else {
                let (mut socket, mut early, status, progress) = outcome?;
                socket.read_to_end(&mut early).await?;
                assert_eq!(early, b"TRACE-WINNER");
                assert_eq!(progress.address, Some(responding_address));
                trace_connect_steps(
                    &mut steps,
                    started,
                    TraceConnectObservation {
                        progress,
                        ended: Instant::now(),
                        error: None,
                        auth_rejected: false,
                    },
                    Some(status),
                    &target,
                    &upstream,
                );
                assert!(matches!(steps[2].status, TraceStatus::Ok));
                assert_eq!(steps[2].detail.as_deref(), Some("HTTP status 201"));
            }
            assert!(matches!(steps[0].status, TraceStatus::Ok));
            assert!(matches!(steps[1].status, TraceStatus::Ok));
            assert!(
                tokio::time::timeout(Duration::from_millis(40), untouched.accept())
                    .await
                    .is_err()
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn trace_tls_trust_wait_is_bounded_and_releases_its_socket() -> Result<()> {
        for host in ["localhost", "::1", "[::1]"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let (socket, accepted) = tokio::join!(
                TcpStream::connect(listener.local_addr()?),
                listener.accept()
            );
            let (mut peer, _) = accepted?;

            let result = tokio::time::timeout(
                Duration::from_millis(25),
                perform_tls_handshake_with_config(socket?, host, std::future::pending()),
            )
            .await;
            assert!(
                result.is_err(),
                "valid TLS name {host} must wait for trust and remain cancellable"
            );
            let mut byte = [0; 1];
            let read = tokio::time::timeout(
                Duration::from_secs(1),
                tokio::io::AsyncReadExt::read(&mut peer, &mut byte),
            )
            .await??;
            assert_eq!(
                read, 0,
                "timed-out trust initialization must release the upstream socket"
            );
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let (socket, accepted) = tokio::join!(
            TcpStream::connect(listener.local_addr()?),
            listener.accept()
        );
        let (mut peer, _) = accepted?;
        let error = perform_tls_handshake_with_config(
            socket?,
            "localhost",
            std::future::ready(Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "controlled native trust failure",
            )
            .into())),
        )
        .await
        .unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .map(std::io::Error::kind),
            Some(std::io::ErrorKind::PermissionDenied),
            "native trust failures must retain their typed cause"
        );
        let mut byte = [0; 1];
        assert_eq!(
            tokio::time::timeout(
                Duration::from_secs(1),
                tokio::io::AsyncReadExt::read(&mut peer, &mut byte),
            )
            .await??,
            0,
            "failed trust initialization must release the upstream socket"
        );
        Ok(())
    }

    thread_local! {
        static ROUTE_RESTORES: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    fn capture_route_commands(program: &str, args: &[&str], stdin: Option<&str>) -> Result<String> {
        if matches!(program, "iptables" | "iptables-restore") && args == ["--version"] {
            return Ok(format!("{program} v1.8.11 (legacy)"));
        }
        if program == "iptables" && args == ["-t", "nat", "-S", "RUST_PROXY"] {
            return Ok("-N RUST_PROXY\n-A RUST_PROXY -m comment --comment \"rust_proxy:v1:controlled_routes\" -d 127.0.0.0/8 -j RETURN\n".into());
        }
        assert_eq!(program, "ipset");
        match args[0] {
            "list" => Ok(format!("Name: {}\nType: hash:net\nHeader: family inet hashsize 1024 maxelem 65536\nMembers:\n", args[1])),
            "restore" => {
                ROUTE_RESTORES
                    .with(|records| records.borrow_mut().push(stdin.unwrap().to_string()));
                Ok(String::new())
            }
            // ubs:ignore[rust.ownership.panic-macro] — test backend rejects an unexpected production command rather than fabricating success.
            command => panic!("unexpected ipset command: {command}"),
        }
    }

    fn route_set(entries: &[&str]) -> HashSet<String> {
        entries.iter().map(|entry| entry.to_string()).collect()
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum RoutingDrift {
        Output,
        Redirect,
        Mark,
        ExtraRule,
        Exclusions,
        Members,
        TemporarySet,
        BothBackends,
    }

    #[derive(Default)]
    struct RoutingBackend {
        nft_selected: bool,
        members: HashSet<String>,
        chains: Vec<String>,
        chain_rules: String,
        fail_chain: usize,
        post_chain_error: usize,
        unreadable_chain: bool,
        unknown_chain: bool,
        missing_output: bool,
        missing_output_after_chain: bool,
        missing_temporary: bool,
        reject_set: bool,
        post_swap_error: bool,
        unreadable: bool,
        set_restores: usize,
        drift_after_chain: Option<RoutingDrift>,
        drift_after_swap: Option<RoutingDrift>,
        drift_after_rejection: Option<RoutingDrift>,
    }

    impl RoutingBackend {
        fn drift(&mut self, fault: RoutingDrift) {
            match fault {
                RoutingDrift::Output => self.missing_output = true,
                RoutingDrift::Redirect | RoutingDrift::Mark => {
                    let removed = if fault == RoutingDrift::Redirect {
                        "-j REDIRECT"
                    } else {
                        "-m mark"
                    };
                    self.chain_rules = self
                        .chain_rules
                        .lines()
                        .filter(|line| !line.contains(removed))
                        .map(|line| format!("{line}\n"))
                        .collect();
                }
                RoutingDrift::ExtraRule => self.chain_rules.push_str("-A OWNER_CHAIN -j DROP\n"),
                RoutingDrift::Exclusions => {
                    self.chain_rules = self
                        .chain_rules
                        .lines()
                        .map(|line| {
                            if line.contains("-p tcp") && line.contains("-j RETURN") {
                                "-A OWNER_CHAIN -p tcp -d 192.0.2.99 -j RETURN\n".to_string()
                            } else {
                                format!("{line}\n")
                            }
                        })
                        .collect();
                }
                RoutingDrift::Members => self.members = route_set(&["203.0.113.99"]),
                RoutingDrift::TemporarySet => self.missing_temporary = true,
                // The alternate backend deliberately exposes a lookalike
                // chain; the shared ipset and every rule still read back.
                RoutingDrift::BothBackends => self.nft_selected = true,
            }
        }
    }
    thread_local! {
        static ROUTING_BACKEND: std::cell::RefCell<RoutingBackend> = std::cell::RefCell::new(RoutingBackend::default());
    }

    fn routing_backend(program: &str, args: &[&str], stdin: Option<&str>) -> Result<String> {
        if matches!(program, "iptables" | "iptables-restore") && args == ["--version"] {
            let selected = ROUTING_BACKEND.with(|backend| {
                if backend.borrow().nft_selected {
                    "nf_tables"
                } else {
                    "legacy"
                }
            });
            return Ok(format!("{program} v1.8.11 ({selected})"));
        }
        ROUTING_BACKEND.with(|backend| {
            let mut backend = backend.borrow_mut();
            match (program, args[0]) {
                ("iptables", "-t") if args == ["-t", "nat", "-S", "OWNER_CHAIN"] => {
                    if backend.unreadable_chain && !backend.chains.is_empty() {
                        bail!("controlled NAT inspection refusal");
                    }
                    if backend.unknown_chain && !backend.chains.is_empty() {
                        return Ok(format!(
                            "{}-A OWNER_CHAIN -j DROP\n",
                            backend.chain_rules
                        ));
                    }
                    Ok(backend.chain_rules.clone())
                }
                ("iptables", "-t")
                    if args == ["-t", "nat", "-C", "OUTPUT", "-j", "OWNER_CHAIN"] =>
                {
                    if backend.missing_output
                        || backend.missing_output_after_chain && !backend.chains.is_empty()
                    {
                        return Err(iptables::test_command_failure(
                            "iptables",
                            1,
                            "Bad rule (does a matching rule exist in that chain?)",
                        ));
                    }
                    Ok(String::new())
                }
                ("iptables", "-t") if args == ["-t", "nat", "-S", "OUTPUT"] => {
                    if backend.missing_output
                        || backend.missing_output_after_chain && !backend.chains.is_empty()
                    {
                        Ok("-P OUTPUT ACCEPT\n".into())
                    } else {
                        Ok("-P OUTPUT ACCEPT\n-A OUTPUT -j OWNER_CHAIN\n".into())
                    }
                }
                ("iptables-restore", "--noflush") => {
                    assert_eq!(args, ["--noflush", "--wait", "2"]);
                    backend.chains.push(stdin.unwrap().into());
                    if backend.fail_chain == backend.chains.len() {
                        bail!("controlled NAT transaction rejection");
                    }
                    backend.chain_rules = format!(
                        "-N OWNER_CHAIN\n{}\n",
                        stdin.unwrap().lines().filter(|line| line.starts_with("-A ")).collect::<Vec<_>>().join("\n")
                    );
                    if let Some(fault) = backend.drift_after_chain.take() {
                        backend.drift(fault);
                    }
                    if backend.post_chain_error == backend.chains.len() {
                        bail!("controlled NAT error after COMMIT");
                    }
                    Ok(String::new())
                }
                ("ipset", "list") => {
                    if backend.unreadable {
                        bail!("controlled inspection refusal");
                    }
                    if backend.missing_temporary && args[1] == "owner_routes_tmp" {
                        return Err(iptables::test_command_failure(
                            "ipset",
                            1,
                            "The set with the given name does not exist",
                        ));
                    }
                    Ok(format!(
                        "Name: {}\nType: hash:net\nHeader: family inet hashsize 1024 maxelem 65536\nMembers:\n{}",
                        args[1],
                        backend
                            .members
                            .iter()
                            .cloned()
                            .collect::<Vec<_>>()
                            .join("\n")
                    ))
                }
                ("ipset", "restore") => {
                    backend.set_restores += 1;
                    if backend.reject_set {
                        if let Some(fault) = backend.drift_after_rejection {
                            backend.drift(fault);
                        }
                        bail!("controlled pre-swap refusal");
                    }
                    backend.members = stdin
                        .unwrap()
                        .lines()
                        .filter(|line| line.starts_with("add "))
                        .map(|line| line.split_whitespace().nth(2).unwrap().to_string())
                        .collect();
                    if let Some(fault) = backend.drift_after_swap {
                        backend.drift(fault);
                    }
                    if backend.post_swap_error {
                        bail!("controlled post-swap destroy failure");
                    }
                    Ok(String::new())
                }
                _ => bail!("unexpected routing command: {program} {args:?}"),
            }
        })
    }

    fn owner_fixture() -> (AppConfig, RouteInventory, RouteInventory) {
        let config = AppConfig {
            settings: Settings {
                chain_name: "OWNER_CHAIN".into(),
                ipset_name: "owner_routes".into(),
                ..Settings::default()
            },
            targets: vec![TargetSpec::Simple("owner-target.invalid".into())],
            ..AppConfig::default()
        };
        let mut targets = RouteInventory::default();
        targets.apply(vec![(
            RouteSource::Domain("owner-target.invalid".into()),
            Ok(route_set(&["198.51.100.1"])),
        )]);
        let mut upstreams = RouteInventory::default();
        upstreams.apply(vec![(
            RouteSource::Upstream("old.invalid".into()),
            Ok(route_set(&["192.0.2.1"])),
        )]);
        ROUTING_BACKEND.with(|backend| {
            *backend.borrow_mut() = RoutingBackend {
                members: targets.entries(),
                chain_rules: format!(
                    "-N OWNER_CHAIN\n\
                     -A OWNER_CHAIN -d 127.0.0.0/8 -m comment --comment \"rust_proxy:v1:owner_routes\" -j RETURN\n\
                     -A OWNER_CHAIN -m mark --mark 0x52500001 -j RETURN\n\
                     -A OWNER_CHAIN -d 192.0.2.1/32 -p tcp -j RETURN\n\
                     -A OWNER_CHAIN -p tcp -m set --match-set owner_routes dst -j REDIRECT --to-ports {}\n",
                    config.settings.listen_port,
                ),
                ..RoutingBackend::default()
            }
        });
        (config, targets, upstreams)
    }

    fn next_owner_outcomes() -> (Vec<SourceOutcome>, Vec<SourceOutcome>) {
        (
            vec![(
                RouteSource::Domain("owner-target.invalid".into()),
                Ok(route_set(&["198.51.100.2"])),
            )],
            vec![(
                RouteSource::Upstream("new.invalid".into()),
                Ok(route_set(&["192.0.2.2"])),
            )],
        )
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn established_tcp_relay_continues_during_a_blocked_firewall_refresh() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        type SwapPause = (
            tokio::sync::oneshot::Sender<()>,
            std::sync::mpsc::Receiver<()>,
        );
        thread_local! {
            static SWAP: std::cell::RefCell<Option<SwapPause>> = const { std::cell::RefCell::new(None) };
        }
        fn paused_swap(program: &str, args: &[&str], payload: Option<&str>) -> Result<String> {
            if program == "ipset" && args == ["restore"] {
                let (started, release) = SWAP
                    .with(|pause| pause.take())
                    .context("unexpected second swap")?;
                let _ = started.send(());
                release
                    .recv_timeout(Duration::from_secs(5))
                    .context("tunnel could not run while the firewall owner awaited a helper")?;
            }
            routing_backend(program, args, payload)
        }
        async fn tcp_pair() -> Result<(TcpStream, TcpStream)> {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let (connected, (accepted, _)) = tokio::try_join!(
                TcpStream::connect(listener.local_addr()?),
                listener.accept()
            )?;
            Ok((connected, accepted))
        }
        let (mut client, mut downstream) = tcp_pair().await?;
        let (mut upstream, mut origin) = tcp_pair().await?;
        let relay = tokio::spawn(async move {
            tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await
        });
        let (started, paused) = tokio::sync::oneshot::channel();
        let (release, resume) = std::sync::mpsc::channel();
        let owner = tokio::spawn(async move {
            let (config, mut targets, mut upstreams) = owner_fixture();
            let (target_outcomes, upstream_outcomes) = next_owner_outcomes();
            let context = RoutingOwnerContext {
                state: Arc::new(StateStore::new_for_testing()),
                runtime: RuntimeState::new(None),
                self_exempt: Some(iptables::SelfExemption::Mark(iptables::DIRECT_BYPASS_MARK)),
                firewall_backend: Some(iptables::FirewallBackend::Legacy),
                test_mode: false,
                config_reader: DaemonConfigReader::new(),
            };
            SWAP.with(|pause| pause.replace(Some((started, resume))));
            iptables::with_test_spawn(paused_swap, || {
                context.commit_routes(
                    &config,
                    &mut targets,
                    &mut upstreams,
                    target_outcomes,
                    upstream_outcomes,
                )
            })
        });
        paused.await?;
        const PAYLOAD: &[u8] = b"already-connected\0\xff";
        let mut buffer = [0u8; PAYLOAD.len()];
        tokio::time::timeout(Duration::from_secs(3), async {
            client.write_all(PAYLOAD).await?;
            origin.read_exact(&mut buffer).await?;
            assert_eq!(&buffer, PAYLOAD);
            origin.write_all(&buffer).await?;
            client.read_exact(&mut buffer).await?;
            assert_eq!(&buffer, PAYLOAD);
            std::io::Result::Ok(())
        })
        .await
        .context("established relay stalled behind a synchronous firewall helper")??;
        release.send(())?;
        owner.await??;
        drop(client);
        drop(origin);
        assert_eq!(relay.await??, (PAYLOAD.len() as u64, PAYLOAD.len() as u64));
        Ok(())
    }

    #[test]
    fn startup_requires_complete_firewall_readback_after_successful_install() {
        for fault in [
            None,
            Some(RoutingDrift::Output),
            Some(RoutingDrift::Redirect),
            Some(RoutingDrift::Mark),
            Some(RoutingDrift::ExtraRule),
            Some(RoutingDrift::Exclusions),
            Some(RoutingDrift::Members),
            Some(RoutingDrift::TemporarySet),
            Some(RoutingDrift::BothBackends),
        ] {
            let (config, targets, upstreams) = owner_fixture();
            ROUTING_BACKEND.with(|backend| backend.borrow_mut().drift_after_chain = fault);
            let result = iptables::with_test_spawn(routing_backend, || {
                on_acquired_firewall(iptables::FirewallBackend::Legacy, |_| {
                    install_verified_startup_rules(
                        &config,
                        &targets.entries(),
                        &upstreams.entries(),
                        Some(iptables::SelfExemption::Mark(iptables::DIRECT_BYPASS_MARK)),
                    )
                })
            });
            ROUTING_BACKEND.with(|backend| {
                let backend = backend.borrow();
                assert_eq!(backend.chains.len(), 1);
                assert!(backend.chains[0].contains("-I OUTPUT 1 -j OWNER_CHAIN"));
            });
            if fault.is_some() {
                let error = result.unwrap_err();
                assert!(error.is::<RoutingCommitFatal>(), "{fault:?}: {error:#}");
            } else {
                result.unwrap();
            }
        }
    }

    #[test]
    fn routing_owner_refuses_live_drift_even_when_exclusions_do_not_change() -> Result<()> {
        for fault in [
            RoutingDrift::Output,
            RoutingDrift::Redirect,
            RoutingDrift::Mark,
            RoutingDrift::ExtraRule,
            RoutingDrift::Exclusions,
            RoutingDrift::Members,
            RoutingDrift::TemporarySet,
            RoutingDrift::BothBackends,
        ] {
            for changed_targets in [false, true] {
                let (config, mut targets, mut upstreams) = owner_fixture();
                let published = serde_json::to_value(targets.snapshot_inventory(&upstreams))?;
                let (live_chain, live_members) = ROUTING_BACKEND.with(|backend| {
                    let mut backend = backend.borrow_mut();
                    backend.drift(fault);
                    (backend.chain_rules.clone(), backend.members.clone())
                });
                let target_outcomes = vec![(
                    RouteSource::Domain("owner-target.invalid".into()),
                    Ok(route_set(&[if changed_targets {
                        "198.51.100.2"
                    } else {
                        "198.51.100.1"
                    }])),
                )];
                let upstream_outcomes = vec![(
                    RouteSource::Upstream("old.invalid".into()),
                    Ok(route_set(&["192.0.2.1"])),
                )];
                let error = iptables::with_test_spawn(routing_backend, || {
                    commit_owned_routing_generation(
                        &config,
                        &mut targets,
                        &mut upstreams,
                        target_outcomes,
                        upstream_outcomes,
                        Some(iptables::SelfExemption::Mark(iptables::DIRECT_BYPASS_MARK)),
                    )
                })
                .unwrap_err();
                assert!(
                    error.is::<RoutingCommitFatal>(),
                    "{fault:?}, changed_targets={changed_targets}: {error:#}"
                );
                assert_eq!(
                    serde_json::to_value(targets.snapshot_inventory(&upstreams))?,
                    published
                );
                ROUTING_BACKEND.with(|backend| {
                    let backend = backend.borrow();
                    assert!(backend.chains.is_empty());
                    assert_eq!(backend.set_restores, 0);
                    assert_eq!(backend.chain_rules, live_chain);
                    assert_eq!(backend.members, live_members);
                });
            }
        }
        Ok(())
    }

    #[test]
    fn routing_owner_verifies_complete_generation_after_successful_commands() -> Result<()> {
        for fault in [
            RoutingDrift::Output,
            RoutingDrift::Redirect,
            RoutingDrift::Mark,
            RoutingDrift::ExtraRule,
            RoutingDrift::Exclusions,
            RoutingDrift::Members,
            RoutingDrift::TemporarySet,
            RoutingDrift::BothBackends,
        ] {
            for changed_exclusions in [false, true] {
                let (config, mut targets, mut upstreams) = owner_fixture();
                let published = serde_json::to_value(targets.snapshot_inventory(&upstreams))?;
                ROUTING_BACKEND.with(|backend| {
                    backend.borrow_mut().drift_after_swap = Some(fault);
                });
                let (target_outcomes, mut upstream_outcomes) = next_owner_outcomes();
                if !changed_exclusions {
                    upstream_outcomes = vec![(
                        RouteSource::Upstream("old.invalid".into()),
                        Ok(route_set(&["192.0.2.1"])),
                    )];
                }
                let error = iptables::with_test_spawn(routing_backend, || {
                    commit_owned_routing_generation(
                        &config,
                        &mut targets,
                        &mut upstreams,
                        target_outcomes,
                        upstream_outcomes,
                        Some(iptables::SelfExemption::Mark(iptables::DIRECT_BYPASS_MARK)),
                    )
                })
                .unwrap_err();
                assert!(
                    error.is::<RoutingCommitFatal>(),
                    "{fault:?}, changed_exclusions={changed_exclusions}: {error:#}"
                );
                assert_eq!(
                    serde_json::to_value(targets.snapshot_inventory(&upstreams))?,
                    published,
                    "a successful helper must not publish an unverified generation"
                );
                ROUTING_BACKEND.with(|backend| {
                    let backend = backend.borrow();
                    assert_eq!(backend.chains.len(), usize::from(changed_exclusions));
                    assert_eq!(backend.set_restores, 1);
                });
            }
        }
        Ok(())
    }

    #[test]
    fn routing_owner_retains_only_verified_generations_after_a_rejected_swap() -> Result<()> {
        for fault in [RoutingDrift::Output, RoutingDrift::Redirect] {
            for changed_exclusions in [false, true] {
                let (config, mut targets, mut upstreams) = owner_fixture();
                let published = serde_json::to_value(targets.snapshot_inventory(&upstreams))?;
                ROUTING_BACKEND.with(|backend| {
                    let mut backend = backend.borrow_mut();
                    backend.reject_set = true;
                    backend.drift_after_rejection = Some(fault);
                });
                let (target_outcomes, mut upstream_outcomes) = next_owner_outcomes();
                if !changed_exclusions {
                    upstream_outcomes = vec![(
                        RouteSource::Upstream("old.invalid".into()),
                        Ok(route_set(&["192.0.2.1"])),
                    )];
                }
                let error = iptables::with_test_spawn(routing_backend, || {
                    commit_owned_routing_generation(
                        &config,
                        &mut targets,
                        &mut upstreams,
                        target_outcomes,
                        upstream_outcomes,
                        Some(iptables::SelfExemption::Mark(iptables::DIRECT_BYPASS_MARK)),
                    )
                })
                .unwrap_err();
                // A removed REDIRECT leaves an unrecognized partial generation.
                // Rollback must preserve that chain, and neither rollback nor
                // unchanged exclusions may reattach a detached OUTPUT jump.
                assert!(
                    error.is::<RoutingCommitFatal>(),
                    "{fault:?}, changed_exclusions={changed_exclusions}: {error:#}"
                );
                assert_eq!(
                    serde_json::to_value(targets.snapshot_inventory(&upstreams))?,
                    published
                );
                ROUTING_BACKEND.with(|backend| {
                    let backend = backend.borrow();
                    let expected_commits = match (changed_exclusions, fault) {
                        (false, _) => 0,
                        (true, RoutingDrift::Output) => 2,
                        (true, _) => 1,
                    };
                    assert_eq!(backend.chains.len(), expected_commits);
                    assert_eq!(backend.set_restores, 1);
                    assert_eq!(backend.members, targets.entries());
                    if fault == RoutingDrift::Redirect {
                        assert!(!backend.chain_rules.contains("-j REDIRECT"));
                        assert_eq!(
                            backend.chain_rules.contains("192.0.2.2"),
                            changed_exclusions
                        );
                        assert_eq!(
                            backend.chain_rules.contains("192.0.2.1"),
                            !changed_exclusions
                        );
                        assert!(!backend.missing_output);
                    } else {
                        assert!(backend.chain_rules.contains("-j REDIRECT"));
                        assert!(backend.chain_rules.contains("192.0.2.1"));
                        assert!(!backend.chain_rules.contains("192.0.2.2"));
                        assert!(backend.missing_output);
                    }
                });
            }
        }
        Ok(())
    }

    #[test]
    fn routing_owner_accepts_an_unchanged_complete_generation_without_writes() -> Result<()> {
        let (config, mut targets, mut upstreams) = owner_fixture();
        iptables::with_test_spawn(routing_backend, || {
            commit_owned_routing_generation(
                &config,
                &mut targets,
                &mut upstreams,
                vec![(
                    RouteSource::Domain("owner-target.invalid".into()),
                    Ok(route_set(&["198.51.100.1"])),
                )],
                vec![(
                    RouteSource::Upstream("old.invalid".into()),
                    Ok(route_set(&["192.0.2.1"])),
                )],
                Some(iptables::SelfExemption::Mark(iptables::DIRECT_BYPASS_MARK)),
            )
        })?;
        assert_eq!(targets.entries(), route_set(&["198.51.100.1"]));
        assert_eq!(upstreams.entries(), route_set(&["192.0.2.1"]));
        ROUTING_BACKEND.with(|backend| {
            let backend = backend.borrow();
            assert!(backend.chains.is_empty());
            assert_eq!(backend.set_restores, 0);
        });
        Ok(())
    }

    #[derive(Clone, Copy, Debug)]
    enum RoutingPause {
        BeforeSwap,
        AfterNat,
        AfterSwap,
        FinalReadback,
        Rollback,
    }

    thread_local! {
        static ROUTING_PAUSES: std::cell::RefCell<Vec<RoutingPause>> = const { std::cell::RefCell::new(Vec::new()) };
        static ROUTING_HELPER_PIDS: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
    }

    fn stalled_routing_backend(
        program: &str,
        args: &[&str],
        stdin: Option<&str>,
    ) -> Result<String> {
        let pause = ROUTING_PAUSES.with(|pauses| {
            let mut pauses = pauses.borrow_mut();
            let phase = pauses.first().copied()?;
            let should_pause = match phase {
                RoutingPause::BeforeSwap | RoutingPause::AfterSwap => {
                    program == "ipset" && args == ["restore"]
                }
                RoutingPause::AfterNat => {
                    program == "iptables-restore"
                        && args == ["--noflush", "--wait", "2"]
                        && ROUTING_BACKEND.with(|backend| backend.borrow().chains.is_empty())
                }
                RoutingPause::Rollback => {
                    program == "iptables-restore"
                        && args == ["--noflush", "--wait", "2"]
                        && ROUTING_BACKEND.with(|backend| backend.borrow().chains.len() == 1)
                }
                RoutingPause::FinalReadback => {
                    program == "iptables"
                        && args == ["-t", "nat", "-S", "OWNER_CHAIN"]
                        && ROUTING_BACKEND.with(|backend| backend.borrow().set_restores > 0)
                }
            };
            should_pause.then(|| pauses.remove(0))
        });
        let Some(pause) = pause else {
            return routing_backend(program, args, stdin);
        };
        if matches!(pause, RoutingPause::AfterNat | RoutingPause::AfterSwap) {
            routing_backend(program, args, stdin)?;
        }
        let pids = ROUTING_HELPER_PIDS.with(|path| path.borrow().clone().unwrap());
        // Use a real child and the actual command runner: only its inherited
        // transaction deadline can end this hang. No mock timeout generates
        // the error that drives the production read-back/rollback branches.
        iptables::test_real_spawn(
            "/bin/sh",
            &[
                "-c",
                r#"printf '%s\n' "$$" >> "$1"; exec sleep 60"#,
                "rust-proxy-routing-test",
                pids.to_str().unwrap(),
            ],
        )
    }

    fn assert_routing_helpers_reaped(pids: &std::path::Path, expected: usize) {
        let pids: Vec<libc::pid_t> = std::fs::read_to_string(pids)
            .unwrap()
            .lines()
            .map(|line| line.parse().unwrap())
            .collect();
        assert_eq!(pids.len(), expected);
        for pid in pids {
            let mut status = 0;
            // SAFETY: the PID came from our own child; status is writable and
            // WNOHANG prevents waiting if the command runner failed to reap it.
            assert_eq!(
                unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) },
                -1
            );
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::ECHILD)
            );
        }
    }

    #[test]
    fn routing_deadline_recovers_real_timed_out_mutations_and_readback() -> Result<()> {
        for (pause, committed) in [
            (RoutingPause::BeforeSwap, false),
            (RoutingPause::AfterNat, true),
            (RoutingPause::AfterSwap, true),
            (RoutingPause::FinalReadback, true),
        ] {
            let directory = tempfile::tempdir()?;
            let pids = directory.path().join("routing-helper-pids");
            ROUTING_HELPER_PIDS.with(|path| *path.borrow_mut() = Some(pids.clone()));
            ROUTING_PAUSES.with(|pauses| *pauses.borrow_mut() = vec![pause]);
            let (config, mut targets, mut upstreams) = owner_fixture();
            let (target_outcomes, upstream_outcomes) = next_owner_outcomes();
            let started = std::time::Instant::now();
            let result = iptables::with_test_spawn(stalled_routing_backend, || {
                let mut budget = iptables::RoutingTransactionBudget::with_limits(
                    Duration::from_millis(500),
                    Duration::from_millis(500),
                );
                commit_owned_routing_generation_with_budget(
                    &config,
                    &mut targets,
                    &mut upstreams,
                    target_outcomes,
                    upstream_outcomes,
                    Some(iptables::SelfExemption::Mark(iptables::DIRECT_BYPASS_MARK)),
                    &mut budget,
                )
            });
            assert!(started.elapsed() < Duration::from_secs(3), "{pause:?}");
            if committed {
                result?;
                assert_eq!(targets.entries(), route_set(&["198.51.100.2"]));
                assert_eq!(upstreams.entries(), route_set(&["192.0.2.2"]));
            } else {
                let error = result.unwrap_err();
                assert!(!error.is::<RoutingCommitFatal>(), "{error:#}");
                assert_eq!(targets.entries(), route_set(&["198.51.100.1"]));
                assert_eq!(upstreams.entries(), route_set(&["192.0.2.1"]));
            }
            // Inspect both kernel halves with the production verifier after
            // the deadline scope ends; an error alone does not prove rollback.
            iptables::with_test_spawn(routing_backend, || {
                verify_owned_routing_generation(
                    &config,
                    &targets.entries(),
                    &upstreams.entries(),
                    Some(iptables::SelfExemption::Mark(iptables::DIRECT_BYPASS_MARK)),
                )
            })?;
            ROUTING_BACKEND.with(|backend| {
                let backend = backend.borrow();
                assert_eq!(backend.chains.len(), if committed { 1 } else { 2 });
                assert_eq!(backend.members, targets.entries());
            });
            assert_routing_helpers_reaped(&pids, 1);
            ROUTING_PAUSES.with(|pauses| assert!(pauses.borrow().is_empty()));
        }
        Ok(())
    }

    #[test]
    fn routing_deadline_failed_rollback_never_publishes_mixed_state() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let pids = directory.path().join("routing-helper-pids");
        ROUTING_HELPER_PIDS.with(|path| *path.borrow_mut() = Some(pids.clone()));
        ROUTING_PAUSES.with(|pauses| {
            *pauses.borrow_mut() = vec![RoutingPause::BeforeSwap, RoutingPause::Rollback];
        });
        let (config, mut targets, mut upstreams) = owner_fixture();
        let (target_outcomes, upstream_outcomes) = next_owner_outcomes();
        let started = std::time::Instant::now();
        let error = iptables::with_test_spawn(stalled_routing_backend, || {
            let mut budget = iptables::RoutingTransactionBudget::with_limits(
                Duration::from_millis(500),
                Duration::from_millis(500),
            );
            commit_owned_routing_generation_with_budget(
                &config,
                &mut targets,
                &mut upstreams,
                target_outcomes,
                upstream_outcomes,
                Some(iptables::SelfExemption::Mark(iptables::DIRECT_BYPASS_MARK)),
                &mut budget,
            )
        })
        .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(error.is::<RoutingCommitFatal>(), "{error:#}");
        assert_eq!(targets.entries(), route_set(&["198.51.100.1"]));
        assert_eq!(upstreams.entries(), route_set(&["192.0.2.1"]));
        ROUTING_BACKEND.with(|backend| {
            let backend = backend.borrow();
            assert_eq!(backend.chains.len(), 1, "rollback timed out before COMMIT");
            assert!(backend.chain_rules.contains("192.0.2.2"));
            assert_eq!(backend.members, targets.entries());
        });
        assert_routing_helpers_reaped(&pids, 2);
        ROUTING_PAUSES.with(|pauses| assert!(pauses.borrow().is_empty()));
        Ok(())
    }

    #[test]
    fn routing_owner_reconciles_exclusions_and_target_publication() -> Result<()> {
        let (config, mut targets, mut upstreams) = owner_fixture();
        let (target_outcomes, upstream_outcomes) = next_owner_outcomes();
        iptables::with_test_spawn(routing_backend, || {
            commit_owned_routing_generation(
                &config,
                &mut targets,
                &mut upstreams,
                target_outcomes,
                upstream_outcomes,
                Some(iptables::SelfExemption::Mark(iptables::DIRECT_BYPASS_MARK)),
            )
        })?;
        assert_eq!(targets.entries(), route_set(&["198.51.100.2"]));
        assert_eq!(upstreams.entries(), route_set(&["192.0.2.2"]));
        ROUTING_BACKEND.with(|backend| {
            let backend = backend.borrow();
            assert_eq!(backend.chains.len(), 1);
            let chain = &backend.chains[0];
            assert!(chain.starts_with("*nat\n-D OWNER_CHAIN "));
            assert!(!chain.contains(":OWNER_CHAIN "));
            assert!(!chain.contains("-F OWNER_CHAIN"));
            assert!(chain.contains("-D OWNER_CHAIN -d 192.0.2.1/32 -p tcp -j RETURN"));
            assert!(chain.contains("-A OWNER_CHAIN -p tcp -d 192.0.2.2 -j RETURN"));
            assert!(!chain
                .lines()
                .any(|line| line.starts_with("-A ") && line.contains("192.0.2.1")));
            assert!(!chain.contains("OUTPUT"));
            assert!(chain.ends_with("\nCOMMIT\n"));
            assert_eq!(backend.members, targets.entries());
        });
        Ok(())
    }

    #[test]
    fn routing_owner_rolls_back_exclusions_only_before_an_uncommitted_swap() {
        for failed_rollback in [false, true] {
            let (config, mut targets, mut upstreams) = owner_fixture();
            ROUTING_BACKEND.with(|backend| {
                let mut backend = backend.borrow_mut();
                backend.reject_set = true;
                backend.fail_chain = if failed_rollback { 2 } else { 0 };
            });
            let (target_outcomes, upstream_outcomes) = next_owner_outcomes();
            let result = iptables::with_test_spawn(routing_backend, || {
                commit_owned_routing_generation(
                    &config,
                    &mut targets,
                    &mut upstreams,
                    target_outcomes,
                    upstream_outcomes,
                    Some(iptables::SelfExemption::Mark(iptables::DIRECT_BYPASS_MARK)),
                )
            });
            assert!(result.is_err());
            assert_eq!(
                result.unwrap_err().is::<RoutingCommitFatal>(),
                failed_rollback
            );
            assert_eq!(targets.entries(), route_set(&["198.51.100.1"]));
            assert_eq!(upstreams.entries(), route_set(&["192.0.2.1"]));
            ROUTING_BACKEND.with(|backend| {
                let backend = backend.borrow();
                assert_eq!(backend.chains.len(), 2);
                assert!(backend.chains[1].contains("-d 192.0.2.1 -j RETURN"));
                assert_eq!(backend.members, targets.entries());
            });
        }
    }

    #[test]
    fn routing_owner_rejects_lost_ownership_even_when_live_members_match() {
        let (config, mut targets, mut upstreams) = owner_fixture();
        let target_outcomes = vec![(
            RouteSource::Domain("owner-target.invalid".into()),
            Ok(targets.entries()),
        )];
        let upstream_outcomes = vec![(
            RouteSource::Upstream("old.invalid".into()),
            Ok(upstreams.entries()),
        )];
        ROUTING_BACKEND.with(|backend| backend.borrow_mut().chain_rules.clear());
        let error = iptables::with_test_spawn(routing_backend, || {
            commit_owned_routing_generation(
                &config,
                &mut targets,
                &mut upstreams,
                target_outcomes,
                upstream_outcomes,
                Some(iptables::SelfExemption::Mark(iptables::DIRECT_BYPASS_MARK)),
            )
        })
        .unwrap_err();
        assert!(error.is::<RoutingCommitFatal>(), "{error:#}");
        assert!(
            error.to_string().contains("complete owned chain"),
            "{error:#}"
        );
        // The complete-generation preflight rejects lost ownership before
        // either the NAT transaction or an ipset mutation can be attempted.
        ROUTING_BACKEND.with(|backend| {
            let backend = backend.borrow();
            assert!(backend.chains.is_empty());
            assert_eq!(backend.set_restores, 0);
            assert_eq!(backend.members, targets.entries());
        });
    }

    #[test]
    fn routing_owner_recognizes_a_committed_swap_despite_final_destroy_failure() -> Result<()> {
        let (config, mut targets, mut upstreams) = owner_fixture();
        ROUTING_BACKEND.with(|backend| backend.borrow_mut().post_swap_error = true);
        let (target_outcomes, upstream_outcomes) = next_owner_outcomes();
        iptables::with_test_spawn(routing_backend, || {
            commit_owned_routing_generation(
                &config,
                &mut targets,
                &mut upstreams,
                target_outcomes,
                upstream_outcomes,
                Some(iptables::SelfExemption::Mark(iptables::DIRECT_BYPASS_MARK)),
            )
        })?;
        assert_eq!(targets.entries(), route_set(&["198.51.100.2"]));
        assert_eq!(upstreams.entries(), route_set(&["192.0.2.2"]));
        ROUTING_BACKEND.with(|backend| assert_eq!(backend.borrow().chains.len(), 1));
        Ok(())
    }

    #[test]
    fn routing_owner_reconciles_nat_errors_before_and_after_commit() -> Result<()> {
        for committed in [false, true] {
            let (config, mut targets, mut upstreams) = owner_fixture();
            ROUTING_BACKEND.with(|backend| {
                let mut backend = backend.borrow_mut();
                if committed {
                    backend.post_chain_error = 1;
                } else {
                    backend.fail_chain = 1;
                }
            });
            let (target_outcomes, upstream_outcomes) = next_owner_outcomes();
            let result = iptables::with_test_spawn(routing_backend, || {
                commit_owned_routing_generation(
                    &config,
                    &mut targets,
                    &mut upstreams,
                    target_outcomes,
                    upstream_outcomes,
                    Some(iptables::SelfExemption::Mark(iptables::DIRECT_BYPASS_MARK)),
                )
            });
            if committed {
                result?;
                assert_eq!(targets.entries(), route_set(&["198.51.100.2"]));
                assert_eq!(upstreams.entries(), route_set(&["192.0.2.2"]));
            } else {
                let error = result.unwrap_err();
                assert!(!error.is::<RoutingCommitFatal>(), "{error:#}");
                assert_eq!(targets.entries(), route_set(&["198.51.100.1"]));
                assert_eq!(upstreams.entries(), route_set(&["192.0.2.1"]));
            }
            ROUTING_BACKEND.with(|backend| {
                let backend = backend.borrow();
                assert_eq!(backend.chains.len(), 1);
                assert_eq!(backend.members, targets.entries());
                assert!(backend.chain_rules.contains(if committed {
                    "192.0.2.2"
                } else {
                    "192.0.2.1"
                }));
            });
        }
        Ok(())
    }

    #[test]
    fn routing_owner_reconciles_nat_commit_errors_with_rejected_target_swap() {
        // Either the initial NAT commit or its rollback can report failure
        // after succeeding. A failed target swap still retains both old halves.
        for ambiguous_commit in [1, 2] {
            let (config, mut targets, mut upstreams) = owner_fixture();
            ROUTING_BACKEND.with(|backend| {
                let mut backend = backend.borrow_mut();
                backend.post_chain_error = ambiguous_commit;
                backend.reject_set = true;
            });
            let (target_outcomes, upstream_outcomes) = next_owner_outcomes();
            let error = iptables::with_test_spawn(routing_backend, || {
                commit_owned_routing_generation(
                    &config,
                    &mut targets,
                    &mut upstreams,
                    target_outcomes,
                    upstream_outcomes,
                    Some(iptables::SelfExemption::Mark(iptables::DIRECT_BYPASS_MARK)),
                )
            })
            .unwrap_err();
            assert!(!error.is::<RoutingCommitFatal>(), "{error:#}");
            assert_eq!(targets.entries(), route_set(&["198.51.100.1"]));
            assert_eq!(upstreams.entries(), route_set(&["192.0.2.1"]));
            ROUTING_BACKEND.with(|backend| {
                let backend = backend.borrow();
                assert_eq!(backend.chains.len(), 2);
                assert_eq!(backend.members, targets.entries());
                assert!(backend.chain_rules.contains("192.0.2.1"));
                assert!(!backend.chain_rules.contains("192.0.2.2"));
            });
        }
    }

    #[test]
    fn routing_owner_rejects_indeterminate_nat_publication_and_rollback() {
        for rollback in [false, true] {
            for fault in ["unreadable", "unknown-rule", "missing-output"] {
                let (config, mut targets, mut upstreams) = owner_fixture();
                ROUTING_BACKEND.with(|backend| {
                    let mut backend = backend.borrow_mut();
                    backend.post_chain_error = if rollback { 2 } else { 1 };
                    backend.reject_set = rollback;
                    backend.unreadable_chain = fault == "unreadable";
                    backend.unknown_chain = fault == "unknown-rule";
                    backend.missing_output_after_chain = fault == "missing-output";
                });
                let (target_outcomes, upstream_outcomes) = next_owner_outcomes();
                let error = iptables::with_test_spawn(routing_backend, || {
                    commit_owned_routing_generation(
                        &config,
                        &mut targets,
                        &mut upstreams,
                        target_outcomes,
                        upstream_outcomes,
                        Some(iptables::SelfExemption::Mark(iptables::DIRECT_BYPASS_MARK)),
                    )
                })
                .unwrap_err();
                assert!(
                    error.is::<RoutingCommitFatal>(),
                    "rollback {rollback}, fault {fault}: {error:#}"
                );
                assert_eq!(targets.entries(), route_set(&["198.51.100.1"]));
                assert_eq!(upstreams.entries(), route_set(&["192.0.2.1"]));
            }
        }
    }

    #[test]
    fn routing_owner_refuses_unknown_commit_state_and_unsafe_unmarked_retirement() {
        for unreadable in [false, true] {
            let (config, mut targets, mut upstreams) = owner_fixture();
            if unreadable {
                ROUTING_BACKEND.with(|backend| {
                    let mut backend = backend.borrow_mut();
                    backend.unreadable = true;
                    backend.reject_set = true;
                });
            } else {
                // The retirement policy is tested against an actually
                // unmarked applied generation, not a mismatched fixture.
                ROUTING_BACKEND.with(|backend| backend.borrow_mut().drift(RoutingDrift::Mark));
            }
            let (target_outcomes, upstream_outcomes) = next_owner_outcomes();
            let exemption =
                unreadable.then_some(iptables::SelfExemption::Mark(iptables::DIRECT_BYPASS_MARK));
            let error = iptables::with_test_spawn(routing_backend, || {
                commit_owned_routing_generation(
                    &config,
                    &mut targets,
                    &mut upstreams,
                    target_outcomes,
                    upstream_outcomes,
                    exemption,
                )
            })
            .unwrap_err();
            assert_eq!(error.is::<RoutingCommitFatal>(), unreadable);
            assert_eq!(targets.entries(), route_set(&["198.51.100.1"]));
            assert_eq!(upstreams.entries(), route_set(&["192.0.2.1"]));
            if !unreadable {
                ROUTING_BACKEND.with(|backend| assert!(backend.borrow().chains.is_empty()));
            }
        }
    }

    #[test]
    fn upstream_outages_retain_per_host_entries_but_unknown_hosts_refuse_generation() -> Result<()>
    {
        let (_, _, previous) = owner_fixture();
        let (retained, entries) = stage_upstream_outcomes(
            &previous,
            vec![(
                RouteSource::Upstream("old.invalid".into()),
                Err(anyhow::anyhow!("resolver outage")),
            )],
            None,
            false,
        )?;
        assert_eq!(entries, route_set(&["192.0.2.1"]));
        assert!(
            retained.sources[&RouteSource::Upstream("old.invalid".into())]
                .last_error
                .is_some()
        );
        assert!(stage_upstream_outcomes(
            &previous,
            vec![(
                RouteSource::Upstream("new.invalid".into()),
                Err(anyhow::anyhow!("resolver outage"))
            )],
            None,
            false,
        )
        .is_err());
        let report = dns::DnsResolutionReport {
            resolved: vec![("ipv6.invalid".into(), vec!["::1".parse()?])],
            observations: vec![routing::SourceObservation::now()],
            failed: vec![],
            total_domains: 1,
            elapsed: Duration::ZERO,
        };
        let (ipv6, exclusions) = stage_upstream_outcomes(
            &previous,
            upstream_outcomes_from_report(vec!["ipv6.invalid".into()], &report),
            None,
            false,
        )?;
        assert!(exclusions.is_empty());
        assert_eq!(ipv6.sources.len(), 1);
        assert!(ipv6
            .sources
            .values()
            .all(|source| source.last_error.is_none()));
        Ok(())
    }

    #[test]
    fn partial_upstream_discovery_requires_verified_independent_bypass() -> Result<()> {
        for (exemption, test_mode, accepted) in [
            (None, false, false),
            (Some(iptables::SelfExemption::Mark(0)), false, false),
            (
                Some(iptables::SelfExemption::Mark(iptables::DIRECT_BYPASS_MARK)),
                false,
                true,
            ),
            (None, true, true),
        ] {
            let failed = RouteSource::Upstream("admission-backup.invalid".into());
            let result = stage_upstream_outcomes(
                &RouteInventory::default(),
                vec![
                    (
                        RouteSource::Upstream("working.invalid".into()),
                        Ok(route_set(&["192.0.2.8"])),
                    ),
                    (
                        failed.clone(),
                        Err(anyhow::anyhow!("controlled DNS failure")),
                    ),
                ],
                exemption,
                test_mode,
            );
            assert_eq!(result.is_ok(), accepted);
            if accepted {
                let (inventory, entries) = result?;
                assert_eq!(entries, route_set(&["192.0.2.8"]));
                let source = &inventory.sources[&failed];
                assert!(source.entries.is_empty());
                assert!(source.last_success_at.is_none());
                assert!(source.last_error.is_some());
                let snapshot = inventory
                    .snapshot_sources()
                    .into_iter()
                    .find(|source| source.source == failed.label())
                    .expect("failed source provenance must remain published");
                assert!(snapshot.stale);
                assert_eq!(snapshot.entry_count, 0);
                assert!(snapshot.last_success_at.is_none());
            }
            // Independent bypass is a socket-safety guarantee, not a claim
            // that an entirely unresolved pool provides usable service.
            assert!(stage_upstream_outcomes(
                &RouteInventory::default(),
                vec![(failed, Err(anyhow::anyhow!("controlled DNS failure")))],
                exemption,
                test_mode,
            )
            .is_err());
        }
        Ok(())
    }

    #[test]
    fn marked_routing_refresh_keeps_working_routes_when_a_new_backup_cannot_resolve() -> Result<()>
    {
        for marked in [false, true] {
            let (config, mut targets, mut upstreams) = owner_fixture();
            if !marked {
                ROUTING_BACKEND.with(|backend| backend.borrow_mut().drift(RoutingDrift::Mark));
            }
            let failed = RouteSource::Upstream("refresh-backup.invalid".into());
            let result = iptables::with_test_spawn(routing_backend, || {
                commit_owned_routing_generation(
                    &config,
                    &mut targets,
                    &mut upstreams,
                    vec![(
                        RouteSource::Domain("owner-target.invalid".into()),
                        Ok(route_set(&["198.51.100.2"])),
                    )],
                    vec![
                        (
                            RouteSource::Upstream("old.invalid".into()),
                            Ok(route_set(&["192.0.2.1"])),
                        ),
                        (
                            failed.clone(),
                            Err(anyhow::anyhow!("controlled DNS failure")),
                        ),
                    ],
                    marked.then_some(iptables::SelfExemption::Mark(iptables::DIRECT_BYPASS_MARK)),
                )
            });
            if marked {
                result?;
                assert_eq!(targets.entries(), route_set(&["198.51.100.2"]));
                let source = &upstreams.sources[&failed];
                assert!(source.entries.is_empty());
                assert!(source.last_success_at.is_none());
                assert!(source.last_error.is_some());
            } else {
                assert!(result.is_err());
                assert_eq!(targets.entries(), route_set(&["198.51.100.1"]));
                assert!(!upstreams.sources.contains_key(&failed));
            }
            assert_eq!(upstreams.entries(), route_set(&["192.0.2.1"]));
            ROUTING_BACKEND.with(|backend| {
                assert_eq!(backend.borrow().members, targets.entries());
            });
        }
        Ok(())
    }

    #[test]
    fn mapped_ipv6_upstreams_receive_their_ipv4_nat_exclusions() -> Result<()> {
        let host = "mapped-upstream.invalid".to_string();
        let report = dns::DnsResolutionReport {
            resolved: vec![(
                host.clone(),
                vec![
                    "::ffff:192.0.2.8".parse()?,
                    "192.0.2.8".parse()?,
                    "2001:db8::8".parse()?,
                ],
            )],
            observations: vec![routing::SourceObservation::now()],
            failed: Vec::new(),
            total_domains: 1,
            elapsed: Duration::ZERO,
        };
        let (inventory, exclusions) = stage_upstream_outcomes(
            &RouteInventory::default(),
            upstream_outcomes_from_report(vec![host.clone()], &report),
            None,
            false,
        )?;
        assert_eq!(exclusions, route_set(&["192.0.2.8"]));
        let source = &inventory.sources[&RouteSource::Upstream(host)];
        assert_eq!(source.entries, exclusions);
        assert!(source.last_success_at.is_some());
        assert!(source.last_error.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn dns_route_outcomes_preserve_duplicate_requests_and_mapped_targets() -> Result<()> {
        let domains = [
            "mapped.test",
            "empty.test",
            "missing.test",
            "failed.test",
            "mapped.test",
        ];
        let config = AppConfig {
            targets: domains
                .iter()
                .map(|name| TargetSpec::Simple((*name).into()))
                .collect(),
            settings: Settings {
                include_aws_ip_ranges: false,
                include_cloudflare_ip_ranges: false,
                include_google_ip_ranges: false,
                ..Settings::default()
            },
            ..AppConfig::default()
        };
        let mut observations = [routing::SourceObservation::now(); 4];
        for (index, observed) in observations.iter_mut().enumerate() {
            observed.at -= chrono::Duration::seconds(index as i64);
        }
        let report = dns::DnsResolutionReport {
            resolved: vec![
                ("empty.test".into(), Vec::new()),
                (
                    "mapped.test".into(),
                    vec!["::ffff:192.0.2.8".parse()?, "2001:db8::8".parse()?],
                ),
                ("mapped.test".into(), vec!["192.0.2.9".parse()?]),
                ("empty.test".into(), vec!["192.0.2.10".parse()?]),
            ],
            observations: observations.to_vec(),
            failed: vec![
                ("failed.test".into(), "first diagnostic".into()),
                ("mapped.test".into(), "later failure".into()),
                ("failed.test".into(), "later failure".into()),
            ],
            total_domains: 7,
            elapsed: Duration::ZERO,
        };
        let hosts = domains.iter().map(|host| (*host).to_string()).collect();
        let upstreams = upstream_outcomes_from_report(hosts, &report);
        let targets = target_source_outcomes_with_resolver(&config, |lookups| async move {
            assert_eq!(
                lookups,
                ["mapped.test", "empty.test", "missing.test", "failed.test"]
            );
            report
        })
        .await;
        for (index, name) in domains.iter().enumerate() {
            assert_eq!(
                upstreams.outcomes[index].0,
                RouteSource::Upstream((*name).into())
            );
            assert_eq!(
                targets.outcomes[index].0,
                RouteSource::Domain((*name).into())
            );
        }
        let mapped = route_set(&["192.0.2.8"]);
        for index in [0, 4] {
            assert_eq!(targets.outcomes[index].1.as_ref().unwrap(), &mapped);
            assert_eq!(upstreams.outcomes[index].1.as_ref().unwrap(), &mapped);
        }
        let nonempty = route_set(&["192.0.2.10"]);
        assert_eq!(upstreams.outcomes[1].1.as_ref().unwrap(), &nonempty);
        assert!(targets.outcomes[1].1.as_ref().unwrap().is_empty());
        assert_eq!(
            targets.outcomes[2].1.as_ref().unwrap_err().to_string(),
            "DNS lookup failed for missing.test: missing resolution outcome"
        );
        assert_eq!(
            targets.outcomes[3].1.as_ref().unwrap_err().to_string(),
            "DNS lookup failed for failed.test: first diagnostic"
        );
        assert!(upstreams.outcomes[2].1.is_err() && upstreams.outcomes[3].1.is_err());
        for source in [
            RouteSource::Domain("mapped.test".into()),
            RouteSource::Upstream("mapped.test".into()),
        ] {
            let observed = targets
                .observations
                .get(&source)
                .or_else(|| upstreams.observations.get(&source));
            assert_eq!(observed, Some(&observations[1]));
        }
        assert_eq!(
            targets.observations[&RouteSource::Domain("empty.test".into())],
            observations[0]
        );
        assert_eq!(
            upstreams.observations[&RouteSource::Upstream("empty.test".into())],
            observations[3]
        );
        Ok(())
    }

    #[tokio::test]
    async fn source_publication_retains_dns_and_feed_completion_clocks() -> Result<()> {
        let config = AppConfig {
            targets: vec![TargetSpec::Simple("observed-source.test".into())],
            settings: Settings {
                ipset_name: "controlled_routes".into(),
                include_aws_ip_ranges: false,
                include_cloudflare_ip_ranges: true,
                include_google_ip_ranges: false,
                ..Settings::default()
            },
            ..AppConfig::default()
        };
        let (completed, completion) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        let gathering = target_source_outcomes_with_fetchers(
            &config,
            |lookups| async move {
                // Supply a deterministic local answer through the real DNS
                // collector, then hold its batch behind another source.
                let mut report = dns::resolve_parallel(&["198.51.100.7".into()]).await;
                report.resolved[0].0 = lookups[0].clone();
                completed.send(report.observations[0]).unwrap();
                released.await.unwrap();
                report
            },
            |provider| async move {
                assert_eq!(provider, "cloudflare");
                Ok(route_set(&["203.0.113.0/24"]))
            },
        );
        tokio::pin!(gathering);
        assert!(futures::poll!(&mut gathering).is_pending());
        let dns_observed = tokio::time::timeout(Duration::from_secs(2), completion).await??;
        tokio::time::sleep(Duration::from_millis(20)).await;
        let before_publication = routing::SourceObservation::now();
        release.send(()).unwrap();
        let outcomes = tokio::time::timeout(Duration::from_secs(2), gathering).await?;
        let domain = RouteSource::Domain("observed-source.test".into());
        let provider = RouteSource::Provider("cloudflare");
        let feed_observed = outcomes.observations[&provider];
        assert_eq!(outcomes.observations[&domain], dns_observed);
        assert!(dns_observed.monotonic < before_publication.monotonic);
        assert!(feed_observed.monotonic < before_publication.monotonic);

        let mut inventory = RouteInventory::default();
        ROUTE_RESTORES.with(|records| records.borrow_mut().clear());
        let count = iptables::with_test_spawn(capture_route_commands, || {
            commit_target_outcomes(&config, &mut inventory, outcomes)
        })?;
        assert_eq!(count, 2);
        for (source, observed) in [(domain, dns_observed), (provider, feed_observed)] {
            let applied = &inventory.sources[&source];
            assert_eq!(applied.last_success_at, Some(observed.at));
            assert_eq!(applied.last_success_boot_nanos, observed.boot_nanos);
            assert!(applied.last_error.is_none());
        }
        ROUTE_RESTORES.with(|records| {
            let records = records.borrow();
            assert_eq!(records.len(), 1);
            assert!(records[0].contains("add controlled_routes_tmp 198.51.100.7 -exist"));
            assert!(records[0].contains("add controlled_routes_tmp 203.0.113.0/24 -exist"));
        });
        Ok(())
    }

    #[test]
    fn newly_published_old_answers_cannot_restart_the_recovery_allowance() -> Result<()> {
        for age in [60, 300, 301] {
            let (mut config, _, failed, _) = restart_test_fixture();
            config.settings.ipset_name = "controlled_routes".into();
            let observed = routing::SourceObservation {
                at: chrono::Utc::now() - chrono::Duration::seconds(age),
                boot_nanos: Some(5_000_000_000),
                monotonic: std::time::Instant::now(),
            };
            let mut target_outcomes = SourceOutcomes::default();
            target_outcomes.push(
                RouteSource::Domain("restart-target.invalid".into()),
                Ok(route_set(&["198.51.100.20"])),
                Some(observed),
            );
            target_outcomes.push(
                RouteSource::Provider("cloudflare"),
                Ok(route_set(&["203.0.113.0/24"])),
                Some(observed),
            );
            let mut upstream_outcomes = SourceOutcomes::default();
            upstream_outcomes.push(
                RouteSource::Upstream("restart-proxy.invalid".into()),
                Ok(route_set(&["203.0.113.10"])),
                Some(observed),
            );
            let mut targets = RouteInventory::default();
            iptables::with_test_spawn(capture_route_commands, || {
                commit_target_outcomes(&config, &mut targets, target_outcomes)
            })?;
            let (upstreams, _) = stage_upstream_outcomes(
                &RouteInventory::default(),
                upstream_outcomes,
                None,
                false,
            )?;
            let sources: Vec<_> = targets
                .snapshot_sources()
                .into_iter()
                .chain(upstreams.snapshot_sources())
                .collect();
            assert!(sources.iter().all(|source| {
                source.last_success_at == Some(observed.at)
                    && source.last_success_boot_nanos == observed.boot_nanos
            }));
            let published_at = chrono::Utc::now();
            let (restored_targets, restored_upstreams) = restore_restart_sources(
                &config,
                &config,
                &targets.snapshot_inventory(&upstreams),
                &failed,
                |success| published_at.signed_duration_since(success).to_std().ok(),
                |success| {
                    sources
                        .iter()
                        .find(|source| source.last_success_at == Some(success))
                        .and_then(|source| source.last_success_boot_nanos)
                },
            )?;
            if age < 300 {
                assert_eq!(restored_targets.sources.len(), 2);
                assert_eq!(restored_upstreams.sources.len(), 1);
            } else {
                assert!(restored_targets.sources.is_empty());
                assert!(restored_upstreams.sources.is_empty());
                assert!(stage_target_outcomes(
                    &config,
                    &restored_targets,
                    restart_failed_outcomes(
                        failed
                            .iter()
                            .filter(|source| !matches!(source, RouteSource::Upstream(_)))
                            .cloned()
                    ),
                )
                .is_err());
                assert!(stage_upstream_outcomes(
                    &restored_upstreams,
                    restart_failed_outcomes([RouteSource::Upstream(
                        "restart-proxy.invalid".into()
                    )]),
                    None,
                    false,
                )
                .is_err());
            }
        }
        Ok(())
    }

    struct RouteLogWriter(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for RouteLogWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn controlled_total_dns_failure_retains_ipset_entries_warning_and_metric() {
        let config = AppConfig {
            targets: vec![TargetSpec::Simple("controlled-refresh.invalid".into())],
            settings: Settings {
                ipset_name: "controlled_routes".into(),
                include_aws_ip_ranges: false,
                include_cloudflare_ip_ranges: false,
                include_google_ip_ranges: false,
                ..Settings::default()
            },
            ..AppConfig::default()
        };
        let mut inventory = RouteInventory::default();
        ROUTE_RESTORES.with(|records| records.borrow_mut().clear());
        let first = target_source_outcomes_with_resolver(&config, |domains| async move {
            dns::DnsResolutionReport {
                resolved: vec![(domains[0].clone(), vec!["198.51.100.7".parse().unwrap()])],
                observations: vec![routing::SourceObservation::now()],
                failed: vec![],
                total_domains: 1,
                elapsed: Duration::ZERO,
            }
        })
        .await;
        iptables::with_test_spawn(capture_route_commands, || {
            commit_target_outcomes(&config, &mut inventory, first)
        })
        .unwrap();
        let failed = target_source_outcomes_with_resolver(&config, |domains| async move {
            dns::DnsResolutionReport {
                resolved: vec![],
                observations: vec![],
                failed: vec![(domains[0].clone(), "controlled resolver outage".into())],
                total_domains: 1,
                elapsed: Duration::ZERO,
            }
        })
        .await;
        let logs = Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || RouteLogWriter(writer.clone()))
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            iptables::with_test_spawn(capture_route_commands, || {
                commit_target_outcomes(&config, &mut inventory, failed)
            })
            .unwrap();
        });
        ROUTE_RESTORES.with(|records| {
            let records = records.borrow();
            assert_eq!(records.len(), 2);
            assert_eq!(
                records[0], records[1],
                "failed DNS must not empty the live set"
            );
            assert!(records[1].contains("add controlled_routes_tmp 198.51.100.7 -exist"));
        });
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        assert!(
            logs.contains("Routing source failed; retaining its last-good entries"),
            "{logs}"
        );
        assert!(logs.contains("controlled resolver outage"), "{logs}");
        assert_eq!(
            metrics::ROUTE_SOURCE_STALE
                .with_label_values(&["dns:controlled-refresh.invalid"])
                .get(),
            1.0
        );
    }

    #[test]
    fn applied_inventory_tracks_committed_refresh_retention_and_feed_removal() -> Result<()> {
        fn source<'a>(
            inventory: &'a routing::AppliedRouteInventory,
            name: &str,
        ) -> &'a routing::RouteSourceInventory {
            inventory
                .sources
                .iter()
                .find(|source| source.source == name)
                .expect("committed source must be published")
        }

        fn assert_exclusions(inventory: &routing::AppliedRouteInventory) {
            let upstream = source(inventory, "upstream:inventory-proxy.invalid");
            assert_eq!(upstream.kind, routing::RouteSourceKind::Upstream);
            assert_eq!(upstream.entries, ["203.0.113.9"]);
            assert!(upstream.last_success_at.is_some());
            assert!(!upstream.stale);
            let system = source(inventory, "system:loopback");
            assert_eq!(system.kind, routing::RouteSourceKind::System);
            assert_eq!(system.entries, [iptables::LOOPBACK_EXCLUSION]);
            assert!(system.last_success_at.is_none());
            assert!(!system.stale);
        }

        let (mut config, mut targets, mut upstreams) = owner_fixture();
        config.targets = vec![
            TargetSpec::Simple("inventory-kept.invalid".into()),
            TargetSpec::Simple("inventory-removed.invalid".into()),
        ];
        config.settings.include_aws_ip_ranges = true;
        let upstream_outcomes = || {
            vec![(
                RouteSource::Upstream("inventory-proxy.invalid".into()),
                Ok(route_set(&["203.0.113.9"])),
            )]
        };
        iptables::with_test_spawn(routing_backend, || {
            commit_owned_routing_generation(
                &config,
                &mut targets,
                &mut upstreams,
                vec![
                    (
                        RouteSource::Domain("inventory-kept.invalid".into()),
                        Ok(route_set(&["198.51.100.10"])),
                    ),
                    (
                        RouteSource::Domain("inventory-removed.invalid".into()),
                        Ok(route_set(&["198.51.100.11"])),
                    ),
                    (
                        RouteSource::Provider("aws"),
                        Ok(route_set(&["203.0.113.0/24"])),
                    ),
                ],
                upstream_outcomes(),
                Some(iptables::SelfExemption::Mark(iptables::DIRECT_BYPASS_MARK)),
            )
        })?;
        let initial = targets.snapshot_inventory(&upstreams);
        assert_eq!(initial.sources.len(), 5);
        let provider_last_success = source(&initial, "provider:aws").last_success_at;
        assert!(provider_last_success.is_some());
        assert!(!source(&initial, "provider:aws").stale);
        assert_eq!(initial.summary().dns_entries, 2);
        assert_exclusions(&initial);
        ROUTING_BACKEND.with(|backend| {
            let backend = backend.borrow();
            assert_eq!(
                backend.members,
                route_set(&["198.51.100.10", "198.51.100.11", "203.0.113.0/24"])
            );
            assert_eq!(backend.members, targets.entries());
            assert_eq!(backend.chains.len(), 1);
            assert!(backend.chains[0].contains("-d 203.0.113.9 -j RETURN"));
            assert!(backend.chains[0]
                .contains(&format!("-d {} -j RETURN", iptables::LOOPBACK_EXCLUSION)));
        });

        // A successful DNS replacement and removal must be published together
        // with a failed provider's retained coverage and original freshness.
        config.targets.truncate(1);
        iptables::with_test_spawn(routing_backend, || {
            commit_owned_routing_generation(
                &config,
                &mut targets,
                &mut upstreams,
                vec![
                    (
                        RouteSource::Domain("inventory-kept.invalid".into()),
                        Ok(route_set(&["198.51.100.12"])),
                    ),
                    (
                        RouteSource::Provider("aws"),
                        Err(anyhow::anyhow!("controlled provider outage")),
                    ),
                ],
                upstream_outcomes(),
                Some(iptables::SelfExemption::Mark(iptables::DIRECT_BYPASS_MARK)),
            )
        })?;
        let retained = targets.snapshot_inventory(&upstreams);
        assert_eq!(retained.sources.len(), 4);
        assert!(!retained
            .sources
            .iter()
            .any(|source| source.source == "dns:inventory-removed.invalid"));
        let dns = source(&retained, "dns:inventory-kept.invalid");
        assert_eq!(dns.kind, routing::RouteSourceKind::Dns);
        assert_eq!(dns.entries, ["198.51.100.12"]);
        assert!(!dns.stale);
        let provider = source(&retained, "provider:aws");
        assert_eq!(provider.kind, routing::RouteSourceKind::Provider);
        assert_eq!(provider.entries, ["203.0.113.0/24"]);
        assert!(provider.stale);
        assert_eq!(provider.last_success_at, provider_last_success);
        assert_exclusions(&retained);
        let reports = retained.inspect(&[
            "127.0.0.1".parse()?,
            "203.0.113.8".parse()?,
            "203.0.113.9".parse()?,
        ]);
        assert!(!reports[0].would_proxy);
        assert_eq!(reports[0].exclusions[0].source, "system:loopback");
        assert!(reports[1].would_proxy);
        assert_eq!(reports[1].matches[0].source, "provider:aws");
        assert!(reports[1].matches[0].stale);
        assert!(!reports[2].would_proxy);
        assert_eq!(reports[2].matches[0].source, "provider:aws");
        assert_eq!(
            reports[2].exclusions[0].source,
            "upstream:inventory-proxy.invalid"
        );
        ROUTING_BACKEND.with(|backend| {
            assert_eq!(
                backend.borrow().members,
                route_set(&["198.51.100.12", "203.0.113.0/24"])
            );
        });

        config.settings.include_aws_ip_ranges = false;
        iptables::with_test_spawn(routing_backend, || {
            commit_owned_routing_generation(
                &config,
                &mut targets,
                &mut upstreams,
                vec![(
                    RouteSource::Domain("inventory-kept.invalid".into()),
                    Ok(route_set(&["198.51.100.12"])),
                )],
                upstream_outcomes(),
                Some(iptables::SelfExemption::Mark(iptables::DIRECT_BYPASS_MARK)),
            )
        })?;
        let disabled = targets.snapshot_inventory(&upstreams);
        assert_eq!(disabled.sources.len(), 3);
        assert!(!disabled
            .sources
            .iter()
            .any(|source| source.kind == routing::RouteSourceKind::Provider));
        assert_eq!(
            source(&disabled, "dns:inventory-kept.invalid").entries,
            ["198.51.100.12"]
        );
        assert_exclusions(&disabled);
        assert_eq!(
            disabled.summary(),
            routing::RouteInventorySummary {
                dns_entries: 1,
                provider_entries: 0,
                upstream_exclusion_entries: 1,
                system_exclusion_entries: 1,
                distinct_target_entries: 1,
                stale_sources: 0,
            }
        );
        let reports = disabled.inspect(&["203.0.113.8".parse()?, "203.0.113.9".parse()?]);
        assert!(reports.iter().all(|report| !report.would_proxy));
        assert!(reports.iter().all(|report| report.matches.is_empty()));
        assert_eq!(
            reports[1].exclusions[0].source,
            "upstream:inventory-proxy.invalid"
        );
        ROUTING_BACKEND.with(|backend| {
            let backend = backend.borrow();
            assert_eq!(backend.members, route_set(&["198.51.100.12"]));
            assert_eq!(backend.members, targets.entries());
            assert_eq!(backend.chains.len(), 1);
        });
        Ok(())
    }

    #[test]
    fn per_source_failures_keep_coverage_and_explicit_removal_drops_only_that_source() {
        let a = RouteSource::Domain("a.invalid".into());
        let b = RouteSource::Domain("b.invalid".into());
        let aws = RouteSource::Provider("aws");
        let cf = RouteSource::Provider("cloudflare");
        let mut inventory = RouteInventory::default();
        inventory.apply(vec![
            (a.clone(), Ok(route_set(&["198.51.100.1"]))),
            (b.clone(), Ok(route_set(&["198.51.100.2"]))),
            (aws.clone(), Ok(route_set(&["203.0.113.0/24"]))),
            (cf.clone(), Ok(route_set(&["192.0.2.0/24"]))),
        ]);
        let entries = inventory.apply(vec![
            (a.clone(), Ok(HashSet::new())),
            (b.clone(), Ok(route_set(&["198.51.100.3"]))),
            (aws.clone(), Err(anyhow::anyhow!("feed outage"))),
            (cf, Ok(route_set(&["192.0.2.0/24"]))),
        ]);
        assert_eq!(
            entries,
            route_set(&[
                "198.51.100.1",
                "198.51.100.3",
                "203.0.113.0/24",
                "192.0.2.0/24"
            ])
        );
        assert!(inventory.sources[&a].last_error.is_some());
        assert!(inventory.sources[&aws].last_error.is_some());
        assert!(inventory.sources[&b].last_error.is_none());
        let entries = inventory.apply(vec![(a.clone(), Err(anyhow::anyhow!("DNS outage")))]);
        assert_eq!(entries, route_set(&["198.51.100.1"]));
        assert_eq!(inventory.sources.len(), 1);
        let entries = inventory.apply(vec![(b, Ok(route_set(&["198.51.100.9"])))]);
        assert_eq!(entries, route_set(&["198.51.100.9"]));
        assert!(!inventory.sources.contains_key(&a));
    }

    #[test]
    fn explicit_target_withdrawal_can_publish_empty_coverage_and_recover() -> Result<()> {
        let (mut config, mut targets, mut upstreams) = owner_fixture();
        let removed = RouteSource::Domain("owner-target.invalid".into());
        let pending = RouteSource::Domain("withdrawal-pending.invalid".into());
        config
            .targets
            .push(TargetSpec::Simple("withdrawal-pending.invalid".into()));

        let failed_pending = || {
            (
                pending.clone(),
                Err(anyhow::anyhow!("controlled unresolved target")),
            )
        };
        let commit = |config: &AppConfig,
                      targets: &mut RouteInventory,
                      upstreams: &mut RouteInventory,
                      outcomes: Vec<SourceOutcome>| {
            iptables::with_test_spawn(routing_backend, || {
                commit_owned_routing_generation(
                    config,
                    targets,
                    upstreams,
                    outcomes,
                    vec![(
                        RouteSource::Upstream("old.invalid".into()),
                        Ok(route_set(&["192.0.2.1"])),
                    )],
                    Some(iptables::SelfExemption::Mark(iptables::DIRECT_BYPASS_MARK)),
                )
            })
        };

        // A usable source permits a partial generation containing a second,
        // explicitly configured source which has never resolved.
        commit(
            &config,
            &mut targets,
            &mut upstreams,
            vec![
                (removed.clone(), Ok(route_set(&["198.51.100.1"]))),
                failed_pending(),
            ],
        )?;
        assert!(targets.sources[&pending].entries.is_empty());
        assert!(targets.sources[&pending].last_success_at.is_none());

        // A resolver outage without any configuration removal must still
        // preserve the previously usable target.
        commit(
            &config,
            &mut targets,
            &mut upstreams,
            vec![
                (
                    removed.clone(),
                    Err(anyhow::anyhow!("controlled outage for existing target")),
                ),
                failed_pending(),
            ],
        )?;
        assert_eq!(targets.entries(), route_set(&["198.51.100.1"]));

        config
            .targets
            .retain(|target| target.domain() != "owner-target.invalid");
        let previous = serde_json::to_value(targets.snapshot_inventory(&upstreams))?;

        // An intentional empty withdrawal is still transactional. A rejected
        // swap must preserve the prior committed routes and their provenance.
        ROUTING_BACKEND.with(|backend| backend.borrow_mut().reject_set = true);
        let error = commit(
            &config,
            &mut targets,
            &mut upstreams,
            vec![failed_pending()],
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("controlled pre-swap refusal"),
            "{error:#}"
        );
        assert_eq!(
            serde_json::to_value(targets.snapshot_inventory(&upstreams))?,
            previous
        );
        ROUTING_BACKEND.with(|backend| {
            assert_eq!(backend.borrow().members, route_set(&["198.51.100.1"]));
            backend.borrow_mut().reject_set = false;
        });

        // The successful removal and repeated failed refreshes must never
        // revive the address of the withdrawn source.
        for _ in 0..3 {
            commit(
                &config,
                &mut targets,
                &mut upstreams,
                vec![failed_pending()],
            )?;
            assert!(targets.entries().is_empty());
            assert!(!targets.sources.contains_key(&removed));
            assert!(targets.sources[&pending].last_error.is_some());
            assert!(targets.sources[&pending].last_success_at.is_none());
            ROUTING_BACKEND.with(|backend| assert!(backend.borrow().members.is_empty()));
        }

        let inventory = targets.snapshot_inventory(&upstreams);
        let report = inventory.inspect(&["198.51.100.1".parse()?]);
        assert!(!report[0].would_proxy);
        assert!(report[0].matches.is_empty());

        // Recovery of the remaining configured target publishes its own
        // coverage, without resurrecting the removed target.
        commit(
            &config,
            &mut targets,
            &mut upstreams,
            vec![(pending.clone(), Ok(route_set(&["198.51.100.2"])))],
        )?;
        assert_eq!(targets.entries(), route_set(&["198.51.100.2"]));
        assert!(!targets.sources.contains_key(&removed));
        assert!(targets.sources[&pending].last_error.is_none());

        // Removing every target remains a supported, explicit empty generation.
        config.targets.clear();
        commit(&config, &mut targets, &mut upstreams, Vec::new())?;
        assert!(targets.sources.is_empty());
        ROUTING_BACKEND.with(|backend| assert!(backend.borrow().members.is_empty()));
        Ok(())
    }

    #[test]
    fn target_withdrawal_preserves_enabled_feeds_but_rejects_new_unresolved_sources() -> Result<()>
    {
        let removed = RouteSource::Domain("withdrawal-resolved.invalid".into());
        let pending = RouteSource::Domain("withdrawal-pending.invalid".into());
        let aws = RouteSource::Provider("aws");
        let mut previous = RouteInventory::default();
        previous.apply(vec![
            (removed.clone(), Ok(route_set(&["198.51.100.1"]))),
            (
                pending.clone(),
                Err(anyhow::anyhow!("controlled unresolved target")),
            ),
            (aws.clone(), Ok(route_set(&["203.0.113.0/24"]))),
        ]);

        let mut config = AppConfig {
            targets: vec![TargetSpec::Simple("withdrawal-pending.invalid".into())],
            settings: Settings {
                include_aws_ip_ranges: true,
                include_cloudflare_ip_ranges: false,
                include_google_ip_ranges: false,
                ..Settings::default()
            },
            ..AppConfig::default()
        };
        let failed_pending = || {
            (
                pending.clone(),
                Err(anyhow::anyhow!("controlled unresolved target")),
            )
        };
        let failed_aws = || {
            (
                aws.clone(),
                Err(anyhow::anyhow!("controlled provider outage")),
            )
        };

        // Provider expansion is an independent, already-enabled source.
        // Removing the last resolved domain must not discard retained feed
        // coverage or keep the removed domain's provenance.
        let (retained, entries) =
            stage_target_outcomes(&config, &previous, vec![failed_pending(), failed_aws()])?;
        assert_eq!(entries, route_set(&["203.0.113.0/24"]));
        assert!(!retained.sources.contains_key(&removed));
        assert!(retained.sources[&aws].last_error.is_some());
        assert_eq!(
            retained.sources[&aws].last_success_at,
            previous.sources[&aws].last_success_at
        );

        // Disabling that known feed may narrow the same generation to empty.
        config.settings.include_aws_ip_ranges = false;
        let (empty, entries) = stage_target_outcomes(&config, &retained, vec![failed_pending()])?;
        assert!(entries.is_empty());
        assert!(!empty.sources.contains_key(&aws));

        // A newly enabled provider must not turn an unresolved domain set
        // into an accepted provider-only generation.
        config.settings.include_cloudflare_ip_ranges = true;
        let new_provider = stage_target_outcomes(
            &config,
            &empty,
            vec![
                failed_pending(),
                (
                    RouteSource::Provider("cloudflare"),
                    Ok(route_set(&["192.0.2.0/24"])),
                ),
            ],
        );
        assert!(new_provider.is_err());

        // Replacing the list with a wholly unresolved new target also remains
        // a rejection, rather than masquerading as a known-source withdrawal.
        config.settings.include_cloudflare_ip_ranges = false;
        config.targets = vec![TargetSpec::Simple("withdrawal-new.invalid".into())];
        let replacement = stage_target_outcomes(
            &config,
            &empty,
            vec![(
                RouteSource::Domain("withdrawal-new.invalid".into()),
                Err(anyhow::anyhow!("controlled new-target outage")),
            )],
        );
        assert!(replacement.is_err());
        Ok(())
    }

    fn restart_test_proxy(id: &str, host: &str, port: u16) -> ProxyConfig {
        ProxyConfig {
            id: id.into(),
            url: format!("http://{host}:{port}"),
            auth: ProxyAuth::default(),
            priority: None,
            health_check_url: None,
            weight: 100,
        }
    }

    fn restart_test_fixture() -> (
        AppConfig,
        routing::AppliedRouteInventory,
        HashSet<RouteSource>,
        chrono::DateTime<chrono::Utc>,
    ) {
        let succeeded_at = chrono::Utc::now() - chrono::Duration::seconds(90);
        let config = AppConfig {
            proxies: vec![restart_test_proxy(
                "restart-proxy",
                "restart-proxy.invalid",
                3128,
            )],
            active_proxy: Some("restart-proxy".into()),
            targets: vec![TargetSpec::Simple("restart-target.invalid".into())],
            settings: Settings {
                include_aws_ip_ranges: false,
                include_cloudflare_ip_ranges: true,
                include_google_ip_ranges: false,
                ..Settings::default()
            },
            ..AppConfig::default()
        };
        let records = [
            (
                RouteSource::Domain("restart-target.invalid".into()),
                routing::RouteSourceKind::Dns,
                vec!["198.51.100.20".into()],
            ),
            (
                RouteSource::Provider("cloudflare"),
                routing::RouteSourceKind::Provider,
                vec!["203.0.113.0/24".into()],
            ),
            (
                RouteSource::Upstream("restart-proxy.invalid".into()),
                routing::RouteSourceKind::Upstream,
                vec!["203.0.113.10".into(), "203.0.113.11".into()],
            ),
        ];
        let failed = records
            .iter()
            .map(|(source, _, _)| source.clone())
            .collect();
        let history = routing::AppliedRouteInventory {
            sources: records
                .into_iter()
                .map(|(source, kind, entries)| routing::RouteSourceInventory {
                    source: source.label(),
                    kind,
                    entries,
                    last_success_at: Some(succeeded_at),
                    stale: false,
                })
                .collect(),
        };
        (config, history, failed, succeeded_at)
    }

    fn restart_failed_outcomes(
        sources: impl IntoIterator<Item = RouteSource>,
    ) -> Vec<SourceOutcome> {
        sources
            .into_iter()
            .map(|source| (source, Err(anyhow::anyhow!("controlled restart outage"))))
            .collect()
    }

    #[test]
    fn restart_restoration_preserves_original_clocks_and_stages_safe_routing() -> Result<()> {
        let (config, history, failed, succeeded_at) = restart_test_fixture();
        let original_boot_nanos = 25_000_000_000;
        let (targets, upstreams) = restore_restart_sources(
            &config,
            &config,
            &history,
            &failed,
            |_| Some(Duration::from_secs(120)),
            |_| Some(original_boot_nanos),
        )?;
        let (targets, target_entries) = stage_target_outcomes(
            &config,
            &targets,
            restart_failed_outcomes(targets.sources.keys().cloned()),
        )?;
        let (upstreams, exclusions) = stage_upstream_outcomes(
            &upstreams,
            restart_failed_outcomes(upstreams.sources.keys().cloned()),
            None,
            false,
        )?;
        assert_eq!(targets.sources.len(), 2);
        assert_eq!(upstreams.sources.len(), 1);
        assert_eq!(
            target_entries,
            route_set(&["198.51.100.20", "203.0.113.0/24"])
        );
        assert_eq!(exclusions, route_set(&["203.0.113.10", "203.0.113.11"]));
        for source in targets
            .snapshot_sources()
            .into_iter()
            .chain(upstreams.snapshot_sources())
        {
            assert_eq!(source.last_success_at, Some(succeeded_at));
            assert_eq!(source.last_success_boot_nanos, Some(original_boot_nanos));
            assert!(source.stale);
        }
        let published = targets.snapshot_inventory(&upstreams);
        let inspected = published.inspect(&[
            "198.51.100.20".parse()?,
            "203.0.113.10".parse()?,
            "203.0.113.99".parse()?,
        ]);
        assert!(inspected[0].would_proxy);
        assert!(!inspected[1].would_proxy);
        assert_eq!(inspected[1].exclusions.len(), 1);
        assert!(inspected[2].would_proxy);
        let seeds = restart_dns_seeds(&config, &config, &upstreams, |_| {
            Some(Duration::from_secs(125))
        })?;
        assert_eq!(seeds.len(), 1);
        assert_eq!(seeds[0].host, "restart-proxy.invalid");
        assert_eq!(seeds[0].port, 3128);
        assert_eq!(seeds[0].succeeded_at, succeeded_at);
        assert_eq!(seeds[0].minimum_age, Duration::from_secs(125));
        assert_eq!(
            seeds[0].addresses,
            vec![
                "203.0.113.10:3128".parse::<std::net::SocketAddr>()?,
                "203.0.113.11:3128".parse::<std::net::SocketAddr>()?
            ]
        );
        Ok(())
    }

    #[test]
    fn restart_restoration_requires_current_and_previous_source_membership() -> Result<()> {
        let (prior, history, mut failed, _) = restart_test_fixture();
        let mut changed = prior.clone();
        changed.proxies[0].url = "http://restart-proxy.invalid:3129".into();
        changed.targets = vec![TargetSpec::Simple("replacement-target.invalid".into())];
        changed.settings.include_cloudflare_ip_ranges = false;
        failed.insert(RouteSource::Domain("replacement-target.invalid".into()));
        let (targets, upstreams) = restore_restart_sources(
            &changed,
            &prior,
            &history,
            &failed,
            |_| Some(Duration::from_secs(90)),
            |_| Some(1),
        )?;
        assert!(targets.sources.is_empty());
        assert!(upstreams.sources.is_empty());
        assert!(stage_target_outcomes(
            &changed,
            &targets,
            restart_failed_outcomes([RouteSource::Domain("replacement-target.invalid".into())]),
        )
        .is_err());
        assert!(stage_upstream_outcomes(
            &upstreams,
            restart_failed_outcomes([RouteSource::Upstream("restart-proxy.invalid".into())]),
            None,
            false,
        )
        .is_err());

        // Removing domain targets still permits an explicitly enabled,
        // previously applied provider-only configuration to recover.
        let mut provider_only = prior.clone();
        provider_only.targets.clear();
        let (targets, _) = restore_restart_sources(
            &provider_only,
            &prior,
            &history,
            &failed,
            |_| Some(Duration::from_secs(90)),
            |_| Some(1),
        )?;
        assert_eq!(targets.sources.len(), 1);
        let (_, entries) = stage_target_outcomes(
            &provider_only,
            &targets,
            restart_failed_outcomes([RouteSource::Provider("cloudflare")]),
        )?;
        assert_eq!(entries, route_set(&["203.0.113.0/24"]));

        provider_only.settings.include_cloudflare_ip_ranges = false;
        let (idle, _) = restore_restart_sources(
            &provider_only,
            &prior,
            &history,
            &failed,
            |_| Some(Duration::from_secs(90)),
            |_| Some(1),
        )?;
        assert!(idle.sources.is_empty());
        assert!(stage_target_outcomes(&provider_only, &idle, Vec::new())?
            .1
            .is_empty());

        let mut unrelated_prior = provider_only;
        unrelated_prior.proxies.clear();
        let (targets, upstreams) = restore_restart_sources(
            &prior,
            &unrelated_prior,
            &history,
            &failed,
            |_| Some(Duration::from_secs(90)),
            |_| Some(1),
        )?;
        assert!(targets.sources.is_empty());
        assert!(upstreams.sources.is_empty());
        Ok(())
    }

    #[test]
    fn restart_restoration_rejects_expired_future_and_unanchored_answers() -> Result<()> {
        let (config, history, failed, _) = restart_test_fixture();
        for (age, boot_anchor) in [
            (Some(Duration::from_secs(300)), Some(1)),
            (Some(Duration::from_secs(301)), Some(1)),
            (None, Some(1)),
            (Some(Duration::from_secs(90)), None),
        ] {
            let (targets, upstreams) = restore_restart_sources(
                &config,
                &config,
                &history,
                &failed,
                |_| age,
                |_| boot_anchor,
            )?;
            assert!(targets.sources.is_empty());
            assert!(upstreams.sources.is_empty());
        }
        let (targets, upstreams) = restore_restart_sources(
            &config,
            &config,
            &history,
            &failed,
            |_| Some(Duration::from_millis(299_999)),
            |_| Some(1),
        )?;
        assert_eq!(targets.sources.len(), 2);
        assert_eq!(upstreams.sources.len(), 1);

        let now = chrono::Utc::now();
        for timestamp in [None, Some(now + chrono::Duration::seconds(1))] {
            let mut invalid = history.clone();
            for source in &mut invalid.sources {
                source.last_success_at = timestamp;
            }
            let (targets, upstreams) = restore_restart_sources(
                &config,
                &config,
                &invalid,
                &failed,
                |succeeded_at| now.signed_duration_since(succeeded_at).to_std().ok(),
                |_| Some(1),
            )?;
            assert!(targets.sources.is_empty());
            assert!(upstreams.sources.is_empty());
        }
        Ok(())
    }

    #[test]
    fn restart_restoration_rejects_malformed_or_duplicate_provenance() {
        let (config, history, failed, _) = restart_test_fixture();
        for case in 0..10 {
            let mut invalid = history.clone();
            match case {
                0 => invalid.sources.push(invalid.sources[0].clone()),
                1 => invalid.sources[0].kind = routing::RouteSourceKind::Upstream,
                2 => {
                    let duplicate = invalid.sources[0].entries[0].clone();
                    invalid.sources[0].entries.push(duplicate);
                }
                3 => invalid.sources[0].entries[0] = "198.51.100.20/32".into(),
                4 => invalid.sources[0].entries[0] = "198.51.100.020".into(),
                5 => invalid.sources[1].entries[0] = "203.0.113.0".into(),
                6 => invalid.sources[1].entries[0] = "203.0.113.1/24".into(),
                7 => invalid.sources[1].entries[0] = "0.0.0.0/0".into(),
                8 => invalid.sources[1].entries[0] = "203.0.113.0/024".into(),
                _ => invalid.sources[2].entries[0] = "2001:db8::1".into(),
            }
            assert!(
                restore_restart_sources(
                    &config,
                    &config,
                    &invalid,
                    &failed,
                    |_| Some(Duration::from_secs(90)),
                    |_| Some(1),
                )
                .is_err(),
                "accepted malformed historical source case {case}"
            );
        }
    }

    #[test]
    fn restart_restoration_bounds_saved_upstream_address_sets() -> Result<()> {
        let (config, mut history, failed, _) = restart_test_fixture();
        for count in [
            dns::MAX_CACHED_UPSTREAM_ADDRESSES,
            dns::MAX_CACHED_UPSTREAM_ADDRESSES + 1,
        ] {
            history.sources[2].entries = (1..=count)
                .map(|index| format!("192.0.2.{index}"))
                .collect();
            let (_, upstreams) = restore_restart_sources(
                &config,
                &config,
                &history,
                &failed,
                |_| Some(Duration::from_secs(90)),
                |_| Some(1),
            )?;
            let staged = stage_upstream_outcomes(
                &upstreams,
                restart_failed_outcomes([RouteSource::Upstream("restart-proxy.invalid".into())]),
                None,
                false,
            );
            if count == dns::MAX_CACHED_UPSTREAM_ADDRESSES {
                assert_eq!(staged?.1.len(), count);
            } else {
                assert!(upstreams.sources.is_empty());
                assert!(staged.is_err());
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn restart_restoration_never_replaces_fresh_empty_ipv6_or_changed_answers() -> Result<()>
    {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (mut config, history, _, _) = restart_test_fixture();
        config.settings.include_cloudflare_ip_ranges = false;
        for answer in [Vec::new(), vec!["2001:db8::5"], vec!["192.0.2.88"]] {
            let addresses = answer
                .iter()
                .map(|address| address.parse::<std::net::IpAddr>())
                .collect::<std::result::Result<Vec<_>, _>>()?;
            let report = dns::DnsResolutionReport {
                resolved: vec![("restart-proxy.invalid".into(), addresses.clone())],
                observations: vec![routing::SourceObservation::now()],
                failed: Vec::new(),
                total_domains: 1,
                elapsed: Duration::ZERO,
            };
            let upstream_outcomes =
                upstream_outcomes_from_report(vec!["restart-proxy.invalid".into()], &report);
            let target_outcomes =
                target_source_outcomes_with_resolver(&config, |lookups| async move {
                    assert_eq!(lookups, vec!["restart-target.invalid"]);
                    dns::DnsResolutionReport {
                        resolved: vec![("restart-target.invalid".into(), addresses)],
                        observations: vec![routing::SourceObservation::now()],
                        failed: Vec::new(),
                        total_domains: 1,
                        elapsed: Duration::ZERO,
                    }
                })
                .await;
            let reads = Arc::new(AtomicUsize::new(0));
            let attempted = reads.clone();
            let recovered = read_restart_history_for_failures(
                upstream_outcomes.iter().chain(&target_outcomes),
                async move {
                    attempted.fetch_add(1, Ordering::SeqCst);
                    Ok(Some("obsolete source evidence"))
                },
            )
            .await?;
            assert!(
                recovered.is_none(),
                "fresh answers selected restart history"
            );
            assert_eq!(
                reads.load(Ordering::SeqCst),
                0,
                "fresh answers performed history I/O"
            );
            let failed = target_outcomes
                .iter()
                .chain(&upstream_outcomes)
                .filter(|(_, outcome)| restart_source_failed(outcome))
                .map(|(source, _)| source.clone())
                .collect();
            let (targets, upstreams) = restore_restart_sources(
                &config,
                &config,
                &history,
                &failed,
                |_| Some(Duration::from_secs(90)),
                |_| Some(1),
            )?;
            assert!(failed.is_empty());
            assert!(targets.sources.is_empty());
            assert!(upstreams.sources.is_empty());
            let target_stage = stage_target_outcomes(&config, &targets, target_outcomes);
            let upstream_stage =
                stage_upstream_outcomes(&upstreams, upstream_outcomes, None, false);
            if answer == vec!["192.0.2.88"] {
                assert_eq!(target_stage?.1, route_set(&["192.0.2.88"]));
                assert_eq!(upstream_stage?.1, route_set(&["192.0.2.88"]));
            } else {
                assert!(target_stage.is_err());
                if answer.is_empty() {
                    assert!(upstream_stage.is_err());
                } else {
                    let (fresh, exclusions) = upstream_stage?;
                    assert!(exclusions.is_empty());
                    assert!(fresh
                        .sources
                        .values()
                        .all(|source| source.last_error.is_none()));
                }
            }
        }
        let authoritative_empty: Result<HashSet<String>> =
            Err(anyhow::Error::new(EmptyUpstreamResolution).context("lookup context"));
        assert!(!restart_source_failed(&authoritative_empty));
        assert!(read_restart_history_for_failures(
            &[(
                RouteSource::Upstream("empty.invalid".into()),
                authoritative_empty,
            )],
            async { Ok(Some("obsolete upstream addresses")) },
        )
        .await?
        .is_none());
        assert!(restart_source_failed(&Err(anyhow::anyhow!(
            "resolver failed"
        ))));

        config.targets.clear();
        config.settings.include_cloudflare_ip_ranges = true;
        let (targets, _) = restore_restart_sources(
            &config,
            &config,
            &history,
            &HashSet::new(),
            |_| Some(Duration::from_secs(90)),
            |_| Some(1),
        )?;
        assert!(targets.sources.is_empty());
        let provider_outcomes = vec![(RouteSource::Provider("cloudflare"), Ok(HashSet::new()))];
        assert!(
            read_restart_history_for_failures(&provider_outcomes, async {
                Ok(Some("obsolete provider ranges"))
            })
            .await?
            .is_none()
        );
        assert!(stage_target_outcomes(&config, &targets, provider_outcomes).is_err());
        assert!(
            read_restart_history_for_failures(&[], async { Ok(Some("obsolete idle routes")) })
                .await?
                .is_none()
        );
        Ok(())
    }

    #[tokio::test]
    async fn restart_history_reader_runs_after_genuine_source_failures() -> Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let directory = tempfile::tempdir()?;
        let history_path = directory.path().join("history");
        std::fs::write(&history_path, "previous routing publication")?;
        let (mut config, _, _, _) = restart_test_fixture();
        config.settings.include_cloudflare_ip_ranges = false;
        let report = dns::DnsResolutionReport {
            resolved: Vec::new(),
            observations: Vec::new(),
            failed: vec![
                (
                    "restart-target.invalid".into(),
                    "resolver unavailable".into(),
                ),
                (
                    "restart-proxy.invalid".into(),
                    "resolver unavailable".into(),
                ),
            ],
            total_domains: 2,
            elapsed: Duration::ZERO,
        };
        let upstream_outcomes =
            upstream_outcomes_from_report(vec!["restart-proxy.invalid".into()], &report);
        let target_outcomes =
            target_source_outcomes_with_resolver(&config, |_| async move { report }).await;
        let provider_failure = (
            RouteSource::Provider("cloudflare"),
            Err(anyhow::anyhow!("provider unavailable")),
        );
        for failure in upstream_outcomes
            .outcomes
            .into_iter()
            .chain(target_outcomes.outcomes)
            .chain([provider_failure])
        {
            // Each source kind must cause the production helper to perform a
            // real native read, even alongside fresh and authoritative-empty
            // answers that cannot themselves justify history recovery.
            let outcomes = [
                (
                    RouteSource::Domain("fresh.invalid".into()),
                    Ok(route_set(&["192.0.2.80"])),
                ),
                failure,
                (
                    RouteSource::Upstream("empty.invalid".into()),
                    Err(EmptyUpstreamResolution.into()),
                ),
            ];
            let reads = Arc::new(AtomicUsize::new(0));
            let attempted = reads.clone();
            let path = history_path.clone();
            let caller = std::thread::current().id();
            let recovered = read_restart_history_for_failures(&outcomes, async move {
                tokio::task::spawn_blocking(move || {
                    attempted.fetch_add(1, Ordering::SeqCst);
                    assert_ne!(std::thread::current().id(), caller);
                    Ok(Some(std::fs::read_to_string(path)?))
                })
                .await
                .context("native history fixture worker failed")?
            })
            .await?;
            assert_eq!(recovered.as_deref(), Some("previous routing publication"));
            assert_eq!(reads.load(Ordering::SeqCst), 1);
        }
        Ok(())
    }

    #[test]
    fn startup_dns_selection_reserves_active_endpoint_across_native_and_history() -> Result<()> {
        for shared_host in [false, true] {
            let mut config = AppConfig {
                proxies: (0..dns::MAX_CACHED_UPSTREAMS)
                    .map(|index| {
                        let host = if shared_host {
                            "startup-backup.invalid".to_owned()
                        } else {
                            format!("startup-backup-{index}.invalid")
                        };
                        restart_test_proxy(&format!("backup-{index}"), &host, 3000 + index as u16)
                    })
                    .collect(),
                active_proxy: Some("fresh-active".into()),
                ..AppConfig::default()
            };
            config.proxies.push(restart_test_proxy(
                "fresh-active",
                "fresh-startup.invalid",
                8443,
            ));
            config.proxies.push(restart_test_proxy(
                "duplicate-active",
                "fresh-startup.invalid",
                8443,
            ));
            let endpoints = upstream_source_endpoints(&config)?;
            assert_eq!(endpoints[0], ("fresh-startup.invalid".into(), 8443));
            assert_eq!(endpoints.len(), dns::MAX_CACHED_UPSTREAMS + 1);
            let eligible: HashSet<_> = endpoints.iter().cloned().collect();
            let selected = select_startup_dns_endpoints(&config, &eligible)?;
            assert_eq!(selected.len(), dns::MAX_CACHED_UPSTREAMS);
            assert!(
                selected.contains(&endpoints[0]),
                "historical backups displaced the active native answer"
            );
            assert!(!selected.contains(endpoints.last().unwrap()));
            // Choosing a failed historical endpoint as active has the same
            // priority; a large native backup pool cannot displace it either.
            config.active_proxy = Some(format!("backup-{}", dns::MAX_CACHED_UPSTREAMS - 1));
            let selected = select_startup_dns_endpoints(&config, &eligible)?;
            assert!(selected.contains(endpoints.last().unwrap()));
            assert!(!selected.contains(&endpoints[0]));
        }
        Ok(())
    }

    #[test]
    fn restart_dns_seed_plan_preserves_exact_endpoint_and_remaining_age() -> Result<()> {
        let (mut config, history, failed, succeeded_at) = restart_test_fixture();
        let prior = config.clone();
        config.proxies[0].url = "http://rotated:secret@restart-proxy.invalid:3128".into();
        config.proxies.extend([
            restart_test_proxy("new-port", "restart-proxy.invalid", 3129),
            restart_test_proxy("absolute-name", "restart-proxy.invalid.", 3128),
            restart_test_proxy("duplicate-endpoint", "restart-proxy.invalid", 3128),
        ]);
        let (_, retained) = restore_restart_sources(
            &config,
            &prior,
            &history,
            &failed,
            |_| Some(Duration::from_secs(90)),
            |_| Some(1),
        )?;
        assert_eq!(
            restart_dns_endpoints(&config, &prior, &retained)?,
            vec![("restart-proxy.invalid".into(), 3128)]
        );
        let seeds = restart_dns_seeds(&config, &prior, &retained, |_| {
            Some(Duration::from_millis(299_999))
        })?;
        assert_eq!(seeds.len(), 1);
        assert_eq!(seeds[0].succeeded_at, succeeded_at);
        assert_eq!(seeds[0].minimum_age, Duration::from_millis(299_999));
        assert!(seeds[0]
            .addresses
            .iter()
            .all(|address| address.port() == 3128));
        for expired_age in [None, Some(Duration::from_secs(300))] {
            assert!(restart_dns_seeds(&config, &prior, &retained, |_| expired_age).is_err());
        }
        let mut fresh = retained;
        for source in fresh.sources.values_mut() {
            source.last_error = None;
        }
        assert!(restart_dns_seeds(&config, &prior, &fresh, |_| {
            Some(Duration::from_secs(90))
        })?
        .is_empty());
        Ok(())
    }

    #[test]
    fn restart_dns_seed_plan_bounds_hosts_and_ports_without_rejecting_fresh_peers() -> Result<()> {
        let succeeded_at = chrono::Utc::now() - chrono::Duration::seconds(90);
        let long_host = format!(
            "{}.{}.{}.{}.",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(long_host.len(), 254);
        for shared_host in [false, true] {
            let count = dns::MAX_CACHED_UPSTREAMS + 1;
            let mut config = AppConfig {
                proxies: (0..count)
                    .map(|index| {
                        let host = if shared_host {
                            "restart-shared.invalid".into()
                        } else {
                            format!("restart-{index}.invalid")
                        };
                        let port = if shared_host {
                            3000 + index as u16
                        } else {
                            3128
                        };
                        restart_test_proxy(&format!("proxy-{index}"), &host, port)
                    })
                    .collect(),
                active_proxy: Some(format!("proxy-{}", count - 1)),
                targets: Vec::new(),
                settings: Settings {
                    include_aws_ip_ranges: false,
                    include_cloudflare_ip_ranges: false,
                    include_google_ip_ranges: false,
                    ..Settings::default()
                },
                ..AppConfig::default()
            };
            // Visit the valid absolute name before the capacity limit, so
            // an unsupported cache key cannot consume a recovery slot.
            config
                .proxies
                .insert(0, restart_test_proxy("long-name", &long_host, 3128));
            let prior = config.clone();
            let failed: HashSet<_> = restart_endpoint_identities(&prior)?
                .into_iter()
                .map(|(host, _)| RouteSource::Upstream(host))
                .collect();
            let history = routing::AppliedRouteInventory {
                sources: failed
                    .iter()
                    .map(|source| routing::RouteSourceInventory {
                        source: source.label(),
                        kind: routing::RouteSourceKind::Upstream,
                        entries: vec!["203.0.113.10".into()],
                        last_success_at: Some(succeeded_at),
                        stale: false,
                    })
                    .collect(),
            };
            config
                .proxies
                .push(restart_test_proxy("fresh", "fresh-peer.invalid", 3128));
            let (_, retained) = restore_restart_sources(
                &config,
                &prior,
                &history,
                &failed,
                |_| Some(Duration::from_secs(90)),
                |_| Some(1),
            )?;
            let expected: Vec<_> = std::iter::once(count - 1)
                .chain(0..dns::MAX_CACHED_UPSTREAMS - 1)
                .map(|index| {
                    let endpoint = util::parse_proxy_url(&config.proxies[index + 1].url)?;
                    Ok((endpoint.host, endpoint.port))
                })
                .collect::<Result<_>>()?;
            assert_eq!(restart_dns_endpoints(&config, &prior, &retained)?, expected);
            assert_eq!(
                retained.sources.len(),
                if shared_host {
                    1
                } else {
                    dns::MAX_CACHED_UPSTREAMS
                }
            );
            assert!(!retained
                .sources
                .contains_key(&RouteSource::Upstream(long_host.clone())));
            let outcomes = || {
                let mut outcomes = restart_failed_outcomes(failed.iter().cloned());
                outcomes.push((
                    RouteSource::Upstream("fresh-peer.invalid".into()),
                    Ok(route_set(&["198.51.100.42"])),
                ));
                outcomes
            };
            assert!(stage_upstream_outcomes(&retained, outcomes(), None, false).is_err());
            let (candidate, exclusions) = stage_upstream_outcomes(
                &retained,
                outcomes(),
                Some(iptables::SelfExemption::Mark(iptables::DIRECT_BYPASS_MARK)),
                false,
            )?;
            assert!(exclusions.contains("198.51.100.42"));
            assert!(
                candidate.sources[&RouteSource::Upstream("fresh-peer.invalid".into())]
                    .last_error
                    .is_none()
            );
            let seeds = restart_dns_seeds(&config, &prior, &retained, |_| {
                Some(Duration::from_secs(95))
            })?;
            assert_eq!(seeds.len(), dns::MAX_CACHED_UPSTREAMS);
            assert_eq!(
                (&seeds[0].host, seeds[0].port),
                (&expected[0].0, expected[0].1)
            );
            for seed in seeds {
                assert_eq!(seed.succeeded_at, succeeded_at);
                assert_eq!(seed.minimum_age, Duration::from_secs(95));
                assert_eq!(
                    seed.addresses,
                    vec![std::net::SocketAddr::from((
                        "203.0.113.10".parse::<std::net::Ipv4Addr>()?,
                        seed.port,
                    ))]
                );
            }
        }
        Ok(())
    }

    #[test]
    fn provider_only_startup_requires_coverage_and_retains_partial_failures() -> Result<()> {
        let config = AppConfig {
            targets: Vec::new(),
            settings: Settings {
                include_aws_ip_ranges: true,
                include_cloudflare_ip_ranges: true,
                include_google_ip_ranges: false,
                ..Settings::default()
            },
            ..AppConfig::default()
        };
        let aws = RouteSource::Provider("aws");
        let cloudflare = RouteSource::Provider("cloudflare");
        let empty = RouteInventory::default();
        for outcome in [Ok(HashSet::new()), Err(anyhow::anyhow!("provider outage"))] {
            let result = stage_target_outcomes(
                &config,
                &empty,
                vec![
                    (aws.clone(), outcome),
                    (cloudflare.clone(), Err(anyhow::anyhow!("provider outage"))),
                ],
            );
            let error = result
                .err()
                .context("unusable provider-only startup accepted")?;
            assert!(error
                .to_string()
                .contains("No enabled provider feed has usable IPv4 coverage"));
            assert!(empty.sources.is_empty());
        }

        let (usable, entries) = stage_target_outcomes(
            &config,
            &empty,
            vec![
                (aws.clone(), Err(anyhow::anyhow!("provider outage"))),
                (cloudflare.clone(), Ok(route_set(&["198.51.100.0/24"]))),
            ],
        )?;
        assert_eq!(entries, route_set(&["198.51.100.0/24"]));
        assert!(usable.sources[&cloudflare].last_success_at.is_some());
        assert!(usable.sources[&cloudflare].last_error.is_none());
        assert!(usable.sources[&aws].entries.is_empty());
        assert!(usable.sources[&aws].last_success_at.is_none());
        assert!(usable.sources[&aws].last_error.is_some());
        Ok(())
    }

    #[test]
    fn idle_startup_can_add_sources_but_cannot_mask_new_provider_failure() -> Result<()> {
        let mut config = AppConfig {
            targets: Vec::new(),
            settings: Settings {
                include_aws_ip_ranges: false,
                include_cloudflare_ip_ranges: false,
                include_google_ip_ranges: false,
                ..Settings::default()
            },
            ..AppConfig::default()
        };
        let (idle, entries) =
            stage_target_outcomes(&config, &RouteInventory::default(), Vec::new())?;
        assert!(idle.sources.is_empty());
        assert!(entries.is_empty());

        config.settings.include_cloudflare_ip_ranges = true;
        assert!(stage_target_outcomes(
            &config,
            &idle,
            vec![(
                RouteSource::Provider("cloudflare"),
                Err(anyhow::anyhow!("new provider outage")),
            )],
        )
        .is_err());
        let (routed, entries) = stage_target_outcomes(
            &config,
            &idle,
            vec![(
                RouteSource::Provider("cloudflare"),
                Ok(route_set(&["198.51.100.0/24"])),
            )],
        )?;
        assert_eq!(entries, route_set(&["198.51.100.0/24"]));

        // Removing the last configured source produces the same idle state
        // that an intentional zero-source startup admits.
        config.settings.include_cloudflare_ip_ranges = false;
        let (withdrawn, entries) = stage_target_outcomes(&config, &routed, Vec::new())?;
        assert!(withdrawn.sources.is_empty());
        assert!(entries.is_empty());

        config.targets = vec![TargetSpec::Simple("new-idle-target.invalid".into())];
        let domain = RouteSource::Domain("new-idle-target.invalid".into());
        assert!(stage_target_outcomes(
            &config,
            &withdrawn,
            vec![(domain.clone(), Err(anyhow::anyhow!("new target outage")))],
        )
        .is_err());
        let (_, entries) = stage_target_outcomes(
            &config,
            &withdrawn,
            vec![(domain, Ok(route_set(&["198.51.100.7"])))],
        )?;
        assert_eq!(entries, route_set(&["198.51.100.7"]));
        Ok(())
    }

    #[test]
    fn provider_only_withdrawal_can_remain_empty_and_later_recover() -> Result<()> {
        let aws = RouteSource::Provider("aws");
        let cloudflare = RouteSource::Provider("cloudflare");
        let google = RouteSource::Provider("google");
        let mut previous = RouteInventory::default();
        previous.apply(vec![
            (aws.clone(), Ok(route_set(&["198.51.100.0/24"]))),
            (cloudflare.clone(), Err(anyhow::anyhow!("provider outage"))),
        ]);
        let mut config = AppConfig {
            targets: Vec::new(),
            settings: Settings {
                include_aws_ip_ranges: false,
                include_cloudflare_ip_ranges: true,
                include_google_ip_ranges: false,
                ..Settings::default()
            },
            ..AppConfig::default()
        };
        for _ in 0..3 {
            let (withdrawn, entries) = stage_target_outcomes(
                &config,
                &previous,
                vec![(cloudflare.clone(), Err(anyhow::anyhow!("provider outage")))],
            )?;
            assert!(entries.is_empty());
            assert!(!withdrawn.sources.contains_key(&aws));
            assert!(withdrawn.sources[&cloudflare].last_error.is_some());
            previous = withdrawn;
        }

        config.settings.include_google_ip_ranges = true;
        assert!(stage_target_outcomes(
            &config,
            &previous,
            vec![
                (cloudflare.clone(), Err(anyhow::anyhow!("provider outage"))),
                (google.clone(), Err(anyhow::anyhow!("new provider outage"))),
            ],
        )
        .is_err());
        let (recovered, entries) = stage_target_outcomes(
            &config,
            &previous,
            vec![
                (cloudflare, Err(anyhow::anyhow!("provider outage"))),
                (google, Ok(route_set(&["203.0.113.0/24"]))),
            ],
        )?;
        assert!(!recovered.sources.contains_key(&aws));
        assert_eq!(entries, route_set(&["203.0.113.0/24"]));
        Ok(())
    }

    #[test]
    fn provider_success_cannot_make_unresolved_startup_target_routing_ready() {
        let config = AppConfig {
            targets: vec![TargetSpec::Simple("unresolved-startup.invalid".into())],
            ..AppConfig::default()
        };
        let mut inventory = RouteInventory::default();
        let result = commit_target_outcomes(
            &config,
            &mut inventory,
            vec![
                (
                    RouteSource::Domain("unresolved-startup.invalid".into()),
                    Err(anyhow::anyhow!("DNS outage")),
                ),
                (
                    RouteSource::Provider("aws"),
                    Ok(route_set(&["203.0.113.0/24"])),
                ),
            ],
        );
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("No configured target has usable IPv4 coverage"));
        assert!(inventory.sources.is_empty());
    }

    #[test]
    fn failed_ipset_update_keeps_committed_inventory_and_freshness_metric() {
        fn reject_restore(program: &str, args: &[&str], _: Option<&str>) -> Result<String> {
            if program != "ipset" || args[0] != "restore" {
                return capture_route_commands(program, args, None);
            }
            bail!("controlled ipset publication failure");
        }
        let domain = "failed-publication.invalid";
        let source = RouteSource::Domain(domain.into());
        let config = AppConfig {
            targets: vec![TargetSpec::Simple(domain.into())],
            settings: Settings {
                ipset_name: "controlled_routes".into(),
                ..Settings::default()
            },
            ..AppConfig::default()
        };
        let mut inventory = RouteInventory::default();
        for outcome in [
            Ok(route_set(&["198.51.100.17"])),
            Err(anyhow::anyhow!("controlled DNS outage")),
        ] {
            iptables::with_test_spawn(capture_route_commands, || {
                commit_target_outcomes(&config, &mut inventory, vec![(source.clone(), outcome)])
            })
            .unwrap();
        }
        let stale = metrics::ROUTE_SOURCE_STALE.with_label_values(&[&source.label()]);
        assert_eq!(stale.get(), 1.0);
        let result = iptables::with_test_spawn(reject_restore, || {
            commit_target_outcomes(
                &config,
                &mut inventory,
                vec![(source.clone(), Ok(route_set(&["198.51.100.18"])))],
            )
        });
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("controlled ipset publication failure"));
        assert_eq!(
            inventory.sources[&source].entries,
            route_set(&["198.51.100.17"])
        );
        assert!(inventory.sources[&source].last_error.is_some());
        assert_eq!(stale.get(), 1.0, "unapplied recovery must remain stale");
    }

    // =========================================================================
    // Scope A: machine-mode payloads must be free of ANSI escapes
    // =========================================================================

    #[test]
    fn configured_prediction_accounts_for_shared_ips_exclusions_and_missing_sources() -> Result<()>
    {
        let ips = [
            "192.0.2.4".parse()?,
            "192.0.2.5".parse()?,
            "192.0.2.6".parse()?,
            "127.0.0.3".parse()?,
        ];
        let targets = || {
            vec![
                (
                    RouteSource::Domain("other.example".into()),
                    Ok(HashSet::from(["192.0.2.4".into()])),
                ),
                (
                    RouteSource::Provider("google"),
                    Ok(HashSet::from(["192.0.2.5/32".into()])),
                ),
                (
                    RouteSource::Provider("aws"),
                    Err(anyhow::anyhow!("unavailable feed")),
                ),
            ]
        };
        let upstreams = || {
            vec![(
                RouteSource::Upstream("proxy.example".into()),
                Ok(HashSet::from(["192.0.2.5".into()])),
            )]
        };
        let discovered =
            ConfiguredPrediction::from_sources(&ips, targets(), upstreams(), vec![], vec![]);
        assert_eq!(discovered.would_proxy(), Some(true));
        let outcomes = |report: &ConfiguredPrediction| {
            ips.map(|ip| {
                report
                    .addresses
                    .iter()
                    .find(|row| row.address == ip)
                    .unwrap()
                    .would_proxy
            })
        };
        assert_eq!(
            outcomes(&discovered),
            [Some(true), Some(false), None, Some(false)]
        );
        assert_eq!(discovered.unavailable_sources, ["provider:aws"]);
        let mut sources = upstreams();
        sources.push((
            RouteSource::Upstream("backup.example".into()),
            Err(anyhow::anyhow!("DNS")),
        ));
        let uncertain =
            ConfiguredPrediction::from_sources(&ips, targets(), sources, vec![], vec![]);
        assert_eq!(outcomes(&uncertain), [None, Some(false), None, Some(false)]);
        assert_eq!(uncertain.would_proxy(), None);
        Ok(())
    }

    fn fixture_decision() -> RoutingDecision {
        RoutingDecision {
            input: "https://api.anthropic.com/v1/messages".to_string(),
            domain: "api.anthropic.com".to_string(),
            resolved_ips: vec!["104.18.32.47".to_string()],
            dns_error: None,
            would_proxy: Some(false),
            domain_in_targets: true,
            target_provider: None,
            provider_range_matches: vec![ProviderMatch {
                ip: "104.18.32.47".to_string(),
                provider: "anthropic".to_string(),
                cidr: "104.18.32.0/19".to_string(),
            }],
            known_exclusion: false,
            daemon_running: false,
            active_proxy: None,
        }
    }

    fn assert_no_ansi(value: &serde_json::Value) {
        match value {
            serde_json::Value::String(s) => assert!(
                !s.contains('\u{1b}'),
                "ANSI escape leaked into serialized payload string: {s:?}"
            ),
            serde_json::Value::Array(items) => items.iter().for_each(assert_no_ansi),
            serde_json::Value::Object(map) => map.values().for_each(assert_no_ansi),
            _ => {}
        }
    }

    #[test]
    fn test_json_payload_is_ansi_free_and_suggestions_plain() {
        // Fixture hits both suggestion branches: would_proxy=true + no active
        // proxy + domain not in targets.
        let decision = fixture_decision();
        let payload = test_decision_payload(&decision);

        assert_no_ansi(&payload);

        let suggestions = payload["suggestions"]
            .as_array()
            .expect("suggestions array");
        assert!(
            suggestions.iter().any(|s| s
                .as_str()
                .unwrap_or("")
                .starts_with("Activate a proxy: rust_proxy activate --select")),
            "expected plain 'Activate a proxy' suggestion, got {suggestions:?}"
        );
        assert!(
            suggestions.iter().any(|s| s.as_str().unwrap_or("")
                == "Add domain to targets: rust_proxy targets add api.anthropic.com"),
            "expected plain 'Add domain to targets' suggestion, got {suggestions:?}"
        );
    }

    // =========================================================================
    // Scope B: doctor --quiet prints failing checks only, plain, on stdout
    // =========================================================================

    fn healthy_report() -> DoctorReport {
        DoctorReport {
            healthy: true,
            checks: vec![
                DoctorCheck::ok("Config File", "Found at /tmp/config.toml"),
                DoctorCheck::ok("Network Tests", "Skipped (--offline mode)"),
            ],
            summary: DoctorSummary {
                total: 2,
                passed: 2,
                warnings: 0,
                errors: 0,
            },
        }
    }

    fn failing_report() -> DoctorReport {
        DoctorReport {
            healthy: false,
            checks: vec![
                DoctorCheck::ok("State Directory", "Found"),
                DoctorCheck::error(
                    "Config File",
                    "Not found at /tmp/config.toml",
                    "Run 'rp init' to create a default configuration",
                ),
            ],
            summary: DoctorSummary {
                total: 2,
                passed: 1,
                warnings: 0,
                errors: 1,
            },
        }
    }

    fn mixed_report() -> DoctorReport {
        DoctorReport {
            healthy: false,
            checks: vec![
                DoctorCheck::warning(
                    "Active Proxy",
                    "No proxy is currently active",
                    "Run 'rp activate --select'",
                ),
                DoctorCheck::ok("DNS Resolution", "Resolved api.anthropic.com"),
                DoctorCheck::error("Listen Port", "Port 8080 in use", "Free the port"),
            ],
            summary: DoctorSummary {
                total: 3,
                passed: 1,
                warnings: 1,
                errors: 1,
            },
        }
    }

    #[test]
    fn doctor_quiet_lines_healthy_report_is_empty() {
        assert!(doctor_quiet_lines(&healthy_report()).is_empty());
    }

    #[test]
    fn doctor_quiet_lines_failing_report_lists_only_failures_with_fix() {
        let lines = doctor_quiet_lines(&failing_report());
        assert_eq!(lines.len(), 1);
        assert!(!lines[0].contains('\u{1b}'));
        assert_eq!(
            lines[0],
            "Config File: Not found at /tmp/config.toml (fix: Run 'rp init' to create a default configuration)"
        );
    }

    #[test]
    fn doctor_quiet_lines_mixed_report_skips_ok_checks_and_is_ansi_free() {
        let lines = doctor_quiet_lines(&mixed_report());
        assert_eq!(lines.len(), 2);
        assert!(lines.iter().all(|l| !l.contains('\u{1b}')));
        assert!(lines[0].starts_with("Active Proxy: No proxy is currently active"));
        assert!(lines[1].starts_with("Listen Port: Port 8080 in use"));
        assert!(
            !lines.iter().any(|l| l.contains("DNS Resolution")),
            "Ok checks must be silent in quiet mode"
        );
    }

    // =========================================================================
    // Scope C: deactivate decision matrix without root
    // =========================================================================

    #[test]
    fn deactivate_action_keep_rules_always_notes_kept() {
        assert_eq!(
            deactivate_action(true, false, true),
            DeactivateAction::NoteKept
        );
    }

    #[test]
    fn deactivate_action_rules_present_but_not_root_warns() {
        assert_eq!(
            deactivate_action(true, false, false),
            DeactivateAction::WarnRemains
        );
    }

    #[test]
    fn deactivate_action_rules_present_and_root_proceeds_to_clear() {
        assert_eq!(
            deactivate_action(true, true, false),
            DeactivateAction::ProceedClear
        );
    }

    #[test]
    fn deactivate_action_rules_absent_proceeds_even_without_root() {
        assert_eq!(
            deactivate_action(false, false, false),
            DeactivateAction::ProceedClear
        );
    }

    #[test]
    fn deactivation_preview_reads_recorded_resources_without_changing_them() -> Result<()> {
        let fixture = CleanupReceiptFixture::new()?;
        fixture.publish(true)?;
        let _owner = state::DaemonOwnership::acquire(&fixture.lock_path)?;
        let config_path = &fixture.receipt.config_path;
        let before = std::fs::read(config_path)?;
        let receipt_bytes = std::fs::read(&fixture.receipt_path)?;
        let mut requested = load_config_for_reload(config_path)?;
        requested.settings.chain_name = "PENDING_CHAIN".into();
        requested.settings.ipset_name = "pending_targets".into();
        fixture.prepare_backend(false);

        let plan = iptables::with_test_spawn(receipt_cleanup_backend, || {
            inspect_deactivation(&requested, config_path, &fixture.receipt_path, false, true)
        })?;
        assert_eq!(plan.action, DeactivateAction::ProceedClear);
        assert_eq!(plan.chain_name, fixture.receipt.chain_name);
        assert_eq!(plan.ipset_name, fixture.receipt.ipset_name);
        assert_eq!(plan.receipt, Some(fixture.receipt.clone()));
        let removal = plan.removal.context("missing owned resource plan")?;
        assert!(removal.primary_present && removal.temporary_present);
        CLEANUP_COMMANDS.with(|commands| {
            assert_eq!(commands.borrow().len(), 3);
            assert!(commands.borrow().iter().all(|(program, args)| {
                program == "iptables" && args == &["-t", "nat", "-S", "RECORDED_CHAIN"]
                    || program == "ipset"
                        && (args == &["list", "recorded_targets"]
                            || args == &["list", "recorded_targets_tmp"])
            }));
        });
        assert_eq!(std::fs::read(config_path)?, before);
        assert_eq!(std::fs::read(&fixture.receipt_path)?, receipt_bytes);
        Ok(())
    }

    #[test]
    fn deactivation_refuses_an_orphaned_scratch_set_before_changing_intent() -> Result<()> {
        let fixture = CleanupReceiptFixture::new()?;
        let path = &fixture.receipt.config_path;
        let mut config = load_config_for_reload(path)?;
        config.active_proxy = Some("primary".into());
        let error = iptables::with_test_spawn(
            |program, args, _| match (program, args) {
                ("iptables", ["-t", "nat", "-S", _]) => Err(iptables::test_command_failure(
                    program,
                    1,
                    "No chain/target/match by that name.",
                )),
                ("ipset", ["list", name]) if name.ends_with("_tmp") => Ok("Name: orphan".into()),
                ("ipset", ["list", _]) => Err(iptables::test_command_failure(
                    program,
                    1,
                    "The set with the given name does not exist",
                )),
                _ => panic!("unexpected mutation {program} {args:?}"),
            },
            || deactivate_config_routing(&mut config, path, &fixture.receipt_path, false, true),
        )
        .unwrap_err();
        assert!(error.to_string().contains("unowned ipsets"));
        assert_eq!(config.active_proxy.as_deref(), Some("primary"));
        assert!(config.settings.routing_enabled);
        Ok(())
    }

    #[test]
    fn deactivation_clears_applied_names_and_preserves_pending_config_fields() -> Result<()> {
        let fixture = CleanupReceiptFixture::new()?;
        fixture.publish(true)?;
        let _owner = state::DaemonOwnership::acquire(&fixture.lock_path)?;
        let original_receipt = std::fs::read(&fixture.receipt_path)?;
        let mut requested = load_config_for_reload(&fixture.receipt.config_path)?;
        requested.active_proxy = Some("configured-upstream".into());
        requested.settings.chain_name = "UNRELATED_REQUESTED_CHAIN".into();
        requested.settings.ipset_name = "unrelated_requested_targets".into();
        requested.settings.listen_port += 1;
        requested.settings.ping_timeout_ms += 1;
        fixture.prepare_backend(false);

        let (action, chain_name, ipset_name) =
            iptables::with_test_spawn(receipt_cleanup_backend, || {
                deactivate_config_routing(
                    &mut requested,
                    &fixture.receipt.config_path,
                    &fixture.receipt_path,
                    false,
                    true,
                )
            })?;

        assert_eq!(action, DeactivateAction::ProceedClear);
        assert_eq!(chain_name, "RECORDED_CHAIN");
        assert_eq!(ipset_name, "recorded_targets");
        assert!(requested.active_proxy.is_none());
        assert!(!requested.settings.routing_enabled);
        assert_eq!(requested.settings.chain_name, "UNRELATED_REQUESTED_CHAIN");
        assert_eq!(requested.settings.ipset_name, "unrelated_requested_targets");
        assert_eq!(
            requested.settings.listen_port,
            fixture.receipt.listen_port + 1
        );
        assert_eq!(
            requested.settings.ping_timeout_ms,
            Settings::default().ping_timeout_ms + 1
        );
        assert!(cleanup_ran(
            "iptables",
            &["-t", "nat", "-D", "OUTPUT", "-j", "RECORDED_CHAIN"]
        ));
        for set in ["recorded_targets", "recorded_targets_tmp"] {
            assert!(cleanup_ran("ipset", &["destroy", set]));
        }
        CLEANUP_COMMANDS.with(|commands| {
            assert!(commands.borrow().iter().all(|(_, args)| args
                .iter()
                .all(|arg| !arg.contains("REQUESTED") && !arg.contains("requested"))));
        });
        CLEANUP_PAYLOADS.with(|payloads| {
            assert!(payloads.borrow().iter().all(|payload| {
                !payload.contains("REQUESTED") && !payload.contains("requested")
            }));
        });
        assert_eq!(std::fs::read(&fixture.receipt_path)?, original_receipt);
        assert_eq!(
            state::read_pidfile(&fixture.pid_path),
            Some(std::process::id())
        );
        Ok(())
    }

    #[test]
    fn deactivation_cleanup_failure_keeps_intent_and_recovery_evidence() -> Result<()> {
        let fixture = CleanupReceiptFixture::new()?;
        fixture.publish(true)?;
        let _owner = state::DaemonOwnership::acquire(&fixture.lock_path)?;
        let original_receipt = std::fs::read(&fixture.receipt_path)?;
        let mut requested = load_config_for_reload(&fixture.receipt.config_path)?;
        requested.active_proxy = Some("upstream".into());
        requested.settings.chain_name = "PENDING_CHAIN".into();
        requested.settings.ipset_name = "pending_targets".into();
        let original_config = toml::to_string(&requested)?;
        fixture.prepare_backend(true);

        let error = iptables::with_test_spawn(receipt_cleanup_backend, || {
            deactivate_config_routing(
                &mut requested,
                &fixture.receipt.config_path,
                &fixture.receipt_path,
                false,
                true,
            )
        })
        .unwrap_err();

        assert!(error
            .to_string()
            .contains("controlled ipset destruction failure"));
        assert!(cleanup_ran("ipset", &["destroy", "recorded_targets"]));
        assert_eq!(toml::to_string(&requested)?, original_config);
        assert_eq!(std::fs::read(&fixture.receipt_path)?, original_receipt);
        assert_eq!(
            state::read_pidfile(&fixture.pid_path),
            Some(std::process::id())
        );
        Ok(())
    }

    #[test]
    fn deactivation_refuses_foreign_corrupt_and_previous_boot_receipts() -> Result<()> {
        for case in ["foreign_config", "corrupt", "previous_boot"] {
            let mut fixture = CleanupReceiptFixture::new()?;
            if case == "previous_boot" {
                fixture.receipt.identity.boot_id = "another-boot".into();
            }
            fixture.publish(true)?;
            let _owner = state::DaemonOwnership::acquire(&fixture.lock_path)?;
            if case == "corrupt" {
                std::fs::write(&fixture.receipt_path, b"{ incomplete receipt")?;
            }
            let original_receipt = std::fs::read(&fixture.receipt_path)?;
            let mut config_path = fixture.receipt.config_path.clone();
            let mut requested = load_config_for_reload(&config_path)?;
            requested.active_proxy = Some("unchanged-upstream".into());
            if case == "foreign_config" {
                config_path = config_path.with_file_name("foreign.toml");
                std::fs::write(&config_path, toml::to_string(&requested)?)?;
            }
            let original_config = toml::to_string(&requested)?;
            fixture.prepare_backend(false);

            let error = iptables::with_test_spawn(receipt_cleanup_backend, || {
                deactivate_config_routing(
                    &mut requested,
                    &config_path,
                    &fixture.receipt_path,
                    false,
                    true,
                )
            })
            .unwrap_err();

            let expected = match case {
                "foreign_config" => "refusing deactivation",
                "corrupt" => "Invalid firewall ownership record",
                _ => "another boot",
            };
            assert!(error.to_string().contains(expected), "{case}: {error:#}");
            CLEANUP_COMMANDS.with(|commands| assert!(commands.borrow().is_empty()));
            assert_eq!(toml::to_string(&requested)?, original_config);
            assert_eq!(std::fs::read(&fixture.receipt_path)?, original_receipt);
        }
        Ok(())
    }

    #[test]
    fn deactivation_nonroot_warning_identifies_applied_resources_without_mutation() -> Result<()> {
        let fixture = CleanupReceiptFixture::new()?;
        fixture.publish(true)?;
        let _owner = state::DaemonOwnership::acquire(&fixture.lock_path)?;
        let mut requested = load_config_for_reload(&fixture.receipt.config_path)?;
        requested.active_proxy = Some("upstream".into());
        requested.settings.chain_name = "REQUESTED_CHAIN".into();
        requested.settings.ipset_name = "requested_targets".into();
        let original_config = toml::to_string(&requested)?;
        fixture.prepare_backend(false);

        let (action, chain_name, ipset_name) =
            iptables::with_test_spawn(receipt_cleanup_backend, || {
                deactivate_config_routing(
                    &mut requested,
                    &fixture.receipt.config_path,
                    &fixture.receipt_path,
                    false,
                    false,
                )
            })?;

        assert_eq!(action, DeactivateAction::WarnRemains);
        assert_eq!(
            (chain_name.as_str(), ipset_name.as_str()),
            ("RECORDED_CHAIN", "recorded_targets")
        );
        CLEANUP_COMMANDS.with(|commands| {
            assert!(commands.borrow().iter().all(|(program, args)| {
                program == "iptables" && args == &["-t", "nat", "-S", "RECORDED_CHAIN"]
                    || program == "ipset"
                        && (args == &["list", "recorded_targets"]
                            || args == &["list", "recorded_targets_tmp"])
            }));
        });
        assert_eq!(toml::to_string(&requested)?, original_config);
        Ok(())
    }

    #[tokio::test]
    async fn deactivation_retargeted_alias_requires_a_fresh_matching_live_owner() -> Result<()> {
        let fixture = CleanupReceiptFixture::new()?;
        let applied = load_config_for_reload(&fixture.receipt.config_path)?;
        let target = fixture
            .receipt
            .config_path
            .with_file_name("retargeted.toml");
        std::fs::write(&target, toml::to_string(&applied)?)?;
        let alias = fixture.receipt.config_path.with_file_name("selected.toml");
        std::os::unix::fs::symlink(&target, &alias)?;
        let runtime = RuntimeState::new(None);
        runtime
            .record_applied_config(&applied, Vec::new(), Vec::new(), 0, false, None)
            .await;
        runtime.set_ready(true).await;
        let snapshot = runtime
            .capture_live_snapshot(
                fixture.receipt.identity.clone(),
                state::configuration_identity(&target)?,
                &StateStore::new_for_testing(),
                LoadBalancer::new().get_stats(),
                false,
            )
            .await?;
        let observation = state::RuntimeObservation {
            status: "ready".into(),
            age_ms: Some(0),
            snapshot: Some(snapshot),
        };
        assert_eq!(
            deactivation_firewall_names(
                &applied.settings,
                &alias,
                Some(&fixture.receipt),
                &observation
            )?,
            ("RECORDED_CHAIN".into(), "recorded_targets".into())
        );

        for case in [
            "stale",
            "different_process",
            "wrong_applied_names",
            "test_mode",
            "different_config",
        ] {
            let mut invalid = observation.clone();
            let live = invalid.snapshot.as_mut().unwrap();
            match case {
                "stale" => invalid.status = "stale".into(),
                "different_process" => live.identity.start_ticks += 1,
                "wrong_applied_names" => {
                    live.applied.config.settings.chain_name = "OTHER_CHAIN".into()
                }
                "test_mode" => live.test_mode = true,
                _ => live.config_path = fixture.receipt.config_path.clone(),
            }
            assert!(
                deactivation_firewall_names(
                    &applied.settings,
                    &alias,
                    Some(&fixture.receipt),
                    &invalid
                )
                .is_err(),
                "accepted {case}"
            );
        }
        Ok(())
    }

    #[test]
    fn observation_identity_changes_reset_eligibility_but_weights_and_priority_keep_it() {
        let proxy = ProxyConfig {
            id: "identity".into(),
            url: "http://127.0.0.1:8080".into(),
            auth: ProxyAuth::default(),
            priority: Some(1),
            health_check_url: None,
            weight: 100,
        };
        let old = AppConfig {
            proxies: vec![proxy],
            ..AppConfig::default()
        };
        let mut next = old.clone();
        next.proxies[0].weight = 10;
        next.proxies[0].priority = Some(2);
        assert!(changed_observation_ids(&old, &next).is_empty());
        next.proxies[0].url = "http://127.0.0.1:8081".into();
        assert_eq!(changed_observation_ids(&old, &next), ["identity"]);
        next = old.clone();
        next.proxies[0].auth.username = Some("public-user".into());
        next.proxies[0].auth.password = Some("public-fixture-password".into());
        assert_eq!(changed_observation_ids(&old, &next), ["identity"]);
        next = old.clone();
        next.settings.health_check_target = config::HealthCheckTarget::Connect {
            host: "different.invalid".into(),
            port: 443,
        };
        assert_eq!(changed_observation_ids(&old, &next), ["identity"]);
        next = old.clone();
        next.proxies.clear();
        assert_eq!(changed_observation_ids(&old, &next), ["identity"]);
    }

    #[test]
    fn changed_restart_required_settings_detects_each_field() {
        let base = Settings::default();
        for expected in RESTART_REQUIRED_SETTINGS {
            let mut modified = base.clone();
            match *expected {
                "listen_port" => modified.listen_port += 1,
                "chain_name" => modified.chain_name = format!("{}_x", modified.chain_name),
                "ipset_name" => modified.ipset_name = format!("{}_x", modified.ipset_name),
                "metrics_bind" => modified.metrics_bind = "0.0.0.0".to_string(),
                "metrics_port" => modified.metrics_port += 1,
                "metrics_path" => modified.metrics_path = "/new-metrics".into(),
                "metrics_enabled" => modified.metrics_enabled = !base.metrics_enabled,
                // ubs:ignore[rust.ownership.panic-macro] — unit test must fail if a restart-required field lacks a case.
                other => panic!("unhandled restart-required setting: {other}"),
            }
            assert_eq!(
                changed_restart_required_settings(&base, &modified),
                vec![*expected],
                "changing {expected} must be classified restart-required"
            );
        }
    }

    fn startup_admission_config() -> AppConfig {
        AppConfig {
            active_proxy: Some("startup-upstream".into()),
            activation_request: None,
            proxies: vec![ProxyConfig {
                id: "startup-upstream".into(),
                url: "http://127.0.0.1:3128".into(),
                auth: ProxyAuth::default(),
                priority: None,
                health_check_url: None,
                weight: 100,
            }],
            targets: vec![TargetSpec::Simple("startup-target.invalid".into())],
            settings: Settings {
                health_check_enabled: false,
                metrics_enabled: false,
                ..Settings::default()
            },
        }
    }

    #[test]
    fn startup_admission_rechecks_after_a_competing_config_transaction() -> Result<()> {
        for case in [
            "disabled",
            "proxy_changed",
            "target_changed",
            "listen_changed",
            "format_only",
            "invalid",
        ] {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("config.toml");
            let pid_path = dir.path().join("daemon.pid");
            let captured = startup_admission_config();
            std::fs::write(&path, toml::to_string(&captured)?)?;
            // A CLI owns the transaction while startup is ready to publish
            // its older discovery results. Force the mutation to commit first.
            let mutation = util::PersistenceLock::acquire(&path)?;
            let worker_path = path.clone();
            let worker_pid_path = pid_path.clone();
            let worker_config = captured.clone();
            let (started_tx, started_rx) = std::sync::mpsc::channel();
            let (finished_tx, finished_rx) = std::sync::mpsc::channel();
            let startup = std::thread::spawn(move || -> Result<bool> {
                started_tx.send(())?;
                let result = (|| {
                    let Some(_publication) =
                        startup_publication_lock(&worker_config, &worker_path)?
                    else {
                        return Ok(false);
                    };
                    // The production PID publication follows the same guard;
                    // a rejected generation must never reach even this write.
                    state::write_pidfile(&worker_pid_path, std::process::id())?;
                    Ok(true)
                })();
                let _ = finished_tx.send(());
                result
            });
            started_rx.recv_timeout(Duration::from_secs(2))?;
            assert!(
                matches!(
                    finished_rx.recv_timeout(Duration::from_millis(50)),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                ),
                "startup escaped the held config transaction for {case}"
            );

            let mut latest = captured.clone();
            match case {
                "disabled" => latest.settings.routing_enabled = false,
                "proxy_changed" => {
                    latest.proxies[0].url = "http://replacement.invalid:3128".into();
                    latest.proxies[0].auth.username = Some("changed-user".into());
                    latest.proxies[0].auth.password = Some("startup-secret-must-not-leak".into());
                }
                "target_changed" => {
                    latest.targets = vec![TargetSpec::Simple("replacement.invalid".into())]
                }
                "listen_changed" => latest.settings.listen_port += 1,
                _ => {}
            }
            let contents = match case {
                "invalid" => "[proxies\npassword = 'startup-secret-must-not-leak'".to_owned(),
                "format_only" => format!(
                    "{}\n# Nonsemantic editor change\n",
                    toml::to_string_pretty(&latest)?
                ),
                _ => toml::to_string(&latest)?,
            };
            mutation.write(contents.as_bytes())?;
            drop(mutation);
            let result = startup
                .join()
                .map_err(|_| anyhow::anyhow!("startup worker panicked"))?;
            match case {
                "disabled" => assert!(!result?, "disabled routing was published"),
                "format_only" => assert!(result?, "equivalent configuration was rejected"),
                _ => {
                    let error = result.unwrap_err();
                    let message = format!("{error:#}");
                    assert!(!message.contains("startup-secret-must-not-leak"));
                    if case != "invalid" {
                        assert!(
                            message.contains("Configuration changed during startup"),
                            "{message}"
                        );
                        assert!(message.contains("Retry starting the daemon"), "{message}");
                    }
                }
            }
            assert_eq!(pid_path.exists(), case == "format_only", "{case}");
            assert_eq!(std::fs::read_to_string(&path)?, contents);
        }
        Ok(())
    }

    #[test]
    fn startup_receipt_keeps_the_admitted_path_after_alias_replacement() -> Result<()> {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("admitted.toml");
        let alias = dir.path().join("selected.toml");
        let config = startup_admission_config();
        std::fs::write(&path, toml::to_string(&config)?)?;
        symlink(&path, &alias)?;
        let expected = std::fs::canonicalize(&path)?;
        let publication = startup_publication_lock(&config, &alias)?.context("not admitted")?;

        // Retarget even the original filename. Resolving either path now
        // would attach the admitted firewall to a different configuration.
        let replacement = dir.path().join("next.toml");
        std::fs::write(&replacement, "targets = []")?;
        std::fs::rename(&path, dir.path().join("saved.toml"))?;
        symlink(&replacement, &path)?;
        assert_ne!(std::fs::canonicalize(&alias)?, expected);
        let receipt = state::FirewallReceipt::new(publication.path(), &config.settings)?;
        assert_eq!(receipt.config_path, expected);
        Ok(())
    }

    #[test]
    fn startup_admission_keeps_writers_excluded_until_publication_finishes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("config.toml");
        let pid_path = dir.path().join("daemon.pid");
        let config = startup_admission_config();
        std::fs::write(&path, toml::to_string(&config)?)?;
        let publication = startup_publication_lock(&config, &path)?
            .context("unchanged startup generation was not admitted")?;

        let writer_path = path.clone();
        let writer_pid_path = pid_path.clone();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (finished_tx, finished_rx) = std::sync::mpsc::channel();
        let writer = std::thread::spawn(move || -> Result<()> {
            started_tx.send(())?;
            let mutation = util::PersistenceLock::acquire(&writer_path)?;
            anyhow::ensure!(
                state::read_pidfile(&writer_pid_path) == Some(std::process::id()),
                "writer was admitted before startup publication finished"
            );
            let mut latest = load_config_for_reload_at(mutation.io_path(), mutation.path())?;
            latest.settings.routing_enabled = false;
            mutation.write(toml::to_string(&latest)?.as_bytes())?;
            finished_tx.send(())?;
            Ok(())
        });
        started_rx.recv_timeout(Duration::from_secs(2))?;
        assert!(matches!(
            finished_rx.recv_timeout(Duration::from_millis(50)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ));
        state::write_pidfile(&pid_path, std::process::id())?;
        drop(publication);
        writer
            .join()
            .map_err(|_| anyhow::anyhow!("config writer panicked"))??;
        assert!(!load_config_for_reload(&path)?.settings.routing_enabled);
        Ok(())
    }

    #[tokio::test]
    async fn reload_cancels_pending_discovery_before_any_publication() -> Result<()> {
        let (request, mut reloads) = tokio::sync::mpsc::channel(1);
        let (completed, discovery) = tokio::sync::oneshot::channel::<()>();
        {
            let staged = stage_until_reload(&mut reloads, discovery);
            tokio::pin!(staged);
            assert!(futures::poll!(&mut staged).is_pending());
            request.send(()).await?;
            assert!(staged.await?.is_none());
        }
        // The obsolete discovery future was dropped; it cannot publish late.
        assert!(completed.send(()).is_err());
        assert_eq!(
            stage_until_reload(&mut reloads, async { 7 }).await?,
            Some(7)
        );
        drop(request);
        assert!(stage_until_reload(&mut reloads, async { 9 }).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn runtime_publication_rejects_identity_prepared_across_config_generation() -> Result<()>
    {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("config.toml");
        let mut config = AppConfig::default();
        std::fs::write(&path, toml::to_string(&config)?)?;
        let runtime = RuntimeState::new(None);
        runtime
            .record_applied_config(&config, Vec::new(), Vec::new(), 0, false, None)
            .await;
        let state = StateStore::new_for_testing();
        let balancer = LoadBalancer::new();
        let identity = state::ProcessIdentity::current()?;
        let identity_reader = DaemonConfigReader::new();
        // Stop the actual publisher at reader admission, after it captured
        // its starting generation. No native timing or test-only path is used.
        let permit = identity_reader.capacity.acquire().await?;
        let publication = capture_live_runtime(
            &runtime,
            &state,
            &balancer,
            &identity,
            &path,
            true,
            &identity_reader,
        );
        tokio::pin!(publication);
        assert!(futures::poll!(&mut publication).is_pending());

        let generation = runtime.configuration_gate().write_owned().await;
        config.settings.dns_refresh_secs += 1;
        runtime
            .record_applied_config(&config, Vec::new(), Vec::new(), 0, true, None)
            .await;
        drop(generation);
        drop(permit);
        let error = tokio::time::timeout(Duration::from_secs(5), &mut publication)
            .await
            .context("configuration identity did not finish after admission was released")?
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Configuration changed while resolving runtime identity"),
            "{error:#}"
        );
        let snapshot = runtime
            .capture_live_snapshot(
                identity.clone(),
                state::configuration_identity(&path)?,
                &state,
                balancer.get_stats(),
                true,
            )
            .await?;
        assert_eq!(
            snapshot.sequence, 1,
            "rejected identity captured a stale heartbeat"
        );
        assert_eq!(snapshot.applied.config_generation, 2);
        assert_eq!(
            snapshot.applied.config.settings.dns_refresh_secs,
            config.settings.dns_refresh_secs
        );
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_config_read_keeps_one_worker_and_releases_late_admission_lock() -> Result<()>
    {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let directory = tempfile::tempdir()?;
        let path = directory.path().join("config.toml");
        let reader = DaemonConfigReader::new();
        let entered = Arc::new(AtomicUsize::new(0));
        let (started, started_rx) = tokio::sync::oneshot::channel();
        // Dropping this sender on any early error also releases the worker;
        // the unit test never leaves an intentionally permanent native stall.
        let (release, released) = std::sync::mpsc::channel();
        let worker_reader = reader.clone();
        let worker_path = path.clone();
        let worker_entered = entered.clone();
        let first = tokio::spawn(async move {
            worker_reader
                .read("test admission", move || {
                    worker_entered.fetch_add(1, Ordering::SeqCst);
                    let transaction = util::PersistenceLock::acquire(&worker_path)?;
                    let _ = started.send(());
                    released
                        .recv()
                        .context("test admission released by cancellation")?;
                    Ok(transaction)
                })
                .await
        });
        started_rx.await?;
        first.abort();
        match first.await {
            Err(error) => assert!(error.is_cancelled()),
            Ok(_) => bail!("cancelled admission returned before its native worker was released"),
        }

        // Each caller reaches the actual admission await, then is cancelled.
        // The still-running first worker must retain the only permit.
        for _ in 0..16 {
            let attempted = entered.clone();
            let retry = reader.read("test retry", move || {
                attempted.fetch_add(1, Ordering::SeqCst);
                Ok(())
            });
            tokio::pin!(retry);
            assert!(futures::poll!(&mut retry).is_pending());
            assert_eq!(entered.load(Ordering::SeqCst), 1);
        }

        release.send(())?;
        assert_eq!(reader.read("test recovered read", || Ok(41)).await?, 41);
        assert_eq!(entered.load(Ordering::SeqCst), 1);
        // The abandoned startup-admission result owns a real directory lock.
        // Once its worker returns, dropping that result must release the lock.
        let recovered = util::PersistenceLock::acquire(&path)?;
        assert_eq!(recovered.path(), path);
        Ok(())
    }

    #[tokio::test]
    async fn newer_routing_intent_wins_over_uncommitted_deactivation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("config.toml");
        let mut enabled: AppConfig = toml::from_str(
            r#"
                active_proxy = "primary"
                targets = ["client.invalid"]
                [[proxies]]
                id = "primary"
                url = "http://127.0.0.1:8080"
            "#,
        )?;
        enabled.settings.health_check_enabled = false;
        let (config_tx, mut applied) = tokio::sync::watch::channel(Arc::new(enabled.clone()));
        let runtime = RuntimeState::new(enabled.active_proxy.clone());
        let config_reader = DaemonConfigReader::new();
        let (requests, reloads) = tokio::sync::mpsc::channel(1);
        let mutation = util::PersistenceLock::acquire(&path)?;
        let mut disabled = enabled.clone();
        disabled.settings.routing_enabled = false;
        std::fs::write(&path, toml::to_string(&disabled)?)?;
        requests.try_send(())?;
        let owner = routing_owner_loop(
            config_tx,
            reloads,
            path.clone(),
            RouteInventory::default(),
            RouteInventory::default(),
            RoutingOwnerContext {
                state: Arc::new(StateStore::new_for_testing()),
                runtime,
                self_exempt: None,
                firewall_backend: None,
                test_mode: true,
                config_reader: config_reader.clone(),
            },
        );
        tokio::pin!(owner);

        // The first poll admits the native reader. Its permit is released
        // only after the disabled stage has been read completely; wait for
        // that boundary before publishing the superseding enabled config.
        assert!(futures::poll!(&mut owner).is_pending());
        tokio::select! {
            exit = &mut owner => bail!("routing owner exited before staged read: {exit:?}"),
            permit = config_reader.capacity.acquire() => { drop(permit?); }
        }
        enabled.settings.dns_refresh_secs = 913;
        std::fs::write(&path, toml::to_string(&enabled)?)?;
        // Hold the writer across a complete two-second acquisition attempt.
        // No second notification is sent after the file becomes available.
        tokio::select! {
            exit = &mut owner => bail!("routing owner exited while writer held the lock: {exit:?}"),
            _ = tokio::time::sleep(Duration::from_millis(2500)) => {}
        }
        drop(mutation);

        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! {
                exit = &mut owner => bail!("superseded deactivation stopped routing: {exit:?}"),
                changed = applied.changed() => changed.context("applied configuration bus closed"),
            }
        })
        .await??;
        assert!(applied.borrow().settings.routing_enabled);
        assert_eq!(applied.borrow().settings.dns_refresh_secs, 913);
        Ok(())
    }

    #[test]
    fn transient_reload_reads_retry_but_invalid_edits_wait_for_a_new_save() -> Result<()> {
        for code in [libc::EIO, libc::ESTALE, libc::ETIMEDOUT, libc::EAGAIN] {
            let error = anyhow::Error::from(std::io::Error::from_raw_os_error(code))
                .context("Failed reading config");
            assert!(retryable_config_io(&error));
        }
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("config.toml");
        let old = startup_admission_config();
        for invalid in ["[unclosed", "proxies = []"] {
            std::fs::write(&path, invalid)?;
            assert!(prepare_config_reload(&old, &path, &path)?.is_none());
        }
        Ok(())
    }

    #[tokio::test]
    async fn reload_pins_owned_socket_and_firewall_identity_but_applies_live_settings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let original = AppConfig {
            proxies: vec![ProxyConfig {
                id: "primary".into(),
                url: "http://127.0.0.1:8080".into(),
                auth: ProxyAuth::default(),
                priority: None,
                health_check_url: None,
                weight: 100,
            }],
            active_proxy: Some("primary".into()),
            ..AppConfig::default()
        };
        let mut requested = original.clone();
        requested.settings.listen_port += 1;
        requested.settings.chain_name = "NEXT_CHAIN".into();
        requested.settings.ipset_name = "next_targets".into();
        requested.settings.metrics_bind = "127.0.0.2".into();
        requested.settings.metrics_port += 1;
        requested.settings.metrics_path = "/next-metrics".into();
        requested.settings.metrics_enabled = !original.settings.metrics_enabled;
        requested.settings.dns_refresh_secs = 900;
        std::fs::write(&path, toml::to_string(&requested).unwrap()).unwrap();
        let applied = prepare_config_reload(&original, &path, &path)
            .unwrap()
            .unwrap()
            .0;
        assert_eq!(applied.settings.listen_port, original.settings.listen_port);
        assert_eq!(applied.settings.chain_name, original.settings.chain_name);
        assert_eq!(applied.settings.ipset_name, original.settings.ipset_name);
        assert_eq!(
            applied.settings.metrics_bind,
            original.settings.metrics_bind
        );
        assert_eq!(
            applied.settings.metrics_port,
            original.settings.metrics_port
        );
        assert_eq!(applied.settings.dns_refresh_secs, 900);
        assert_eq!(
            applied.settings.metrics_path,
            original.settings.metrics_path
        );
        assert_eq!(
            applied.settings.metrics_enabled,
            original.settings.metrics_enabled
        );
        assert_eq!(
            load_config_for_reload(&path).unwrap().settings.listen_port,
            requested.settings.listen_port,
            "pending restart values remain on disk"
        );
    }

    #[tokio::test]
    async fn reload_rejects_a_disable_from_a_retargeted_file_alias() -> Result<()> {
        use std::os::unix::fs::symlink;

        let work = tempfile::tempdir()?;
        let selected = work.path().join("config.toml");
        let disabled = work.path().join("disabled.toml");
        let enabled = work.path().join("enabled.toml");
        let next = work.path().join("next");
        let old = Arc::new(startup_admission_config());
        let mut stopped = (*old).clone();
        stopped.settings.routing_enabled = false;
        std::fs::write(&disabled, toml::to_string(&stopped)?)?;
        std::fs::write(&enabled, toml::to_string(old.as_ref())?)?;
        symlink(&disabled, &selected)?;
        let mutation = util::PersistenceLock::acquire(&selected)?;
        let reader = DaemonConfigReader::new();
        let read = || {
            reader.prepare_reload(
                old.clone(),
                selected.clone(),
                Some(mutation.detached_read_path()),
            )
        };
        let (initial, _) = read().await?.context("disable request was not read")?;
        assert!(!initial.settings.routing_enabled);
        symlink(&enabled, &next)?;
        std::fs::rename(next, &selected)?;
        let err = read().await.expect_err("detached disable was accepted");
        assert!(format!("{err:#}").contains("Configuration selection changed"));
        drop(mutation);
        assert!(load_config_for_reload(&selected)?.settings.routing_enabled);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn reload_cannot_admit_an_already_replaced_configuration_directory() -> Result<()> {
        let work = tempfile::tempdir()?;
        let live = work.path().join("live");
        let old_dir = work.path().join("previous");
        let path = live.join("config.toml");
        std::fs::create_dir(&live)?;
        let mut disabled = AppConfig::default();
        disabled.settings.routing_enabled = false;
        std::fs::write(&path, toml::to_string(&disabled)?)?;
        let mutation = util::PersistenceLock::acquire(&path)?;
        let captured = mutation.detached_read_path();
        std::fs::rename(&live, &old_dir)?;
        std::fs::create_dir(&live)?;
        std::fs::write(&path, "new configuration in progress")?;
        let reader = DaemonConfigReader::new();
        let result = reader
            .prepare_reload(Arc::new(disabled), path, Some(captured))
            .await;
        let error = result.expect_err("detached disable intent could have stopped the daemon");
        assert!(format!("{error:#}").contains("was replaced during the transaction"));
        Ok(())
    }

    #[test]
    fn changed_restart_required_settings_empty_when_equal_or_live_only() {
        let base = Settings::default();
        assert!(changed_restart_required_settings(&base, &base).is_empty());

        // Live-swap fields (not in RESTART_REQUIRED_SETTINGS) must not be
        // flagged: e.g. ping cadence and DNS refresh change per tick.
        let mut live_only = base.clone();
        live_only.ping_interval_secs += 1;
        live_only.dns_refresh_secs += 1;
        live_only.ping_timeout_ms += 1;
        assert!(changed_restart_required_settings(&base, &live_only).is_empty());
    }

    #[test]
    fn cleanup_action_recognizes_orphaned_primary_and_temporary_sets() {
        for (primary, temporary) in [(true, false), (false, true), (true, true)] {
            assert_eq!(
                cleanup_action(None, |_| false, false, primary, temporary),
                CleanupAction::ClearStale {
                    had_chain: false,
                    had_ipset: primary,
                    had_temporary_ipset: temporary,
                    stale_pid: None,
                }
            );
        }
        assert_eq!(
            cleanup_action(None, |_| false, false, false, false),
            CleanupAction::NothingStale
        );
        assert_eq!(
            cleanup_action(Some(7), |_| true, false, true, true),
            CleanupAction::RefuseLive(7)
        );
    }

    thread_local! {
        static CLEANUP_LOCK_PATH: std::cell::RefCell<PathBuf> = const { std::cell::RefCell::new(PathBuf::new()) };
        static CLEANUP_COMMANDS: std::cell::RefCell<Vec<(String, Vec<String>)>> = const { std::cell::RefCell::new(Vec::new()) };
        static ACQUISITION_RECEIPT_PATH: std::cell::RefCell<PathBuf> = const { std::cell::RefCell::new(PathBuf::new()) };
    }

    fn cleanup_owned_backend(program: &str, args: &[&str], _: Option<&str>) -> Result<String> {
        CLEANUP_LOCK_PATH.with(|path| {
            assert!(
                state::DaemonOwnership::acquire(&path.borrow()).is_err(),
                "a competing daemon acquired ownership during cleanup"
            );
        });
        CLEANUP_COMMANDS.with(|commands| {
            commands.borrow_mut().push((
                program.into(),
                args.iter().map(|value| (*value).into()).collect(),
            ));
        });
        if matches!(program, "iptables" | "iptables-restore") && args == ["--version"] {
            return Ok(format!("{program} v1.8.11 (legacy)"));
        }
        if args.contains(&"-D") {
            bail!("controlled OUTPUT removal failure");
        }
        if program == "iptables" && args == ["-t", "nat", "-S", "RUST_PROXY"] {
            return Ok("-N RUST_PROXY\n-A RUST_PROXY -m comment --comment \"rust_proxy:v1:rust_proxy_targets\" -d 127.0.0.0/8 -j RETURN\n".into());
        }
        if program == "ipset" && args.first() == Some(&"list") {
            return Ok(format!(
                "Name: {}\nType: hash:net\nHeader: family inet hashsize 1024 maxelem 65536\nMembers:\n",
                args[1]
            ));
        }
        // The owned chain remains as a recovery marker while set removal is
        // attempted. The controlled OUTPUT failure still must be reported.
        Ok(String::new())
    }

    fn foreign_firewall_backend(program: &str, args: &[&str], _: Option<&str>) -> Result<String> {
        CLEANUP_COMMANDS.with(|commands| {
            commands.borrow_mut().push((
                program.into(),
                args.iter().map(|value| (*value).into()).collect(),
            ));
        });
        match (program, args) {
            ("iptables" | "iptables-restore", ["--version"]) => {
                Ok(format!("{program} v1.8.11 (legacy)"))
            }
            ("iptables", ["-t", "nat", "-S", "RUST_PROXY"]) => {
                Ok("-N RUST_PROXY\n-A RUST_PROXY -d 192.0.2.1/32 -j RETURN\n".into())
            }
            ("ipset", ["list", name]) => Ok(format!("Name: {name}\nMembers:\n192.0.2.1\n")),
            _ => bail!("foreign firewall object must not be mutated: {program} {args:?}"),
        }
    }

    fn assert_only_foreign_firewall_inspections() {
        CLEANUP_COMMANDS.with(|commands| {
            let commands = commands.borrow();
            assert!(!commands.is_empty());
            assert!(
                commands.iter().all(|(program, args)| {
                    (program == "iptables" && args == &["-t", "nat", "-S", "RUST_PROXY"])
                        || (program == "ipset" && args.first().is_some_and(|arg| arg == "list"))
                        || (matches!(program.as_str(), "iptables" | "iptables-restore")
                            && args == &["--version"])
                }),
                "foreign objects were mutated: {commands:?}"
            );
        });
    }

    fn partial_firewall_acquisition_backend(
        program: &str,
        args: &[&str],
        payload: Option<&str>,
    ) -> Result<String> {
        CLEANUP_LOCK_PATH.with(|path| {
            assert!(
                state::DaemonOwnership::acquire(&path.borrow()).is_err(),
                "a competing daemon acquired ownership during preparation"
            );
        });
        CLEANUP_COMMANDS.with(|commands| {
            commands.borrow_mut().push((
                program.into(),
                args.iter().map(|value| (*value).into()).collect(),
            ));
        });
        match (program, args) {
            ("iptables" | "iptables-restore", ["--version"]) => {
                return Ok(format!("{program} v1.8.11 (legacy)"));
            }
            ("iptables", ["-t", "nat", "-S", "RETRY_PROXY"]) => {
                let created = CLEANUP_COMMANDS.with(|commands| {
                    commands.borrow().iter().any(|(program, args)| {
                        program == "iptables-restore" && args == &["--noflush", "--wait", "2"]
                    })
                });
                if created {
                    return Ok("-N RETRY_PROXY\n-A RETRY_PROXY -m comment --comment rust_proxy:acquiring:v1:retry_targets -d 127.0.0.0/8 -j RETURN\n".into());
                }
                return Err(iptables::test_command_failure(
                    "iptables",
                    1,
                    "No chain/target/match by that name",
                ));
            }
            ("ipset", ["list", "retry_targets" | "retry_targets_tmp"]) => {
                // The primary create succeeds below and its rollback fails.
                // Ownership revalidation must see the resource still present;
                // reporting absence here would exercise released-name cleanup
                // instead of this fixture's failed-destruction recovery path.
                let primary_created = args[1] == "retry_targets"
                    && CLEANUP_COMMANDS.with(|commands| {
                        commands.borrow().iter().any(|(program, args)| {
                            program == "ipset"
                                && args.first().is_some_and(|arg| arg == "create")
                                && args.get(1).is_some_and(|arg| arg == "retry_targets")
                        })
                    });
                if primary_created {
                    return Ok("Name: retry_targets\nType: hash:net\nHeader: family inet hashsize 1024 maxelem 65536\nMembers:\n".into());
                }
                return Err(iptables::test_command_failure(
                    "ipset",
                    1,
                    "The set with the given name does not exist",
                ));
            }
            _ => {}
        }
        let receipt = ACQUISITION_RECEIPT_PATH
            .with(|path| state::FirewallReceipt::load(&path.borrow()))?
            .context("kernel mutation preceded recovery receipt publication")?;
        assert_eq!(receipt.chain_name, "RETRY_PROXY");
        assert_eq!(receipt.ipset_name, "retry_targets");
        assert_eq!(receipt.identity.pid, std::process::id());
        match (program, args) {
            ("iptables-restore", ["--noflush", "--wait", "2"]) => {
                assert_eq!(payload, Some("*nat\n-N RETRY_PROXY\n-A RETRY_PROXY -m comment --comment rust_proxy:acquiring:v1:retry_targets -d 127.0.0.0/8 -j RETURN\nCOMMIT\n"));
                Ok(String::new())
            }
            ("ipset", ["create", "retry_targets", ..]) => Ok(String::new()),
            ("ipset", ["create", "retry_targets_tmp", ..]) => {
                bail!("controlled temporary-set acquisition failure")
            }
            ("ipset", ["destroy", "retry_targets"]) => {
                bail!("controlled acquired-set rollback failure")
            }
            _ => bail!("unexpected acquisition command: {program} {args:?}"),
        }
    }

    #[test]
    fn firewall_acquisition_requires_a_durable_exclusive_receipt() -> Result<()> {
        use util::PublicationSyncPoint::{Directory, File};

        fn inspect_empty_namespace(
            program: &str,
            args: &[&str],
            _: Option<&str>,
        ) -> Result<String> {
            CLEANUP_LOCK_PATH.with(|path| {
                assert!(state::DaemonOwnership::acquire(&path.borrow()).is_err());
            });
            CLEANUP_COMMANDS.with(|commands| {
                commands.borrow_mut().push((
                    program.into(),
                    args.iter().map(|value| (*value).into()).collect(),
                ));
            });
            match (program, args) {
                ("iptables" | "iptables-restore", ["--version"]) => {
                    Ok(format!("{program} v1.8.11 (legacy)"))
                }
                ("iptables", ["-t", "nat", "-S", "RECORDED_CHAIN"]) => {
                    Err(iptables::test_command_failure(
                        "iptables",
                        1,
                        "No chain/target/match by that name",
                    ))
                }
                ("ipset", ["list", "recorded_targets" | "recorded_targets_tmp"]) => {
                    Err(iptables::test_command_failure(
                        "ipset",
                        1,
                        "The set with the given name does not exist",
                    ))
                }
                _ => bail!("kernel mutation preceded durable ownership: {program} {args:?}"),
            }
        }

        for case in ["file_sync", "directory_sync", "raced_receipt"] {
            let mut fixture = CleanupReceiptFixture::new()?;
            fixture
                .receipt
                .bind_backend(iptables::FirewallBackend::Legacy);
            fixture.prepare_backend(false);
            let mut resources = fixture.startup_resources()?;
            state::write_pidfile(&fixture.pid_path, std::process::id())?;
            resources.pid_written = true;
            let mut foreign = fixture.receipt.clone();
            foreign.identity.start_ticks += 1;
            let foreign_bytes = serde_json::to_vec_pretty(&foreign)?;
            let receipt_path = fixture.receipt_path.clone();
            let injected = std::rc::Rc::new(std::cell::Cell::new(false));
            let hook_injected = injected.clone();
            let result = util::with_publication_sync_hook(
                move |path, point| {
                    if path != receipt_path {
                        return Ok(());
                    }
                    if case == "raced_receipt" && point == File {
                        std::fs::write(path, &foreign_bytes)?;
                        hook_injected.set(true);
                    } else if (case == "file_sync" && point == File)
                        || (case == "directory_sync" && point == Directory)
                    {
                        hook_injected.set(true);
                        return Err(std::io::Error::from_raw_os_error(libc::EIO));
                    }
                    Ok(())
                },
                || {
                    iptables::with_test_spawn(inspect_empty_namespace, || {
                        resources.prepare_firewall(fixture.receipt.clone())
                    })
                },
            );
            assert!(injected.get(), "{case}: durability barrier was not reached");
            assert!(result.is_err(), "{case}: unsafe acquisition was admitted");
            assert!(!resources.firewall_started);
            assert!(resources.firewall.is_none());
            CLEANUP_COMMANDS.with(|commands| {
                assert!(
                    commands.borrow().iter().all(|(program, args)| {
                        matches!(program.as_str(), "iptables" | "iptables-restore")
                            && args == &["--version"]
                            || program == "iptables"
                                && args == &["-t", "nat", "-S", "RECORDED_CHAIN"]
                            || program == "ipset"
                                && matches!(args.first().map(String::as_str), Some("list"))
                    }),
                    "{case}: acquisition mutated kernel resources"
                );
            });
            let expected = match case {
                "file_sync" => None,
                "directory_sync" => Some(fixture.receipt.clone()),
                _ => Some(foreign),
            };
            assert_eq!(
                state::FirewallReceipt::load(&fixture.receipt_path)?,
                expected
            );
            resources.cleanup()?;
            assert_eq!(
                state::FirewallReceipt::load(&fixture.receipt_path)?,
                expected
            );
            assert!(!fixture.pid_path.exists());
        }
        Ok(())
    }

    #[test]
    fn foreign_preflight_can_retry_without_losing_partial_acquisition_evidence() -> Result<()> {
        let work = tempfile::tempdir()?;
        let config_path = work.path().join("config.toml");
        let mut config = AppConfig::default();
        std::fs::write(&config_path, toml::to_string(&config)?)?;
        let receipt = state::FirewallReceipt::new(&config_path, &config.settings)?;
        let receipt_path = work.path().join("firewall.json");
        let pid_path = work.path().join("daemon.pid");
        let lock_path = work.path().join("daemon.lock");
        let ownership = state::DaemonOwnership::acquire(&lock_path)?;
        state::write_pidfile(&pid_path, std::process::id())?;
        CLEANUP_COMMANDS.with(|commands| commands.borrow_mut().clear());
        iptables::with_test_spawn(foreign_firewall_backend, || {
            let mut resources = DaemonResources {
                ownership: Some(ownership),
                firewall: None,
                receipt_path: receipt_path.clone(),
                pid_path: pid_path.clone(),
                firewall_started: false,
                firewall_withdrawn: false,
                pid_written: true,
            };
            assert!(resources.prepare_firewall(receipt.clone()).is_err());
            assert!(!resources.firewall_started);
            assert!(resources.firewall.is_none());
            // Exercise the actual startup rollback guard, including Drop.
            assert!(resources.cleanup().is_ok());
        });
        assert_only_foreign_firewall_inspections();
        assert!(state::FirewallReceipt::load(&receipt_path)?.is_none());
        assert_eq!(state::read_pidfile(&pid_path), None);

        // Correcting the collision must allow another startup at the same
        // recovery paths. Inject a later failure after confirmed acquisition
        // to verify that this attempt does preserve its recovery evidence.
        config.settings.chain_name = "RETRY_PROXY".into();
        config.settings.ipset_name = "retry_targets".into();
        std::fs::write(&config_path, toml::to_string(&config)?)?;
        let retry_receipt = state::FirewallReceipt::new(&config_path, &config.settings)?;
        let mut partial_receipt = retry_receipt.clone();
        partial_receipt.bind_backend(iptables::FirewallBackend::Legacy);
        partial_receipt.acquisition = Some(iptables::RoutingAcquisition::PrimarySet);
        let ownership = state::DaemonOwnership::acquire(&lock_path)?;
        state::write_pidfile(&pid_path, std::process::id())?;
        CLEANUP_LOCK_PATH.with(|path| *path.borrow_mut() = lock_path);
        ACQUISITION_RECEIPT_PATH.with(|path| *path.borrow_mut() = receipt_path.clone());
        CLEANUP_COMMANDS.with(|commands| commands.borrow_mut().clear());
        iptables::with_test_spawn(partial_firewall_acquisition_backend, || {
            let mut resources = DaemonResources {
                ownership: Some(ownership),
                firewall: None,
                receipt_path: receipt_path.clone(),
                pid_path: pid_path.clone(),
                firewall_started: false,
                firewall_withdrawn: false,
                pid_written: true,
            };
            let error = resources
                .prepare_firewall(retry_receipt.clone())
                .unwrap_err();
            let message = format!("{error:#}");
            assert!(message.contains("controlled temporary-set acquisition failure"));
            assert!(message.contains("controlled acquired-set rollback failure"));
            assert!(!resources.firewall_started);
            assert_eq!(resources.firewall.as_ref(), Some(&partial_receipt));
            assert!(resources.cleanup().is_err());
        });
        assert_eq!(
            state::FirewallReceipt::load(&receipt_path)?,
            Some(partial_receipt)
        );
        assert_eq!(state::read_pidfile(&pid_path), Some(std::process::id()));
        CLEANUP_COMMANDS.with(|commands| {
            let commands = commands.borrow();
            let failed_create = commands
                .iter()
                .position(|(program, args)| {
                    program == "ipset"
                        && args.first().is_some_and(|arg| arg == "create")
                        && args.get(1).is_some_and(|arg| arg == "retry_targets_tmp")
                })
                .expect("temporary acquisition failure must be exercised");
            let destroy = commands
                .iter()
                .position(|(program, args)| {
                    program == "ipset" && args == &["destroy", "retry_targets"]
                })
                .expect("confirmed primary acquisition must reach rollback");
            assert!(failed_create < destroy);
            assert!(commands[failed_create + 1..destroy]
                .iter()
                .any(|(program, args)| {
                    program == "ipset" && args == &["list", "retry_targets"]
                }));
            assert_eq!(
                commands
                    .iter()
                    .filter(|(program, args)| {
                        program == "iptables-restore" && args == &["--noflush", "--wait", "2"]
                    })
                    .count(),
                1,
                "failed set rollback must preserve the acquisition chain"
            );
            assert!(commands.iter().all(|(_, args)| {
                !args
                    .iter()
                    .any(|arg| arg == "RUST_PROXY" || arg == "rust_proxy_targets")
            }));
        });
        Ok(())
    }

    #[test]
    fn stale_cleanup_preserves_foreign_resources_and_recovery_pidfile() -> Result<()> {
        let work = tempfile::tempdir()?;
        let lock_path = work.path().join("daemon.lock");
        let pid_path = work.path().join("daemon.pid");
        let receipt_path = work.path().join("firewall.json");
        state::write_pidfile(&pid_path, i32::MAX as u32)?;
        let original_pidfile = std::fs::read(&pid_path)?;
        CLEANUP_COMMANDS.with(|commands| commands.borrow_mut().clear());
        let result = iptables::with_test_spawn(foreign_firewall_backend, || {
            cleanup_stale_owned(
                Some(&AppConfig::default()),
                &pid_path,
                &lock_path,
                &receipt_path,
                false,
                &OutputDispatcher::from_flags(true, false, None),
            )
        });
        assert!(result.is_err());
        assert_eq!(std::fs::read(&pid_path)?, original_pidfile);
        assert_only_foreign_firewall_inspections();
        assert!(state::DaemonOwnership::acquire(&lock_path).is_ok());
        Ok(())
    }

    #[test]
    fn stale_cleanup_excludes_new_daemons_before_probing_and_through_failure() -> Result<()> {
        let work = tempfile::tempdir()?.keep();
        let lock_path = work.join("daemon.lock");
        let pid_path = work.join("daemon.pid");
        let receipt_path = work.join("firewall.json");
        let config = AppConfig::default();
        let output = OutputDispatcher::from_flags(true, false, None);
        CLEANUP_LOCK_PATH.with(|path| *path.borrow_mut() = lock_path.clone());
        CLEANUP_COMMANDS.with(|commands| commands.borrow_mut().clear());

        let starting_daemon = state::DaemonOwnership::acquire(&lock_path)?;
        let refused = iptables::with_test_spawn(cleanup_owned_backend, || {
            cleanup_stale_owned(
                Some(&config),
                &pid_path,
                &lock_path,
                &receipt_path,
                false,
                &output,
            )
        });
        assert!(refused.is_err());
        CLEANUP_COMMANDS.with(|commands| assert!(commands.borrow().is_empty()));
        drop(starting_daemon);

        let failed = iptables::with_test_spawn(cleanup_owned_backend, || {
            cleanup_stale_owned(
                Some(&config),
                &pid_path,
                &lock_path,
                &receipt_path,
                false,
                &output,
            )
        });
        assert!(failed
            .unwrap_err()
            .to_string()
            .contains("controlled OUTPUT removal failure"));
        CLEANUP_COMMANDS.with(|commands| {
            let commands = commands.borrow();
            for name in [
                config.settings.ipset_name.clone(),
                format!("{}_tmp", config.settings.ipset_name),
            ] {
                assert!(commands.contains(&("ipset".into(), vec!["list".into(), name.clone()])));
                assert!(commands.contains(&("ipset".into(), vec!["destroy".into(), name])));
            }
        });
        assert!(!pid_path.exists());
        assert!(state::DaemonOwnership::acquire(&lock_path).is_ok());
        Ok(())
    }

    thread_local! {
        static CLEANUP_FAIL_DESTROY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static CLEANUP_JUMP_PRESENT: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
        static CLEANUP_PAYLOADS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
        static PID_FINALIZATION_OBSTRUCTION: std::cell::RefCell<Option<(PathBuf, PathBuf)>> = const { std::cell::RefCell::new(None) };
        static PID_FINALIZATION_KERNEL_CLEARED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    struct CleanupReceiptFixture {
        lock_path: PathBuf,
        pid_path: PathBuf,
        receipt_path: PathBuf,
        receipt: state::FirewallReceipt,
    }

    impl CleanupReceiptFixture {
        fn new() -> Result<Self> {
            let work = tempfile::tempdir()?.keep();
            let config_path = work.join("config.toml");
            let config = AppConfig {
                settings: Settings {
                    chain_name: "RECORDED_CHAIN".into(),
                    ipset_name: "recorded_targets".into(),
                    ..Settings::default()
                },
                ..AppConfig::default()
            };
            std::fs::write(&config_path, toml::to_string(&config)?)?;
            Ok(Self {
                lock_path: work.join("daemon.lock"),
                pid_path: work.join("daemon.pid"),
                receipt_path: work.join("firewall.json"),
                receipt: state::FirewallReceipt::new(&config_path, &config.settings)?,
            })
        }

        fn publish(&self, write_pid: bool) -> Result<()> {
            let ownership = state::DaemonOwnership::acquire(&self.lock_path)?;
            self.receipt.publish(&self.receipt_path, &ownership)?;
            if write_pid {
                state::write_pidfile(&self.pid_path, self.receipt.identity.pid)?;
            }
            Ok(())
        }

        fn prepare_backend(&self, fail_destroy: bool) {
            CLEANUP_LOCK_PATH.with(|path| *path.borrow_mut() = self.lock_path.clone());
            CLEANUP_COMMANDS.with(|commands| commands.borrow_mut().clear());
            CLEANUP_PAYLOADS.with(|payloads| payloads.borrow_mut().clear());
            CLEANUP_FAIL_DESTROY.with(|fail| fail.set(fail_destroy));
            CLEANUP_JUMP_PRESENT.with(|present| present.set(true));
        }

        fn cleanup(&self, config: Option<&AppConfig>) -> Result<()> {
            let output = OutputDispatcher::from_flags(true, false, None);
            iptables::with_test_spawn(receipt_cleanup_backend, || {
                cleanup_stale_owned(
                    config,
                    &self.pid_path,
                    &self.lock_path,
                    &self.receipt_path,
                    false,
                    &output,
                )
            })
        }

        fn cleanup_recorded(&self) -> Result<()> {
            iptables::with_test_spawn(receipt_cleanup_backend, || {
                cleanup_stale_owned(
                    None,
                    &self.pid_path,
                    &self.lock_path,
                    &self.receipt_path,
                    true,
                    &OutputDispatcher::from_flags(true, false, None),
                )
            })
        }

        fn startup_resources(&self) -> Result<DaemonResources> {
            Ok(DaemonResources {
                ownership: Some(state::DaemonOwnership::acquire(&self.lock_path)?),
                firewall: None,
                firewall_started: false,
                firewall_withdrawn: false,
                receipt_path: self.receipt_path.clone(),
                pid_path: self.pid_path.clone(),
                pid_written: false,
            })
        }
    }

    fn receipt_cleanup_backend(
        program: &str,
        args: &[&str],
        payload: Option<&str>,
    ) -> Result<String> {
        CLEANUP_LOCK_PATH.with(|path| {
            assert!(
                state::DaemonOwnership::acquire(&path.borrow()).is_err(),
                "a competing daemon acquired ownership during receipt recovery"
            );
        });
        CLEANUP_COMMANDS.with(|commands| {
            commands.borrow_mut().push((
                program.into(),
                args.iter().map(|value| (*value).into()).collect(),
            ));
        });
        match (program, args) {
            ("iptables" | "iptables-restore", ["--version"]) => {
                Ok(format!("{program} v1.8.11 (legacy)"))
            }
            ("iptables", ["-t", "nat", "-S", chain]) => Ok(format!(
                "-N {chain}\n-A {chain} -m comment --comment rust_proxy:v1:recorded_targets -d 127.0.0.0/8 -j RETURN\n"
            )),
            ("iptables", ["-t", "nat", "-D", "OUTPUT", "-j", _]) => {
                if CLEANUP_JUMP_PRESENT.with(|present| present.replace(false)) {
                    Ok(String::new())
                } else {
                    Err(iptables::test_command_failure(
                        "iptables",
                        1,
                        "Bad rule (does a matching rule exist in that chain?)",
                    ))
                }
            }
            ("iptables-restore", ["--noflush", "--wait", "2"]) => {
                let payload = payload.context("Missing cleanup transaction")?;
                CLEANUP_PAYLOADS.with(|payloads| payloads.borrow_mut().push(payload.into()));
                Ok(String::new())
            }
            ("ipset", ["list", name]) => Ok(format!(
                "Name: {name}\nType: hash:net\nHeader: family inet\nMembers:\n"
            )),
            ("ipset", ["destroy", _]) => {
                if CLEANUP_FAIL_DESTROY.with(|fail| fail.get()) {
                    bail!("controlled ipset destruction failure");
                }
                Ok(String::new())
            }
            _ => bail!("unexpected recovery command: {program} {args:?}"),
        }
    }

    fn cleanup_ran(program: &str, args: &[&str]) -> bool {
        CLEANUP_COMMANDS.with(|commands| {
            commands.borrow().contains(&(
                program.into(),
                args.iter().map(|value| (*value).into()).collect(),
            ))
        })
    }

    #[test]
    fn cleanup_uses_one_deadline_from_first_probe_through_final_verification() -> Result<()> {
        use iptables::OperationDeadline;
        thread_local! {
            static FIRST: std::cell::Cell<Option<std::time::Instant>> = const { std::cell::Cell::new(None) };
        }
        fn capture(program: &str, args: &[&str], payload: Option<&str>) -> Result<String> {
            let deadline = OperationDeadline::current().expect("unbounded cleanup helper");
            if let Some(first) = FIRST.replace(Some(deadline)) {
                assert_eq!(deadline, first, "new budget for {program} {args:?}");
            }
            receipt_cleanup_backend(program, args, payload)
        }
        for action in ["shutdown", "post-stop", "deactivate"] {
            let mut fixture = CleanupReceiptFixture::new()?;
            fixture.receipt.identity.start_ticks += 1;
            fixture
                .receipt
                .bind_backend(iptables::FirewallBackend::Legacy);
            fixture.publish(true)?;
            fixture.prepare_backend(false);
            FIRST.set(None);
            iptables::with_test_spawn(capture, || -> Result<()> {
                if action == "post-stop" {
                    return cleanup_stale_owned(
                        None,
                        &fixture.pid_path,
                        &fixture.lock_path,
                        &fixture.receipt_path,
                        true,
                        &OutputDispatcher::from_flags(true, false, None),
                    );
                }
                let mut resources = fixture.startup_resources()?;
                if action == "deactivate" {
                    let path = &fixture.receipt.config_path;
                    let mut config = AppConfig::load_from(path)?;
                    deactivate_config_routing(
                        &mut config,
                        path,
                        &fixture.receipt_path,
                        false,
                        true,
                    )?;
                    assert!(!config.settings.routing_enabled);
                    return Ok(());
                }
                resources.firewall = Some(fixture.receipt.clone());
                resources.firewall_started = true;
                resources.pid_written = true;
                resources.cleanup()
            })?;
            assert!(FIRST.get().is_some());
            assert_eq!(OperationDeadline::current(), None);
            assert!(cleanup_ran("ipset", &["destroy", "recorded_targets_tmp"]));
            CLEANUP_COMMANDS.with(|calls| {
                let calls = calls.borrow();
                assert_eq!(calls.first().unwrap().0, "iptables");
                assert_eq!(calls.last().unwrap().0, "iptables-restore");
                assert_eq!(calls.last().unwrap().1, ["--version"]);
            });
        }
        Ok(())
    }

    #[test]
    fn recorded_cleanup_without_receipt_preserves_unclaimed_state() -> Result<()> {
        let fixture = CleanupReceiptFixture::new()?;
        // A PID alone is not a receipt. Even a live legacy PID must remain
        // untouched when a post-stop hook has no recorded work to recover.
        state::write_pidfile(&fixture.pid_path, std::process::id())?;
        let original_pid = std::fs::read(&fixture.pid_path)?;
        std::fs::write(&fixture.receipt.config_path, "invalid [configuration")?;
        fixture.prepare_backend(false);

        let owner = state::DaemonOwnership::acquire(&fixture.lock_path)?;
        assert!(fixture.cleanup_recorded().is_err());
        drop(owner);

        fixture.cleanup_recorded()?;
        std::fs::rename(
            &fixture.receipt.config_path,
            fixture
                .receipt
                .config_path
                .with_file_name("saved-config.toml"),
        )?;
        fixture.cleanup_recorded()?;
        // A supplied configuration must not turn the absence of a receipt
        // into permission to inspect or adopt that configuration's resources.
        iptables::with_test_spawn(foreign_firewall_backend, || {
            cleanup_stale_owned(
                Some(&AppConfig::default()),
                &fixture.pid_path,
                &fixture.lock_path,
                &fixture.receipt_path,
                true,
                &OutputDispatcher::from_flags(true, false, None),
            )
        })?;

        CLEANUP_COMMANDS.with(|commands| assert!(commands.borrow().is_empty()));
        assert_eq!(std::fs::read(&fixture.pid_path)?, original_pid);
        assert!(!fixture.receipt_path.exists());
        assert!(state::DaemonOwnership::acquire(&fixture.lock_path).is_ok());
        Ok(())
    }

    #[test]
    fn recorded_cleanup_recovers_missing_config_and_retains_failed_recovery() -> Result<()> {
        let mut fixture = CleanupReceiptFixture::new()?;
        fixture.receipt.identity.start_ticks += 1;
        fixture.publish(true)?;
        let original_receipt = std::fs::read(&fixture.receipt_path)?;
        std::fs::rename(
            &fixture.receipt.config_path,
            fixture
                .receipt
                .config_path
                .with_file_name("saved-config.toml"),
        )?;
        fixture.prepare_backend(true);

        let error = fixture.cleanup_recorded().unwrap_err();
        assert!(format!("{error:#}").contains("controlled ipset destruction failure"));
        assert_eq!(std::fs::read(&fixture.receipt_path)?, original_receipt);
        assert_eq!(
            state::read_pidfile(&fixture.pid_path),
            Some(fixture.receipt.identity.pid)
        );
        CLEANUP_FAIL_DESTROY.with(|fail| fail.set(false));
        fixture.cleanup_recorded()?;
        assert!(cleanup_ran("ipset", &["destroy", "recorded_targets"]));
        assert!(!fixture.receipt_path.exists());
        assert!(!fixture.pid_path.exists());

        CLEANUP_COMMANDS.with(|commands| commands.borrow_mut().clear());
        fixture.cleanup_recorded()?;
        CLEANUP_COMMANDS.with(|commands| assert!(commands.borrow().is_empty()));
        Ok(())
    }

    #[test]
    fn recorded_cleanup_rejects_live_corrupt_and_symlink_receipts() -> Result<()> {
        for case in ["live", "corrupt", "symlink"] {
            let fixture = CleanupReceiptFixture::new()?;
            fixture.publish(true)?;
            if case == "corrupt" {
                std::fs::write(&fixture.receipt_path, "invalid [receipt")?;
            } else if case == "symlink" {
                let saved = fixture.receipt_path.with_file_name("saved-receipt.json");
                std::fs::rename(&fixture.receipt_path, &saved)?;
                std::os::unix::fs::symlink(&saved, &fixture.receipt_path)?;
            }
            let original_receipt = std::fs::read(&fixture.receipt_path)?;
            let original_pid = std::fs::read(&fixture.pid_path)?;
            fixture.prepare_backend(false);

            assert!(fixture.cleanup_recorded().is_err(), "{case}");

            CLEANUP_COMMANDS.with(|commands| assert!(commands.borrow().is_empty(), "{case}"));
            assert_eq!(
                std::fs::read(&fixture.receipt_path)?,
                original_receipt,
                "{case}"
            );
            assert_eq!(std::fs::read(&fixture.pid_path)?, original_pid, "{case}");
            assert!(state::DaemonOwnership::acquire(&fixture.lock_path).is_ok());
        }
        Ok(())
    }

    fn partial_receipt_cleanup_backend(
        program: &str,
        args: &[&str],
        payload: Option<&str>,
    ) -> Result<String> {
        match (program, args) {
            ("iptables", ["-t", "nat", "-S", "RECORDED_CHAIN"]) => {
                // Retain the ordinary backend's held-lock and command-log
                // assertions; only the observed ownership phase differs.
                let rules = receipt_cleanup_backend(program, args, payload)?;
                Ok(rules.replace("rust_proxy:v1:", "rust_proxy:acquiring:v1:"))
            }
            ("ipset", ["list", "recorded_targets_tmp"]) => {
                receipt_cleanup_backend(program, args, payload)?;
                Err(iptables::test_command_failure(
                    "ipset",
                    1,
                    "The set with the given name does not exist",
                ))
            }
            ("iptables", ["-t", "nat", "-D", ..])
            | ("ipset", ["destroy", "recorded_targets_tmp"]) => {
                bail!("partial recovery must not alter unacquired resources: {program} {args:?}")
            }
            _ => receipt_cleanup_backend(program, args, payload),
        }
    }

    #[test]
    fn stale_receipt_recovers_confirmed_partial_startup_without_valid_config() -> Result<()> {
        let mut fixture = CleanupReceiptFixture::new()?;
        fixture.receipt.identity.start_ticks += 1;
        fixture.receipt.acquisition = Some(iptables::RoutingAcquisition::PrimarySet);
        fixture.publish(true)?;
        std::fs::write(&fixture.receipt.config_path, "broken [config")?;
        fixture.prepare_backend(true);
        let original_receipt = std::fs::read(&fixture.receipt_path)?;
        let recover = || {
            iptables::with_test_spawn(partial_receipt_cleanup_backend, || {
                cleanup_stale_owned(
                    None,
                    &fixture.pid_path,
                    &fixture.lock_path,
                    &fixture.receipt_path,
                    false,
                    &OutputDispatcher::from_flags(true, false, None),
                )
            })
        };
        let failure = recover().unwrap_err();
        assert!(format!("{failure:#}").contains("controlled ipset destruction failure"));
        assert_eq!(std::fs::read(&fixture.receipt_path)?, original_receipt);
        assert!(fixture.pid_path.exists());
        CLEANUP_PAYLOADS.with(|payloads| assert!(payloads.borrow().is_empty()));

        CLEANUP_FAIL_DESTROY.with(|fail| fail.set(false));
        recover()?;
        assert!(cleanup_ran("ipset", &["destroy", "recorded_targets"]));
        assert!(!cleanup_ran("ipset", &["destroy", "recorded_targets_tmp"]));
        assert!(!cleanup_ran(
            "iptables",
            &["-t", "nat", "-D", "OUTPUT", "-j", "RECORDED_CHAIN"]
        ));
        CLEANUP_PAYLOADS.with(|payloads| {
            assert_eq!(
                payloads.borrow().as_slice(),
                ["*nat\n-D RECORDED_CHAIN -m comment --comment rust_proxy:acquiring:v1:recorded_targets -d 127.0.0.0/8 -j RETURN\n-X RECORDED_CHAIN\nCOMMIT\n",]
            );
        });
        assert!(!fixture.receipt_path.exists());
        assert!(!fixture.pid_path.exists());
        Ok(())
    }

    #[test]
    fn stale_receipt_recovers_recorded_names_after_config_edit_and_pid_reuse() -> Result<()> {
        let mut fixture = CleanupReceiptFixture::new()?;
        // This PID is genuinely alive, but the recorded start time belongs to
        // a different incarnation. Recovery must not trust kill(pid, 0) alone.
        fixture.receipt.identity.start_ticks += 1;
        fixture.publish(true)?;
        let requested = AppConfig {
            settings: Settings {
                chain_name: "NEW_CHAIN".into(),
                ipset_name: "new_targets".into(),
                ..Settings::default()
            },
            ..AppConfig::default()
        };
        std::fs::write(&fixture.receipt.config_path, toml::to_string(&requested)?)?;
        fixture.prepare_backend(false);

        fixture.cleanup(Some(&requested))?;

        assert!(cleanup_ran(
            "iptables",
            &["-t", "nat", "-S", "RECORDED_CHAIN"]
        ));
        CLEANUP_PAYLOADS.with(|payloads| {
            let payloads = payloads.borrow();
            assert_eq!(payloads.len(), 1);
            assert_eq!(
                payloads[0],
                "*nat\n-D RECORDED_CHAIN -m comment --comment rust_proxy:v1:recorded_targets -d 127.0.0.0/8 -j RETURN\n-X RECORDED_CHAIN\nCOMMIT\n"
            );
            assert!(payloads
                .iter()
                .all(|payload| !payload.contains("NEW_CHAIN") && !payload.contains("new_targets")));
        });
        assert!(cleanup_ran(
            "iptables",
            &["-t", "nat", "-D", "OUTPUT", "-j", "RECORDED_CHAIN"]
        ));
        for name in ["recorded_targets", "recorded_targets_tmp"] {
            assert!(cleanup_ran("ipset", &["list", name]));
            assert!(cleanup_ran("ipset", &["destroy", name]));
        }
        CLEANUP_COMMANDS.with(|commands| {
            for (_, args) in commands.borrow().iter() {
                assert!(!args.iter().any(|arg| {
                    arg == "NEW_CHAIN" || arg == "new_targets" || arg == "new_targets_tmp"
                }));
            }
        });
        assert!(!fixture.receipt_path.exists());
        assert!(!fixture.pid_path.exists());
        assert!(state::process_alive(std::process::id()));
        Ok(())
    }

    #[test]
    fn failed_receipt_cleanup_preserves_evidence_until_a_successful_retry() -> Result<()> {
        let mut fixture = CleanupReceiptFixture::new()?;
        fixture.receipt.identity.start_ticks += 1;
        fixture.publish(true)?;
        let original_receipt = std::fs::read(&fixture.receipt_path)?;
        fixture.prepare_backend(true);

        let error = fixture.cleanup(None).unwrap_err();
        assert!(error
            .to_string()
            .contains("controlled ipset destruction failure"));
        CLEANUP_PAYLOADS.with(|payloads| {
            assert!(payloads
                .borrow()
                .iter()
                .all(|payload| !payload.contains("-X ")));
        });
        assert_eq!(std::fs::read(&fixture.receipt_path)?, original_receipt);
        assert_eq!(
            state::read_pidfile(&fixture.pid_path),
            Some(fixture.receipt.identity.pid)
        );
        assert!(state::DaemonOwnership::acquire(&fixture.lock_path).is_ok());

        CLEANUP_FAIL_DESTROY.with(|fail| fail.set(false));
        fixture.cleanup(None)?;
        assert!(!fixture.receipt_path.exists());
        assert!(!fixture.pid_path.exists());
        Ok(())
    }

    fn pid_finalization_failure_backend(
        program: &str,
        args: &[&str],
        payload: Option<&str>,
    ) -> Result<String> {
        if PID_FINALIZATION_KERNEL_CLEARED.with(|cleared| cleared.get()) {
            // The failed PID finalization occurs after complete kernel
            // teardown. A later retry must observe absence, not destroy a
            // second pretend copy of the previous routing generation.
            return match (program, args) {
                ("iptables", ["-t", "nat", "-S", "RECORDED_CHAIN"]) => {
                    receipt_cleanup_backend(program, args, payload)?;
                    Err(iptables::test_command_failure(
                        "iptables",
                        1,
                        "No chain/target/match by that name",
                    ))
                }
                ("ipset", ["list", "recorded_targets" | "recorded_targets_tmp"]) => {
                    receipt_cleanup_backend(program, args, payload)?;
                    Err(iptables::test_command_failure(
                        "ipset",
                        1,
                        "The set with the given name does not exist",
                    ))
                }
                _ => bail!("cleanup retried a completed kernel mutation: {program} {args:?}"),
            };
        }
        let result = receipt_cleanup_backend(program, args, payload)?;
        if program == "iptables-restore"
            && payload == Some("*nat\n-D RECORDED_CHAIN -m comment --comment rust_proxy:v1:recorded_targets -d 127.0.0.0/8 -j RETURN\n-X RECORDED_CHAIN\nCOMMIT\n")
        {
            PID_FINALIZATION_KERNEL_CLEARED.with(|cleared| cleared.set(true));
            let (pid_path, saved_pid) = PID_FINALIZATION_OBSTRUCTION
                .with(|obstruction| obstruction.borrow_mut().take())
                .context("Missing PID finalization failure injection")?;
            // Keep the actual PID bytes. A directory at the just-inspected
            // path makes finalization fail deterministically even as root.
            std::fs::rename(&pid_path, &saved_pid)?;
            std::fs::create_dir(&pid_path)?;
        }
        Ok(result)
    }

    #[test]
    fn failed_pid_finalization_retains_receipt_and_retries_after_kernel_teardown() -> Result<()> {
        for daemon_resources in [false, true] {
            let mut fixture = CleanupReceiptFixture::new()?;
            // A standalone retry represents the exited owner's identity;
            // the PID bytes remain this process's PID for the resource guard.
            fixture.receipt.identity.start_ticks += 1;
            fixture.publish(true)?;
            std::fs::write(&fixture.receipt.config_path, "[invalid configuration\n")?;
            fixture.prepare_backend(false);
            let original_receipt = std::fs::read(&fixture.receipt_path)?;
            let original_pid = std::fs::read(&fixture.pid_path)?;
            let saved_pid = fixture.pid_path.with_extension("saved");
            let obstruction = fixture.pid_path.with_extension("obstruction");
            PID_FINALIZATION_KERNEL_CLEARED.with(|cleared| cleared.set(false));
            PID_FINALIZATION_OBSTRUCTION.with(|path| {
                *path.borrow_mut() = Some((fixture.pid_path.clone(), saved_pid.clone()));
            });
            let recover = || {
                cleanup_stale_owned(
                    None,
                    &fixture.pid_path,
                    &fixture.lock_path,
                    &fixture.receipt_path,
                    true,
                    &OutputDispatcher::from_flags(true, false, None),
                )
            };
            let failure = iptables::with_test_spawn(pid_finalization_failure_backend, || {
                if !daemon_resources {
                    return recover();
                }
                let mut resources = fixture.startup_resources()?;
                resources.firewall = Some(fixture.receipt.clone());
                resources.firewall_started = true;
                resources.pid_written = true;
                let result = resources.cleanup();
                let commands_before_drop =
                    CLEANUP_COMMANDS.with(|commands| commands.borrow().len());
                drop(resources);
                CLEANUP_COMMANDS.with(|commands| {
                    assert_eq!(
                        commands.borrow().len(),
                        commands_before_drop,
                        "Drop repeated a failed cleanup"
                    );
                });
                result
            })
            .unwrap_err();
            assert!(
                format!("{failure:#}").contains("Cannot verify daemon pidfile"),
                "daemon_resources={daemon_resources}: {failure:#}"
            );
            assert!(fixture.pid_path.is_dir());
            assert_eq!(std::fs::read(&saved_pid)?, original_pid);
            assert_eq!(std::fs::read(&fixture.receipt_path)?, original_receipt);
            assert!(state::DaemonOwnership::acquire(&fixture.lock_path).is_ok());
            assert!(PID_FINALIZATION_KERNEL_CLEARED.with(|cleared| cleared.get()));

            std::fs::rename(&fixture.pid_path, &obstruction)?;
            std::fs::rename(&saved_pid, &fixture.pid_path)?;
            CLEANUP_COMMANDS.with(|commands| commands.borrow_mut().clear());
            CLEANUP_PAYLOADS.with(|payloads| payloads.borrow_mut().clear());
            iptables::with_test_spawn(pid_finalization_failure_backend, recover)?;

            assert!(!fixture.receipt_path.exists());
            assert!(!fixture.pid_path.exists());
            assert!(obstruction.is_dir());
            CLEANUP_PAYLOADS.with(|payloads| assert!(payloads.borrow().is_empty()));
            CLEANUP_COMMANDS.with(|commands| {
                assert!(!commands.borrow().is_empty());
                assert!(commands.borrow().iter().all(|(program, args)| {
                    program == "iptables" && args == &["-t", "nat", "-S", "RECORDED_CHAIN"]
                        || program == "ipset" && args.first().is_some_and(|arg| arg == "list")
                }));
            });
        }
        Ok(())
    }

    #[test]
    fn recorded_cleanup_never_adopts_a_different_dead_pid() -> Result<()> {
        for previous_boot in [false, true] {
            let mut fixture = CleanupReceiptFixture::new()?;
            fixture.receipt.identity.start_ticks += 1;
            if previous_boot {
                fixture.receipt.identity.boot_id = "prior-boot".into();
            }
            fixture.publish(false)?;
            let other_pid = i32::MAX as u32;
            assert!(!state::process_alive(other_pid));
            state::write_pidfile(&fixture.pid_path, other_pid)?;
            let original = std::fs::read(&fixture.receipt_path)?;
            fixture.prepare_backend(false);

            let error = fixture.cleanup_recorded().unwrap_err();
            assert!(format!("{error:#}").contains("no longer identifies expected owner"));
            assert_eq!(state::read_pidfile(&fixture.pid_path), Some(other_pid));
            assert_eq!(std::fs::read(&fixture.receipt_path)?, original);
            assert_eq!(
                cleanup_ran("ipset", &["destroy", "recorded_targets"]),
                !previous_boot
            );
        }
        Ok(())
    }

    #[test]
    fn legacy_recovery_refuses_unverifiable_pid_before_kernel_inspection() -> Result<()> {
        let fixture = CleanupReceiptFixture::new()?;
        std::fs::write(&fixture.pid_path, "broken PID record")?;
        fixture.prepare_backend(false);
        let config = AppConfig::default();

        assert!(fixture.cleanup(Some(&config)).is_err());
        assert_eq!(std::fs::read(&fixture.pid_path)?, b"broken PID record");
        let saved = fixture.pid_path.with_extension("saved");
        std::fs::rename(&fixture.pid_path, &saved)?;
        std::fs::write(&saved, format!("{}\n", i32::MAX))?;
        std::os::unix::fs::symlink(&saved, &fixture.pid_path)?;

        assert!(fixture.cleanup(Some(&config)).is_err());
        assert!(fixture.pid_path.is_symlink());
        assert_eq!(std::fs::read_to_string(&saved)?, format!("{}\n", i32::MAX));
        CLEANUP_COMMANDS.with(|commands| assert!(commands.borrow().is_empty()));
        Ok(())
    }

    #[test]
    fn live_receipt_without_pidfile_refuses_before_any_kernel_probe() -> Result<()> {
        let fixture = CleanupReceiptFixture::new()?;
        fixture.publish(false)?;
        fixture.prepare_backend(false);

        assert!(fixture.cleanup(None).is_err());
        CLEANUP_COMMANDS.with(|commands| assert!(commands.borrow().is_empty()));
        assert_eq!(
            state::FirewallReceipt::load(&fixture.receipt_path)?,
            Some(fixture.receipt)
        );
        assert!(!fixture.pid_path.exists());
        assert!(state::DaemonOwnership::acquire(&fixture.lock_path).is_ok());
        Ok(())
    }

    #[test]
    fn foreign_network_namespace_preserves_recovery_and_deactivation_intent() -> Result<()> {
        let mut fixture = CleanupReceiptFixture::new()?;
        fixture.receipt.identity.start_ticks += 1;
        fixture.publish(true)?;
        let mut record = serde_json::to_value(&fixture.receipt)?;
        let namespace = &mut record["network_namespace"];
        namespace["inode"] = (namespace["inode"].as_u64().unwrap() + 1).into();
        let receipt_bytes = serde_json::to_vec(&record)?;
        std::fs::write(&fixture.receipt_path, &receipt_bytes)?;
        let pid = std::fs::read(&fixture.pid_path)?;
        fixture.prepare_backend(false);

        let mut config = AppConfig::load_from(&fixture.receipt.config_path)?;
        let intent = (config.active_proxy.clone(), config.settings.routing_enabled);
        let deactivate = iptables::with_test_spawn(receipt_cleanup_backend, || {
            deactivate_config_routing(
                &mut config,
                &fixture.receipt.config_path,
                &fixture.receipt_path,
                false,
                true,
            )
        });
        for error in [
            deactivate.unwrap_err(),
            fixture.cleanup_recorded().unwrap_err(),
            fixture.cleanup(None).unwrap_err(),
        ] {
            assert!(
                format!("{error:#}").contains("owning network namespace"),
                "{error:#}"
            );
        }
        let resources = fixture.startup_resources()?;
        let error = iptables::with_test_spawn(receipt_cleanup_backend, || {
            recover_startup_receipt(&resources)
        })
        .unwrap_err();
        assert!(format!("{error:#}").contains("owning network namespace"));
        assert_eq!(std::fs::read(&fixture.receipt_path)?, receipt_bytes);
        assert_eq!(std::fs::read(&fixture.pid_path)?, pid);
        assert_eq!(
            (config.active_proxy, config.settings.routing_enabled),
            intent
        );
        CLEANUP_COMMANDS.with(|commands| assert!(commands.borrow().is_empty()));
        Ok(())
    }

    #[test]
    fn switched_firewall_backend_preserves_receipt_pid_and_routing_intent() -> Result<()> {
        fn switched_tools(program: &str, args: &[&str], _: Option<&str>) -> Result<String> {
            match (program, args) {
                ("iptables" | "iptables-restore", ["--version"]) => {
                    Ok(format!("{program} v1.8.11 (legacy)"))
                }
                // This backend really has no corresponding chain or set. Its
                // absence must never retire ownership of the other firewall.
                ("iptables", ["-t", "nat", "-S", _]) => Err(iptables::test_command_failure(
                    program,
                    1,
                    "No chain/target/match by that name",
                )),
                ("ipset", ["list", _]) => Err(iptables::test_command_failure(
                    program,
                    1,
                    "The set with the given name does not exist",
                )),
                _ => panic!("unexpected mutation on the alternate firewall: {program} {args:?}"),
            }
        }

        let mut fixture = CleanupReceiptFixture::new()?;
        fixture
            .receipt
            .bind_backend(iptables::FirewallBackend::NfTables);
        fixture.receipt.identity.start_ticks += 1;
        fixture.publish(true)?;
        let receipt = std::fs::read(&fixture.receipt_path)?;
        let pid = std::fs::read(&fixture.pid_path)?;
        let mut config = AppConfig::load_from(&fixture.receipt.config_path)?;
        let intent = (config.active_proxy.clone(), config.settings.routing_enabled);
        let mut resources = fixture.startup_resources()?;
        iptables::with_test_spawn(switched_tools, || -> Result<()> {
            let deactivate = deactivate_config_routing(
                &mut config,
                &fixture.receipt.config_path,
                &fixture.receipt_path,
                false,
                true,
            );
            let startup = recover_startup_receipt(&resources);
            let recorded = cleanup_stale_locked(
                None,
                &fixture.pid_path,
                &fixture.receipt_path,
                resources.ownership.as_ref().unwrap(),
                true,
                None,
            );
            // Exercise graceful teardown of an already running owner as well.
            resources.firewall = Some(fixture.receipt.clone());
            resources.firewall_started = true;
            resources.pid_written = true;
            for error in [
                deactivate.unwrap_err(),
                startup.unwrap_err(),
                recorded.unwrap_err(),
                resources.cleanup().unwrap_err(),
            ] {
                assert!(
                    format!("{error:#}").contains("Recorded firewall backend is nf_tables"),
                    "{error:#}"
                );
            }
            assert_eq!(std::fs::read(&fixture.receipt_path)?, receipt);
            assert_eq!(std::fs::read(&fixture.pid_path)?, pid);
            assert_eq!(
                (config.active_proxy, config.settings.routing_enabled),
                intent
            );
            Ok(())
        })
    }

    #[test]
    fn previous_boot_receipt_never_inspects_or_deletes_current_kernel_objects() -> Result<()> {
        let mut fixture = CleanupReceiptFixture::new()?;
        fixture
            .receipt
            .bind_backend(iptables::FirewallBackend::NfTables);
        fixture.receipt.identity.boot_id = "prior-boot".into();
        fixture.publish(true)?;
        fixture.prepare_backend(false);

        fixture.cleanup(None)?;

        CLEANUP_COMMANDS.with(|commands| assert!(commands.borrow().is_empty()));
        assert!(!fixture.receipt_path.exists());
        assert!(!fixture.pid_path.exists());
        Ok(())
    }

    #[test]
    fn receipt_recovery_does_not_require_its_original_configuration_to_parse() -> Result<()> {
        let mut fixture = CleanupReceiptFixture::new()?;
        fixture.receipt.identity.start_ticks += 1;
        fixture.publish(true)?;
        std::fs::write(&fixture.receipt.config_path, "[settings\ninvalid =")?;
        fixture.prepare_backend(false);

        fixture.cleanup(None)?;

        assert!(cleanup_ran("ipset", &["destroy", "recorded_targets"]));
        assert!(!fixture.receipt_path.exists());
        assert!(!fixture.pid_path.exists());
        Ok(())
    }

    #[test]
    fn startup_recovers_receipt_before_rejecting_unusable_requested_admission() -> Result<()> {
        for (case, expected) in [
            ("invalid_toml", "Failed parsing config"),
            ("invalid_settings", "Invalid daemon configuration"),
            ("disabled", "Routing is disabled"),
            ("missing_file", "Failed reading config"),
            ("missing_directory", "Failed watching configuration"),
            (
                "notify_socket",
                "Could not connect to the systemd readiness socket",
            ),
        ] {
            let mut fixture = CleanupReceiptFixture::new()?;
            fixture.receipt.identity.start_ticks += 1;
            fixture.publish(true)?;
            let work = fixture
                .receipt_path
                .parent()
                .context("Missing fixture directory")?;
            let mut config = startup_admission_config();
            config.settings.routing_enabled = case != "disabled";
            if case == "invalid_settings" {
                config.settings.listen_port = 0;
            }
            std::fs::write(&fixture.receipt.config_path, toml::to_string(&config)?)?;
            let mut requested_path = fixture.receipt.config_path.clone();
            match case {
                "invalid_toml" => std::fs::write(&requested_path, "[settings\ninvalid =")?,
                "missing_file" => std::fs::rename(&requested_path, work.join("saved.toml"))?,
                "missing_directory" => requested_path = work.join("absent/config.toml"),
                _ => {}
            }
            let original_config = std::fs::read(&requested_path).ok();
            let notify_path = work.join("missing-notify.sock");
            let notify = (case == "notify_socket").then_some(notify_path.as_os_str());
            fixture.prepare_backend(false);
            let resources = fixture.startup_resources()?;

            let error = iptables::with_test_spawn(receipt_cleanup_backend, || {
                prepare_daemon_startup(&resources, &requested_path, notify)
            })
            .err()
            .context("Unusable startup unexpectedly succeeded")?;

            assert!(format!("{error:#}").contains(expected), "{case}: {error:#}");
            assert!(
                cleanup_ran(
                    "iptables",
                    &["-t", "nat", "-D", "OUTPUT", "-j", "RECORDED_CHAIN"]
                ),
                "{case}: stale redirect was not removed before admission failed"
            );
            for set in ["recorded_targets", "recorded_targets_tmp"] {
                assert!(cleanup_ran("ipset", &["destroy", set]), "{case}: {set}");
            }
            assert!(
                !fixture.receipt_path.exists(),
                "{case}: receipt survived recovery"
            );
            assert!(
                !fixture.pid_path.exists(),
                "{case}: stale PID survived recovery"
            );
            assert_eq!(std::fs::read(&requested_path).ok(), original_config);
            assert!(state::DaemonOwnership::acquire(&fixture.lock_path).is_err());
            drop(resources);
            assert!(state::DaemonOwnership::acquire(&fixture.lock_path).is_ok());
        }
        Ok(())
    }

    #[test]
    fn startup_recovery_preserves_live_foreign_and_failed_ownership_evidence() -> Result<()> {
        for case in ["live", "foreign", "cleanup_failure"] {
            let mut fixture = CleanupReceiptFixture::new()?;
            if case != "live" {
                fixture.receipt.identity.start_ticks += 1;
            }
            if case == "foreign" {
                fixture.receipt.chain_name = "RUST_PROXY".into();
                fixture.receipt.ipset_name = "rust_proxy_targets".into();
            }
            fixture.publish(true)?;
            let original_receipt = std::fs::read(&fixture.receipt_path)?;
            let original_pid = std::fs::read(&fixture.pid_path)?;
            fixture.prepare_backend(case == "cleanup_failure");
            let resources = fixture.startup_resources()?;
            // Recovery refusal must win over this unrelated admission error.
            let requested_path = fixture.receipt_path.with_file_name("absent/config.toml");
            let backend = if case == "foreign" {
                foreign_firewall_backend
            } else {
                receipt_cleanup_backend
            };
            let error = iptables::with_test_spawn(backend, || {
                prepare_daemon_startup(&resources, &requested_path, None)
            })
            .err()
            .context("Unsafe startup unexpectedly succeeded")?;

            let message = format!("{error:#}");
            match case {
                "live" => {
                    assert!(message.contains("Daemon is alive"), "{message}");
                    CLEANUP_COMMANDS.with(|commands| assert!(commands.borrow().is_empty()));
                }
                "foreign" => assert_only_foreign_firewall_inspections(),
                _ => assert!(
                    message.contains("controlled ipset destruction failure"),
                    "{message}"
                ),
            }
            assert_eq!(
                std::fs::read(&fixture.receipt_path)?,
                original_receipt,
                "{case}"
            );
            assert_eq!(std::fs::read(&fixture.pid_path)?, original_pid, "{case}");
            assert!(state::DaemonOwnership::acquire(&fixture.lock_path).is_err());
            drop(resources);
            assert!(state::DaemonOwnership::acquire(&fixture.lock_path).is_ok());
        }
        Ok(())
    }

    #[test]
    fn startup_without_receipt_requires_valid_config_before_legacy_recovery() -> Result<()> {
        for case in [
            "valid",
            "invalid_toml",
            "invalid_settings",
            "disabled",
            "missing",
        ] {
            let fixture = CleanupReceiptFixture::new()?;
            let mut config = startup_admission_config();
            config
                .settings
                .chain_name
                .clone_from(&fixture.receipt.chain_name);
            config
                .settings
                .ipset_name
                .clone_from(&fixture.receipt.ipset_name);
            config.settings.routing_enabled = case != "disabled";
            if case == "invalid_settings" {
                config.settings.listen_port = 0;
            }
            let mut requested_path = fixture.receipt.config_path.clone();
            std::fs::write(&requested_path, toml::to_string(&config)?)?;
            if case == "invalid_toml" {
                std::fs::write(&requested_path, "broken [config")?;
            } else if case == "missing" {
                requested_path.set_file_name("missing.toml");
            }
            state::write_pidfile(&fixture.pid_path, i32::MAX as u32)?;
            fixture.prepare_backend(false);
            let resources = fixture.startup_resources()?;
            let result = iptables::with_test_spawn(receipt_cleanup_backend, || {
                prepare_daemon_startup(&resources, &requested_path, None)
            });
            if matches!(case, "valid" | "disabled") {
                if case == "valid" {
                    let startup = result?;
                    assert_eq!(startup.config.active_proxy, config.active_proxy);
                } else {
                    let error = result.err().context("Disabled routing was admitted")?;
                    assert!(error.to_string().contains("Routing is disabled"));
                }
                assert!(cleanup_ran("ipset", &["destroy", "recorded_targets"]));
                assert!(!fixture.pid_path.exists());
            } else {
                assert!(
                    result.is_err(),
                    "{case}: invalid legacy config was admitted"
                );
                CLEANUP_COMMANDS.with(|commands| assert!(commands.borrow().is_empty()));
                assert_eq!(
                    state::read_pidfile(&fixture.pid_path),
                    Some(i32::MAX as u32)
                );
            }
            assert!(!fixture.receipt_path.exists());
            assert!(state::DaemonOwnership::acquire(&fixture.lock_path).is_err());
            drop(resources);
            assert!(state::DaemonOwnership::acquire(&fixture.lock_path).is_ok());
        }
        Ok(())
    }

    #[test]
    fn routing_withdrawal_preserves_ownership_until_drain_finalization() -> Result<()> {
        let fixture = CleanupReceiptFixture::new()?;
        fixture.publish(true)?;
        fixture.prepare_backend(false);
        let mut resources = DaemonResources {
            ownership: Some(state::DaemonOwnership::acquire(&fixture.lock_path)?),
            firewall: Some(fixture.receipt.clone()),
            firewall_started: true,
            firewall_withdrawn: false,
            receipt_path: fixture.receipt_path.clone(),
            pid_path: fixture.pid_path.clone(),
            pid_written: true,
        };
        iptables::with_test_spawn(receipt_cleanup_backend, || -> Result<()> {
            resources.withdraw_routing()?;
            assert!(resources.firewall_withdrawn);
            assert_eq!(
                state::FirewallReceipt::load(&fixture.receipt_path)?,
                Some(fixture.receipt.clone())
            );
            assert_eq!(
                state::read_pidfile(&fixture.pid_path),
                Some(std::process::id())
            );
            assert!(state::DaemonOwnership::acquire(&fixture.lock_path).is_err());
            let withdrawn_commands = CLEANUP_COMMANDS.with(|commands| commands.borrow().len());
            resources.cleanup()?;
            assert!(!fixture.receipt_path.exists());
            assert!(!fixture.pid_path.exists());
            assert!(state::DaemonOwnership::acquire(&fixture.lock_path).is_err());
            // Finalization must not reclaim names that were already released;
            // another application may have created objects under them meanwhile.
            CLEANUP_COMMANDS.with(|commands| {
                assert_eq!(commands.borrow().len(), withdrawn_commands);
            });
            Ok(())
        })?;
        drop(resources);
        assert!(state::DaemonOwnership::acquire(&fixture.lock_path).is_ok());
        Ok(())
    }

    #[test]
    fn failed_routing_withdrawal_retains_evidence_without_repeating_kernel_cleanup() -> Result<()> {
        let mut fixture = CleanupReceiptFixture::new()?;
        fixture
            .receipt
            .bind_backend(iptables::FirewallBackend::Legacy);
        fixture.publish(true)?;
        fixture.prepare_backend(true);
        let original_receipt = std::fs::read(&fixture.receipt_path)?;
        let original_pid = std::fs::read(&fixture.pid_path)?;
        let mut resources = fixture.startup_resources()?;
        resources.firewall = Some(fixture.receipt.clone());
        resources.firewall_started = true;
        resources.pid_written = true;

        let withdrawn =
            iptables::with_test_spawn(receipt_cleanup_backend, || resources.withdraw_routing());
        assert!(withdrawn.is_err());
        assert!(!CLEANUP_JUMP_PRESENT.with(|present| present.get()));
        assert_eq!(std::fs::read(&fixture.receipt_path)?, original_receipt);
        assert_eq!(std::fs::read(&fixture.pid_path)?, original_pid);
        assert!(state::DaemonOwnership::acquire(&fixture.lock_path).is_err());
        let withdrawal_calls = CLEANUP_COMMANDS.with(|calls| calls.borrow().clone());

        iptables::with_test_spawn(receipt_cleanup_backend, || -> Result<()> {
            // The supervisor must carry the first failure through finalization.
            // No second attempt may touch names released by the partial cleanup.
            let finished = withdrawn.and(resources.cleanup());
            assert!(finished.is_err());
            assert!(state::DaemonOwnership::acquire(&fixture.lock_path).is_err());
            drop(resources);
            Ok(())
        })?;
        CLEANUP_COMMANDS.with(|calls| assert_eq!(*calls.borrow(), withdrawal_calls));
        assert!(state::DaemonOwnership::acquire(&fixture.lock_path).is_ok());
        assert_eq!(std::fs::read(&fixture.receipt_path)?, original_receipt);
        assert_eq!(std::fs::read(&fixture.pid_path)?, original_pid);
        Ok(())
    }

    #[test]
    fn startup_resource_drop_keeps_receipt_and_pid_when_firewall_cleanup_fails() -> Result<()> {
        for fail in [true, false] {
            let fixture = CleanupReceiptFixture::new()?;
            fixture.publish(true)?;
            fixture.prepare_backend(fail);
            let ownership = state::DaemonOwnership::acquire(&fixture.lock_path)?;

            iptables::with_test_spawn(receipt_cleanup_backend, || {
                drop(DaemonResources {
                    ownership: Some(ownership),
                    firewall: Some(fixture.receipt.clone()),
                    firewall_started: true,
                    firewall_withdrawn: false,
                    receipt_path: fixture.receipt_path.clone(),
                    pid_path: fixture.pid_path.clone(),
                    pid_written: true,
                });
            });

            assert_eq!(
                state::FirewallReceipt::load(&fixture.receipt_path)?,
                fail.then(|| fixture.receipt.clone())
            );
            assert_eq!(
                state::read_pidfile(&fixture.pid_path),
                fail.then_some(std::process::id())
            );
            assert!(state::DaemonOwnership::acquire(&fixture.lock_path).is_ok());
        }
        Ok(())
    }
}
