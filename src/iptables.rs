use anyhow::{bail, Context, Result};
use std::cell::Cell;
use std::collections::HashSet;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Destination exclusion installed before all target matches.
pub const LOOPBACK_EXCLUSION: &str = "127.0.0.0/8";

pub fn require_root() -> Result<()> {
    let uid = unsafe { libc::geteuid() };
    if uid != 0 {
        bail!("This command must be run as root (sudo).")
    }
    Ok(())
}

/// Seam for process spawning: `program` + `args`, an optional stdin payload,
/// returning trimmed stdout. Tests substitute a capturing implementation to
/// assert argv sequences and stdin payloads without root or a real binary.
type SpawnFn = fn(&str, &[&str], Option<&str>) -> Result<String>;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

thread_local! {
    static SPAWN: Cell<SpawnFn> = const { Cell::new(real_spawn) };
    static OPERATION_DEADLINE: Cell<Option<Instant>> = const { Cell::new(None) };
}

/// Synchronous multi-command operations share one budget. A nested operation
/// may shorten its parent's deadline but must never extend it or erase it on
/// return. No scope may survive an await or move to another thread.
struct OperationDeadline {
    previous: Option<Instant>,
}

impl OperationDeadline {
    fn within(timeout: Duration) -> Self {
        let requested = Instant::now() + timeout;
        let previous = OPERATION_DEADLINE.with(|slot| {
            let previous = slot.get();
            slot.set(Some(
                previous.map_or(requested, |outer| outer.min(requested)),
            ));
            previous
        });
        Self { previous }
    }
}

impl Drop for OperationDeadline {
    fn drop(&mut self) {
        OPERATION_DEADLINE.with(|slot| slot.set(self.previous));
    }
}

fn ensure_operation_budget(program: &str, args: &[&str]) -> Result<()> {
    anyhow::ensure!(
        OPERATION_DEADLINE.with(|slot| slot.get().is_none_or(|deadline| Instant::now() < deadline)),
        "Firewall operation deadline exhausted before running {program} {args:?}"
    );
    Ok(())
}

#[cfg(test)]
pub(crate) fn with_test_spawn<T>(spawn: SpawnFn, action: impl FnOnce() -> T) -> T {
    struct Restore(SpawnFn);
    impl Drop for Restore {
        fn drop(&mut self) {
            SPAWN.with(|slot| slot.set(self.0));
        }
    }
    let previous = SPAWN.with(|slot| slot.replace(spawn));
    let _restore = Restore(previous);
    action()
}

fn dispatch(program: &str, args: &[&str], stdin_payload: Option<&str>) -> Result<String> {
    ensure_operation_budget(program, args)?;
    let spawn = SPAWN.with(Cell::get);
    spawn(program, args, stdin_payload)
}

fn real_spawn(program: &str, args: &[&str], stdin_payload: Option<&str>) -> Result<String> {
    spawn_with_limits(program, args, stdin_payload, CommandLimits::default())
}

#[derive(Clone, Copy)]
struct CommandLimits {
    timeout: Duration,
    stdout_bytes: usize,
    stderr_bytes: usize,
}

impl Default for CommandLimits {
    fn default() -> Self {
        Self {
            timeout: COMMAND_TIMEOUT,
            // ipset's default maximum is 65,536 entries. Allow ample space for
            // its full member listing, but never parse truncated output as a
            // complete routing generation.
            stdout_bytes: 8 * 1024 * 1024,
            stderr_bytes: 64 * 1024,
        }
    }
}

/// The command owns a process group so a wrapper's children cannot keep its
/// pipes open after the wrapper exits. Do not reap the leader until its pipes
/// have closed: its reserved PID prevents a timeout signal from hitting a
/// recycled, unrelated process group.
struct OwnedCommand {
    child: Child,
    reaped: bool,
}

impl Drop for OwnedCommand {
    fn drop(&mut self) {
        if self.reaped {
            return;
        }
        // SAFETY: process_group(0) made the child the leader of its own group;
        // it has not been reaped, so this group ID cannot have been reused.
        let killed = unsafe { libc::kill(-(self.child.id() as libc::pid_t), libc::SIGKILL) };
        if killed != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                tracing::warn!(%error, "Failed terminating firewall command process group");
            }
        }
        // Also handle a command which moved itself into a different group,
        // even if its descendants still occupied the original group.
        let _ = self.child.kill();
        if let Err(error) = self.child.wait() {
            tracing::warn!(%error, "Failed reaping firewall command");
        }
    }
}

fn set_nonblocking(pipe: &impl AsRawFd) -> Result<()> {
    let fd = pipe.as_raw_fd();
    // SAFETY: the descriptor belongs to the live child pipe. These fcntl calls
    // only read/change that pipe's status flags and do not borrow memory.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags == -1 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1 {
        return Err(std::io::Error::last_os_error()).context("Failed configuring command pipe");
    }
    Ok(())
}

/// Read a bounded amount per turn so a continuously writing child cannot
/// starve stdin, the other output stream, or the deadline check.
fn drain_command_pipe<R: Read>(
    pipe: &mut Option<R>,
    captured: &mut Vec<u8>,
    limit: usize,
) -> Result<()> {
    let Some(reader) = pipe.as_mut() else {
        return Ok(());
    };
    let mut buffer = [0; 8192];
    for _ in 0..8 {
        match reader.read(&mut buffer) {
            Ok(0) => {
                *pipe = None;
                break;
            }
            Ok(count) => {
                let remaining = limit.saturating_sub(captured.len());
                captured.extend_from_slice(&buffer[..count.min(remaining)]);
                anyhow::ensure!(
                    count <= remaining,
                    "output exceeds {limit}-byte capture limit"
                );
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

/// Pump all three pipes in one bounded loop. Writing an entire restore batch
/// before reading stderr can deadlock when both pipes fill; waiting for EOF
/// after the child exits can hang on a descendant which inherited a pipe.
fn spawn_with_limits(
    program: &str,
    args: &[&str],
    stdin_payload: Option<&str>,
    limits: CommandLimits,
) -> Result<String> {
    let start = Instant::now();
    let command_deadline = start + limits.timeout;
    let operation_deadline = OPERATION_DEADLINE.with(Cell::get);
    let deadline = operation_deadline.map_or(command_deadline, |outer| outer.min(command_deadline));
    let budget = deadline.saturating_duration_since(start);
    let shared_budget = operation_deadline.is_some_and(|outer| outer <= command_deadline);

    // ubs:ignore[rust.security.command-executable] — private callers choose literal iptables/ipset; config data is passed only as argv.
    let mut command = Command::new(program);
    command.args(args).env("LC_ALL", "C").process_group(0);
    command.stdin(if stdin_payload.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    // Recheck at the actual spawn boundary, including direct test calls which
    // do not pass through dispatch. An exhausted cleanup budget starts no more
    // helpers even though clear_rules continues collecting removal failures.
    ensure_operation_budget(program, args)?;
    anyhow::ensure!(
        Instant::now() < deadline,
        "Command deadline exhausted before running {program} {args:?}"
    );
    let child = command
        .spawn()
        .with_context(|| format!("Failed running {} {:?}", program, args))?;
    let mut owned = OwnedCommand {
        child,
        reaped: false,
    };
    let mut stdin = owned.child.stdin.take();
    let mut stdout = owned.child.stdout.take();
    let mut stderr = owned.child.stderr.take();
    if let Some(pipe) = stdin.as_ref() {
        set_nonblocking(pipe)?;
    }
    if let Some(pipe) = stdout.as_ref() {
        set_nonblocking(pipe)?;
    }
    if let Some(pipe) = stderr.as_ref() {
        set_nonblocking(pipe)?;
    }
    let payload = stdin_payload.unwrap_or("").as_bytes();
    let mut written = 0;
    let mut stdin_error = None;
    let mut captured_stdout = Vec::new();
    let mut captured_stderr = Vec::new();
    let outcome = (|| -> Result<std::process::ExitStatus> {
        loop {
            anyhow::ensure!(
                Instant::now() < deadline,
                "timed out after {} ms{} (wrote {written}/{} stdin bytes)",
                budget.as_millis(),
                if shared_budget {
                    " at shared firewall operation deadline"
                } else {
                    ""
                },
                payload.len(),
            );
            drain_command_pipe(&mut stdout, &mut captured_stdout, limits.stdout_bytes)
                .context("Failed reading command stdout")?;
            drain_command_pipe(&mut stderr, &mut captured_stderr, limits.stderr_bytes)
                .context("Failed reading command stderr")?;
            if written == payload.len() {
                stdin = None; // EOF tells restore that its transaction is complete.
            } else if let Some(writer) = stdin.as_mut() {
                let end = written.saturating_add(16 * 1024).min(payload.len());
                match writer.write(&payload[written..end]) {
                    Ok(0) => {
                        stdin_error = Some(std::io::Error::from(std::io::ErrorKind::WriteZero));
                        stdin = None;
                    }
                    Ok(count) => written += count,
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                        ) => {}
                    Err(error) => {
                        // An early rejection normally closes stdin. Preserve
                        // its actual exit status and stderr instead of hiding
                        // the useful error behind a BrokenPipe diagnostic.
                        stdin_error = Some(error);
                        stdin = None;
                    }
                }
            }
            if stdin.is_none() && stdout.is_none() && stderr.is_none() {
                if let Some(status) = owned.child.try_wait()? {
                    owned.reaped = true;
                    return Ok(status);
                }
            }
            let mut descriptors = [
                libc::pollfd {
                    fd: stdin.as_ref().map_or(-1, AsRawFd::as_raw_fd),
                    events: libc::POLLOUT,
                    revents: 0,
                },
                libc::pollfd {
                    fd: stdout.as_ref().map_or(-1, AsRawFd::as_raw_fd),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: stderr.as_ref().map_or(-1, AsRawFd::as_raw_fd),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            // Recheck child exit even when it closed every pipe while still
            // running. Negative descriptors are ignored by poll.
            let remaining = deadline.saturating_duration_since(Instant::now());
            let wait_ms = remaining.as_millis().clamp(1, 20) as libc::c_int;
            // SAFETY: descriptors is a live, initialized array of the stated
            // length. poll mutates only its revents fields during this call.
            let polled = unsafe {
                libc::poll(
                    descriptors.as_mut_ptr(),
                    descriptors.len() as libc::nfds_t,
                    wait_ms,
                )
            };
            if polled == -1 {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::Interrupted {
                    return Err(error).context("Failed polling command pipes");
                }
            }
        }
    })();
    let status = outcome.map_err(|error| {
        let stderr = String::from_utf8_lossy(&captured_stderr);
        anyhow::anyhow!(
            "Failed running {program} {args:?}: {error:#}; stderr: {}",
            stderr.trim()
        )
    })?;
    if !status.success() {
        let stderr = String::from_utf8_lossy(&captured_stderr);
        return Err(CommandFailure {
            program: program.to_string(),
            code: status.code(),
            stderr: stderr.trim().to_string(),
        }
        .into());
    }
    if let Some(error) = stdin_error {
        return Err(error).with_context(|| {
            format!(
                "Failed writing stdin to {program} {args:?} ({written}/{} bytes)",
                payload.len()
            )
        });
    }
    Ok(String::from_utf8_lossy(&captured_stdout).trim().to_string())
}

#[derive(Debug)]
struct CommandFailure {
    program: String,
    code: Option<i32>,
    stderr: String,
}

impl std::fmt::Display for CommandFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} failed (exit {:?}): {}",
            self.program, self.code, self.stderr
        )
    }
}
impl std::error::Error for CommandFailure {}

#[cfg(test)]
pub(crate) fn test_command_failure(program: &str, code: i32, stderr: &str) -> anyhow::Error {
    CommandFailure {
        program: program.into(),
        code: Some(code),
        stderr: stderr.into(),
    }
    .into()
}

fn is_missing(err: &anyhow::Error, program: &str, jump: bool) -> bool {
    let Some(failure) = err.downcast_ref::<CommandFailure>() else {
        return false;
    };
    if failure.program != program || !matches!(failure.code, Some(1 | 2)) {
        return false;
    }
    if program == "ipset" {
        return failure
            .stderr
            .contains("The set with the given name does not exist");
    }
    let stderr = failure.stderr.to_ascii_lowercase();
    if stderr.contains("permission denied") || stderr.contains("operation not permitted") {
        return false;
    }
    stderr.contains("no chain/target/match by that name")
        || stderr.contains("does not exist") && stderr.contains("chain")
        || jump && stderr.contains("bad rule (does a matching rule exist in that chain?)")
}

fn remove_output_jumps(chain_name: &str) -> Result<()> {
    for _ in 0..1024 {
        match run("iptables", &["-t", "nat", "-D", "OUTPUT", "-j", chain_name]) {
            Ok(_) => {}
            Err(err) if is_missing(&err, "iptables", true) => return Ok(()),
            Err(err) => return Err(err.context("Failed removing OUTPUT jump")),
        }
    }
    bail!("Refusing to report cleanup after removing 1024 duplicate OUTPUT jumps")
}

fn run(cmd: &str, args: &[&str]) -> Result<String> {
    dispatch(cmd, args, None)
}

/// Run `cmd`, feeding `payload` on stdin (used for the `ipset restore` batch).
fn run_with_stdin(cmd: &str, args: &[&str], payload: &str) -> Result<String> {
    dispatch(cmd, args, Some(payload))
}

pub fn ensure_ipset(ipset_name: &str) -> Result<()> {
    validate_ipset_name(ipset_name)?;
    run(
        "ipset",
        &["create", ipset_name, "hash:net", "family", "inet", "-exist"],
    )?;
    Ok(())
}

pub fn sync_ipset(ipset_name: &str, ips: &HashSet<String>) -> Result<()> {
    validate_ipset_name(ipset_name)?;
    anyhow::ensure!(
        ipset_name.len() <= 27,
        "ipset_name exceeds 27 bytes; atomic swap reserves four bytes for its temporary name"
    );
    // Atomically update the ipset by creating a temp set, swapping, and
    // destroying the old one. This prevents a window where the set is empty
    // (after flush) which would leak traffic.
    //
    // Short-circuit: when the live set already holds exactly `ips`, skip all
    // mutation work (one `ipset list` probe instead of thousands of forks).
    // Mirrors the refresh-detection semantics of e510d8d: compare actual
    // entries, not just counts.
    if let Ok(live) = current_ipset_members(ipset_name) {
        if live == *ips {
            return Ok(());
        }
    }

    // Entries are sorted lexicographically so the restore stream is
    // deterministic and stable across runs regardless of HashSet iteration
    // order; this keeps streams/logs diffable.
    let mut sorted: Vec<&String> = ips.iter().collect();
    sorted.sort();

    // A single `ipset restore` batch replaces the previous one-process-per-
    // entry population while preserving the create-tmp/populate/swap/destroy
    // atomic pattern.
    run_with_stdin(
        "ipset",
        &["restore"],
        &build_restore_stream(ipset_name, &sorted),
    )?;
    Ok(())
}

/// Render the `ipset restore` stdin script for the atomic
/// create-tmp/populate/swap/destroy sequence. Lines use standard ipset
/// restore syntax (`create`, `add`, `swap`, `destroy`); `-exist` keeps
/// re-runs idempotent if a stale tmp set survived a crash.
fn build_restore_stream(ipset_name: &str, sorted_ips: &[&String]) -> String {
    let temp_name = format!("{}_tmp", ipset_name);
    let mut stream = String::with_capacity(96 + sorted_ips.len() * 32);
    stream.push_str(&format!("create {temp_name} hash:net family inet -exist\n"));
    stream.push_str(&format!("flush {temp_name}\n"));
    for ip in sorted_ips {
        stream.push_str(&format!("add {temp_name} {ip} -exist\n"));
    }
    stream.push_str(&format!("swap {ipset_name} {temp_name}\n"));
    stream.push_str(&format!("destroy {temp_name}\n"));
    stream
}

/// Read the live member list of `ipset_name` from the `Members:` section of
/// `ipset list` (one CIDR per line). Fails if the set does not exist yet,
/// which the caller treats as "no short-circuit possible".
fn current_ipset_members(ipset_name: &str) -> Result<HashSet<String>> {
    let out = dispatch("ipset", &["list", ipset_name], None)?;
    let mut members = HashSet::new();
    let mut in_members = false;
    for line in out.lines() {
        match line.trim() {
            "Members:" => in_members = true,
            m if in_members && !m.is_empty() => {
                members.insert(m.to_string());
            }
            _ => {}
        }
    }
    Ok(members)
}

/// How the daemon exempts its own traffic from the REDIRECT rule.
///
/// Without an exemption, any connection the daemon itself opens toward an
/// ipset member (notably the Direct degradation policy's plain TCP connect)
/// is redirected back into our own listener and re-handled in a loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelfExemption {
    /// Exempt sockets carrying this firewall mark via `-m mark`. The daemon
    /// sets SO_MARK only on its own direct-connect sockets, making the
    /// exemption precise regardless of daemon uid. Requires CAP_NET_ADMIN,
    /// which the daemon already needs for every other iptables/ipset write.
    ///
    /// A `-m owner` uid exemption was deliberately rejected: the daemon
    /// always runs as root (require_root), and exempting uid 0 would
    /// silently bypass the proxy for every root process on the machine.
    Mark(u32),
}

/// Firewall mark used for [`SelfExemption::Mark`]. Arbitrary non-zero value;
/// chosen to be unlikely to collide with unrelated policy marks.
pub const DIRECT_BYPASS_MARK: u32 = 0x5250_0001;

pub fn validate_ipset_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 31
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        bail!("ipset_name must contain 1..31 ASCII letters, digits or underscores");
    }
    Ok(())
}

pub fn validate_chain_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 28
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        bail!("chain_name must contain 1..28 ASCII letters, digits or underscores");
    }
    if matches!(
        name,
        "INPUT" | "OUTPUT" | "FORWARD" | "PREROUTING" | "POSTROUTING"
    ) {
        bail!("chain_name '{name}' is a built-in system chain; choose a dedicated custom chain");
    }
    Ok(())
}

pub fn apply_rules(
    chain_name: &str,
    ipset_name: &str,
    listen_port: u16,
    self_exempt: Option<SelfExemption>,
    exclude_dests: &HashSet<String>,
) -> Result<()> {
    validate_chain_name(chain_name)?;
    validate_ipset_name(ipset_name)?;
    // Only remove the unconditional jumps this daemon installs. Qualified
    // jumps to the same chain may belong to another OUTPUT policy.
    let output = run("iptables", &["-t", "nat", "-S", "OUTPUT"])
        .context("Could not inspect existing OUTPUT jumps before installing routing")?;
    let old_jumps = output
        .lines()
        .filter(|line| {
            line.split_whitespace()
                .eq(["-A", "OUTPUT", "-j", chain_name])
        })
        .count();
    restore_chain(
        chain_name,
        ipset_name,
        listen_port,
        self_exempt,
        exclude_dests,
        Some(old_jumps),
    )
}

/// Replace only our existing NAT chain in one table transaction. OUTPUT jumps
/// and unrelated chains survive; a rejected restore never publishes a partial
/// series of RETURN/REDIRECT commands.
pub fn replace_owned_chain(
    chain_name: &str,
    ipset_name: &str,
    listen_port: u16,
    self_exempt: Option<SelfExemption>,
    exclude_dests: &HashSet<String>,
) -> Result<()> {
    validate_chain_name(chain_name)?;
    validate_ipset_name(ipset_name)?;
    restore_chain(
        chain_name,
        ipset_name,
        listen_port,
        self_exempt,
        exclude_dests,
        None,
    )
}

// A single COMMIT switches both the chain contents and (at startup) its
// OUTPUT entry point. In particular, a chain surviving an unclean exit is
// never visible with just half of the new rules installed.
fn restore_chain(
    chain_name: &str,
    ipset_name: &str,
    listen_port: u16,
    self_exempt: Option<SelfExemption>,
    exclude_dests: &HashSet<String>,
    replace_output_jumps: Option<usize>,
) -> Result<()> {
    let mut excluded = exclude_dests
        .iter()
        .map(|ip| {
            ip.parse::<std::net::Ipv4Addr>()
                .context("Invalid upstream IPv4 exclusion")
        })
        .collect::<Result<Vec<_>>>()?;
    excluded.sort();
    let mut payload = format!(
        "*nat\n:{chain_name} - [0:0]\n-F {chain_name}\n-A {chain_name} -d {LOOPBACK_EXCLUSION} -j RETURN\n"
    );
    if let Some(SelfExemption::Mark(mark)) = self_exempt {
        payload.push_str(&format!(
            "-A {chain_name} -m mark --mark {mark} -j RETURN\n"
        ));
    }
    for ip in excluded {
        payload.push_str(&format!("-A {chain_name} -p tcp -d {ip} -j RETURN\n"));
    }
    payload.push_str(&format!("-A {chain_name} -p tcp -m set --match-set {ipset_name} dst -j REDIRECT --to-ports {listen_port}\n"));
    if let Some(old_jumps) = replace_output_jumps {
        for _ in 0..old_jumps {
            payload.push_str(&format!("-D OUTPUT -j {chain_name}\n"));
        }
        payload.push_str(&format!("-I OUTPUT 1 -j {chain_name}\n"));
    }
    payload.push_str("COMMIT\n");
    run_with_stdin("iptables-restore", &["--noflush", "--wait", "2"], &payload)?;
    Ok(())
}

/// Reconcile a potentially failed batch's commit point against live members.
/// An ipset restore may have completed swap before its final destroy failed.
pub fn ipset_members(ipset_name: &str) -> Result<HashSet<String>> {
    validate_ipset_name(ipset_name)?;
    current_ipset_members(ipset_name)
}

pub fn clear_rules(chain_name: &str, ipset_name: &str) -> Result<()> {
    // Teardown must not spend a fresh ten seconds on every duplicate jump and
    // every removal: service stop has a finite budget for the whole cleanup.
    let _deadline = OperationDeadline::within(COMMAND_TIMEOUT);
    validate_chain_name(chain_name)?;
    validate_ipset_name(ipset_name)?;
    let mut errors = Vec::new();
    if let Err(err) = remove_output_jumps(chain_name) {
        errors.push(format!("{err:#}"));
    }
    let temporary_name = format!("{ipset_name}_tmp");
    let mut commands = vec![
        ("iptables", vec!["-t", "nat", "-F", chain_name]),
        ("iptables", vec!["-t", "nat", "-X", chain_name]),
        ("ipset", vec!["destroy", ipset_name]),
    ];
    // A failed restore or interrupted swap may leave this owned scratch set.
    // Older maximum-length primary names could never have a valid scratch name.
    if ipset_name.len() <= 27 {
        commands.push(("ipset", vec!["destroy", temporary_name.as_str()]));
    }
    for (program, args) in commands {
        if let Err(err) = run(program, &args) {
            if !is_missing(&err, program, false) {
                errors.push(format!("{err:#}"));
            }
        }
    }
    if !errors.is_empty() {
        bail!("Firewall cleanup failed: {}", errors.join("; "));
    }
    Ok(())
}

pub fn ipset_present(ipset_name: &str) -> Result<bool> {
    match run("ipset", &["list", ipset_name]) {
        Ok(_) => Ok(true),
        Err(err) if is_missing(&err, "ipset", false) => Ok(false),
        Err(err) => Err(err.context("Could not determine ipset presence")),
    }
}

/// What `iptables -t nat -S <chain>` says about rules left by a previous run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainSnapshot {
    /// The chain exists (was created by us or a predecessor).
    pub present: bool,
    /// REDIRECT `--to-ports` values found among the chain's rules.
    pub redirect_ports: Vec<u16>,
}

/// Parse the rule listing emitted by `iptables -t nat -S <chain>`.
/// Rule lines look like `-A CHAIN ... -j REDIRECT --to-ports 12345`;
/// declaration (`-N`) / builtin policy lines carry no `-A ` prefix.
pub fn parse_chain_rules(rules: &str) -> ChainSnapshot {
    let mut redirect_ports = Vec::new();
    for line in rules.lines() {
        let line = line.trim_start();
        if !line.starts_with("-A ") {
            continue;
        }
        if let Some(pos) = line.find("--to-ports ") {
            let port_str = line[pos + "--to-ports ".len()..]
                .split_whitespace()
                .next()
                .unwrap_or("");
            if let Ok(port) = port_str.parse::<u16>() {
                redirect_ports.push(port);
            }
        }
    }
    ChainSnapshot {
        present: !rules.trim().is_empty(),
        redirect_ports,
    }
}

/// Snapshot any chain remnants from a previous run. A missing chain is not
/// an error — it just means a clean slate.
pub fn chain_snapshot(chain_name: &str) -> Result<ChainSnapshot> {
    match dispatch("iptables", &["-t", "nat", "-S", chain_name], None) {
        Ok(out) => Ok(parse_chain_rules(&out)),
        Err(err) if is_missing(&err, "iptables", false) => Ok(ChainSnapshot {
            present: false,
            redirect_ports: Vec::new(),
        }),
        Err(err) => Err(err.context("Could not inspect firewall chain")),
    }
}

/// Existence alone is not routing: require the owned OUTPUT jump, matching
/// ipset and the TCP REDIRECT to the actually applied listener port.
pub fn routing_rules_active(chain: &str, ipset: &str, port: u16) -> Result<bool> {
    validate_chain_name(chain)?;
    validate_ipset_name(ipset)?;
    if !ipset_present(ipset)? {
        return Ok(false);
    }
    let port = port.to_string();
    for args in [
        vec!["-t", "nat", "-C", "OUTPUT", "-j", chain],
        vec![
            "-t",
            "nat",
            "-C",
            chain,
            "-p",
            "tcp",
            "-m",
            "set",
            "--match-set",
            ipset,
            "dst",
            "-j",
            "REDIRECT",
            "--to-ports",
            &port,
        ],
    ] {
        match run("iptables", &args) {
            Ok(_) => {}
            Err(error) if is_missing(&error, "iptables", true) => return Ok(false),
            Err(error) => return Err(error.context("Could not verify applied routing rules")),
        }
    }
    Ok(true)
}

/// Destination RETURNs ahead of our REDIRECT exempt loopback and upstream
/// addresses even when a target shares that IP. Read the applied chain rather
/// than resolving the requested proxy configuration again.
pub fn destination_exclusions(chain: &str) -> Result<HashSet<String>> {
    validate_chain_name(chain)?;
    let rules = dispatch("iptables", &["-t", "nat", "-S", chain], None)?;
    Ok(parse_destination_exclusions(&rules))
}

fn parse_destination_exclusions(rules: &str) -> HashSet<String> {
    let mut excluded = HashSet::new();
    for line in rules.lines().filter(|line| line.starts_with("-A ")) {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.windows(2).any(|pair| pair == ["-j", "REDIRECT"]) {
            break;
        }
        if tokens.windows(2).any(|pair| pair == ["-j", "RETURN"]) {
            if let Some(pair) = tokens.windows(2).find(|pair| pair[0] == "-d") {
                excluded.insert(pair[1].to_owned());
            }
        }
    }
    excluded
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    thread_local! {
        static DEADLINE_HELPER_LOG: RefCell<Option<std::path::PathBuf>> = const { RefCell::new(None) };
    }

    fn delayed_cleanup_command(
        program: &str,
        args: &[&str],
        stdin_payload: Option<&str>,
    ) -> Result<String> {
        let log = DEADLINE_HELPER_LOG.with(|path| path.borrow().clone().unwrap());
        let invocation = format!("{program} {}", args.join(" "));
        let script = r#"
printf '%s\n' "$2" >> "$1"
if [ "$3" = absent ]; then
    sleep 0.15
    printf 'Bad rule (does a matching rule exist in that chain?)' >&2
    exit 1
fi
sleep 60
"#;
        let outcome = real_spawn(
            "/bin/sh",
            &[
                "-c",
                script,
                "rust-proxy-cleanup-test",
                log.to_str().unwrap(),
                &invocation,
                if args.contains(&"-D") {
                    "absent"
                } else {
                    "hang"
                },
            ],
            stdin_payload,
        );
        // The shell is a real process standing in for the named firewall
        // executable; preserve its real status/stderr for absence detection.
        outcome.map_err(|error| match error.downcast::<CommandFailure>() {
            Ok(mut failure) => {
                failure.program = program.to_string();
                failure.into()
            }
            Err(error) => error,
        })
    }

    #[test]
    fn command_cleanup_shares_deadline_and_starts_no_helpers_after_expiry() {
        let directory = tempfile::tempdir().unwrap();
        let log = directory.path().join("cleanup-commands");
        DEADLINE_HELPER_LOG.with(|path| *path.borrow_mut() = Some(log.clone()));

        // clear_rules opens its own ten-second scope. It must honor this
        // shorter caller budget and restore it afterward, including on error.
        let outer = OperationDeadline::within(Duration::from_millis(600));
        let started = Instant::now();
        let error = with_test_spawn(delayed_cleanup_command, || {
            clear_rules("deadline_chain", "deadline_set")
        })
        .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(2), "{error:#}");
        let message = format!("{error:#}");
        assert!(
            message.contains("shared firewall operation deadline"),
            "{message}"
        );
        assert!(
            message.contains("deadline exhausted before running"),
            "{message}"
        );
        let launched = std::fs::read_to_string(&log).unwrap();
        assert_eq!(
            launched,
            "iptables -t nat -D OUTPUT -j deadline_chain\niptables -t nat -F deadline_chain\n",
            "the first probe spends part of the budget; later removals must not launch"
        );

        let script = "printf 'unexpected-child\\n' >> \"$1\"";
        let rejected = real_spawn(
            "/bin/sh",
            &[
                "-c",
                script,
                "rust-proxy-cleanup-test",
                log.to_str().unwrap(),
            ],
            None,
        )
        .unwrap_err();
        assert!(rejected
            .to_string()
            .contains("deadline exhausted before running"));
        assert_eq!(std::fs::read_to_string(&log).unwrap(), launched);

        drop(outer);
        assert_eq!(
            real_spawn("/bin/sh", &["-c", "printf recovered"], None).unwrap(),
            "recovered",
            "leaving the outer scope must restore unrelated commands' budgets"
        );
    }

    #[test]
    fn command_concurrent_pipes_preserve_large_restore_payload() {
        let chunk = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789AB";
        // The child fills BOTH output pipes before reading any stdin. The old
        // write_all-then-wait runner deadlocks on this ordinary pipe cycle.
        let script = r#"
chunk=abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789AB
i=0
while [ "$i" -lt 4096 ]; do
    printf '%s' "$chunk"
    printf '%s' "$chunk" >&2
    i=$((i + 1))
done
cat
"#;
        let payload = "restore-entry\n".repeat(131_072);
        let output = spawn_with_limits(
            "/bin/sh",
            &["-c", script],
            Some(&payload),
            CommandLimits {
                stderr_bytes: 512 * 1024,
                ..CommandLimits::default()
            },
        )
        .unwrap();
        assert_eq!(
            output,
            format!("{}{}", chunk.repeat(4096), payload.trim_end())
        );
    }

    #[test]
    fn command_rejection_preserves_exit_and_stderr_when_stdin_closes() {
        let payload = "restore-entry\n".repeat(131_072);
        let error = real_spawn(
            "/bin/sh",
            &[
                "-c",
                "printf 'Permission denied by firewall tool' >&2; exit 4",
            ],
            Some(&payload),
        )
        .unwrap_err();
        let failure = error.downcast_ref::<CommandFailure>().unwrap();
        assert_eq!(failure.code, Some(4));
        assert_eq!(failure.stderr, "Permission denied by firewall tool");
        assert!(!format!("{error:#}").contains("Broken pipe"));
    }

    #[test]
    fn command_empty_or_missing_payload_supplies_eof() {
        for payload in [None, Some("")] {
            assert_eq!(
                real_spawn("/bin/sh", &["-c", "cat; printf 'eof'"], payload).unwrap(),
                "eof"
            );
        }
    }

    fn assert_reaped(pid: libc::pid_t) {
        let mut status = 0;
        // SAFETY: the test only inspects the known command child. WNOHANG
        // cannot block, and status points to a live initialized integer.
        assert_eq!(
            unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) },
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD),
            "command child must already be reaped"
        );
    }

    fn assert_process_stopped(pid: libc::pid_t) {
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
                Ok(stat)
                    if stat.rsplit_once(')').is_some_and(|(_, fields)| {
                        matches!(fields.split_whitespace().next(), Some("Z" | "X"))
                    }) =>
                {
                    // A killed descendant can remain a zombie until its new
                    // parent reaps it. It cannot execute or retain pipe ends.
                    return;
                }
                result => assert!(
                    Instant::now() < deadline,
                    "command descendant {pid} remained running: {result:?}"
                ),
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn command_timeout_kills_and_reaps_blocked_process_group() {
        let directory = tempfile::tempdir().unwrap();
        let pids = directory.path().join("command-pids");
        let script = r#"
printf '%s\n' "$$" > "$1"
sleep 60 &
printf '%s\n' "$!" >> "$1"
printf 'blocked-firewall-marker' >&2
wait
"#;
        let payload = "restore-entry\n".repeat(131_072);
        let started = Instant::now();
        let error = spawn_with_limits(
            "/bin/sh",
            &[
                "-c",
                script,
                "rust-proxy-command-test",
                pids.to_str().unwrap(),
            ],
            Some(&payload),
            CommandLimits {
                timeout: Duration::from_millis(250),
                ..CommandLimits::default()
            },
        )
        .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(2), "{error:#}");
        let message = format!("{error:#}");
        assert!(message.contains("timed out after 250 ms"), "{message}");
        assert!(message.contains("blocked-firewall-marker"), "{message}");
        let pids: Vec<libc::pid_t> = std::fs::read_to_string(pids)
            .unwrap()
            .lines()
            .map(|line| line.parse().unwrap())
            .collect();
        assert_eq!(pids.len(), 2);
        assert_reaped(pids[0]);
        assert_process_stopped(pids[1]);
        assert_eq!(
            real_spawn("/bin/sh", &["-c", "printf 'recovered'"], None).unwrap(),
            "recovered"
        );
    }

    #[test]
    fn command_deadline_includes_inherited_pipes_and_exit_after_pipe_close() {
        for script in [
            // The wrapper exits, but its background child retains both pipes.
            "printf '%s\\n' \"$$\" > \"$1\"; sleep 60 & printf '%s\\n' \"$!\" >> \"$1\"; exit 0",
            // All pipes reach EOF while the command itself remains alive.
            "printf '%s\\n' \"$$\" > \"$1\"; exec 1>&- 2>&-; exec sleep 60",
        ] {
            let directory = tempfile::tempdir().unwrap();
            let pids = directory.path().join("command-pids");
            let started = Instant::now();
            let error = spawn_with_limits(
                "/bin/sh",
                &[
                    "-c",
                    script,
                    "rust-proxy-command-test",
                    pids.to_str().unwrap(),
                ],
                None,
                CommandLimits {
                    timeout: Duration::from_millis(250),
                    ..CommandLimits::default()
                },
            )
            .unwrap_err();
            assert!(started.elapsed() < Duration::from_secs(2), "{error:#}");
            assert!(error.to_string().contains("timed out after 250 ms"));
            let pids: Vec<libc::pid_t> = std::fs::read_to_string(pids)
                .unwrap()
                .lines()
                .map(|line| line.parse().unwrap())
                .collect();
            assert_reaped(pids[0]);
            for pid in &pids[1..] {
                assert_process_stopped(*pid);
            }
        }
    }

    #[test]
    fn command_capture_limit_never_returns_partial_success() {
        let script =
            "i=0; while [ \"$i\" -lt 4096 ]; do printf '0123456789abcdef'; i=$((i + 1)); done";
        for (script, stream) in [
            (script.to_string(), "stdout"),
            (format!("exec 1>&2; {script}"), "stderr"),
        ] {
            let error = spawn_with_limits(
                "/bin/sh",
                &["-c", &script],
                None,
                CommandLimits {
                    stdout_bytes: 1024,
                    stderr_bytes: 1024,
                    ..CommandLimits::default()
                },
            )
            .unwrap_err();
            let message = format!("{error:#}");
            assert!(message.contains(&format!("command {stream}")), "{message}");
            assert!(message.contains("1024-byte capture limit"), "{message}");
            assert!(error.downcast_ref::<CommandFailure>().is_none());
        }
    }

    #[test]
    fn diagnostic_exclusions_respect_destination_returns_before_redirect() {
        let rules = "-N LIVE\n-A LIVE -d 127.0.0.0/8 -j RETURN\n-A LIVE -m mark --mark 0x1234 -j RETURN\n-A LIVE -d 192.0.2.10/32 -p tcp -j RETURN\n-A LIVE -p tcp -m set --match-set targets dst -j REDIRECT --to-ports 12345\n-A LIVE -d 192.0.2.20/32 -j RETURN\n";
        assert_eq!(
            parse_destination_exclusions(rules),
            HashSet::from(["127.0.0.0/8".into(), "192.0.2.10/32".into()])
        );
        assert!(parse_destination_exclusions("-N EMPTY\n").is_empty());
    }

    /// Captured spawn: (program, argv, stdin payload).
    type Call = (String, Vec<String>, Option<String>);

    thread_local! {
        static CALLS: RefCell<Vec<Call>> = const { RefCell::new(Vec::new()) };
        static LIVE_STDOUT: RefCell<Option<String>> = const { RefCell::new(None) };
        static DUPLICATE_JUMPS: Cell<usize> = const { Cell::new(0) };
    }

    fn capturing_spawn(
        program: &str,
        args: &[&str],
        stdin_payload: Option<&str>,
    ) -> Result<String> {
        CALLS.with(|calls| {
            calls.borrow_mut().push((
                program.to_string(),
                args.iter().map(|a| (*a).to_string()).collect(),
                stdin_payload.map(str::to_string),
            ));
        });
        if program == "iptables" && args.contains(&"-D") {
            return Err(CommandFailure {
                program: program.to_string(),
                code: Some(1),
                stderr: "Bad rule (does a matching rule exist in that chain?)".into(),
            }
            .into());
        }
        Ok(LIVE_STDOUT
            .with(|out| out.borrow().clone())
            .unwrap_or_default())
    }

    fn install_capturing_spawn(live_stdout: Option<&str>) {
        LIVE_STDOUT.with(|out| *out.borrow_mut() = live_stdout.map(str::to_string));
        SPAWN.with(|spawn| spawn.set(capturing_spawn));
    }

    fn calls() -> Vec<Call> {
        CALLS.with(|calls| calls.borrow().clone())
    }

    fn set_of(items: &[&str]) -> HashSet<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn sync_batches_all_adds_into_a_single_restore_spawn() {
        install_capturing_spawn(Some("Name: t\nType: hash:net\nMembers:\n203.0.113.0/24\n"));
        let ips = set_of(&["8.8.8.8/32", "1.1.1.0/24", "2.2.2.0/24"]);
        sync_ipset("t", &ips).unwrap();

        let calls = calls();
        assert_eq!(
            calls.len(),
            2,
            "expected one `ipset list` probe plus ONE `ipset restore` batch carrying all adds"
        );
        assert_eq!(calls[0].0, "ipset");
        assert_eq!(calls[0].1, vec!["list", "t"]);
        assert_eq!(calls[0].2, None);

        assert_eq!(calls[1].0, "ipset");
        assert_eq!(calls[1].1, vec!["restore"]);
        let stdin: &str = calls[1]
            .2
            .as_deref()
            .expect("restore must carry stdin payload");
        assert_eq!(
            stdin,
            "create t_tmp hash:net family inet -exist\n\
             flush t_tmp\n\
             add t_tmp 1.1.1.0/24 -exist\n\
             add t_tmp 2.2.2.0/24 -exist\n\
             add t_tmp 8.8.8.8/32 -exist\n\
             swap t t_tmp\n\
             destroy t_tmp\n"
        );
    }

    #[test]
    fn sync_with_no_entries_swaps_via_a_single_add_free_batch() {
        install_capturing_spawn(Some("Name: t\nMembers:\n203.0.113.0/24\n"));
        sync_ipset("t", &HashSet::new()).unwrap();

        let calls = calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1].0, "ipset");
        assert_eq!(calls[1].1, vec!["restore"]);
        let stdin: &str = calls[1].2.as_deref().unwrap();
        assert_eq!(
            stdin,
            "create t_tmp hash:net family inet -exist\n\
             flush t_tmp\n\
             swap t t_tmp\n\
             destroy t_tmp\n"
        );
    }

    #[test]
    fn sync_short_circuits_when_live_content_is_unchanged() {
        install_capturing_spawn(Some("Name: t\nMembers:\n1.1.1.0/24\n2.2.2.0/24\n"));
        let ips = set_of(&["2.2.2.0/24", "1.1.1.0/24"]);
        sync_ipset("t", &ips).unwrap();

        let calls = calls();
        assert_eq!(
            calls.len(),
            1,
            "unchanged content must skip all mutation work"
        );
        assert_eq!(calls[0].1, vec!["list", "t"]);
    }

    #[test]
    fn apply_rules_emits_pinned_rule_text_including_mark_return() {
        install_capturing_spawn(None);
        let dests = set_of(&["10.0.0.1"]);
        apply_rules(
            "RUST_PROXY_CHAIN",
            "rust_proxy_set",
            9090,
            Some(SelfExemption::Mark(DIRECT_BYPASS_MARK)),
            &dests,
        )
        .unwrap();

        let calls = calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, "iptables");
        assert_eq!(calls[0].1, ["-t", "nat", "-S", "OUTPUT"]);
        assert_eq!(calls[1].0, "iptables-restore");
        assert_eq!(calls[1].1, ["--noflush", "--wait", "2"]);
        assert_eq!(
            calls[1].2.as_deref().unwrap(),
            format!(
                "*nat\n:RUST_PROXY_CHAIN - [0:0]\n-F RUST_PROXY_CHAIN\n\
             -A RUST_PROXY_CHAIN -d 127.0.0.0/8 -j RETURN\n\
             -A RUST_PROXY_CHAIN -m mark --mark {DIRECT_BYPASS_MARK} -j RETURN\n\
             -A RUST_PROXY_CHAIN -p tcp -d 10.0.0.1 -j RETURN\n\
             -A RUST_PROXY_CHAIN -p tcp -m set --match-set rust_proxy_set dst -j REDIRECT --to-ports 9090\n\
             -I OUTPUT 1 -j RUST_PROXY_CHAIN\nCOMMIT\n"
            )
        );
    }

    #[test]
    fn apply_rules_without_exemption_omits_both_owner_and_mark_rules() {
        install_capturing_spawn(None);
        let dests = set_of(&[]);
        apply_rules("C", "S", 80, None, &dests).unwrap();

        let calls = calls();
        let rules = calls[1].2.as_deref().unwrap();
        assert!(!rules.contains("owner"));
        assert!(!rules.contains("mark"));
    }

    #[test]
    fn parse_chain_rules_extracts_redirect_ports() {
        let rules = "-A RP -d 127.0.0.0/8 -j RETURN\n\
                     -A RP -p tcp -m set --match-set rp_set dst -j REDIRECT --to-ports 12345\n";
        let snap = parse_chain_rules(rules);
        assert!(snap.present);
        assert_eq!(snap.redirect_ports, vec![12345]);
    }

    #[test]
    fn parse_chain_rules_handles_empty_and_declaration_only_output() {
        // Missing chain: empty output.
        let snap = parse_chain_rules("");
        assert!(!snap.present);
        assert!(snap.redirect_ports.is_empty());

        // Chain created but flushed: only the declaration line.
        let snap = parse_chain_rules("-N RP\n");
        assert!(snap.present, "a declared-but-empty chain still exists");
        assert!(snap.redirect_ports.is_empty());
    }

    #[test]
    fn parse_chain_rules_ignores_non_rule_lines_and_bad_ports() {
        let rules = "-P INPUT ACCEPT\n\
                     garbage line\n\
                     -A RP -j REDIRECT --to-ports notaport\n";
        let snap = parse_chain_rules(rules);
        // The malformed-redirect rule line is still a rule (chain has rules),
        // but contributes no port.
        assert!(snap.present);
        assert!(snap.redirect_ports.is_empty());
    }

    #[test]
    fn clear_rules_removes_jump_flushes_chain_and_destroys_ipset() {
        install_capturing_spawn(None);
        clear_rules("RUST_PROXY_CHAIN", "rust_proxy_set").unwrap();

        let got: Vec<(String, Vec<String>)> = calls()
            .into_iter()
            .map(|(program, argv, _)| (program, argv))
            .collect();
        let v = |parts: &[&str]| parts.iter().map(|p| (*p).to_string()).collect::<Vec<_>>();
        assert_eq!(
            got,
            vec![
                (
                    "iptables".into(),
                    v(&["-t", "nat", "-D", "OUTPUT", "-j", "RUST_PROXY_CHAIN"]),
                ),
                (
                    "iptables".into(),
                    v(&["-t", "nat", "-F", "RUST_PROXY_CHAIN"]),
                ),
                (
                    "iptables".into(),
                    v(&["-t", "nat", "-X", "RUST_PROXY_CHAIN"]),
                ),
                ("ipset".into(), v(&["destroy", "rust_proxy_set"])),
                ("ipset".into(), v(&["destroy", "rust_proxy_set_tmp"])),
            ]
        );
    }

    #[test]
    fn chain_snapshot_propagates_spawn_failure_instead_of_claiming_absence() {
        SPAWN.with(|spawn| {
            spawn.set(|_p: &str, _a: &[&str], _s: Option<&str>| bail!("no iptables here"))
        });
        assert!(chain_snapshot("RP").is_err());
    }

    #[test]
    fn cleanup_distinguishes_actual_absence_from_permission_and_tool_failure() {
        with_test_spawn(
            |program, _, _| {
                Err(CommandFailure {
                    program: program.into(),
                    code: Some(1),
                    stderr: if program == "ipset" {
                        "The set with the given name does not exist".into()
                    } else {
                        "No chain/target/match by that name".into()
                    },
                }
                .into())
            },
            || {
                assert!(!chain_snapshot("absent").unwrap().present);
                assert!(!ipset_present("absent").unwrap());
                clear_rules("absent", "absent").unwrap();
            },
        );
        for failure in [
            "Permission denied (you must be root)",
            "Could not fetch rule set generation id: Permission denied",
            "No chain/target/match by that name: Permission denied",
        ] {
            let err = anyhow::Error::from(CommandFailure {
                program: "iptables".into(),
                code: Some(4),
                stderr: failure.into(),
            });
            assert!(!is_missing(&err, "iptables", true));
        }
        for code in [1, 2] {
            let missing = anyhow::Error::from(CommandFailure {
                program: "iptables".into(),
                code: Some(code),
                stderr: "iptables v1.8.11 (nf_tables): Chain 'RP' does not exist".into(),
            });
            assert!(is_missing(&missing, "iptables", true));
            assert!(is_missing(&missing, "iptables", false));
            let denied = anyhow::Error::from(CommandFailure {
                program: "iptables".into(),
                code: Some(code),
                stderr: "Chain 'RP' does not exist: Permission denied".into(),
            });
            assert!(!is_missing(&denied, "iptables", true));
        }
        with_test_spawn(
            |_, _, _| bail!("Could not execute firewall tool"),
            || {
                assert!(chain_snapshot("RP").is_err());
                assert!(ipset_present("RP").is_err());
                assert!(clear_rules("RP", "RP").is_err());
            },
        );
    }

    #[test]
    fn firewall_name_guards_prevent_system_chain_mutation_and_oversized_swap_names() {
        install_capturing_spawn(None);
        CALLS.with(|calls| calls.borrow_mut().clear());
        for name in ["OUTPUT", "INPUT", "FORWARD", "PREROUTING", "POSTROUTING"] {
            assert!(apply_rules(name, "safe_targets", 12345, None, &HashSet::new()).is_err());
            assert!(clear_rules(name, "safe_targets").is_err());
        }
        assert!(sync_ipset(&"x".repeat(28), &HashSet::new()).is_err());
        assert!(
            calls().is_empty(),
            "invalid names must fail before any command runs"
        );
        let maximum = "x".repeat(27);
        assert_eq!(format!("{maximum}_tmp").len(), 31);
        sync_ipset(&maximum, &set_of(&["198.51.100.1"])).unwrap();
        assert_eq!(calls().len(), 2);
        assert!(
            validate_ipset_name(&"x".repeat(31)).is_ok(),
            "existing maximum-length sets remain cleanable"
        );
    }

    #[test]
    fn apply_and_cleanup_remove_all_duplicate_output_jumps() {
        fn duplicate_spawn(program: &str, args: &[&str], payload: Option<&str>) -> Result<String> {
            if program == "iptables" && args.contains(&"-D") {
                let remaining = DUPLICATE_JUMPS.with(Cell::get);
                if remaining > 0 {
                    DUPLICATE_JUMPS.with(|count| count.set(remaining - 1));
                    return Ok(String::new());
                }
            }
            if program == "iptables" && args == ["-t", "nat", "-S", "OUTPUT"] {
                return Ok(format!(
                    "-P OUTPUT ACCEPT\n-A OUTPUT -j RP_OTHER\n-A OUTPUT -p udp -j RP\n{}",
                    "-A OUTPUT -j RP\n".repeat(DUPLICATE_JUMPS.with(Cell::get))
                ));
            }
            if program == "iptables-restore" {
                let commands = payload.unwrap();
                assert_eq!(commands.matches("-D OUTPUT -j RP\n").count(), 3);
                assert!(commands.ends_with("-I OUTPUT 1 -j RP\nCOMMIT\n"));
                assert!(!commands.contains("RP_OTHER"));
                assert!(!commands.contains("udp"));
                DUPLICATE_JUMPS.with(|count| count.set(1));
            }
            capturing_spawn(program, args, payload)
        }
        install_capturing_spawn(None);
        DUPLICATE_JUMPS.with(|count| count.set(3));
        with_test_spawn(duplicate_spawn, || {
            apply_rules("RP", "rp_targets", 12345, None, &HashSet::new()).unwrap();
            assert_eq!(DUPLICATE_JUMPS.with(Cell::get), 1);
            clear_rules("RP", "rp_targets").unwrap();
            assert_eq!(DUPLICATE_JUMPS.with(Cell::get), 0);
        });
    }

    #[test]
    fn startup_refuses_unknown_jump_inventory_and_reports_rejected_restore() {
        with_test_spawn(
            |program, args, _| {
                assert_eq!(
                    (program, args),
                    ("iptables", ["-t", "nat", "-S", "OUTPUT"].as_slice())
                );
                bail!("cannot inspect OUTPUT")
            },
            || assert!(apply_rules("RP", "targets", 1234, None, &HashSet::new()).is_err()),
        );
        with_test_spawn(
            |program, args, payload| match program {
                "iptables" if args == ["-t", "nat", "-S", "OUTPUT"] => Ok(String::new()),
                "iptables-restore" => {
                    assert!(payload.unwrap().ends_with("-I OUTPUT 1 -j RP\nCOMMIT\n"));
                    bail!("restore rejected")
                }
                _ => panic!("unexpected individual mutation: {program} {args:?}"),
            },
            || {
                let err = apply_rules("RP", "targets", 1234, None, &HashSet::new()).unwrap_err();
                assert!(err.to_string().contains("restore rejected"));
            },
        );
    }
}
