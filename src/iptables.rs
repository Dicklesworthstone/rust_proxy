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
    let uid = effective_uid();
    if uid != 0 {
        bail!("This command must be run as root (sudo).")
    }
    Ok(())
}

const CAP_CHOWN: u32 = 0;
const CAP_DAC_OVERRIDE: u32 = 1;
const CAP_NET_ADMIN: u32 = 12;
const CAP_NET_RAW: u32 = 13;
const REQUIRED_FIREWALL_CAPABILITIES: [(u32, &str); 4] = [
    (CAP_NET_ADMIN, "CAP_NET_ADMIN"),
    (CAP_NET_RAW, "CAP_NET_RAW"),
    (CAP_DAC_OVERRIDE, "CAP_DAC_OVERRIDE"),
    (CAP_CHOWN, "CAP_CHOWN"),
];
const REQUIRED_FIREWALL_BITS: u64 =
    (1 << CAP_NET_ADMIN) | (1 << CAP_NET_RAW) | (1 << CAP_DAC_OVERRIDE) | (1 << CAP_CHOWN);

#[derive(Clone, Copy, Debug, Default)]
struct FirewallCapabilities {
    effective: u64,
    ambient: u64,
}

impl FirewallCapabilities {
    fn authorize(self, uid: u32) -> Result<()> {
        if uid == 0 {
            return Ok(());
        }
        let missing = |set: u64| {
            REQUIRED_FIREWALL_CAPABILITIES
                .iter()
                .filter(|(number, _)| set & (1_u64 << *number) == 0)
                .map(|(_, name)| *name)
                .collect::<Vec<_>>()
                .join(", ")
        };
        anyhow::ensure!(
            has_firewall_capabilities(self.effective),
            "Firewall runtime requires root (sudo), or effective and ambient CAP_NET_ADMIN, CAP_NET_RAW, CAP_DAC_OVERRIDE and CAP_CHOWN; UID {uid} lacks effective {}",
            missing(self.effective)
        );
        anyhow::ensure!(
            has_firewall_capabilities(self.ambient),
            "UID {uid} lacks ambient {}; firewall helper processes must retain these capabilities across exec. Run as root (sudo) or use the generated service capability settings",
            missing(self.ambient)
        );
        Ok(())
    }

    fn receipt_owner(self, uid: u32) -> u32 {
        if uid == 0
            || (has_firewall_capabilities(self.effective)
                && has_firewall_capabilities(self.ambient))
        {
            0
        } else {
            uid
        }
    }
}

fn has_firewall_capabilities(set: u64) -> bool {
    set & REQUIRED_FIREWALL_BITS == REQUIRED_FIREWALL_BITS
}

fn may_preserve_file_owner(uid: u32, effective: u64) -> bool {
    uid == 0 || effective & (1 << CAP_CHOWN) != 0
}

fn effective_uid() -> u32 {
    // SAFETY: geteuid only reads the calling process's kernel credentials.
    unsafe { libc::geteuid() }
}

/// Authorize firewall operations without requiring a capability-bearing service
/// to run as UID 0. Ambient capabilities keep ordinary iptables/ipset/nft helpers
/// privileged after exec; effective-only file capabilities are insufficient.
/// Service installation deliberately retains the separate root-only gate.
pub(crate) fn require_firewall_privileges() -> Result<()> {
    let (uid, capabilities) = current_firewall_capabilities()?;
    capabilities.authorize(uid)
}

/// Ordinary persistence preserves operator ownership whenever the caller can
/// perform chown. It does not need the ambient capabilities used by subprocesses.
pub(crate) fn can_preserve_file_owner() -> Result<bool> {
    let uid = effective_uid();
    let effective = if uid == 0 {
        0
    } else {
        current_effective_capabilities()?
    };
    Ok(may_preserve_file_owner(uid, effective))
}

/// Privileged runtime receipts share one trusted root owner across service UID
/// changes and manual recovery. Ordinary rootless fixtures keep their own UID;
/// incomplete capabilities never authorize a foreign owner's receipt.
pub(crate) fn firewall_receipt_owner() -> Result<u32> {
    let (uid, capabilities) = current_firewall_capabilities()?;
    Ok(capabilities.receipt_owner(uid))
}

fn current_firewall_capabilities() -> Result<(u32, FirewallCapabilities)> {
    let uid = effective_uid();
    if uid == 0 {
        return Ok((uid, FirewallCapabilities::default()));
    }
    let effective = current_effective_capabilities()?;
    // Ordinary unprivileged commands also read local test receipts. They need
    // no ambient query, including on kernels predating ambient capabilities.
    let ambient = if has_firewall_capabilities(effective) {
        current_ambient_firewall_capabilities()?
    } else {
        0
    };
    Ok((uid, FirewallCapabilities { effective, ambient }))
}

#[cfg(target_os = "linux")]
fn current_effective_capabilities() -> Result<u64> {
    // Linux capability ABI version 3 uses two 32-bit records. pid=0 queries the
    // calling thread, unlike /proc/self/status in a multithreaded runtime.
    #[repr(C)]
    struct CapabilityHeader {
        version: u32,
        pid: libc::c_int,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct CapabilityData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let mut header = CapabilityHeader {
        version: 0x2008_0522,
        pid: 0,
    };
    let mut data = [CapabilityData::default(); 2];
    // SAFETY: the header and two records match the version-3 Linux capget ABI,
    // remain writable for the syscall, and refer only to the calling thread.
    let result = unsafe {
        libc::syscall(
            libc::SYS_capget,
            &mut header as *mut CapabilityHeader,
            data.as_mut_ptr(),
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error())
            .context("Failed reading current-thread effective capabilities");
    }
    Ok(u64::from(data[0].effective) | (u64::from(data[1].effective) << 32))
}

#[cfg(not(target_os = "linux"))]
fn current_effective_capabilities() -> Result<u64> {
    // Capability-bearing services are a Linux feature. Keep the prior UID-based
    // behavior for portable state/persistence tests on other Unix platforms.
    Ok(0)
}

#[cfg(target_os = "linux")]
fn current_ambient_firewall_capabilities() -> Result<u64> {
    let mut ambient = 0;
    for (number, name) in REQUIRED_FIREWALL_CAPABILITIES {
        // SAFETY: PR_CAP_AMBIENT_IS_SET only reads the calling thread's named
        // capability. Variadic arguments use the unsigned-long ABI width.
        let result = unsafe {
            libc::prctl(
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_IS_SET as libc::c_ulong,
                libc::c_ulong::from(number),
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        };
        match result {
            0 => {}
            1 => ambient |= 1 << number,
            -1 => {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!("Failed reading current-thread ambient {name}; non-root firewall services require ambient capability support")
                });
            }
            value => bail!("Unexpected ambient capability result {value} for {name}"),
        }
    }
    Ok(ambient)
}

#[cfg(not(target_os = "linux"))]
fn current_ambient_firewall_capabilities() -> Result<u64> {
    Ok(0)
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
pub(crate) struct OperationDeadline {
    previous: Option<Instant>,
    // A scope owns thread-local state and must never migrate to another worker.
    _same_thread: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl OperationDeadline {
    /// Include backend checks and inventory reads in the same budget as
    /// removal. Nested clear/inspect calls can only shorten this deadline.
    pub(crate) fn cleanup() -> Self {
        Self::within(COMMAND_TIMEOUT)
    }

    #[cfg(test)]
    pub(crate) fn current() -> Option<Instant> {
        OPERATION_DEADLINE.get()
    }

    fn within(timeout: Duration) -> Self {
        let requested = Instant::now() + timeout;
        let previous = OPERATION_DEADLINE.with(|slot| {
            let previous = slot.get();
            slot.set(Some(
                previous.map_or(requested, |outer| outer.min(requested)),
            ));
            previous
        });
        Self {
            previous,
            _same_thread: std::marker::PhantomData,
        }
    }
}

impl Drop for OperationDeadline {
    fn drop(&mut self) {
        OPERATION_DEADLINE.with(|slot| slot.set(self.previous));
    }
}

/// One synchronous routing publication, including its bounded recovery phase.
/// Individual helpers may shorten these scopes but cannot start fresh budgets.
/// The primary scope is released before recovery, so a timed-out mutation still
/// leaves time to inspect its commit point and restore the previous generation.
pub(crate) struct RoutingTransactionBudget {
    deadline: Option<OperationDeadline>,
    recovery_budget: Duration,
    recovering: bool,
}

impl RoutingTransactionBudget {
    pub(crate) fn new() -> Self {
        Self::with_limits(COMMAND_TIMEOUT, Duration::from_secs(3))
    }

    pub(crate) fn with_limits(primary: Duration, recovery: Duration) -> Self {
        Self {
            deadline: Some(OperationDeadline::within(primary)),
            recovery_budget: recovery,
            recovering: false,
        }
    }

    pub(crate) fn begin_recovery(&mut self) {
        if self.recovering {
            return;
        }
        // Drop this transaction's primary scope first. Retain any external
        // caller deadline; it still bounds the complete nested operation.
        drop(self.deadline.take());
        self.deadline = Some(OperationDeadline::within(self.recovery_budget));
        self.recovering = true;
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

/// Read-only dependency probes share the production command owner, with a
/// short deadline and small output limits appropriate to version strings.
pub(crate) fn diagnostic_tool_version(program: &str) -> Result<String> {
    anyhow::ensure!(
        matches!(program, "iptables" | "iptables-restore" | "ipset" | "nft"),
        "Unsupported firewall diagnostic tool"
    );
    spawn_with_limits(
        program,
        &["--version"],
        None,
        CommandLimits {
            timeout: Duration::from_secs(2),
            stdout_bytes: 16 * 1024,
            stderr_bytes: 16 * 1024,
        },
    )
}

/// Let routing transaction tests substitute an actual stalled child process
/// without replacing the production deadline, kill, pipe-drain or reap logic.
#[cfg(test)]
pub(crate) fn test_real_spawn(program: &str, args: &[&str]) -> Result<String> {
    real_spawn(program, args, None)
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
    // Legacy xtables serializes even read-only listings. A simultaneous
    // status query must not abort startup, invalidate a live generation, or
    // prevent jump removal. Wait inside the helper so a mutation is never
    // replayed. The enclosing operation deadline still bounds this wait.
    if program == "iptables" && args.starts_with(&["-t", "nat"]) {
        command.args(["--wait", "2"]);
    }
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

fn create_ipset(ipset_name: &str) -> Result<()> {
    validate_ipset_name(ipset_name)?;
    run(
        "ipset",
        &["create", ipset_name, "hash:net", "family", "inet"],
    )?;
    Ok(())
}

fn ownership_marker(ipset_name: &str) -> String {
    format!("rust_proxy:v1:{ipset_name}")
}

fn ownership_rule(chain_name: &str, ipset_name: &str) -> String {
    marker_rule(chain_name, &ownership_marker(ipset_name))
}

fn acquisition_marker(ipset_name: &str) -> String {
    format!("rust_proxy:acquiring:v1:{ipset_name}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FirewallBackend {
    Legacy,
    NfTables,
}

impl FirewallBackend {
    fn name(self) -> &'static str {
        match self {
            Self::Legacy => "legacy",
            Self::NfTables => "nf_tables",
        }
    }
}

thread_local! {
    static RECORDED_BACKEND: Cell<Option<FirewallBackend>> = const { Cell::new(None) };
}

/// A synchronous routing operation must use the recorded firewall throughout.
/// Nested helpers already recheck alternatives before their write transactions.
pub(crate) struct RecordedBackendGuard {
    previous: Option<FirewallBackend>,
    _same_thread: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl RecordedBackendGuard {
    pub(crate) fn enter(expected: Option<FirewallBackend>) -> Result<Self> {
        let previous = RECORDED_BACKEND.get();
        if let (Some(outer), Some(inner)) = (previous, expected) {
            anyhow::ensure!(outer == inner, "Conflicting recorded firewall backends");
        }
        RECORDED_BACKEND.set(expected.or(previous));
        let guard = Self {
            previous,
            _same_thread: std::marker::PhantomData,
        };
        guard.verify()?;
        Ok(guard)
    }

    pub(crate) fn verify(&self) -> Result<()> {
        verify_recorded_backend()
    }
}

fn verify_recorded_backend() -> Result<()> {
    if RECORDED_BACKEND.get().is_some() {
        require_matching_backends()?;
    }
    Ok(())
}

impl Drop for RecordedBackendGuard {
    fn drop(&mut self) {
        RECORDED_BACKEND.set(self.previous);
    }
}

fn parse_firewall_backend(program: &str, version: &str) -> Result<FirewallBackend> {
    let version = version.trim();
    anyhow::ensure!(
        version.starts_with(&format!("{program} v")),
        "Cannot identify {program} backend from version output: {version:?}"
    );
    match version.split_whitespace().last() {
        Some("(legacy)") => Ok(FirewallBackend::Legacy),
        Some("(nf_tables)") => Ok(FirewallBackend::NfTables),
        _ => bail!(
            "Unsupported {program} backend in version output: {version:?}; use an explicitly identified legacy or nf_tables backend"
        ),
    }
}

/// Ownership reads and restore writes must address the same kernel firewall.
/// Keep this check scoped to each mutation; alternatives can change while a
/// daemon is running, so an acquisition-time check cannot authorize cleanup or
/// a later reload through a different backend.
fn require_matching_backends() -> Result<FirewallBackend> {
    let backend = parse_firewall_backend("iptables", &run("iptables", &["--version"])?)?;
    let restore_backend = parse_firewall_backend(
        "iptables-restore",
        &run("iptables-restore", &["--version"])?,
    )?;
    anyhow::ensure!(
        backend == restore_backend,
        "iptables and iptables-restore use different backends; configure matching legacy or nf_tables alternatives before changing routing"
    );
    if let Some(expected) = RECORDED_BACKEND.get() {
        anyhow::ensure!(
            backend == expected,
            "Recorded firewall backend is {}, but iptables and iptables-restore now select {}. Restore the recorded backend and retry",
            expected.name(), backend.name()
        );
    }
    Ok(backend)
}

/// Diagnostics inspect the selected reader without requiring a restore tool.
/// A daemon transaction also has to agree with its acquired backend.
fn inspection_backend() -> Result<FirewallBackend> {
    if RECORDED_BACKEND.get().is_some() {
        require_matching_backends()
    } else {
        parse_firewall_backend("iptables", &run("iptables", &["--version"])?)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum NftNatTable {
    Missing,
    Active,
    Dormant,
}

fn nft_table_state(table: &serde_json::Value) -> Result<NftNatTable> {
    let Some(flags) = table.get("flags") else {
        return Ok(NftNatTable::Active);
    };
    // nft emits one flag as a string and multiple flags as an array. A dormant
    // table unregisters its hooks: valid-looking chains cannot forward traffic.
    let flags = match flags {
        serde_json::Value::String(_) => std::slice::from_ref(flags),
        serde_json::Value::Array(flags) => flags.as_slice(),
        _ => bail!("Cannot verify nft table ip nat: malformed table flags"),
    };
    anyhow::ensure!(
        flags.iter().all(serde_json::Value::is_string),
        "Cannot verify nft table ip nat: malformed table flags"
    );
    if flags.iter().any(|flag| flag.as_str() == Some("dormant")) {
        return Ok(NftNatTable::Dormant);
    }
    // owner/persist tables belong to another netlink owner; future flags also
    // need an explicit compatibility decision before acquiring resources.
    anyhow::ensure!(
        flags.is_empty(),
        "Cannot verify nft table ip nat with unsupported table flags: {flags:?}"
    );
    Ok(NftNatTable::Active)
}

/// The iptables view can retain the entire ruleset after the native table's
/// hooks have been disabled. Query just the table inventory, never the rules
/// of unrelated tables, during acquisition and live generation readback.
fn inspect_nft_nat_table() -> Result<NftNatTable> {
    let tables = run("nft", &["-j", "list", "tables"]).context(
        "The iptables nf_tables backend requires nft to inspect NAT table hooks; install the nftables package",
    )?;
    let tables: serde_json::Value =
        serde_json::from_str(&tables).context("Could not parse nft table inventory")?;
    let entries = tables
        .get("nftables")
        .and_then(serde_json::Value::as_array)
        .context("nft table inventory omitted its nftables array")?;
    let mut state = NftNatTable::Missing;
    for entry in entries {
        let Some(table) = entry.get("table") else {
            continue;
        };
        let family = table
            .get("family")
            .and_then(serde_json::Value::as_str)
            .context("nft table inventory contains a table without a family")?;
        let name = table
            .get("name")
            .and_then(serde_json::Value::as_str)
            .context("nft table inventory contains a table without a name")?;
        if family == "ip" && name == "nat" {
            anyhow::ensure!(
                state == NftNatTable::Missing,
                "nft table inventory contains duplicate ip nat tables"
            );
            state = nft_table_state(table)?;
        }
    }
    Ok(state)
}

#[derive(Debug, Clone, Copy)]
enum ChainAcquisition {
    Legacy,
    NfTables { create_table: bool },
}

impl ChainAcquisition {
    /// Select an exclusive transaction before publishing recovery ownership.
    /// iptables-nft-restore --noflush can skip a new-chain command when retrying
    /// a generation conflict, then append to a chain another writer created.
    /// Native nft `create` retains the kernel's exclusive-create requirement.
    fn preflight() -> Result<Self> {
        let backend = require_matching_backends()?;
        if backend == FirewallBackend::Legacy {
            return Ok(Self::Legacy);
        }

        let create_table = match inspect_nft_nat_table()? {
            NftNatTable::Missing => true,
            NftNatTable::Active => false,
            NftNatTable::Dormant => bail!(
                "Refusing routing acquisition in dormant nft table ip nat: its hooks are inactive; preserve the existing table and explicitly activate it before starting"
            ),
        };
        Ok(Self::NfTables { create_table })
    }

    fn backend(self) -> FirewallBackend {
        match self {
            Self::Legacy => FirewallBackend::Legacy,
            Self::NfTables { .. } => FirewallBackend::NfTables,
        }
    }

    fn create(self, chain_name: &str, ipset_name: &str) -> Result<()> {
        anyhow::ensure!(
            require_matching_backends()? == self.backend(),
            "Firewall backend changed after routing acquisition preflight; preserving recovery evidence without creating resources"
        );
        let marker = acquisition_marker(ipset_name);
        match self {
            Self::Legacy => {
                // A :CHAIN declaration can flush/adopt an existing chain even
                // with --noflush. Only an explicit -N is an exclusive create.
                let payload = format!(
                    "*nat\n-N {chain_name}\n{}\nCOMMIT\n",
                    marker_rule(chain_name, &marker)
                );
                run_with_stdin("iptables-restore", &["--noflush", "--wait", "2"], &payload)?;
            }
            Self::NfTables { create_table } => {
                // Bare `add table` can reactivate an existing dormant table.
                // Create it only if absent, and fail the entire transaction if
                // another writer creates it after our read-only inventory.
                // JSON names are literal strings, including numeric names or
                // nft keywords accepted by our identifier validation. The
                // native CLI grammar does not accept quoted chain names.
                // JSON `create` retains NLM_F_EXCL, and the whole command array
                // commits in one kernel batch just like native file input.
                let mut commands = Vec::new();
                if create_table {
                    commands.push(serde_json::json!({
                        "create": {"table": {"family": "ip", "name": "nat"}}
                    }));
                }
                commands.push(serde_json::json!({
                    "create": {"chain": {
                        "family": "ip", "table": "nat", "name": chain_name
                    }}
                }));
                commands.push(serde_json::json!({
                    "add": {"rule": {
                        "family": "ip", "table": "nat", "chain": chain_name,
                        "comment": marker,
                        "expr": [
                            {"match": {
                                "op": "==",
                                "left": {"payload": {"protocol": "ip", "field": "daddr"}},
                                "right": {"prefix": {"addr": "127.0.0.0", "len": 8}}
                            }},
                            {"counter": null},
                            {"return": null}
                        ]
                    }}
                }));
                let payload = serde_json::json!({"nftables": commands}).to_string();
                run_with_stdin("nft", &["-j", "-f", "-"], &payload)?;
            }
        }

        // Confirm the native nft rule remains readable through the same
        // iptables ownership interface used by crash recovery and teardown.
        let rules = read_chain_rules(chain_name)?
            .with_context(|| format!("Acquired routing chain '{chain_name}' is missing"))?;
        anyhow::ensure!(
            has_only_marker(chain_name, &marker, &rules),
            "Acquired routing chain '{chain_name}' does not contain exactly its readable ownership marker; preserving recovery evidence"
        );
        Ok(())
    }
}

/// Durable checkpoints only grant ownership after an exclusive set creation
/// has succeeded. A name which merely passed preflight is never a claim on a
/// set another process may have created in the meantime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingAcquisition {
    Reserved,
    PrimarySet,
    BothSets,
}

fn marker_rule(chain_name: &str, marker: &str) -> String {
    format!("-A {chain_name} -m comment --comment {marker} -d {LOOPBACK_EXCLUSION} -j RETURN")
}

fn read_chain_rules(chain_name: &str) -> Result<Option<String>> {
    match run("iptables", &["-t", "nat", "-S", chain_name]) {
        Ok(rules) => Ok(Some(rules)),
        Err(error) if is_missing(&error, "iptables", false) => Ok(None),
        Err(error) => Err(error.context("Could not inspect routing resource ownership")),
    }
}

fn read_ipset(ipset_name: &str) -> Result<Option<String>> {
    match run("ipset", &["list", ipset_name]) {
        Ok(snapshot) => Ok(Some(snapshot)),
        Err(error) if is_missing(&error, "ipset", false) => Ok(None),
        Err(error) => Err(error.context("Could not inspect routing set ownership")),
    }
}

fn has_unique_marker(chain_name: &str, marker: &str, rules: &str) -> bool {
    let expected = marker_rule(chain_name, marker);
    let canonical =
        format!("-A {chain_name} -d {LOOPBACK_EXCLUSION} -m comment --comment {marker} -j RETURN");
    // `iptables -S` quotes comment values even when they contain no spaces.
    // Compare the complete rule, not an arbitrary occurrence of the marker in
    // a comment attached to somebody else's rule.
    let matches = rules
        .lines()
        .filter(|line| {
            let tokens: Vec<_> = line
                .split_whitespace()
                .map(|token| token.trim_matches('"'))
                .collect();
            tokens.iter().copied().eq(expected.split_whitespace())
                || tokens.iter().copied().eq(canonical.split_whitespace())
        })
        .count();
    let marker_count = rules
        .lines()
        .filter(|line| {
            line.split_whitespace()
                .collect::<Vec<_>>()
                .windows(2)
                .any(|pair| {
                    pair[0] == "--comment" && pair[1].trim_matches('"').starts_with("rust_proxy:")
                })
        })
        .count();
    matches == 1 && marker_count == 1
}

fn require_ownership_marker(chain_name: &str, ipset_name: &str, rules: &str) -> Result<()> {
    anyhow::ensure!(
        has_unique_marker(chain_name, &ownership_marker(ipset_name), rules),
        "Refusing to modify unowned chain '{chain_name}' or its sets: no unique matching rust_proxy ownership marker for '{ipset_name}'. Stop an older daemon with the version that created its rules, or inspect and explicitly remove legacy/foreign resources before retrying"
    );
    Ok(())
}

fn has_only_marker(chain_name: &str, marker: &str, rules: &str) -> bool {
    has_unique_marker(chain_name, marker, rules)
        && rules
            .lines()
            .filter(|line| !line.trim().is_empty())
            .all(|line| {
                line.split_whitespace().eq(["-N", chain_name])
                    || has_unique_marker(chain_name, marker, line)
            })
}

fn require_acquisition_chain(
    chain_name: &str,
    ipset_name: &str,
    allow_final: bool,
) -> Result<String> {
    let rules = read_chain_rules(chain_name)?
        .with_context(|| format!("Acquired routing chain '{chain_name}' is missing"))?;
    let pending = acquisition_marker(ipset_name);
    if has_only_marker(chain_name, &pending, &rules) {
        return Ok(pending);
    }
    let published = ownership_marker(ipset_name);
    anyhow::ensure!(
        allow_final && has_only_marker(chain_name, &published, &rules),
        "Refusing to modify acquired routing resources: chain '{chain_name}' no longer contains only its expected ownership marker"
    );
    Ok(published)
}

fn require_owned_set_shape(ipset_name: &str, snapshot: &str) -> Result<()> {
    let field = |name: &str| {
        snapshot
            .lines()
            .find_map(|line| line.strip_prefix(name).map(str::trim))
    };
    anyhow::ensure!(
        field("Name:") == Some(ipset_name)
            && field("Type:") == Some("hash:net")
            && field("Header:").is_some_and(|header| {
                header
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .windows(2)
                    .any(|pair| pair == ["family", "inet"])
            }),
        "Refusing to modify ipset '{ipset_name}': it does not match the owned hash:net IPv4 set type"
    );
    Ok(())
}

/// Routing uses plain, permanent hash:net members. Timeout, counter, comment,
/// skbinfo and forceadd extensions are never enabled by this daemon and must
/// not be interpreted as that representation. Teardown deliberately retains
/// the ownership/type check above so an unsupported extension cannot strand
/// resources that this daemon already owns.
fn require_routing_set_shape(ipset_name: &str, snapshot: &str) -> Result<()> {
    require_owned_set_shape(ipset_name, snapshot)?;
    let header = snapshot
        .lines()
        .find_map(|line| line.strip_prefix("Header:"))
        .context("ipset listing omitted its Header field")?;
    let mut fields = header.split_whitespace();
    let mut seen = HashSet::new();
    while let Some(option) = fields.next() {
        let value = fields.next();
        let valid = seen.insert(option)
            && value.is_some_and(|value| match option {
                "family" => value == "inet",
                "hashsize" | "maxelem" | "bucketsize" => {
                    value.bytes().all(|byte| byte.is_ascii_digit())
                        && value.parse::<u32>().is_ok_and(|number| number > 0)
                }
                "initval" => value
                    .strip_prefix("0x")
                    .or_else(|| value.strip_prefix("0X"))
                    .map_or_else(
                        || {
                            value.bytes().all(|byte| byte.is_ascii_digit())
                                && value.parse::<u32>().is_ok()
                        },
                        |hex| {
                            hex.bytes().all(|byte| byte.is_ascii_hexdigit())
                                && u32::from_str_radix(hex, 16).is_ok()
                        },
                    ),
                _ => false,
            });
        anyhow::ensure!(
            valid,
            "Cannot verify routing ipset '{ipset_name}': unsupported or malformed header option '{option}'"
        );
    }
    anyhow::ensure!(
        seen.contains("family"),
        "Cannot verify routing ipset '{ipset_name}': missing IPv4 family"
    );
    Ok(())
}

fn require_owned_chain(chain_name: &str, ipset_name: &str) -> Result<()> {
    let rules = read_chain_rules(chain_name)?
        .with_context(|| format!("Owned routing chain '{chain_name}' is missing"))?;
    require_ownership_marker(chain_name, ipset_name, &rules)
}

/// Reserve a routing namespace before any target set or live OUTPUT rule is
/// written. Names in configuration are not evidence of resource ownership.
/// A marker binds this chain to its primary and temporary sets across crashes;
/// an unmarked preexisting object is never silently adopted.
/// The caller publishes its recovery receipt after read-only preflight succeeds
/// and durably records each confirmed set acquisition before the next mutation.
pub fn prepare_owned_routing(
    chain_name: &str,
    ipset_name: &str,
    mut record_acquisition: impl FnMut(RoutingAcquisition, FirewallBackend) -> Result<()>,
) -> Result<()> {
    let _deadline = OperationDeadline::within(COMMAND_TIMEOUT);
    validate_chain_name(chain_name)?;
    validate_ipset_name(ipset_name)?;
    anyhow::ensure!(
        ipset_name.len() <= 27,
        "ipset_name exceeds 27 bytes; atomic swap reserves four bytes for its temporary name"
    );
    let temporary_name = format!("{ipset_name}_tmp");
    let chain = read_chain_rules(chain_name)?;
    let primary = read_ipset(ipset_name)?;
    let temporary = read_ipset(&temporary_name)?;
    if let Some(rules) = chain {
        require_ownership_marker(chain_name, ipset_name, &rules)?;
        for (name, snapshot) in [
            (ipset_name, primary.as_deref()),
            (temporary_name.as_str(), temporary.as_deref()),
        ] {
            if let Some(snapshot) = snapshot {
                require_owned_set_shape(name, snapshot)?;
            }
        }
        anyhow::ensure!(
            primary.is_some() && temporary.is_some(),
            "Owned routing set '{ipset_name}' or '{temporary_name}' is missing. Run `rust_proxy cleanup-stale` to finish interrupted teardown before restarting; refusing to acquire a new set under an existing ownership marker"
        );
        let backend = require_matching_backends()?;
        let guard = RecordedBackendGuard::enter(Some(backend))?;
        require_owned_chain(chain_name, ipset_name)?;
        record_acquisition(RoutingAcquisition::Reserved, backend)?;
        guard.verify()?;
        record_acquisition(RoutingAcquisition::BothSets, backend)?;
        return Ok(());
    }
    anyhow::ensure!(
        primary.is_none() && temporary.is_none(),
        "Refusing to adopt unowned ipset '{ipset_name}' or '{temporary_name}' without a matching rust_proxy chain marker. Inspect and explicitly remove legacy/foreign resources before retrying"
    );
    let acquisition = ChainAcquisition::preflight()?;
    let backend = acquisition.backend();
    record_acquisition(RoutingAcquisition::Reserved, backend)?;

    // Creation and its pending marker commit together. A lost command reply
    // leaves either no chain or an identifiable acquisition, never an unmarked
    // object that cannot be distinguished from a foreign chain on restart.
    // Retain the receipt after ambiguous failures; recovery inspects the marker
    // before touching any object, and no set has been created at this point.
    acquisition
        .create(chain_name, ipset_name)
        .context("Failed atomically acquiring routing chain ownership")?;
    let _backend = RecordedBackendGuard::enter(Some(backend))?;
    if let Err(error) = create_ipset(ipset_name) {
        // No successful set acquisition: in particular, an intervening foreign
        // set collision must not be destroyed by startup rollback.
        return match remove_acquired_chain(chain_name, ipset_name, false) {
            Ok(()) => Err(error.context("Failed creating owned routing set")),
            Err(rollback) => Err(anyhow::anyhow!(
                "Failed creating owned routing set: {error}; owned-chain rollback failed: {rollback}"
            )),
        };
    }
    if let Err(error) = record_acquisition(RoutingAcquisition::PrimarySet, backend) {
        return match rollback_acquired_routing(chain_name, ipset_name, &[ipset_name], false) {
            Ok(()) => Err(error.context("Failed recording primary set acquisition")),
            Err(rollback) => Err(anyhow::anyhow!(
                "Failed recording primary set acquisition: {error}; acquisition rollback failed: {rollback}"
            )),
        };
    }
    require_acquisition_chain(chain_name, ipset_name, false)?;
    if let Err(error) = create_ipset(&temporary_name) {
        return match rollback_acquired_routing(chain_name, ipset_name, &[ipset_name], false) {
            Ok(()) => Err(error.context("Failed creating owned temporary set")),
            Err(rollback) => Err(anyhow::anyhow!(
                "Failed creating owned temporary set: {error}; acquisition rollback failed: {rollback}"
            )),
        };
    }
    if let Err(error) = record_acquisition(RoutingAcquisition::BothSets, backend) {
        return match rollback_acquired_routing(chain_name, ipset_name, &[ipset_name, &temporary_name], false) {
            Ok(()) => Err(error.context("Failed recording temporary set acquisition")),
            Err(rollback) => Err(anyhow::anyhow!(
                "Failed recording temporary set acquisition: {error}; acquisition rollback failed: {rollback}"
            )),
        };
    }
    // Delete only the confirmed pending marker. Flushing the chain could erase
    // an independent writer's rule inserted after the ownership check. The
    // exact deletion also makes losing the pending marker reject the atomic
    // transaction instead of adopting a chain whose ownership changed.
    let delete_pending =
        marker_rule(chain_name, &acquisition_marker(ipset_name)).replacen("-A ", "-D ", 1);
    let payload = format!(
        "*nat\n{delete_pending}\n{}\nCOMMIT\n",
        ownership_rule(chain_name, ipset_name)
    );
    require_matching_backends()?;
    require_acquisition_chain(chain_name, ipset_name, false)?;
    let publication = run_with_stdin("iptables-restore", &["--noflush", "--wait", "2"], &payload)
        .and_then(|_| {
            let rules = read_chain_rules(chain_name)?
                .with_context(|| format!("Acquired routing chain '{chain_name}' is missing"))?;
            anyhow::ensure!(
                has_only_marker(chain_name, &ownership_marker(ipset_name), &rules),
                "Published routing chain '{chain_name}' does not contain only its expected ownership marker; preserving recovery evidence"
            );
            Ok(())
        });
    if let Err(error) = publication {
        // Both sets were successfully acquired by this call. An ambiguous
        // final-marker outcome may leave either our pending or final marker;
        // rollback recognizes both without adopting any preexisting set.
        return match rollback_acquired_routing(chain_name, ipset_name, &[ipset_name, &temporary_name], true) {
            Ok(()) => Err(error.context("Failed publishing routing ownership")),
            Err(rollback) => Err(anyhow::anyhow!(
                "Failed publishing routing ownership: {error}; acquisition rollback failed: {rollback}"
            )),
        };
    }
    Ok(())
}

fn rollback_acquired_routing(
    chain_name: &str,
    ipset_name: &str,
    acquired_sets: &[&str],
    final_publication_attempted: bool,
) -> Result<()> {
    require_matching_backends()?;
    // The checkpoint writer or final-marker command may have failed after an
    // independent firewall change. Revalidate before the first set destruction.
    require_acquisition_chain(chain_name, ipset_name, final_publication_attempted)?;
    let mut present = Vec::new();
    for &name in acquired_sets {
        if let Some(snapshot) = read_ipset(name)? {
            require_owned_set_shape(name, &snapshot)?;
            present.push(name);
        }
    }
    let mut errors = Vec::new();
    for name in present {
        if let Err(error) = run("ipset", &["destroy", name]) {
            errors.push(format!(
                "Failed rolling back acquired set '{name}': {error:#}"
            ));
        }
    }
    if !errors.is_empty() {
        bail!("{}", errors.join("; "));
    }
    remove_acquired_chain(chain_name, ipset_name, final_publication_attempted)
}

fn remove_acquired_chain(chain_name: &str, ipset_name: &str, allow_final: bool) -> Result<()> {
    let marker = require_acquisition_chain(chain_name, ipset_name, allow_final)?;
    delete_chain_transaction(chain_name, &marker)
}

fn remove_owned_chain(chain_name: &str, ipset_name: &str) -> Result<()> {
    require_owned_chain(chain_name, ipset_name)?;
    delete_chain_transaction(chain_name, &ownership_marker(ipset_name))
}

fn delete_chain_transaction(chain_name: &str, marker: &str) -> Result<()> {
    // -X requires an empty, unreferenced chain. If another writer added a
    // rule after inspection, this entire transaction must retain both rules.
    let delete_marker = marker_rule(chain_name, marker).replacen("-A ", "-D ", 1);
    let payload = format!("*nat\n{delete_marker}\n-X {chain_name}\nCOMMIT\n");
    require_matching_backends()?;
    run_with_stdin("iptables-restore", &["--noflush", "--wait", "2"], &payload)?;
    Ok(())
}

/// Inspect the live set only while the chain marker and both reserved IPv4
/// sets still match this daemon's namespace. Recovery uses the same checks as
/// publication so matching addresses in an unowned set cannot imply success.
pub fn owned_ipset_members(chain_name: &str, ipset_name: &str) -> Result<HashSet<String>> {
    validate_chain_name(chain_name)?;
    validate_ipset_name(ipset_name)?;
    anyhow::ensure!(
        ipset_name.len() <= 27,
        "ipset_name exceeds 27 bytes; atomic swap reserves four bytes for its temporary name"
    );
    require_owned_chain(chain_name, ipset_name)?;
    let snapshot = read_ipset(ipset_name)?
        .with_context(|| format!("Owned target ipset '{ipset_name}' is missing"))?;
    require_routing_set_shape(ipset_name, &snapshot)?;
    let live = parse_ipset_members(&snapshot)?;
    let temporary_name = format!("{ipset_name}_tmp");
    let snapshot = read_ipset(&temporary_name)?
        .with_context(|| format!("Owned temporary ipset '{temporary_name}' is missing"))?;
    require_routing_set_shape(&temporary_name, &snapshot)?;
    Ok(live)
}

pub fn sync_ipset(chain_name: &str, ipset_name: &str, ips: &HashSet<String>) -> Result<()> {
    let live = owned_ipset_members(chain_name, ipset_name)?;
    if crate::routing::equivalent_route_entries(&live, ips) {
        return Ok(());
    }

    // Entries are sorted lexicographically so the restore stream is
    // deterministic and stable across runs regardless of HashSet iteration
    // order; this keeps streams/logs diffable.
    let mut sorted: Vec<&String> = ips.iter().collect();
    sorted.sort();

    // A single `ipset restore` batch replaces the previous one-process-per-
    // entry population while preserving atomic live-set publication.
    // A reload may replace both membership and NAT rules. Refuse a mismatched
    // restore backend before changing the first part of that generation.
    require_matching_backends()?;
    run_with_stdin(
        "ipset",
        &["restore"],
        &build_restore_stream(ipset_name, &sorted),
    )?;
    Ok(())
}

/// Render the `ipset restore` stdin script for the atomic
/// populate/swap sequence. The scratch set is exclusively acquired during
/// startup and survives refreshes, so this batch never adopts an unknown set.
fn build_restore_stream(ipset_name: &str, sorted_ips: &[&String]) -> String {
    let temp_name = format!("{}_tmp", ipset_name);
    let mut stream = String::with_capacity(96 + sorted_ips.len() * 32);
    stream.push_str(&format!("flush {temp_name}\n"));
    for ip in sorted_ips {
        stream.push_str(&format!("add {temp_name} {ip} -exist\n"));
    }
    stream.push_str(&format!("swap {ipset_name} {temp_name}\n"));
    stream
}

fn parse_ipset_members(out: &str) -> Result<HashSet<String>> {
    let mut members = HashSet::new();
    let mut in_members = false;
    for line in out.lines() {
        match line.trim() {
            "Members:" => {
                anyhow::ensure!(!in_members, "ipset listing repeated its Members section");
                in_members = true;
            }
            m if in_members && !m.is_empty() => {
                let valid = if let Some((address, prefix)) = m.split_once('/') {
                    address.parse::<std::net::Ipv4Addr>().is_ok()
                        && prefix.bytes().all(|byte| byte.is_ascii_digit())
                        && prefix
                            .parse::<u8>()
                            .is_ok_and(|prefix| (1..=32).contains(&prefix))
                } else {
                    m.parse::<std::net::Ipv4Addr>().is_ok()
                };
                anyhow::ensure!(
                    valid,
                    "Cannot verify ipset member '{m}': expected a plain IPv4 address or CIDR without extensions"
                );
                members.insert(m.to_string());
            }
            _ => {}
        }
    }
    anyhow::ensure!(in_members, "ipset listing omitted its Members section");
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
    /// A `-m owner` uid exemption was deliberately rejected: it would also
    /// bypass the proxy for unrelated processes using the service account,
    /// including every root process when the daemon runs as UID 0.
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
    let previous = read_chain_rules(chain_name)?
        .with_context(|| format!("Owned routing chain '{chain_name}' is missing"))?;
    validate_owned_chain_rules(chain_name, ipset_name, &previous)?;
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
        &previous,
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
    let previous = read_chain_rules(chain_name)?
        .with_context(|| format!("Owned routing chain '{chain_name}' is missing"))?;
    validate_owned_chain_rules(chain_name, ipset_name, &previous)?;
    restore_chain(
        chain_name,
        ipset_name,
        listen_port,
        self_exempt,
        exclude_dests,
        &previous,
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
    previous: &str,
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
    // Both a chain declaration and -F flush existing rules under --noflush.
    // Replace the exact validated snapshot instead, including its ownership
    // marker as an atomic precondition. A concurrent addition survives; a
    // removed/changed observed rule rejects the whole transaction. The caller
    // verifies the complete resulting generation before publishing readiness.
    let mut payload = String::from("*nat\n");
    for line in previous.lines().map(str::trim) {
        if let Some(spec) = line.strip_prefix("-A ") {
            payload.push_str(&format!("-D {spec}\n"));
        }
    }
    payload.push_str(&ownership_rule(chain_name, ipset_name));
    payload.push('\n');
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
    require_matching_backends()?;
    run_with_stdin("iptables-restore", &["--noflush", "--wait", "2"], &payload)?;
    Ok(())
}

pub fn clear_rules(chain_name: &str, ipset_name: &str) -> Result<()> {
    clear_recorded_rules(chain_name, ipset_name, None)
}

/// Kernel objects that passed the same ownership checks used for teardown.
#[derive(Debug)]
pub(crate) struct RuleRemoval {
    chain_rules: String,
    acquiring: bool,
    pub primary_present: bool,
    pub temporary_present: bool,
}

impl RuleRemoval {
    // A final marker proves that we created the chain, but an administrator
    // can subsequently add rules to it. Only a complete generated rule shape
    // (or the marker-only startup/teardown state) authorizes rule removal.
    pub(crate) fn validate_chain(&self, chain: &str, ipset: &str) -> Result<()> {
        if self.acquiring {
            return Ok(());
        }
        validate_owned_chain_rules(chain, ipset, &self.chain_rules)
    }
}

/// Only complete generated routing or the marker-only acquisition/teardown
/// shape authorizes deleting observed rules. Sharing this check between
/// publication and cleanup prevents a refresh from treating foreign rules as
/// part of its previous generation merely because the marker still exists.
fn validate_owned_chain_rules(chain: &str, ipset: &str, rules: &str) -> Result<()> {
    require_ownership_marker(chain, ipset, rules)?;
    if has_only_marker(chain, &ownership_marker(ipset), rules) {
        return Ok(());
    }
    if let [port] = parse_chain_rules(rules).redirect_ports.as_slice() {
        for exemption in [None, Some(SelfExemption::Mark(DIRECT_BYPASS_MARK))] {
            if parse_owned_routing_exclusions(rules, chain, ipset, *port, exemption).is_some() {
                return Ok(());
            }
        }
    }
    bail!("Preserving chain '{chain}' and its sets because the chain contains unexpected rules. Inspect the chain, restore the owned rules, then retry")
}

pub(crate) fn inspect_rule_removal(
    chain_name: &str,
    ipset_name: &str,
    acquisition: Option<RoutingAcquisition>,
) -> Result<Option<RuleRemoval>> {
    let _deadline = OperationDeadline::within(COMMAND_TIMEOUT);
    validate_chain_name(chain_name)?;
    validate_ipset_name(ipset_name)?;
    let chain = read_chain_rules(chain_name)?;
    let temporary_name = format!("{ipset_name}_tmp");
    let primary = read_ipset(ipset_name)?;
    let temporary = if ipset_name.len() <= 27 {
        read_ipset(&temporary_name)?
    } else {
        None
    };
    let Some(rules) = chain else {
        anyhow::ensure!(
            primary.is_none() && temporary.is_none(),
            "Refusing to remove unowned ipsets without chain '{chain_name}' and its matching rust_proxy ownership marker; inspect legacy/foreign resources explicitly"
        );
        return Ok(None);
    };
    let acquiring = has_unique_marker(chain_name, &acquisition_marker(ipset_name), &rules);
    if acquiring {
        let checkpoint = acquisition.context(
            "Interrupted firewall acquisition has no durable checkpoint; refusing to infer set ownership",
        )?;
        // A startup chain contains only its marker and has never been attached
        // to OUTPUT. Extra rules are foreign changes, not recovery evidence.
        let marker = acquisition_marker(ipset_name);
        anyhow::ensure!(
            has_only_marker(chain_name, &marker, &rules),
            "Refusing recovery of acquisition chain '{chain_name}' with unexpected rules"
        );
        anyhow::ensure!(
            primary.is_none() || checkpoint != RoutingAcquisition::Reserved,
            "Primary set '{ipset_name}' was not confirmed acquired; preserving possible foreign resources"
        );
        anyhow::ensure!(
            temporary.is_none() || checkpoint == RoutingAcquisition::BothSets,
            "Temporary set '{temporary_name}' was not confirmed acquired; preserving possible foreign resources"
        );
    } else {
        require_ownership_marker(chain_name, ipset_name, &rules)?;
    }
    for (name, snapshot) in [
        (ipset_name, primary.as_deref()),
        (temporary_name.as_str(), temporary.as_deref()),
    ] {
        if let Some(snapshot) = snapshot {
            require_owned_set_shape(name, snapshot)?;
        }
    }
    Ok(Some(RuleRemoval {
        chain_rules: rules,
        acquiring,
        primary_present: primary.is_some(),
        temporary_present: temporary.is_some(),
    }))
}

/// Recover a confirmed startup checkpoint as well as a fully published routing
/// namespace. Only a private, identity-checked receipt may supply a checkpoint;
/// legacy cleanup without one still requires the final kernel ownership marker.
pub fn clear_recorded_rules(
    chain_name: &str,
    ipset_name: &str,
    acquisition: Option<RoutingAcquisition>,
) -> Result<()> {
    // Teardown must not spend a fresh ten seconds on every duplicate jump and
    // every removal: service stop has a finite budget for the whole cleanup.
    let _deadline = OperationDeadline::within(COMMAND_TIMEOUT);
    let Some(removal) = inspect_rule_removal(chain_name, ipset_name, acquisition)? else {
        return Ok(());
    };
    // Fail before removing OUTPUT jumps or sets, not only before the first
    // restore: a mismatched helper must leave both firewalls and the receipt
    // available for a matching-backend retry.
    require_matching_backends()?;
    let temporary_name = format!("{ipset_name}_tmp");
    if removal.acquiring {
        let mut errors = Vec::new();
        for (name, present) in [
            (ipset_name, removal.primary_present),
            (temporary_name.as_str(), removal.temporary_present),
        ] {
            if present {
                if let Err(error) = run("ipset", &["destroy", name]) {
                    if !is_missing(&error, "ipset", false) {
                        errors.push(format!(
                            "Failed recovering acquired set '{name}': {error:#}"
                        ));
                    }
                }
            }
        }
        anyhow::ensure!(errors.is_empty(), "{}", errors.join("; "));
        // Do not remove any OUTPUT jumps: startup never installed one. The
        // atomic delete refuses an unexpected reference while keeping the
        // marker intact, so a later retry retains its ownership evidence.
        return remove_acquired_chain(chain_name, ipset_name, false)
            .context("Failed removing recovered acquisition chain");
    }
    // A jump-removal error can leave traffic directed into this chain.
    // Still neutralize independently verified routing rules if possible.
    let jump_result = remove_output_jumps(chain_name);
    removal.validate_chain(chain_name, ipset_name)?;
    // Delete only the exact observed routing rules and leave the marker in
    // place. A concurrent insertion therefore survives even between readback
    // and COMMIT. Recheck the marker-only state before releasing either set.
    let marker = ownership_marker(ipset_name);
    let mut payload = String::from("*nat\n");
    for line in removal.chain_rules.lines().map(str::trim) {
        if let Some(spec) = line.strip_prefix("-A ") {
            if !has_unique_marker(chain_name, &marker, line) {
                payload.push_str(&format!("-D {spec}\n"));
            }
        }
    }
    payload.push_str("COMMIT\n");
    require_matching_backends()?;
    if payload != "*nat\nCOMMIT\n" {
        run_with_stdin("iptables-restore", &["--noflush", "--wait", "2"], &payload)
            .context("Failed detaching owned routing sets")?;
    }
    let remaining =
        read_chain_rules(chain_name)?.context("Owned chain disappeared during teardown")?;
    anyhow::ensure!(
        has_only_marker(chain_name, &marker, &remaining),
        "Preserving routing sets because chain '{chain_name}' changed while detaching its rules"
    );
    let mut errors = Vec::new();
    if let Err(error) = jump_result {
        errors.push(format!("{error:#}"));
    }
    // A previous attempt may already have released either name. A set that
    // appears under it after inspection belongs to another creator.
    for (name, present) in [
        (ipset_name, removal.primary_present),
        (temporary_name.as_str(), removal.temporary_present),
    ] {
        if present {
            if let Err(err) = run("ipset", &["destroy", name]) {
                if !is_missing(&err, "ipset", false) {
                    errors.push(format!("{err:#}"));
                }
            }
        }
    }
    if !errors.is_empty() {
        bail!("Firewall cleanup failed: {}", errors.join("; "));
    }
    remove_owned_chain(chain_name, ipset_name)
        .context("Firewall cleanup could not remove the owned chain")?;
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

/// Existence alone is not routing: require the complete owned chain, both
/// reserved IPv4 sets, and the first, unique OUTPUT jump. An extra RETURN,
/// DROP or conditional exclusion must never be reported as healthy routing
/// merely because the expected REDIRECT still exists later in the chain.
pub fn routing_rules_active(chain: &str, ipset: &str, port: u16) -> Result<bool> {
    Ok(diagnostic_routing_generation(chain, ipset, port)?.is_some())
}

/// A present jump can be bypassed by an earlier RETURN or another firewall
/// policy. Inspect its position instead of merely asking whether it exists.
/// Later qualified jumps and unrelated rules belong to their respective owners.
fn output_jump_active(chain: &str) -> Result<bool> {
    match run("iptables", &["-t", "nat", "-S", "OUTPUT"]) {
        Ok(output) => Ok(has_first_unique_output_jump(&output, chain)),
        Err(error) if is_missing(&error, "iptables", false) => Ok(false),
        Err(error) => Err(error.context("Could not verify routing generation OUTPUT entry point")),
    }
}

fn has_first_unique_output_jump(output: &str, chain: &str) -> bool {
    let expected = ["-A", "OUTPUT", "-j", chain];
    let mut saw_policy = false;
    let mut saw_jump = false;
    for line in output.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.is_empty() {
            continue;
        }
        if !saw_policy
            && !saw_jump
            && matches!(fields.as_slice(), ["-P", "OUTPUT", "ACCEPT" | "DROP"])
        {
            saw_policy = true;
            continue;
        }
        if !saw_jump {
            if fields != expected {
                return false;
            }
            saw_jump = true;
        } else if !matches!(fields.as_slice(), ["-A", "OUTPUT", _, ..]) || fields == expected {
            return false;
        }
    }
    saw_jump
}

#[derive(Debug, PartialEq, Eq)]
pub struct OwnedRoutingGeneration {
    pub upstream_exclusions: HashSet<String>,
    pub target_entries: HashSet<String>,
}

impl OwnedRoutingGeneration {
    /// Predict ordinary, unmarked IPv4 TCP traffic using only the verified
    /// generation. The chain's loopback and upstream RETURNs take precedence
    /// over matching target addresses and provider networks.
    pub fn would_proxy(&self, address: std::net::Ipv4Addr) -> bool {
        !crate::routing::matches_entry(address, LOOPBACK_EXCLUSION)
            && !self.upstream_exclusions.contains(&address.to_string())
            && self
                .target_entries
                .iter()
                .any(|entry| crate::routing::matches_entry(address, entry))
    }
}

/// Read-only diagnostics do not own the daemon's socket-mark setting. Accept
/// either complete shape this daemon installs, with the same strict parser
/// and set/OUTPUT checks used before publishing a production generation.
/// Unknown or altered rules return no verified generation; callers must not
/// relabel an applied-inventory prediction as current kernel verification.
pub fn diagnostic_routing_generation(
    chain: &str,
    ipset: &str,
    port: u16,
) -> Result<Option<OwnedRoutingGeneration>> {
    read_owned_routing_generation(chain, ipset, |rules| {
        parse_owned_routing_exclusions(
            rules,
            chain,
            ipset,
            port,
            Some(SelfExemption::Mark(DIRECT_BYPASS_MARK)),
        )
        .or_else(|| parse_owned_routing_exclusions(rules, chain, ipset, port, None))
    })
}

/// Inspect a complete live owned generation, including its target membership.
/// A matching destination list alone is insufficient: a missing bypass mark,
/// extra rule, misplaced REDIRECT, preempted OUTPUT jump or foreign set must
/// never count as a commit.
/// `None` means that the observed routing is not a complete known shape.
pub fn owned_routing_generation(
    chain: &str,
    ipset: &str,
    port: u16,
    self_exempt: Option<SelfExemption>,
) -> Result<Option<OwnedRoutingGeneration>> {
    read_owned_routing_generation(chain, ipset, |rules| {
        parse_owned_routing_exclusions(rules, chain, ipset, port, self_exempt)
    })
}

fn read_owned_routing_generation(
    chain: &str,
    ipset: &str,
    parse_exclusions: impl FnOnce(&str) -> Option<HashSet<String>>,
) -> Result<Option<OwnedRoutingGeneration>> {
    let _deadline = OperationDeadline::within(COMMAND_TIMEOUT);
    validate_chain_name(chain)?;
    validate_ipset_name(ipset)?;
    let backend = inspection_backend()?;
    let Some(rules) = read_chain_rules(chain)? else {
        return Ok(None);
    };
    let Some(excluded) = parse_exclusions(&rules) else {
        return Ok(None);
    };
    let Some(set) = read_ipset(ipset)? else {
        return Ok(None);
    };
    require_routing_set_shape(ipset, &set)?;
    let target_entries = parse_ipset_members(&set)?;
    // A missing/replaced scratch set cannot be recreated by a live refresh:
    // its ownership must be acquired again through controlled startup.
    let temporary_name = format!("{ipset}_tmp");
    let Some(temporary) = read_ipset(&temporary_name)? else {
        return Ok(None);
    };
    require_routing_set_shape(&temporary_name, &temporary)?;
    if !output_jump_active(chain)? {
        return Ok(None);
    }
    // Keep this check out of teardown: inactive hooks still leave owned
    // rules and sets that must be recoverable without enabling the table.
    if backend == FirewallBackend::NfTables && inspect_nft_nat_table()? != NftNatTable::Active {
        return Ok(None);
    }
    // A coordinated alternatives switch can expose an identically shaped
    // chain in another firewall while both IPv4 backends share the same
    // ipsets. Require the acquired backend through the final OUTPUT read.
    anyhow::ensure!(
        inspection_backend()? == backend,
        "Firewall backend changed during routing inspection"
    );
    Ok(Some(OwnedRoutingGeneration {
        upstream_exclusions: excluded,
        target_entries,
    }))
}

fn parse_owned_routing_exclusions(
    rules: &str,
    chain: &str,
    ipset: &str,
    port: u16,
    self_exempt: Option<SelfExemption>,
) -> Option<HashSet<String>> {
    if !has_unique_marker(chain, &ownership_marker(ipset), rules) {
        return None;
    }
    let lines: Vec<_> = rules
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let lines = if lines.first().copied() == Some(format!("-N {chain}").as_str()) {
        &lines[1..]
    } else {
        &lines[..]
    };
    if !has_unique_marker(chain, &ownership_marker(ipset), lines.first()?) {
        return None;
    }
    let mut remaining = lines[1..].iter();
    if let Some(SelfExemption::Mark(expected)) = self_exempt {
        let tokens: Vec<_> = remaining.next()?.split_whitespace().collect();
        let ["-A", rule_chain, "-m", "mark", "--mark", value, "-j", "RETURN"] = tokens.as_slice()
        else {
            return None;
        };
        let parse = |value: &str| {
            value.strip_prefix("0x").map_or_else(
                || value.parse::<u32>().ok(),
                |hex| u32::from_str_radix(hex, 16).ok(),
            )
        };
        let (value, mask) = value.split_once('/').unwrap_or((value, "0xffffffff"));
        if *rule_chain != chain || parse(value) != Some(expected) || parse(mask) != Some(u32::MAX) {
            return None;
        }
    }
    let redirect: Vec<_> = remaining.next_back()?.split_whitespace().collect();
    let ["-A", rule_chain, "-p", "tcp", "-m", "set", "--match-set", rule_set, "dst", "-j", "REDIRECT", "--to-ports", rule_port] =
        redirect.as_slice()
    else {
        return None;
    };
    if *rule_chain != chain || *rule_set != ipset || rule_port.parse::<u16>().ok()? != port {
        return None;
    }
    let mut excluded = HashSet::new();
    for line in remaining {
        let tokens: Vec<_> = line.split_whitespace().collect();
        let (rule_chain, address) = match tokens.as_slice() {
            ["-A", rule_chain, "-p", "tcp", "-d", address, "-j", "RETURN"]
            | ["-A", rule_chain, "-d", address, "-p", "tcp", "-j", "RETURN"] => {
                (*rule_chain, *address)
            }
            _ => return None,
        };
        let address: std::net::Ipv4Addr = address
            .strip_suffix("/32")
            .unwrap_or(address)
            .parse()
            .ok()?;
        if rule_chain != chain || !excluded.insert(address.to_string()) {
            return None;
        }
    }
    Some(excluded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn firewall_authorization_requires_the_complete_effective_and_ambient_sets() {
        let complete = FirewallCapabilities {
            effective: REQUIRED_FIREWALL_BITS,
            ambient: REQUIRED_FIREWALL_BITS,
        };
        assert!(FirewallCapabilities::default().authorize(0).is_ok());
        for uid in [1, 1000, 65534] {
            assert!(complete.authorize(uid).is_ok());
            assert!(FirewallCapabilities::default().authorize(uid).is_err());
            assert!(FirewallCapabilities {
                effective: REQUIRED_FIREWALL_BITS,
                ambient: 0,
            }
            .authorize(uid)
            .is_err());
            assert!(FirewallCapabilities {
                effective: 0,
                ambient: REQUIRED_FIREWALL_BITS,
            }
            .authorize(uid)
            .is_err());
            for (number, name) in REQUIRED_FIREWALL_CAPABILITIES {
                let missing_effective = FirewallCapabilities {
                    effective: complete.effective & !(1 << number),
                    ..complete
                };
                let error = missing_effective.authorize(uid).unwrap_err().to_string();
                assert!(
                    error.contains(&format!("lacks effective {name}")),
                    "{error}"
                );
                let missing_ambient = FirewallCapabilities {
                    ambient: complete.ambient & !(1 << number),
                    ..complete
                };
                let error = missing_ambient.authorize(uid).unwrap_err().to_string();
                assert!(error.contains(&format!("lacks ambient {name}")), "{error}");
            }
        }
    }

    #[test]
    fn unrelated_capabilities_do_not_authorize_firewall_operations() {
        // CAP_SYS_ADMIN and an unrelated high bit cannot replace the narrow
        // runtime set. Extra capabilities do not invalidate a complete set.
        let unrelated = (1 << 21) | (1 << 63);
        let capabilities = FirewallCapabilities {
            effective: unrelated,
            ambient: unrelated,
        };
        assert!(capabilities.authorize(1000).is_err());
        assert!(FirewallCapabilities {
            effective: unrelated | REQUIRED_FIREWALL_BITS,
            ambient: unrelated | REQUIRED_FIREWALL_BITS,
        }
        .authorize(1000)
        .is_ok());
    }

    #[test]
    fn receipt_ownership_requires_full_runtime_authority() {
        let ordinary = FirewallCapabilities::default();
        assert_eq!(ordinary.receipt_owner(0), 0);
        assert_eq!(ordinary.receipt_owner(1000), 1000);
        let complete = FirewallCapabilities {
            effective: REQUIRED_FIREWALL_BITS,
            ambient: REQUIRED_FIREWALL_BITS,
        };
        assert_eq!(complete.receipt_owner(65534), 0);
        for (number, _) in REQUIRED_FIREWALL_CAPABILITIES {
            assert_eq!(
                FirewallCapabilities {
                    effective: complete.effective & !(1 << number),
                    ..complete
                }
                .receipt_owner(1000),
                1000
            );
            assert_eq!(
                FirewallCapabilities {
                    ambient: complete.ambient & !(1 << number),
                    ..complete
                }
                .receipt_owner(1000),
                1000
            );
        }
    }

    #[test]
    fn operator_file_ownership_requires_effective_chown_but_not_ambient_authority() {
        assert!(may_preserve_file_owner(0, 0));
        assert!(!may_preserve_file_owner(1000, 0));
        assert!(may_preserve_file_owner(1000, 1 << CAP_CHOWN));
        assert!(!may_preserve_file_owner(
            1000,
            REQUIRED_FIREWALL_BITS & !(1 << CAP_CHOWN)
        ));
        // Authority to preserve an ordinary file's owner must not implicitly
        // authorize root-owned firewall recovery evidence or child commands.
        let chown_only = FirewallCapabilities {
            effective: 1 << CAP_CHOWN,
            ambient: 0,
        };
        assert_eq!(chown_only.receipt_owner(1000), 1000);
        assert!(chown_only.authorize(1000).is_err());
    }

    thread_local! {
        static DEADLINE_HELPER_LOG: RefCell<Option<std::path::PathBuf>> = const { RefCell::new(None) };
    }

    fn delayed_cleanup_command(
        program: &str,
        args: &[&str],
        stdin_payload: Option<&str>,
    ) -> Result<String> {
        // Ownership reads are synchronous controls, leaving the two delayed
        // real helpers to exercise the aggregate mutation budget below.
        if matches!(program, "iptables" | "iptables-restore") && args == ["--version"] {
            return Ok(format!("{program} v1.8.11 (legacy)"));
        }
        if program == "iptables" && args == ["-t", "nat", "-S", "active_chain"] {
            let marker = ownership_rule("active_chain", "deadline_set");
            let redirect = "-A active_chain -p tcp -m set --match-set deadline_set dst -j REDIRECT --to-ports 9090";
            return Ok(format!("{marker}\n{redirect}"));
        }
        if program == "iptables" && args == ["-t", "nat", "-S", "deadline_chain"] {
            return Ok(ownership_rule("deadline_chain", "deadline_set"));
        }
        if program == "ipset" && args[0] == "list" {
            return Ok(format!(
                "Name: {}\nType: hash:net\nHeader: family inet\nMembers:\n",
                args[1]
            ));
        }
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
    fn routing_transaction_reserves_one_recovery_budget_and_reaps_timed_out_helpers() {
        let directory = tempfile::tempdir().unwrap();
        let pids = directory.path().join("routing-budget-pids");
        let hanging = r#"printf '%s\n' "$$" >> "$1"; exec sleep 60"#;
        let started = Instant::now();
        let mut budget = RoutingTransactionBudget::with_limits(
            Duration::from_millis(600),
            Duration::from_millis(500),
        );
        assert_eq!(
            real_spawn("/bin/sh", &["-c", "sleep 0.2; printf first"], None).unwrap(),
            "first"
        );
        let error = real_spawn(
            "/bin/sh",
            &[
                "-c",
                hanging,
                "rust-proxy-budget-test",
                pids.to_str().unwrap(),
            ],
            None,
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("shared firewall operation deadline"),
            "{error:#}"
        );
        assert!(started.elapsed() < Duration::from_secs(2));

        budget.begin_recovery();
        assert_eq!(
            real_spawn("/bin/sh", &["-c", "printf recovered"], None).unwrap(),
            "recovered",
            "primary expiry must leave the reserved recovery budget usable"
        );
        let error = real_spawn(
            "/bin/sh",
            &[
                "-c",
                hanging,
                "rust-proxy-budget-test",
                pids.to_str().unwrap(),
            ],
            None,
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("shared firewall operation deadline"),
            "{error:#}"
        );
        budget.begin_recovery();
        let rejected = real_spawn(
            "/bin/sh",
            &[
                "-c",
                hanging,
                "rust-proxy-budget-test",
                pids.to_str().unwrap(),
            ],
            None,
        )
        .unwrap_err();
        assert!(rejected
            .to_string()
            .contains("deadline exhausted before running"));
        assert!(started.elapsed() < Duration::from_secs(3));

        let pids: Vec<libc::pid_t> = std::fs::read_to_string(pids)
            .unwrap()
            .lines()
            .map(|line| line.parse().unwrap())
            .collect();
        assert_eq!(
            pids.len(),
            2,
            "repeated recovery cannot launch a third helper"
        );
        for pid in pids {
            assert_reaped(pid);
            assert_process_stopped(pid);
        }
        drop(budget);
        assert_eq!(
            real_spawn("/bin/sh", &["-c", "printf cleanup"], None).unwrap(),
            "cleanup",
            "finished transactions must not poison the owner's cleanup budget"
        );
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
            launched, "iptables -t nat -D OUTPUT -j deadline_chain\nipset destroy deadline_set\n",
            "only the jump probe and the first set removal may start for a marker-only chain"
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
    fn active_rule_removal_times_out_before_either_set_is_destroyed() {
        let directory = tempfile::tempdir().unwrap();
        let log = directory.path().join("active-cleanup");
        DEADLINE_HELPER_LOG.with(|path| *path.borrow_mut() = Some(log.clone()));
        let _deadline = OperationDeadline::within(Duration::from_millis(600));
        let error = with_test_spawn(delayed_cleanup_command, || {
            clear_rules("active_chain", "deadline_set")
        })
        .unwrap_err();
        assert!(format!("{error:#}").contains("shared firewall operation deadline"));
        assert_eq!(
            std::fs::read_to_string(log).unwrap(),
            "iptables -t nat -D OUTPUT -j active_chain\niptables-restore --noflush --wait 2\n"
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

    fn complete_generation_rules() -> String {
        "-N VERIFY_CHAIN\n\
         -A VERIFY_CHAIN -d 127.0.0.0/8 -m comment --comment \"rust_proxy:v1:verify_set\" -j RETURN\n\
         -A VERIFY_CHAIN -m mark --mark 0x52500001 -j RETURN\n\
         -A VERIFY_CHAIN -d 192.0.2.1/32 -p tcp -j RETURN\n\
         -A VERIFY_CHAIN -p tcp -d 192.0.2.2 -j RETURN\n\
         -A VERIFY_CHAIN -p tcp -m set --match-set verify_set dst -j REDIRECT --to-ports 12345\n".into()
    }

    #[test]
    fn owned_generation_parser_requires_complete_shape_and_normalizes_kernel_spelling() {
        let rules = complete_generation_rules();
        let expected = HashSet::from(["192.0.2.1".into(), "192.0.2.2".into()]);
        for mark in ["0x52500001", "1380974593", "0x52500001/0xffffffff"] {
            assert_eq!(
                parse_owned_routing_exclusions(
                    &rules.replace("0x52500001", mark),
                    "VERIFY_CHAIN",
                    "verify_set",
                    12345,
                    Some(SelfExemption::Mark(DIRECT_BYPASS_MARK)),
                ),
                Some(expected.clone()),
                "mark spelling {mark}",
            );
        }
        let no_mark = rules.replace("-A VERIFY_CHAIN -m mark --mark 0x52500001 -j RETURN\n", "");
        assert_eq!(
            parse_owned_routing_exclusions(&no_mark, "VERIFY_CHAIN", "verify_set", 12345, None),
            Some(expected),
        );
        assert!(
            parse_owned_routing_exclusions(&rules, "VERIFY_CHAIN", "verify_set", 12345, None)
                .is_none()
        );

        let extra_return = "-A VERIFY_CHAIN -d 192.0.2.1/32 -p tcp -j RETURN\n";
        for (case, malformed) in [
            ("missing mark", no_mark),
            ("wrong mark", rules.replace("0x52500001", "0x52500002")),
            (
                "partial mark mask",
                rules.replace("0x52500001", "0x52500001/0xffff"),
            ),
            (
                "wrong owner",
                rules.replace("rust_proxy:v1:verify_set", "rust_proxy:v1:foreign_set"),
            ),
            (
                "broad exclusion",
                rules.replace("192.0.2.1/32", "192.0.2.1/24"),
            ),
            ("wrong protocol", rules.replace("-p tcp", "-p udp")),
            (
                "wrong set",
                rules.replace("--match-set verify_set", "--match-set foreign_set"),
            ),
            (
                "wrong port",
                rules.replace("--to-ports 12345", "--to-ports 12346"),
            ),
            (
                "additional filter",
                rules.replace("-d 192.0.2.2", "--dport 443 -d 192.0.2.2"),
            ),
            ("unknown rule", format!("{rules}-A VERIFY_CHAIN -j DROP\n")),
            ("late exclusion", format!("{rules}{extra_return}")),
            (
                "duplicate exclusion",
                rules.replace(extra_return, &format!("{extra_return}{extra_return}")),
            ),
            (
                "declaration in rules",
                rules.replace(extra_return, "-N FOREIGN\n"),
            ),
        ] {
            assert!(
                parse_owned_routing_exclusions(
                    &malformed,
                    "VERIFY_CHAIN",
                    "verify_set",
                    12345,
                    Some(SelfExemption::Mark(DIRECT_BYPASS_MARK)),
                )
                .is_none(),
                "accepted {case}: {malformed}",
            );
        }
        let mut reordered: Vec<_> = rules.lines().collect();
        reordered.swap(1, 2);
        assert!(parse_owned_routing_exclusions(
            &reordered.join("\n"),
            "VERIFY_CHAIN",
            "verify_set",
            12345,
            Some(SelfExemption::Mark(DIRECT_BYPASS_MARK)),
        )
        .is_none());
    }

    thread_local! {
        static GENERATION_INSPECTION_FAULT: Cell<&'static str> = const { Cell::new("") };
    }

    fn generation_inspection_command(
        program: &str,
        args: &[&str],
        _: Option<&str>,
    ) -> Result<String> {
        let fault = GENERATION_INSPECTION_FAULT.with(Cell::get);
        match (program, args) {
            ("iptables" | "iptables-restore", ["--version"]) => {
                let backend = if fault.starts_with("nft-") {
                    "nf_tables"
                } else {
                    "legacy"
                };
                Ok(format!("{program} v1.8.11 ({backend})"))
            }
            ("nft", ["-j", "list", "tables"]) => {
                let table = match fault {
                    "nft-permission" => {
                        return Err(test_command_failure("nft", 1, "Permission denied"))
                    }
                    "nft-malformed" => return Ok("invalid inventory".into()),
                    "nft-missing" => return Ok(r#"{"nftables":[]}"#.into()),
                    "nft-active" => serde_json::json!([]),
                    "nft-dormant" => serde_json::json!("dormant"),
                    "nft-dormant-array" => serde_json::json!(["dormant"]),
                    "nft-unsupported" => serde_json::json!("future-flag"),
                    _ => bail!("unexpected native nft inspection for {fault}"),
                };
                Ok(serde_json::json!({"nftables":[
                    {"table":{"family":"ip6","name":"nat","flags":"dormant"}},
                    {"table":{"family":"ip","name":"nat","flags":table}}
                ]})
                .to_string())
            }
            ("iptables", ["-t", "nat", "-S", "VERIFY_CHAIN"]) => {
                if fault == "chain-absent" {
                    return Err(test_command_failure(
                        "iptables",
                        1,
                        "No chain/target/match by that name",
                    ));
                }
                if fault == "chain-permission" {
                    return Err(test_command_failure("iptables", 1, "Permission denied"));
                }
                let rules = complete_generation_rules();
                let redirect = "-A VERIFY_CHAIN -p tcp -m set --match-set verify_set dst -j REDIRECT --to-ports 12345\n";
                Ok(match fault {
                    "chain-unmarked" => {
                        rules.replace("-A VERIFY_CHAIN -m mark --mark 0x52500001 -j RETURN\n", "")
                    }
                    "chain-preempted-return" => {
                        rules.replace(redirect, &format!("-A VERIFY_CHAIN -j RETURN\n{redirect}"))
                    }
                    "chain-preempted-drop" => {
                        rules.replace(redirect, &format!("-A VERIFY_CHAIN -j DROP\n{redirect}"))
                    }
                    "chain-udp-exclusion" => {
                        rules.replace("-d 192.0.2.1/32 -p tcp", "-d 192.0.2.1/32 -p udp")
                    }
                    "chain-port-exclusion" => rules.replace(
                        "-d 192.0.2.1/32 -p tcp",
                        "-d 192.0.2.1/32 -p tcp --dport 443",
                    ),
                    "chain-mark-exclusion" => rules.replace(
                        "-d 192.0.2.1/32 -p tcp",
                        "-d 192.0.2.1/32 -p tcp -m mark --mark 0x1234",
                    ),
                    "chain-unowned" => rules.replace("rust_proxy:v1:verify_set", "foreign"),
                    "chain-unknown-mark" => rules.replace("0x52500001", "0x1234"),
                    "chain-partial-mark" => rules.replace("0x52500001", "0x52500001/0xffff"),
                    "chain-redirect-absent" => rules.replace(redirect, ""),
                    "chain-wrong-port" => rules.replace("--to-ports 12345", "--to-ports 12346"),
                    _ => rules,
                })
            }
            ("iptables", ["-t", "nat", "-S", "OUTPUT"]) => {
                if fault == "output-absent" {
                    return Err(test_command_failure(
                        "iptables",
                        1,
                        "No chain/target/match by that name",
                    ));
                }
                if fault == "jump-permission" {
                    return Err(test_command_failure("iptables", 1, "Permission denied"));
                }
                let jump = "-A OUTPUT -j VERIFY_CHAIN\n";
                let rules = match fault {
                    "jump-absent" => String::new(),
                    "jump-preempted-return" => format!("-A OUTPUT -j RETURN\n{jump}"),
                    "jump-preempted-foreign" => format!("-A OUTPUT -j FOREIGN_CHAIN\n{jump}"),
                    "jump-preempted-mark" => {
                        format!("-A OUTPUT -m mark --mark 0x1234 -j RETURN\n{jump}")
                    }
                    "jump-qualified-first" => "-A OUTPUT -p tcp -j VERIFY_CHAIN\n".into(),
                    "jump-duplicate" => format!("{jump}-A OUTPUT -j FOREIGN_CHAIN\n{jump}"),
                    "jump-foreign-later" => format!("{jump}-A OUTPUT -j FOREIGN_CHAIN\n"),
                    "jump-qualified-later" => format!("{jump}-A OUTPUT -p udp -j VERIFY_CHAIN\n"),
                    _ => jump.into(),
                };
                Ok(format!("-P OUTPUT ACCEPT\n{rules}"))
            }
            ("ipset", ["list", name]) if matches!(*name, "verify_set" | "verify_set_tmp") => {
                let prefix = if *name == "verify_set_tmp" {
                    "temporary"
                } else {
                    "set"
                };
                if fault == format!("{prefix}-absent") {
                    return Err(test_command_failure(
                        "ipset",
                        1,
                        "The set with the given name does not exist",
                    ));
                }
                if fault == format!("{prefix}-permission") {
                    return Err(test_command_failure("ipset", 1, "Operation not permitted"));
                }
                if fault == "set-members" && *name == "verify_set" {
                    return Ok("Name: verify_set\nType: hash:net\nHeader: family inet\n".into());
                }
                let mut header =
                    "family inet hashsize 1024 maxelem 65536 bucketsize 12 initval 0x12345678"
                        .to_string();
                if fault == format!("{prefix}-counters") {
                    header.push_str(" counters");
                } else if fault == format!("{prefix}-timeout") {
                    header.push_str(" timeout 30");
                }
                let members = if *name == "verify_set" {
                    match fault {
                        "set-member-counters" => "198.51.100.7 packets 1 bytes 1\n203.0.113.0/24\n",
                        "set-member-timeout" => "198.51.100.7 timeout 30\n203.0.113.0/24\n",
                        "set-member-comment" => {
                            "198.51.100.7 comment \"foreign\"\n203.0.113.0/24\n"
                        }
                        "set-member-nomatch" => {
                            "198.51.100.7\n203.0.113.0/24\n203.0.113.9 nomatch\n"
                        }
                        "set-member-invalid" => "198.51.100.7\n203.0.113.0/99\n",
                        _ => "198.51.100.7\n203.0.113.0/24\n",
                    }
                } else {
                    "198.51.100.7\n203.0.113.0/24\n"
                };
                Ok(format!(
                    "Name: {name}\nType: {}\nHeader: {header}\nMembers:\n{members}",
                    if fault == format!("{prefix}-shape") {
                        "hash:ip"
                    } else {
                        "hash:net"
                    },
                ))
            }
            _ => bail!("Unexpected generation inspection: {program} {args:?}"),
        }
    }

    #[test]
    fn live_nft_generation_requires_active_native_hooks_even_with_intact_rules() {
        for (fault, active) in [
            ("nft-active", Some(true)),
            ("nft-dormant", Some(false)),
            ("nft-dormant-array", Some(false)),
            ("nft-missing", Some(false)),
            ("nft-unsupported", None),
            ("nft-malformed", None),
            ("nft-permission", None),
        ] {
            GENERATION_INSPECTION_FAULT.set(fault);
            with_test_spawn(generation_inspection_command, || {
                let status = routing_rules_active("VERIFY_CHAIN", "verify_set", 12345);
                assert_eq!(status.ok(), active, "status: {fault}");
                let _guard = RecordedBackendGuard::enter(Some(FirewallBackend::NfTables)).unwrap();
                let readback = owned_routing_generation(
                    "VERIFY_CHAIN",
                    "verify_set",
                    12345,
                    Some(SelfExemption::Mark(DIRECT_BYPASS_MARK)),
                );
                assert_eq!(
                    readback.map(|generation| generation.is_some()).ok(),
                    active,
                    "daemon: {fault}"
                );
            });
        }
    }

    #[test]
    fn owned_generation_inspection_distinguishes_absence_and_permission_failures() {
        for fault in [
            "",
            "chain-absent",
            "chain-permission",
            "set-absent",
            "set-permission",
            "set-shape",
            "set-members",
            "temporary-absent",
            "temporary-permission",
            "temporary-shape",
            "output-absent",
            "jump-absent",
            "jump-permission",
        ] {
            GENERATION_INSPECTION_FAULT.with(|value| value.set(fault));
            let result = with_test_spawn(generation_inspection_command, || {
                owned_routing_generation(
                    "VERIFY_CHAIN",
                    "verify_set",
                    12345,
                    Some(SelfExemption::Mark(DIRECT_BYPASS_MARK)),
                )
            });
            if fault.is_empty() {
                assert_eq!(
                    result.unwrap(),
                    Some(OwnedRoutingGeneration {
                        upstream_exclusions: HashSet::from([
                            "192.0.2.1".into(),
                            "192.0.2.2".into(),
                        ]),
                        target_entries: HashSet::from([
                            "198.51.100.7".into(),
                            "203.0.113.0/24".into(),
                        ]),
                    })
                );
            } else if fault.ends_with("absent") {
                assert_eq!(result.unwrap(), None, "{fault}");
            } else {
                assert!(result.is_err(), "{fault}");
            }
        }
    }

    #[test]
    fn owned_generation_and_status_refuse_preempted_or_duplicate_output_jumps() {
        for (fault, active) in [
            ("", true),
            ("jump-foreign-later", true),
            ("jump-qualified-later", true),
            ("jump-absent", false),
            ("jump-preempted-return", false),
            ("jump-preempted-foreign", false),
            ("jump-preempted-mark", false),
            ("jump-qualified-first", false),
            ("jump-duplicate", false),
        ] {
            GENERATION_INSPECTION_FAULT.with(|value| value.set(fault));
            with_test_spawn(generation_inspection_command, || {
                assert_eq!(
                    owned_routing_generation(
                        "VERIFY_CHAIN",
                        "verify_set",
                        12345,
                        Some(SelfExemption::Mark(DIRECT_BYPASS_MARK)),
                    )
                    .unwrap()
                    .is_some(),
                    active,
                    "generation accepted {fault}",
                );
                assert_eq!(
                    routing_rules_active("VERIFY_CHAIN", "verify_set", 12345).unwrap(),
                    active,
                    "status accepted {fault}",
                );
            });
        }
    }

    #[test]
    fn output_jump_parser_requires_the_expected_rule_without_ignoring_unknown_headers() {
        let jump = "-A OUTPUT -j VERIFY_CHAIN\n";
        for output in [
            jump.to_string(),
            format!("\n-P OUTPUT ACCEPT\n{jump}\n"),
            format!("-P OUTPUT DROP\n{jump}-A OUTPUT -m mark --mark 0x1234 -j RETURN\n"),
        ] {
            assert!(
                has_first_unique_output_jump(&output, "VERIFY_CHAIN"),
                "{output}"
            );
        }
        for output in [
            String::new(),
            "-P OUTPUT ACCEPT\n".into(),
            format!("-P INPUT ACCEPT\n{jump}"),
            format!("-P OUTPUT ACCEPT\n-P OUTPUT ACCEPT\n{jump}"),
            format!("-N FOREIGN_CHAIN\n{jump}"),
            format!("[1:80] {jump}"),
            format!("-A OUTPUT -c 1 80 -j VERIFY_CHAIN\n{jump}"),
            format!("-A OUTPUT -m comment --comment qualified -j VERIFY_CHAIN\n{jump}"),
            format!("{jump}-P OUTPUT ACCEPT\n"),
            format!("{jump}-A INPUT -j RETURN\n"),
        ] {
            assert!(
                !has_first_unique_output_jump(&output, "VERIFY_CHAIN"),
                "{output}"
            );
        }
    }

    #[test]
    fn diagnostic_generation_rejects_preempted_and_conditional_chain_rules() {
        for (fault, active) in [
            ("", true),
            ("chain-unmarked", true),
            ("chain-preempted-return", false),
            ("chain-preempted-drop", false),
            ("chain-udp-exclusion", false),
            ("chain-port-exclusion", false),
            ("chain-mark-exclusion", false),
            ("chain-unowned", false),
            ("chain-unknown-mark", false),
            ("chain-partial-mark", false),
            ("chain-redirect-absent", false),
            ("chain-wrong-port", false),
        ] {
            GENERATION_INSPECTION_FAULT.with(|value| value.set(fault));
            with_test_spawn(generation_inspection_command, || {
                assert_eq!(
                    diagnostic_routing_generation("VERIFY_CHAIN", "verify_set", 12345)
                        .unwrap()
                        .is_some(),
                    active,
                    "diagnostic accepted {fault}",
                );
                assert_eq!(
                    routing_rules_active("VERIFY_CHAIN", "verify_set", 12345).unwrap(),
                    active,
                    "status accepted {fault}",
                );
            });
        }
    }

    #[test]
    fn diagnostic_generation_requires_complete_sets_and_preserves_inspection_errors() {
        for fault in [
            "chain-absent",
            "chain-permission",
            "set-absent",
            "set-permission",
            "set-shape",
            "set-members",
            "temporary-absent",
            "temporary-permission",
            "temporary-shape",
            "output-absent",
            "jump-permission",
        ] {
            GENERATION_INSPECTION_FAULT.with(|value| value.set(fault));
            with_test_spawn(generation_inspection_command, || {
                let generation = diagnostic_routing_generation("VERIFY_CHAIN", "verify_set", 12345);
                let active = routing_rules_active("VERIFY_CHAIN", "verify_set", 12345);
                if fault.ends_with("absent") {
                    assert_eq!(generation.unwrap(), None, "{fault}");
                    assert!(!active.unwrap(), "{fault}");
                } else {
                    assert!(generation.is_err(), "diagnostic hid {fault}");
                    assert!(active.is_err(), "status hid {fault}");
                }
            });
        }
    }

    #[test]
    fn generation_inspection_refuses_ipset_extensions_without_claiming_direct_routes() {
        for fault in [
            "set-counters",
            "set-timeout",
            "temporary-counters",
            "temporary-timeout",
            "set-member-counters",
            "set-member-timeout",
            "set-member-comment",
            "set-member-nomatch",
            "set-member-invalid",
        ] {
            GENERATION_INSPECTION_FAULT.with(|value| value.set(fault));
            with_test_spawn(generation_inspection_command, || {
                assert!(
                    diagnostic_routing_generation("VERIFY_CHAIN", "verify_set", 12345).is_err(),
                    "diagnostic trusted {fault}",
                );
                assert!(
                    routing_rules_active("VERIFY_CHAIN", "verify_set", 12345).is_err(),
                    "status trusted {fault}",
                );
                assert!(
                    owned_routing_generation(
                        "VERIFY_CHAIN",
                        "verify_set",
                        12345,
                        Some(SelfExemption::Mark(DIRECT_BYPASS_MARK)),
                    )
                    .is_err(),
                    "publication trusted {fault}",
                );
            });
        }
    }

    #[test]
    fn routing_set_shape_accepts_kernel_tuning_but_refuses_match_extensions() {
        let snapshot = |header: &str| {
            format!("Name: routes\nType: hash:net\nHeader: {header}\nMembers:\n192.0.2.7\n")
        };
        for header in [
            "family inet",
            "family inet hashsize 1024 maxelem 65536",
            "family inet hashsize 1024 maxelem 65536 bucketsize 12 initval 0x0410ad3f",
            "initval 4294967295 maxelem 65536 family inet bucketsize 14 hashsize 2048",
            "family inet initval 0",
            "family inet initval 0XFFFFFFFF",
        ] {
            require_routing_set_shape("routes", &snapshot(header)).unwrap();
        }
        for option in [
            "counters",
            "timeout 0",
            "timeout 30",
            "comment",
            "skbinfo",
            "forceadd",
            "nomatch",
            "netmask 24",
            "unknown 1",
            "hashsize",
            "hashsize zero",
            "maxelem 0",
            "bucketsize +12",
            "initval 0x+1",
            "initval 0x100000000",
            "hashsize 1024 hashsize 2048",
            "family inet",
        ] {
            let listing = snapshot(&format!("family inet {option}"));
            assert!(
                require_routing_set_shape("routes", &listing).is_err(),
                "routing accepted {option}",
            );
            // Routing representation checks must not weaken the existing
            // ability to tear down these positively owned IPv4 resources.
            require_owned_set_shape("routes", &listing).unwrap();
        }
    }

    #[test]
    fn ipset_member_parser_rejects_extended_or_malformed_records_as_a_whole() {
        let listing = |member: &str| format!("Members:\n192.0.2.7\n{member}\n");
        for member in [
            "198.51.100.9",
            "203.0.113.0/24",
            "0.0.0.0/1",
            "192.0.2.8/32",
        ] {
            assert!(parse_ipset_members(&listing(member))
                .unwrap()
                .contains(member));
        }
        assert!(parse_ipset_members("Members:\n").unwrap().is_empty());
        for member in [
            "192.0.2.8 packets 1 bytes 1",
            "192.0.2.8 timeout 30",
            "192.0.2.8 comment \"retained\"",
            "192.0.2.8 nomatch",
            "192.0.2.8 skbmark 0x1",
            "203.0.113.0/24 nomatch",
            "192.0.2.0/0",
            "192.0.2.0/33",
            "192.0.2.0/+24",
            "192.0.2.0/24/1",
            "192.0.2.0/",
            "::ffff:192.0.2.8",
            "named.example",
            "192.0.2.8,443",
            "Members:",
        ] {
            assert!(
                parse_ipset_members(&listing(member)).is_err(),
                "trusted partial member list containing {member}",
            );
        }
        assert!(parse_ipset_members("Name: routes\n").is_err());
    }

    #[test]
    fn verified_generation_applies_loopback_and_upstream_exclusions_before_target_matches() {
        let generation = OwnedRoutingGeneration {
            target_entries: HashSet::from([
                "192.0.2.7".into(),
                "203.0.113.0/24".into(),
                "127.0.0.0/8".into(),
            ]),
            upstream_exclusions: HashSet::from(["203.0.113.9".into()]),
        };
        for (address, expected) in [
            ("192.0.2.7", true),
            ("203.0.113.8", true),
            ("203.0.113.9", false),
            ("198.51.100.7", false),
            ("127.0.0.1", false),
            ("127.255.255.255", false),
        ] {
            assert_eq!(
                generation.would_proxy(address.parse().unwrap()),
                expected,
                "{address}"
            );
        }
    }

    /// Captured spawn: (program, argv, stdin payload).
    type Call = (String, Vec<String>, Option<String>);

    thread_local! {
        static CALLS: RefCell<Vec<Call>> = const { RefCell::new(Vec::new()) };
        static LIVE_STDOUT: RefCell<Option<String>> = const { RefCell::new(None) };
        static CAPTURED_OWNER: RefCell<Option<(String, String)>> = const { RefCell::new(None) };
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
        if matches!(program, "iptables" | "iptables-restore") && args == ["--version"] {
            return Ok(format!("{program} v1.8.11 (legacy)"));
        }
        if program == "iptables" && args.contains(&"-D") {
            return Err(CommandFailure {
                program: program.to_string(),
                code: Some(1),
                stderr: "Bad rule (does a matching rule exist in that chain?)".into(),
            }
            .into());
        }
        if program == "iptables" && args.len() == 4 && args[..3] == ["-t", "nat", "-S"] {
            if let Some((chain, ipset)) = CAPTURED_OWNER.with(|owner| owner.borrow().clone()) {
                if args[3] == chain {
                    return Ok(ownership_rule(&chain, &ipset));
                }
            }
        }
        if program == "ipset" && args[0] == "list" && LIVE_STDOUT.with(|out| out.borrow().is_none())
        {
            return Ok(format!(
                "Name: {}\nType: hash:net\nHeader: family inet\nMembers:\n",
                args[1]
            ));
        }
        if program == "ipset" && args[0] == "list" && args[1].ends_with("_tmp") {
            return Ok(format!(
                "Name: {}\nType: hash:net\nHeader: family inet\nMembers:\n",
                args[1]
            ));
        }
        Ok(LIVE_STDOUT
            .with(|out| out.borrow().clone())
            .unwrap_or_default())
    }

    fn install_capturing_spawn(live_stdout: Option<&str>) {
        CALLS.with(|calls| calls.borrow_mut().clear());
        CAPTURED_OWNER.with(|owner| *owner.borrow_mut() = None);
        LIVE_STDOUT.with(|out| *out.borrow_mut() = live_stdout.map(str::to_string));
        SPAWN.with(|spawn| spawn.set(capturing_spawn));
    }

    fn install_owned_capture(chain: &str, ipset: &str) {
        install_capturing_spawn(None);
        CAPTURED_OWNER.with(|owner| *owner.borrow_mut() = Some((chain.into(), ipset.into())));
    }

    fn install_sync_capture(ipset: &str, snapshot: &str) {
        install_owned_capture("SYNC_CHAIN", ipset);
        LIVE_STDOUT.with(|out| *out.borrow_mut() = Some(snapshot.to_string()));
    }

    fn calls() -> Vec<Call> {
        CALLS.with(|calls| calls.borrow().clone())
    }

    fn set_of(items: &[&str]) -> HashSet<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn sync_batches_all_adds_into_a_single_restore_spawn() {
        install_sync_capture(
            "t",
            "Name: t\nType: hash:net\nHeader: family inet\nMembers:\n203.0.113.0/24\n",
        );
        let ips = set_of(&["8.8.8.8/32", "1.1.1.0/24", "2.2.2.0/24"]);
        sync_ipset("SYNC_CHAIN", "t", &ips).unwrap();

        let calls = calls();
        assert_eq!(
            calls.len(),
            6,
            "expected ownership, set and backend probes plus ONE `ipset restore` batch carrying all adds"
        );
        assert_eq!(calls[0].0, "iptables");
        assert_eq!(calls[0].1, vec!["-t", "nat", "-S", "SYNC_CHAIN"]);
        assert_eq!(calls[0].2, None);
        assert_eq!(calls[1].0, "ipset");
        assert_eq!(calls[1].1, vec!["list", "t"]);
        assert_eq!(calls[2].1, vec!["list", "t_tmp"]);

        assert_eq!(calls[3].0, "iptables");
        assert_eq!(calls[3].1, ["--version"]);
        assert_eq!(calls[4].0, "iptables-restore");
        assert_eq!(calls[4].1, ["--version"]);
        assert_eq!(calls[5].0, "ipset");
        assert_eq!(calls[5].1, vec!["restore"]);
        let stdin: &str = calls[5]
            .2
            .as_deref()
            .expect("restore must carry stdin payload");
        assert_eq!(
            stdin,
            "flush t_tmp\n\
             add t_tmp 1.1.1.0/24 -exist\n\
             add t_tmp 2.2.2.0/24 -exist\n\
             add t_tmp 8.8.8.8/32 -exist\n\
             swap t t_tmp\n"
        );
    }

    #[test]
    fn sync_with_no_entries_swaps_via_a_single_add_free_batch() {
        install_sync_capture(
            "t",
            "Name: t\nType: hash:net\nHeader: family inet\nMembers:\n203.0.113.0/24\n",
        );
        sync_ipset("SYNC_CHAIN", "t", &HashSet::new()).unwrap();

        let calls = calls();
        assert_eq!(calls.len(), 6);
        assert_eq!(calls[5].0, "ipset");
        assert_eq!(calls[5].1, vec!["restore"]);
        let stdin: &str = calls[5].2.as_deref().unwrap();
        assert_eq!(
            stdin,
            "flush t_tmp\n\
             swap t t_tmp\n"
        );
    }

    #[test]
    fn sync_short_circuits_when_live_content_is_unchanged() {
        install_sync_capture(
            "t",
            "Name: t\nType: hash:net\nHeader: family inet\nMembers:\n1.1.1.0/24\n2.2.2.2\n",
        );
        let ips = set_of(&["2.2.2.2/32", "2.2.2.2", "1.1.1.0/24"]);
        sync_ipset("SYNC_CHAIN", "t", &ips).unwrap();

        let calls = calls();
        assert_eq!(
            calls.len(),
            3,
            "unchanged content must skip all mutation work"
        );
        assert_eq!(calls[1].1, vec!["list", "t"]);
    }

    #[test]
    fn apply_rules_emits_pinned_rule_text_including_mark_return() {
        install_owned_capture("RUST_PROXY_CHAIN", "rust_proxy_set");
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
        assert_eq!(calls.len(), 5);
        assert_eq!(calls[0].0, "iptables");
        assert_eq!(calls[0].1, ["-t", "nat", "-S", "RUST_PROXY_CHAIN"]);
        assert_eq!(calls[1].1, ["-t", "nat", "-S", "OUTPUT"]);
        assert_eq!(calls[2].0, "iptables");
        assert_eq!(calls[2].1, ["--version"]);
        assert_eq!(calls[3].0, "iptables-restore");
        assert_eq!(calls[3].1, ["--version"]);
        assert_eq!(calls[4].0, "iptables-restore");
        assert_eq!(calls[4].1, ["--noflush", "--wait", "2"]);
        assert_eq!(
            calls[4].2.as_deref().unwrap(),
            format!(
                "*nat\n\
             -D RUST_PROXY_CHAIN -m comment --comment rust_proxy:v1:rust_proxy_set -d 127.0.0.0/8 -j RETURN\n\
             -A RUST_PROXY_CHAIN -m comment --comment rust_proxy:v1:rust_proxy_set -d 127.0.0.0/8 -j RETURN\n\
             -A RUST_PROXY_CHAIN -m mark --mark {DIRECT_BYPASS_MARK} -j RETURN\n\
             -A RUST_PROXY_CHAIN -p tcp -d 10.0.0.1 -j RETURN\n\
             -A RUST_PROXY_CHAIN -p tcp -m set --match-set rust_proxy_set dst -j REDIRECT --to-ports 9090\n\
             -I OUTPUT 1 -j RUST_PROXY_CHAIN\nCOMMIT\n"
            )
        );
    }

    #[test]
    fn apply_rules_without_exemption_omits_both_owner_and_mark_rules() {
        install_owned_capture("C", "S");
        let dests = set_of(&[]);
        apply_rules("C", "S", 80, None, &dests).unwrap();

        let calls = calls();
        let rules = calls[4].2.as_deref().unwrap();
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
    fn clear_rules_detaches_jump_and_releases_only_confirmed_resources() {
        install_owned_capture("RUST_PROXY_CHAIN", "rust_proxy_set");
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
                    v(&["-t", "nat", "-S", "RUST_PROXY_CHAIN"]),
                ),
                ("ipset".into(), v(&["list", "rust_proxy_set"])),
                ("ipset".into(), v(&["list", "rust_proxy_set_tmp"])),
                ("iptables".into(), v(&["--version"])),
                ("iptables-restore".into(), v(&["--version"])),
                (
                    "iptables".into(),
                    v(&["-t", "nat", "-D", "OUTPUT", "-j", "RUST_PROXY_CHAIN"]),
                ),
                ("iptables".into(), v(&["--version"])),
                ("iptables-restore".into(), v(&["--version"])),
                (
                    "iptables".into(),
                    v(&["-t", "nat", "-S", "RUST_PROXY_CHAIN"])
                ),
                ("ipset".into(), v(&["destroy", "rust_proxy_set"])),
                ("ipset".into(), v(&["destroy", "rust_proxy_set_tmp"])),
                (
                    "iptables".into(),
                    v(&["-t", "nat", "-S", "RUST_PROXY_CHAIN"]),
                ),
                ("iptables".into(), v(&["--version"])),
                ("iptables-restore".into(), v(&["--version"])),
                ("iptables-restore".into(), v(&["--noflush", "--wait", "2"]),),
            ]
        );
        let recorded = calls();
        assert_eq!(
            recorded[14].2.as_deref(),
            Some("*nat\n-D RUST_PROXY_CHAIN -m comment --comment rust_proxy:v1:rust_proxy_set -d 127.0.0.0/8 -j RETURN\n-X RUST_PROXY_CHAIN\nCOMMIT\n")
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
        assert!(sync_ipset("SYNC_CHAIN", &"x".repeat(28), &HashSet::new()).is_err());
        assert!(
            calls().is_empty(),
            "invalid names must fail before any command runs"
        );
        let maximum = "x".repeat(27);
        assert_eq!(format!("{maximum}_tmp").len(), 31);
        install_owned_capture("SYNC_CHAIN", &maximum);
        sync_ipset("SYNC_CHAIN", &maximum, &set_of(&["198.51.100.1"])).unwrap();
        assert_eq!(calls().len(), 6);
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
            if program == "iptables-restore"
                && payload.is_some_and(|commands| commands.contains("-I OUTPUT"))
            {
                let commands = payload.unwrap();
                assert_eq!(commands.matches("-D OUTPUT -j RP\n").count(), 3);
                assert!(commands.ends_with("-I OUTPUT 1 -j RP\nCOMMIT\n"));
                assert!(!commands.contains("RP_OTHER"));
                assert!(!commands.contains("udp"));
                DUPLICATE_JUMPS.with(|count| count.set(1));
            }
            capturing_spawn(program, args, payload)
        }
        install_owned_capture("RP", "rp_targets");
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
                if program == "iptables" && args == ["-t", "nat", "-S", "RP"] {
                    return Ok(ownership_rule("RP", "targets"));
                }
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
                "iptables" | "iptables-restore" if args == ["--version"] => {
                    Ok(format!("{program} v1.8.11 (legacy)"))
                }
                "iptables" if args == ["-t", "nat", "-S", "RP"] => {
                    Ok(ownership_rule("RP", "targets"))
                }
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

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    struct FirewallModel {
        chains: std::collections::HashMap<String, Vec<String>>,
        sets: std::collections::HashMap<String, HashSet<String>>,
        nft_backend: bool,
        nat_table: bool,
        nat_flags: Option<serde_json::Value>,
        fault: Option<&'static str>,
        mutations: Vec<String>,
    }

    thread_local! {
        static FIREWALL_MODEL: RefCell<FirewallModel> = RefCell::new(FirewallModel::default());
    }

    fn missing_object(program: &str) -> anyhow::Error {
        CommandFailure {
            program: program.into(),
            code: Some(1),
            stderr: if program == "ipset" {
                "The set with the given name does not exist".into()
            } else {
                "No chain/target/match by that name".into()
            },
        }
        .into()
    }

    fn model_spawn(program: &str, args: &[&str], payload: Option<&str>) -> Result<String> {
        FIREWALL_MODEL.with(|slot| {
            let mut model = slot.borrow_mut();
            if matches!(program, "iptables" | "iptables-restore") && args == ["--version"] {
                anyhow::ensure!(model.fault != Some("version-failure"), "injected version failure");
                let nft = model.nft_backend ^ (program == "iptables-restore" && model.fault == Some("mismatched-backends"));
                let backend = if model.fault == Some("unknown-backend") {
                    "unknown"
                } else if nft {
                    "nf_tables"
                } else {
                    "legacy"
                };
                return Ok(format!("{program} v1.8.11 ({backend})"));
            }
            if program == "nft" && args == ["-j", "list", "tables"] {
                anyhow::ensure!(model.fault != Some("missing-nft"), "nft executable unavailable");
                return Ok(match model.fault {
                    Some("malformed-inventory") => "not json".into(),
                    Some("missing-inventory") => "{}".into(),
                    Some("malformed-table") => r#"{"nftables":[{"table":{"family":"ip"}}]}"#.into(),
                    _ if model.nat_table => {
                        let mut table = serde_json::json!({"family": "ip", "name": "nat"});
                        if let Some(flags) = &model.nat_flags {
                            table["flags"] = flags.clone();
                        }
                        serde_json::json!({"nftables": [{"table": table}]}).to_string()
                    }
                    _ => r#"{"nftables":[{"table":{"family":"ip6","name":"nat","flags":"dormant"}},{"table":{"family":"ip","name":"filter","flags":"future-flag"}}]}"#.into(),
                });
            }
            if program == "iptables" && args.starts_with(&["-t", "nat", "-S"]) {
                if model.fault == Some("unreadable-acquisition") && model.chains.contains_key(args[3]) && args[3] == "OWNED" {
                    return Ok("incompatible native rule".into());
                }
                return model.chains.get(args[3]).map(|rules| {
                    let declaration = if args[3] == "OUTPUT" {
                        "-P OUTPUT ACCEPT".to_string()
                    } else {
                        format!("-N {}", args[3])
                    };
                    format!("{declaration}\n{}", rules.join("\n"))
                }).ok_or_else(|| missing_object(program));
            }
            if program == "ipset" && args[0] == "list" {
                return model.sets.get(args[1]).map(|members| {
                    let mut members: Vec<_> = members.iter().cloned().collect();
                    members.sort();
                    format!("Name: {}\nType: hash:net\nHeader: family inet hashsize 1024 maxelem 65536\nMembers:\n{}", args[1], members.join("\n"))
                }).ok_or_else(|| missing_object(program));
            }
            model.mutations.push(format!("{program} {}", args.join(" ")));
            match program {
                "iptables" => match args[2] {
                    "-D" => return Err(missing_object(program)),
                    _ => bail!("unexpected model iptables command: {args:?}"),
                },
                "ipset" => match args[0] {
                    "create" => {
                        let step = if args[1].ends_with("_tmp") { "temporary" } else { "primary" };
                        if model.fault == Some(if step == "temporary" { "temporary-collision" } else { "primary-collision" }) {
                            model.sets.insert(args[1].into(), set_of(&["203.0.113.77"]));
                        }
                        anyhow::ensure!(model.fault != Some(step), "injected {step} acquisition failure");
                        anyhow::ensure!(!model.sets.contains_key(args[1]), "set already exists");
                        assert!(!args.contains(&"-exist"), "acquisition must be exclusive");
                        model.sets.insert(args[1].into(), HashSet::new());
                    }
                    "destroy" => {
                        anyhow::ensure!(model.fault != Some("destroy-primary") || args[1].ends_with("_tmp"), "injected set removal failure");
                        if model.sets.remove(args[1]).is_none() {
                            return Err(missing_object(program));
                        }
                    }
                    "restore" => {
                        for line in payload.context("missing restore payload")?.lines() {
                            let words: Vec<_> = line.split_whitespace().collect();
                            match words[0] {
                                "flush" => model.sets.get_mut(words[1]).context("missing scratch set")?.clear(),
                                "add" => { model.sets.get_mut(words[1]).context("missing scratch set")?.insert(words[2].into()); }
                                "swap" => {
                                    let left = model.sets.remove(words[1]).context("missing primary set")?;
                                    let right = model.sets.remove(words[2]).context("missing scratch set")?;
                                    model.sets.insert(words[1].into(), right);
                                    model.sets.insert(words[2].into(), left);
                                }
                                _ => bail!("refresh must not create or destroy a reserved set: {line}"),
                            }
                        }
                    }
                    _ => bail!("unexpected model ipset command: {args:?}"),
                },
                "iptables-restore" => {
                    assert_eq!(args, ["--noflush", "--wait", "2"]);
                    let payload = payload.context("missing table transaction")?;
                    let acquiring = payload.contains("-N OWNED\n");
                    if acquiring {
                        assert!(!model.nft_backend, "nft restore cannot exclusively acquire chains");
                        assert!(!payload.lines().any(|line| line.starts_with(':')));
                        if matches!(model.fault, Some("chain-collision" | "empty-chain-collision")) {
                            let rules = if model.fault == Some("empty-chain-collision") {
                                Vec::new()
                            } else {
                                vec!["-A OWNED -d 203.0.113.77/32 -j RETURN".into()]
                            };
                            model.chains.insert("OWNED".into(), rules);
                        }
                    }
                    let publishing = model.chains.get("OWNED").is_some_and(|rules| rules.iter().any(|rule| rule.contains("rust_proxy:acquiring:")))
                        && payload.contains("rust_proxy:v1:");
                    anyhow::ensure!(!publishing || model.fault != Some("final"), "injected final-marker rejection");
                    let mut next = model.chains.clone();
                    for line in payload.lines() {
                        let words: Vec<_> = line.split_whitespace().collect();
                        match words[0] {
                            "*nat" | "COMMIT" => {},
                            declaration if declaration.starts_with(':') => {
                                // --noflush still rebuilds a declared user
                                // chain. Model the former publication path so
                                // race controls detect destructive rebuilding.
                                next.entry(declaration[1..].into()).or_default().clear();
                            }
                            "-N" => {
                                anyhow::ensure!(model.fault != Some("new-chain"), "injected chain acquisition failure");
                                anyhow::ensure!(!next.contains_key(words[1]), "chain already exists");
                                next.insert(words[1].into(), Vec::new());
                            }
                            "-F" => next.get_mut(words[1]).context("missing chain")?.clear(),
                            "-A" => {
                                anyhow::ensure!(!acquiring || model.fault != Some("pending"), "injected pending-marker failure");
                                next.get_mut(words[1]).context("missing chain")?.push(line.into());
                            }
                            "-I" => {
                                let position = words[2].parse::<usize>()?.checked_sub(1)
                                    .context("rule position must be positive")?;
                                let rules = next.get_mut(words[1]).context("missing chain")?;
                                anyhow::ensure!(position <= rules.len(), "rule position exceeds chain length");
                                rules.insert(position, format!("-A {} {}", words[1], words[3..].join(" ")));
                            }
                            "-D" => {
                                let rules = next.get_mut(words[1]).context("missing chain")?;
                                let target = line.replacen("-D ", "-A ", 1);
                                let position = rules.iter().position(|rule| {
                                    rule == &target || (target.contains("--comment") && target.split_whitespace()
                                        .skip_while(|token| *token != "--comment").nth(1)
                                        .is_some_and(|marker| has_unique_marker(words[1], marker, rule)))
                                }).context("no matching rule")?;
                                rules.remove(position);
                            }
                            "-X" => {
                                anyhow::ensure!(next.get(words[1]).context("missing chain")?.is_empty(), "chain is not empty");
                                next.remove(words[1]);
                            },
                            _ => bail!("unexpected model table transaction: {line}"),
                        }
                    }
                    model.chains = next;
                    model.nat_table = true;
                    if acquiring {
                        anyhow::ensure!(model.fault != Some("acquisition-after-commit"), "injected lost acquisition reply");
                        assert_ne!(model.fault, Some("acquisition-crash"), "controlled loss after atomic chain acquisition");
                    }
                    anyhow::ensure!(!publishing || model.fault != Some("final-after-commit"), "injected ambiguous committed marker");
                }
                "nft" => {
                    assert_eq!(args, ["-j", "-f", "-"]);
                    assert!(model.nft_backend);
                    let payload: serde_json::Value = serde_json::from_str(payload.context("missing nft acquisition transaction")?)?;
                    let commands = payload.get("nftables").and_then(serde_json::Value::as_array).context("missing nft command array")?;
                    assert!(matches!(commands.len(), 2 | 3));
                    if model.fault == Some("table-collision") {
                        model.nat_table = true;
                        model.chains.insert("RACED_TABLE".into(), vec!["-A RACED_TABLE -j RETURN".into()]);
                    }
                    if matches!(model.fault, Some("chain-collision" | "empty-chain-collision")) {
                        let rules = if model.fault == Some("empty-chain-collision") {
                            Vec::new()
                        } else {
                            vec!["-A OWNED -d 203.0.113.77/32 -j RETURN".into()]
                        };
                        model.chains.insert("OWNED".into(), rules);
                    }
                    let mut next = model.chains.clone();
                    let mut next_table = model.nat_table;
                    for (index, command) in commands.iter().enumerate() {
                        if command.pointer("/create/table").is_some() {
                            assert_eq!(index, 0);
                            assert_eq!(command, &serde_json::json!({"create": {"table": {"family": "ip", "name": "nat"}}}));
                            anyhow::ensure!(!next_table, "table already exists");
                            next_table = true;
                        } else if let Some(chain) = command.pointer("/create/chain") {
                            assert_eq!(index, commands.len() - 2);
                            let name = chain.get("name").and_then(serde_json::Value::as_str).context("missing literal chain name")?;
                            assert_eq!(command, &serde_json::json!({"create": {"chain": {"family": "ip", "table": "nat", "name": name}}}));
                            anyhow::ensure!(model.fault != Some("new-chain"), "injected chain acquisition failure");
                            anyhow::ensure!(next_table, "missing nat table");
                            anyhow::ensure!(!next.contains_key(name), "chain already exists");
                            next.insert(name.into(), Vec::new());
                        } else if let Some(rule) = command.pointer("/add/rule") {
                            assert_eq!(index, commands.len() - 1);
                            let name = rule.get("chain").and_then(serde_json::Value::as_str).context("missing literal rule chain")?;
                            let marker = rule.get("comment").and_then(serde_json::Value::as_str).context("missing rule comment")?;
                            assert_eq!(command, &serde_json::json!({"add": {"rule": {
                                "family": "ip", "table": "nat", "chain": name, "comment": marker,
                                "expr": [
                                    {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": {"prefix": {"addr": "127.0.0.0", "len": 8}}}},
                                    {"counter": null}, {"return": null}
                                ]
                            }}}));
                            anyhow::ensure!(model.fault != Some("pending"), "injected pending-marker failure");
                            next.get_mut(name).context("missing chain")?.push(format!("-A {name} -d 127.0.0.0/8 -m comment --comment \"{marker}\" -j RETURN"));
                        } else {
                            bail!("unexpected nft acquisition transaction: {command}");
                        }
                    }
                    model.chains = next;
                    model.nat_table = next_table;
                    anyhow::ensure!(model.fault != Some("acquisition-after-commit"), "injected lost acquisition reply");
                    assert_ne!(model.fault, Some("acquisition-crash"), "controlled loss after atomic chain acquisition");
                }
                _ => bail!("unexpected model executable: {program}"),
            }
            Ok(String::new())
        })
    }

    fn model_fixture() -> FirewallModel {
        FirewallModel {
            nat_table: true,
            chains: std::collections::HashMap::from([(
                "FOREIGN".into(),
                vec!["-A FOREIGN -j RETURN".into()],
            )]),
            sets: std::collections::HashMap::from([(
                "foreign_set".into(),
                set_of(&["198.51.100.42"]),
            )]),
            ..FirewallModel::default()
        }
    }

    #[test]
    fn acquisition_prerequisites_fail_before_receipt_or_kernel_mutation() {
        for nft_backend in [false, true] {
            for fault in [
                "version-failure",
                "unknown-backend",
                "mismatched-backends",
                "missing-nft",
                "malformed-inventory",
                "missing-inventory",
                "malformed-table",
            ] {
                if !nft_backend
                    && matches!(
                        fault,
                        "missing-nft"
                            | "malformed-inventory"
                            | "missing-inventory"
                            | "malformed-table"
                    )
                {
                    continue;
                }
                let mut fixture = model_fixture();
                fixture.nft_backend = nft_backend;
                fixture.fault = Some(fault);
                FIREWALL_MODEL.with(|model| *model.borrow_mut() = fixture.clone());
                let recorded = Cell::new(None);
                with_test_spawn(model_spawn, || {
                    assert!(
                        prepare_owned_routing("OWNED", "owned_targets", |checkpoint, _| {
                            recorded.set(Some(checkpoint));
                            Ok(())
                        })
                        .is_err()
                    );
                });
                assert_eq!(recorded.get(), None, "published receipt for {fault}");
                FIREWALL_MODEL.with(|model| {
                    assert_eq!(
                        *model.borrow(),
                        fixture,
                        "prerequisite {fault} mutated the firewall"
                    );
                });
            }
        }
        for version in [
            "",
            "iptables v1.8.11",
            "iptables-save v1.8.11 (legacy)",
            "unrecognized (nf_tables)",
        ] {
            assert!(parse_firewall_backend("iptables", version).is_err());
        }
    }

    #[test]
    fn later_routing_operations_refuse_mismatched_or_unverified_backends_without_mutation() {
        for nft_backend in [false, true] {
            for fault in ["mismatched-backends", "unknown-backend", "version-failure"] {
                for operation in [
                    "reuse", "install", "replace", "sync", "cleanup", "partial", "rollback",
                ] {
                    let mut fixture = model_fixture();
                    fixture.nft_backend = nft_backend;
                    fixture.fault = Some(fault);
                    fixture.chains.insert("OUTPUT".into(), Vec::new());
                    fixture.chains.insert(
                        "OWNED".into(),
                        vec![if operation == "partial" {
                            marker_rule("OWNED", &acquisition_marker("owned_targets"))
                        } else {
                            ownership_rule("OWNED", "owned_targets")
                        }],
                    );
                    fixture
                        .sets
                        .insert("owned_targets".into(), set_of(&["192.0.2.9"]));
                    fixture
                        .sets
                        .insert("owned_targets_tmp".into(), set_of(&["198.51.100.8"]));
                    FIREWALL_MODEL.with(|model| *model.borrow_mut() = fixture.clone());
                    let error = with_test_spawn(model_spawn, || match operation {
                        "reuse" => prepare_owned_routing("OWNED", "owned_targets", |_, _| {
                            panic!("must not publish ownership after backend verification fails")
                        }),
                        "install" => {
                            apply_rules("OWNED", "owned_targets", 12345, None, &HashSet::new())
                        }
                        "replace" => replace_owned_chain(
                            "OWNED",
                            "owned_targets",
                            12345,
                            None,
                            &HashSet::new(),
                        ),
                        "sync" => sync_ipset("OWNED", "owned_targets", &set_of(&["203.0.113.2"])),
                        "cleanup" => clear_rules("OWNED", "owned_targets"),
                        "partial" => clear_recorded_rules(
                            "OWNED",
                            "owned_targets",
                            Some(RoutingAcquisition::BothSets),
                        ),
                        "rollback" => rollback_acquired_routing(
                            "OWNED",
                            "owned_targets",
                            &["owned_targets", "owned_targets_tmp"],
                            true,
                        ),
                        _ => unreachable!(),
                    })
                    .unwrap_err();
                    let expected = match fault {
                        "mismatched-backends" => "use different backends",
                        "unknown-backend" => "Unsupported iptables backend",
                        "version-failure" => "injected version failure",
                        _ => unreachable!(),
                    };
                    assert!(
                        format!("{error:#}").contains(expected),
                        "{operation}: {error:#}"
                    );
                    FIREWALL_MODEL.with(|model| {
                        assert_eq!(
                            *model.borrow(),
                            fixture,
                            "{operation} mutated resources after {fault}"
                        );
                    });
                }
            }
        }
    }

    #[test]
    fn acquisition_rechecks_backend_after_receipt_publication() {
        for nft_backend in [false, true] {
            for matched_switch in [false, true] {
                let mut fixture = model_fixture();
                fixture.nft_backend = nft_backend;
                FIREWALL_MODEL.with(|model| *model.borrow_mut() = fixture.clone());
                let recorded = Cell::new(None);
                let error = with_test_spawn(model_spawn, || {
                    prepare_owned_routing("OWNED", "owned_targets", |checkpoint, _| {
                        assert_eq!(checkpoint, RoutingAcquisition::Reserved);
                        recorded.set(Some(checkpoint));
                        FIREWALL_MODEL.with(|model| {
                            let mut model = model.borrow_mut();
                            if matched_switch {
                                model.nft_backend = !nft_backend;
                            } else {
                                model.fault = Some("mismatched-backends");
                            }
                        });
                        Ok(())
                    })
                })
                .unwrap_err();
                assert!(
                    format!("{error:#}").contains(if matched_switch {
                        "backend changed after routing acquisition preflight"
                    } else {
                        "use different backends"
                    }),
                    "{error:#}"
                );
                assert_eq!(recorded.get(), Some(RoutingAcquisition::Reserved));
                if matched_switch {
                    fixture.nft_backend = !nft_backend;
                } else {
                    fixture.fault = Some("mismatched-backends");
                }
                FIREWALL_MODEL.with(|model| assert_eq!(*model.borrow(), fixture));
            }
        }
    }

    #[test]
    fn final_marker_publication_retains_checkpoint_when_backends_diverge() -> Result<()> {
        for nft_backend in [false, true] {
            let mut fixture = model_fixture();
            fixture.nft_backend = nft_backend;
            FIREWALL_MODEL.with(|model| *model.borrow_mut() = fixture.clone());
            let confirmed = RefCell::new(None);
            with_test_spawn(model_spawn, || -> Result<()> {
                let error = prepare_owned_routing("OWNED", "owned_targets", |checkpoint, _| {
                    if checkpoint == RoutingAcquisition::BothSets {
                        FIREWALL_MODEL.with(|model| {
                            let mut model = model.borrow_mut();
                            model.fault = Some("mismatched-backends");
                            *confirmed.borrow_mut() = Some(model.clone());
                        });
                    }
                    Ok(())
                })
                .unwrap_err();
                assert!(
                    format!("{error:#}").contains("use different backends"),
                    "{error:#}"
                );
                FIREWALL_MODEL.with(|model| {
                    let mut model = model.borrow_mut();
                    assert_eq!(
                        &*model,
                        confirmed.borrow().as_ref().unwrap(),
                        "must not flush either firewall or destroy confirmed sets"
                    );
                    assert!(has_unique_marker(
                        "OWNED",
                        &acquisition_marker("owned_targets"),
                        &model.chains["OWNED"].join("\n")
                    ));
                    model.fault = None;
                });
                clear_recorded_rules("OWNED", "owned_targets", Some(RoutingAcquisition::BothSets))?;
                FIREWALL_MODEL.with(|model| {
                    assert_eq!(model.borrow().chains, fixture.chains);
                    assert_eq!(model.borrow().sets, fixture.sets);
                });
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn cleanup_rechecks_backends_before_detaching_sets() {
        fn changed_after_output(
            program: &str,
            args: &[&str],
            payload: Option<&str>,
        ) -> Result<String> {
            let result = model_spawn(program, args, payload);
            if program == "iptables" && args == ["-t", "nat", "-D", "OUTPUT", "-j", "OWNED"] {
                FIREWALL_MODEL.with(|model| model.borrow_mut().fault = Some("mismatched-backends"));
            }
            result
        }
        for nft_backend in [false, true] {
            let mut fixture = model_fixture();
            fixture.nft_backend = nft_backend;
            fixture.chains.insert(
                "OWNED".into(),
                vec![ownership_rule("OWNED", "owned_targets")],
            );
            fixture
                .sets
                .insert("owned_targets".into(), set_of(&["192.0.2.9"]));
            fixture
                .sets
                .insert("owned_targets_tmp".into(), HashSet::new());
            FIREWALL_MODEL.with(|model| *model.borrow_mut() = fixture.clone());
            let error = with_test_spawn(changed_after_output, || {
                clear_rules("OWNED", "owned_targets")
            })
            .unwrap_err();
            assert!(
                format!("{error:#}").contains("use different backends"),
                "{error:#}"
            );
            fixture.fault = Some("mismatched-backends");
            fixture
                .mutations
                .push("iptables -t nat -D OUTPUT -j OWNED".into());
            FIREWALL_MODEL.with(|model| assert_eq!(*model.borrow(), fixture));
        }
    }

    #[test]
    fn atomic_chain_acquisition_preserves_existing_tables_and_foreign_resources() -> Result<()> {
        for nft_backend in [false, true] {
            for table_exists in [false, true] {
                let mut fixture = model_fixture();
                fixture.nft_backend = nft_backend;
                fixture.nat_table = table_exists;
                if nft_backend && table_exists {
                    fixture.nat_flags = Some(serde_json::json!([]));
                }
                if !table_exists {
                    fixture.chains.clear();
                }
                FIREWALL_MODEL.with(|model| *model.borrow_mut() = fixture.clone());
                with_test_spawn(model_spawn, || -> Result<()> {
                    prepare_owned_routing("OWNED", "owned_targets", |_, _| Ok(()))?;
                    FIREWALL_MODEL.with(|model| {
                        let model = model.borrow();
                        assert!(model.nat_table);
                        assert!(has_unique_marker(
                            "OWNED",
                            &ownership_marker("owned_targets"),
                            &model.chains["OWNED"].join("\n")
                        ));
                        assert!(model.sets.contains_key("owned_targets"));
                        assert!(model.sets.contains_key("owned_targets_tmp"));
                        assert_eq!(
                            model.mutations[0],
                            if nft_backend {
                                "nft -j -f -"
                            } else {
                                "iptables-restore --noflush --wait 2"
                            }
                        );
                        assert!(model
                            .mutations
                            .iter()
                            .all(|command| !command.starts_with("iptables -t nat -N")
                                && !command.starts_with("iptables -t nat -A")));
                    });
                    clear_rules("OWNED", "owned_targets")?;
                    FIREWALL_MODEL.with(|model| {
                        assert_eq!(model.borrow().chains, fixture.chains);
                        assert_eq!(model.borrow().sets, fixture.sets);
                    });
                    Ok(())
                })?;
            }
        }
        Ok(())
    }

    #[test]
    fn native_json_acquisition_preserves_numeric_keyword_and_maximum_chain_names() -> Result<()> {
        for chain in [
            "RP_QUALIFY",
            "1234",
            "counter",
            "return",
            "ip",
            "table",
            "last",
            "_",
            "abcdefghijklmnopqrstuvwxyz01",
        ] {
            validate_chain_name(chain)?;
            let mut fixture = model_fixture();
            fixture.nft_backend = true;
            FIREWALL_MODEL.with(|model| *model.borrow_mut() = fixture.clone());
            with_test_spawn(model_spawn, || -> Result<()> {
                let mut checkpoints = Vec::new();
                prepare_owned_routing(chain, "owned_targets", |checkpoint, _| {
                    checkpoints.push(checkpoint);
                    Ok(())
                })?;
                assert_eq!(
                    checkpoints,
                    [
                        RoutingAcquisition::Reserved,
                        RoutingAcquisition::PrimarySet,
                        RoutingAcquisition::BothSets
                    ]
                );
                FIREWALL_MODEL.with(|model| {
                    let model = model.borrow();
                    assert_eq!(model.mutations[0], "nft -j -f -");
                    assert!(has_unique_marker(
                        chain,
                        &ownership_marker("owned_targets"),
                        &model.chains[chain].join("\n")
                    ));
                    assert_eq!(model.chains["FOREIGN"], fixture.chains["FOREIGN"]);
                });
                clear_rules(chain, "owned_targets")?;
                FIREWALL_MODEL.with(|model| {
                    assert_eq!(model.borrow().chains, fixture.chains);
                    assert_eq!(model.borrow().sets, fixture.sets);
                });
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn native_acquisition_refuses_inactive_or_unknown_table_flags_before_receipt() {
        for flags in [
            serde_json::json!("dormant"),
            serde_json::json!(["dormant"]),
            serde_json::json!(["owner", "dormant"]),
            serde_json::json!("owner"),
            serde_json::json!("persist"),
            serde_json::json!(["future-flag"]),
            serde_json::json!(null),
            serde_json::json!(true),
            serde_json::json!(["dormant", 1]),
            serde_json::json!({"dormant": true}),
        ] {
            let mut fixture = model_fixture();
            fixture.nft_backend = true;
            fixture.nat_flags = Some(flags.clone());
            FIREWALL_MODEL.with(|model| *model.borrow_mut() = fixture.clone());
            let recorded = Cell::new(None);
            with_test_spawn(model_spawn, || {
                assert!(
                    prepare_owned_routing("OWNED", "owned_targets", |checkpoint, _| {
                        recorded.set(Some(checkpoint));
                        Ok(())
                    })
                    .is_err()
                );
            });
            assert_eq!(recorded.get(), None, "published receipt for flags {flags}");
            FIREWALL_MODEL.with(|model| {
                assert_eq!(
                    *model.borrow(),
                    fixture,
                    "modified foreign table, flags, chain or set for {flags}"
                );
            });
        }
    }

    #[test]
    fn atomic_chain_acquisition_refuses_empty_and_populated_foreign_races() {
        for nft_backend in [false, true] {
            for fault in ["chain-collision", "empty-chain-collision"] {
                let mut fixture = model_fixture();
                fixture.nft_backend = nft_backend;
                fixture.fault = Some(fault);
                FIREWALL_MODEL.with(|model| *model.borrow_mut() = fixture.clone());
                let recorded = Cell::new(None);
                with_test_spawn(model_spawn, || {
                    assert!(
                        prepare_owned_routing("OWNED", "owned_targets", |checkpoint, _| {
                            recorded.set(Some(checkpoint));
                            Ok(())
                        })
                        .is_err()
                    );
                    assert_eq!(recorded.get(), Some(RoutingAcquisition::Reserved));
                    FIREWALL_MODEL.with(|model| {
                        let mut model = model.borrow_mut();
                        assert_eq!(model.sets, fixture.sets);
                        assert_eq!(model.chains["FOREIGN"], fixture.chains["FOREIGN"]);
                        assert_eq!(
                            model.chains["OWNED"],
                            if fault == "empty-chain-collision" {
                                Vec::<String>::new()
                            } else {
                                vec!["-A OWNED -d 203.0.113.77/32 -j RETURN".into()]
                            }
                        );
                        model.mutations.clear();
                    });
                    let raced = FIREWALL_MODEL.with(|model| model.borrow().clone());
                    assert!(
                        clear_recorded_rules("OWNED", "owned_targets", recorded.get()).is_err()
                    );
                    FIREWALL_MODEL.with(|model| {
                        assert_eq!(*model.borrow(), raced, "cleanup adopted a raced chain")
                    });
                });
            }
        }
    }

    #[test]
    fn native_acquisition_refuses_a_concurrently_created_table() -> Result<()> {
        let mut fixture = model_fixture();
        fixture.nft_backend = true;
        fixture.nat_table = false;
        fixture.chains.clear();
        fixture.fault = Some("table-collision");
        FIREWALL_MODEL.with(|model| *model.borrow_mut() = fixture.clone());
        with_test_spawn(model_spawn, || -> Result<()> {
            let recorded = Cell::new(None);
            assert!(
                prepare_owned_routing("OWNED", "owned_targets", |checkpoint, _| {
                    recorded.set(Some(checkpoint));
                    Ok(())
                })
                .is_err()
            );
            assert_eq!(recorded.get(), Some(RoutingAcquisition::Reserved));
            FIREWALL_MODEL.with(|model| {
                let mut model = model.borrow_mut();
                assert!(model.nat_table);
                assert!(!model.chains.contains_key("OWNED"));
                assert_eq!(model.chains.len(), 1);
                assert_eq!(model.sets, fixture.sets);
                assert_eq!(model.mutations, ["nft -j -f -"]);
                model.mutations.clear();
            });
            let raced = FIREWALL_MODEL.with(|model| model.borrow().clone());
            clear_recorded_rules("OWNED", "owned_targets", recorded.get())?;
            FIREWALL_MODEL.with(|model| assert_eq!(*model.borrow(), raced));
            Ok(())
        })
    }

    #[test]
    fn committed_chain_is_recoverable_before_first_set_or_command_acknowledgement() -> Result<()> {
        for nft_backend in [false, true] {
            for fault in ["acquisition-crash", "acquisition-after-commit"] {
                let mut fixture = model_fixture();
                fixture.nft_backend = nft_backend;
                fixture.fault = Some(fault);
                FIREWALL_MODEL.with(|model| *model.borrow_mut() = fixture.clone());
                with_test_spawn(model_spawn, || -> Result<()> {
                    let recorded = Cell::new(None);
                    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        prepare_owned_routing("OWNED", "owned_targets", |checkpoint, _| {
                            recorded.set(Some(checkpoint));
                            Ok(())
                        })
                    }));
                    if fault == "acquisition-crash" {
                        assert!(outcome.is_err());
                    } else {
                        assert!(outcome.unwrap().is_err());
                    }
                    assert_eq!(recorded.get(), Some(RoutingAcquisition::Reserved));
                    FIREWALL_MODEL.with(|model| {
                        let mut model = model.borrow_mut();
                        assert!(has_unique_marker(
                            "OWNED",
                            &acquisition_marker("owned_targets"),
                            &model.chains["OWNED"].join("\n")
                        ));
                        assert_eq!(model.sets, fixture.sets);
                        model.fault = None;
                        model.mutations.clear();
                    });
                    let interrupted = FIREWALL_MODEL.with(|model| model.borrow().clone());
                    assert!(clear_rules("OWNED", "owned_targets").is_err());
                    FIREWALL_MODEL.with(|model| assert_eq!(*model.borrow(), interrupted));
                    clear_recorded_rules("OWNED", "owned_targets", recorded.get())?;
                    FIREWALL_MODEL.with(|model| {
                        let mut model = model.borrow_mut();
                        assert_eq!(model.chains, fixture.chains);
                        assert_eq!(model.sets, fixture.sets);
                        model.mutations.clear();
                    });
                    clear_recorded_rules("OWNED", "owned_targets", recorded.get())?;
                    FIREWALL_MODEL.with(|model| assert!(model.borrow().mutations.is_empty()));
                    Ok(())
                })?;
            }
        }
        Ok(())
    }

    #[test]
    fn unreadable_acquisition_does_not_create_sets_or_discard_recovery_marker() -> Result<()> {
        for nft_backend in [false, true] {
            let mut fixture = model_fixture();
            fixture.nft_backend = nft_backend;
            fixture.fault = Some("unreadable-acquisition");
            FIREWALL_MODEL.with(|model| *model.borrow_mut() = fixture.clone());
            with_test_spawn(model_spawn, || -> Result<()> {
                assert!(prepare_owned_routing("OWNED", "owned_targets", |_, _| Ok(())).is_err());
                FIREWALL_MODEL.with(|model| {
                    let mut model = model.borrow_mut();
                    assert_eq!(model.sets, fixture.sets);
                    assert!(has_unique_marker(
                        "OWNED",
                        &acquisition_marker("owned_targets"),
                        &model.chains["OWNED"].join("\n")
                    ));
                    model.fault = None;
                });
                clear_recorded_rules("OWNED", "owned_targets", Some(RoutingAcquisition::Reserved))?;
                FIREWALL_MODEL.with(|model| assert_eq!(model.borrow().chains, fixture.chains));
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn ownership_refuses_unmarked_chain_primary_and_temporary_collisions() {
        for collision in ["chain", "primary", "temporary"] {
            let mut fixture = model_fixture();
            match collision {
                "chain" => {
                    fixture
                        .chains
                        .insert("OWNED".into(), vec!["-A OWNED -j RETURN".into()]);
                }
                "primary" => {
                    fixture
                        .sets
                        .insert("owned_targets".into(), set_of(&["192.0.2.1"]));
                }
                _ => {
                    fixture
                        .sets
                        .insert("owned_targets_tmp".into(), set_of(&["192.0.2.2"]));
                }
            }
            FIREWALL_MODEL.with(|model| *model.borrow_mut() = fixture.clone());
            let publication = std::cell::Cell::new(false);
            with_test_spawn(model_spawn, || {
                assert!(prepare_owned_routing("OWNED", "owned_targets", |_, _| {
                    publication.set(true);
                    Ok(())
                })
                .is_err());
                assert!(clear_rules("OWNED", "owned_targets").is_err());
                assert!(
                    apply_rules("OWNED", "owned_targets", 12345, None, &HashSet::new()).is_err()
                );
                assert!(replace_owned_chain(
                    "OWNED",
                    "owned_targets",
                    12345,
                    None,
                    &HashSet::new()
                )
                .is_err());
                assert!(sync_ipset("OWNED", "owned_targets", &set_of(&["192.0.2.3"])).is_err());
            });
            assert!(
                !publication.get(),
                "collision {collision} must not publish recovery ownership"
            );
            FIREWALL_MODEL.with(|model| {
                assert_eq!(
                    *model.borrow(),
                    fixture,
                    "collision {collision} mutated resources"
                )
            });
        }
    }

    #[test]
    fn receipt_publication_failure_prevents_new_and_existing_acquisition() -> Result<()> {
        FIREWALL_MODEL.with(|model| *model.borrow_mut() = model_fixture());
        with_test_spawn(model_spawn, || -> Result<()> {
            for already_owned in [false, true] {
                if already_owned {
                    prepare_owned_routing("OWNED", "owned_targets", |_, _| Ok(()))?;
                    FIREWALL_MODEL.with(|model| model.borrow_mut().mutations.clear());
                }
                let snapshot = FIREWALL_MODEL.with(|model| model.borrow().clone());
                let error = prepare_owned_routing("OWNED", "owned_targets", |_, _| {
                    bail!("controlled receipt publication failure")
                })
                .unwrap_err();
                assert!(error
                    .to_string()
                    .contains("controlled receipt publication failure"));
                FIREWALL_MODEL.with(|model| {
                    assert_eq!(
                        *model.borrow(),
                        snapshot,
                        "failed publication changed resources (already owned: {already_owned})"
                    );
                });
            }
            Ok(())
        })
    }

    #[test]
    fn ownership_requires_a_unique_matching_complete_rule() {
        let canonical = "-A OWNED -d 127.0.0.0/8 -m comment --comment \"rust_proxy:v1:owned_targets\" -j RETURN";
        assert!(require_ownership_marker("OWNED", "owned_targets", canonical).is_ok());
        for rules in [
            "-A OWNED -d 127.0.0.0/8 -m comment --comment rust_proxy:v1:other_targets -j RETURN".to_string(),
            "-A OWNED -d 127.0.0.0/8 -m comment --comment rust_proxy:acquiring:v1:owned_targets -j RETURN".to_string(),
            "-A OWNED -m comment --comment rust_proxy:v1:owned_targets -j ACCEPT".to_string(),
            format!("{canonical}\n{canonical}"),
        ] {
            assert!(require_ownership_marker("OWNED", "owned_targets", &rules).is_err(), "accepted {rules}");
        }
    }

    #[test]
    fn acquisition_rolls_back_only_confirmed_objects_at_each_failure() {
        for nft_backend in [false, true] {
            for fault in [
                "new-chain",
                "pending",
                "primary",
                "temporary",
                "final",
                "final-after-commit",
                "primary-collision",
                "temporary-collision",
            ] {
                let mut fixture = model_fixture();
                fixture.nft_backend = nft_backend;
                fixture.fault = Some(fault);
                FIREWALL_MODEL.with(|model| *model.borrow_mut() = fixture.clone());
                with_test_spawn(model_spawn, || {
                    assert!(prepare_owned_routing("OWNED", "owned_targets", |_, _| Ok(())).is_err())
                });
                FIREWALL_MODEL.with(|model| {
                    let model = model.borrow();
                    assert_eq!(
                        model.chains, fixture.chains,
                        "failed {fault} left a claimed chain"
                    );
                    let mut expected_sets = fixture.sets;
                    if fault.ends_with("-collision") {
                        let name = if fault.starts_with("primary") {
                            "owned_targets"
                        } else {
                            "owned_targets_tmp"
                        };
                        expected_sets.insert(name.into(), set_of(&["203.0.113.77"]));
                    }
                    assert_eq!(
                        model.sets, expected_sets,
                        "failed {fault} altered foreign data or leaked an acquired set"
                    );
                });
            }
        }
    }

    #[test]
    fn interrupted_acquisition_recovers_only_the_confirmed_checkpoint() -> Result<()> {
        for crash_at in [RoutingAcquisition::PrimarySet, RoutingAcquisition::BothSets] {
            let fixture = model_fixture();
            FIREWALL_MODEL.with(|model| *model.borrow_mut() = fixture.clone());
            let recorded = Cell::new(None);
            with_test_spawn(model_spawn, || -> Result<()> {
                // Unwinding at the callback models abrupt process loss rather
                // than a normal Err, which intentionally rolls acquisition back.
                let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    prepare_owned_routing("OWNED", "owned_targets", |checkpoint, _| {
                        recorded.set(Some(checkpoint));
                        assert_ne!(checkpoint, crash_at, "controlled startup interruption");
                        Ok(())
                    })
                }));
                assert!(crashed.is_err());
                FIREWALL_MODEL.with(|model| model.borrow_mut().mutations.clear());
                let interrupted = FIREWALL_MODEL.with(|model| model.borrow().clone());
                assert!(clear_rules("OWNED", "owned_targets").is_err());
                FIREWALL_MODEL.with(|model| assert_eq!(*model.borrow(), interrupted));

                clear_recorded_rules("OWNED", "owned_targets", recorded.get())?;
                FIREWALL_MODEL.with(|model| {
                    let mut model = model.borrow_mut();
                    assert_eq!(model.chains, fixture.chains);
                    assert_eq!(model.sets, fixture.sets);
                    assert!(model
                        .mutations
                        .iter()
                        .all(|command| !command.contains("OUTPUT")));
                    model.mutations.clear();
                });
                clear_recorded_rules("OWNED", "owned_targets", recorded.get())?;
                FIREWALL_MODEL.with(|model| assert!(model.borrow().mutations.is_empty()));
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn failed_acquisition_checkpoint_rolls_back_before_the_next_creation() -> Result<()> {
        for fail_at in [RoutingAcquisition::PrimarySet, RoutingAcquisition::BothSets] {
            let fixture = model_fixture();
            FIREWALL_MODEL.with(|model| *model.borrow_mut() = fixture.clone());
            with_test_spawn(model_spawn, || {
                let error = prepare_owned_routing("OWNED", "owned_targets", |checkpoint, _| {
                    anyhow::ensure!(checkpoint != fail_at, "checkpoint storage failure");
                    Ok(())
                })
                .unwrap_err();
                assert!(format!("{error:#}").contains("checkpoint storage failure"));
            });
            FIREWALL_MODEL.with(|model| {
                let model = model.borrow();
                assert_eq!(model.chains, fixture.chains);
                assert_eq!(model.sets, fixture.sets);
                if fail_at == RoutingAcquisition::PrimarySet {
                    assert!(!model
                        .mutations
                        .iter()
                        .any(|command| { command.starts_with("ipset create owned_targets_tmp ") }));
                }
            });
        }
        Ok(())
    }

    #[test]
    fn acquisition_preserves_changed_namespace_after_successful_or_failed_checkpoint() {
        for checkpoint in [RoutingAcquisition::PrimarySet, RoutingAcquisition::BothSets] {
            for fail_write in [false, true] {
                FIREWALL_MODEL.with(|model| *model.borrow_mut() = model_fixture());
                let after_change = RefCell::new(None);
                let result = with_test_spawn(model_spawn, || {
                    prepare_owned_routing("OWNED", "owned_targets", |stage, _| {
                        if stage == checkpoint {
                            FIREWALL_MODEL.with(|slot| {
                                let mut model = slot.borrow_mut();
                                model
                                    .chains
                                    .get_mut("OWNED")
                                    .unwrap()
                                    .push("-A OWNED -j ACCEPT".into());
                                model
                                    .sets
                                    .insert("owned_targets".into(), set_of(&["203.0.113.77"]));
                                *after_change.borrow_mut() = Some(model.clone());
                            });
                            anyhow::ensure!(!fail_write, "checkpoint write failed");
                        }
                        Ok(())
                    })
                });
                let error = result.unwrap_err();
                assert!(
                    format!("{error:#}").contains("ownership marker"),
                    "{error:#}"
                );
                FIREWALL_MODEL.with(|model| {
                    assert_eq!(&*model.borrow(), after_change.borrow().as_ref().unwrap())
                });
            }
        }
    }

    #[test]
    fn chain_publication_preserves_foreign_rules_and_guards_ownership() -> Result<()> {
        const FOREIGN: &str = "-A OWNED -d 198.51.100.0/24 -j ACCEPT";
        const OLD_REDIRECT: &str =
            "-A OWNED -p tcp -m set --match-set owned_targets dst -j REDIRECT --to-ports 9090";
        const NEW_REDIRECT: &str =
            "-A OWNED -p tcp -m set --match-set owned_targets dst -j REDIRECT --to-ports 12345";

        fn racing_spawn(program: &str, args: &[&str], payload: Option<&str>) -> Result<String> {
            if program == "iptables-restore"
                && payload.is_some_and(|transaction| transaction.contains(NEW_REDIRECT))
            {
                FIREWALL_MODEL.with(|slot| {
                    let mut live = slot.borrow_mut();
                    let fault = live.fault.take();
                    let rules = live.chains.get_mut("OWNED").unwrap();
                    match fault {
                        Some("add-rule") => rules.push(FOREIGN.into()),
                        Some("duplicate-rule") => rules.push(OLD_REDIRECT.into()),
                        Some("duplicate-marker") => {
                            rules.push(ownership_rule("OWNED", "owned_targets"));
                        }
                        Some("remove-rule") => rules.retain(|rule| rule != OLD_REDIRECT),
                        Some("replace-marker") => {
                            let marker = ownership_marker("owned_targets");
                            rules.retain(|rule| !has_unique_marker("OWNED", &marker, rule));
                            rules.push(FOREIGN.into());
                        }
                        _ => {}
                    }
                });
            }
            model_spawn(program, args, payload)
        }

        for nft_backend in [false, true] {
            for install in [false, true] {
                for fault in [
                    "none",
                    "already-present",
                    "add-rule",
                    "duplicate-rule",
                    "duplicate-marker",
                    "remove-rule",
                    "replace-marker",
                ] {
                    let mut fixture = model_fixture();
                    fixture.nft_backend = nft_backend;
                    fixture.fault = Some(fault);
                    fixture
                        .chains
                        .insert("OUTPUT".into(), vec!["-A OUTPUT -j OWNED".into()]);
                    let marker = ownership_rule("OWNED", "owned_targets");
                    let mut rules = vec![
                        marker.clone(),
                        "-A OWNED -p tcp -d 203.0.113.7 -j RETURN".into(),
                        OLD_REDIRECT.into(),
                    ];
                    if fault == "already-present" {
                        rules.push(FOREIGN.into());
                    }
                    fixture.chains.insert("OWNED".into(), rules);
                    fixture
                        .sets
                        .insert("owned_targets".into(), set_of(&["192.0.2.1"]));
                    fixture
                        .sets
                        .insert("owned_targets_tmp".into(), HashSet::new());
                    FIREWALL_MODEL.with(|slot| *slot.borrow_mut() = fixture.clone());

                    with_test_spawn(racing_spawn, || {
                        let exclusions = set_of(&["198.51.100.9"]);
                        let exemption = Some(SelfExemption::Mark(DIRECT_BYPASS_MARK));
                        let result = if install {
                            apply_rules("OWNED", "owned_targets", 12345, exemption, &exclusions)
                        } else {
                            replace_owned_chain(
                                "OWNED",
                                "owned_targets",
                                12345,
                                exemption,
                                &exclusions,
                            )
                        };
                        let rejected =
                            matches!(fault, "already-present" | "remove-rule" | "replace-marker");
                        assert_eq!(
                            result.is_err(),
                            rejected,
                            "install={install}, nft={nft_backend}, fault={fault}: {result:?}"
                        );
                        let observed =
                            owned_routing_generation("OWNED", "owned_targets", 12345, exemption)?;
                        assert_eq!(
                            observed.is_some(),
                            fault == "none",
                            "a changed chain must not become an applied generation: {fault}"
                        );
                        if let Some(observed) = observed {
                            assert_eq!(observed.upstream_exclusions, exclusions);
                            assert_eq!(observed.target_entries, set_of(&["192.0.2.1"]));
                        }
                        FIREWALL_MODEL.with(|slot| {
                            let live = slot.borrow();
                            assert_eq!(live.sets, fixture.sets);
                            assert_eq!(live.chains["FOREIGN"], fixture.chains["FOREIGN"]);
                            assert_eq!(live.chains["OUTPUT"], fixture.chains["OUTPUT"]);
                            let rules = &live.chains["OWNED"];
                            match fault {
                                "already-present" => {
                                    assert_eq!(*live, fixture, "preflight must be read-only");
                                }
                                "add-rule" | "replace-marker" => {
                                    assert!(rules.contains(&FOREIGN.to_owned()));
                                }
                                "duplicate-rule" => {
                                    assert_eq!(
                                        rules.iter().filter(|rule| *rule == OLD_REDIRECT).count(),
                                        1
                                    );
                                }
                                "duplicate-marker" => {
                                    assert_eq!(
                                        rules.iter().filter(|rule| *rule == &marker).count(),
                                        2
                                    );
                                }
                                _ => {}
                            }
                            if fault == "remove-rule" || fault == "replace-marker" {
                                let mut expected = fixture.chains["OWNED"].clone();
                                if fault == "remove-rule" {
                                    expected.retain(|rule| rule != OLD_REDIRECT);
                                } else {
                                    expected.retain(|rule| rule != &marker);
                                    expected.push(FOREIGN.into());
                                }
                                assert_eq!(
                                    *rules, expected,
                                    "an exact-delete failure must commit none of the new rules"
                                );
                            }
                        });
                        Ok::<_, anyhow::Error>(())
                    })?;
                }
            }
        }
        Ok(())
    }

    #[test]
    fn acquisition_marker_promotion_preserves_concurrent_foreign_changes() -> Result<()> {
        const FOREIGN: &str = "-A OWNED -d 198.51.100.0/24 -j ACCEPT";

        fn racing_spawn(program: &str, args: &[&str], payload: Option<&str>) -> Result<String> {
            if program == "iptables-restore"
                && payload.is_some_and(|transaction| {
                    transaction
                        .contains("-A OWNED -m comment --comment rust_proxy:v1:owned_targets ")
                })
            {
                FIREWALL_MODEL.with(|slot| {
                    let mut live = slot.borrow_mut();
                    let fault = live.fault.take();
                    let rules = live.chains.get_mut("OWNED").unwrap();
                    match fault {
                        Some("promotion-addition") => rules.push(FOREIGN.into()),
                        Some("promotion-marker-loss") => {
                            rules.clear();
                            rules.push(FOREIGN.into());
                        }
                        Some("promotion-duplicate") => {
                            rules.push(rules[0].clone());
                        }
                        _ => {}
                    }
                });
            }
            model_spawn(program, args, payload)
        }

        for nft_backend in [false, true] {
            for fault in [
                "promotion-addition",
                "promotion-marker-loss",
                "promotion-duplicate",
            ] {
                let mut fixture = model_fixture();
                fixture.nft_backend = nft_backend;
                fixture.fault = Some(fault);
                FIREWALL_MODEL.with(|slot| *slot.borrow_mut() = fixture.clone());
                let checkpoints = RefCell::new(Vec::new());
                let result = with_test_spawn(racing_spawn, || {
                    prepare_owned_routing("OWNED", "owned_targets", |checkpoint, _| {
                        checkpoints.borrow_mut().push(checkpoint);
                        Ok(())
                    })
                });
                assert!(
                    result.is_err(),
                    "{fault} must reject acquisition publication"
                );
                assert_eq!(
                    checkpoints.borrow().last(),
                    Some(&RoutingAcquisition::BothSets),
                    "preserve the last durable ownership checkpoint"
                );
                FIREWALL_MODEL.with(|slot| {
                    let live = slot.borrow();
                    assert_eq!(live.chains["FOREIGN"], fixture.chains["FOREIGN"]);
                    assert_eq!(live.sets["foreign_set"], fixture.sets["foreign_set"]);
                    assert!(live.sets["owned_targets"].is_empty());
                    assert!(live.sets["owned_targets_tmp"].is_empty());
                    let rules = &live.chains["OWNED"];
                    if fault == "promotion-marker-loss" {
                        assert_eq!(rules, &[FOREIGN.to_string()]);
                    } else {
                        assert!(rules.contains(&ownership_rule("OWNED", "owned_targets")));
                        if fault == "promotion-addition" {
                            assert!(rules.contains(&FOREIGN.to_owned()));
                        } else {
                            assert!(rules.iter().any(|rule| {
                                rule.contains("rust_proxy:acquiring:v1:owned_targets")
                            }));
                        }
                    }
                    assert!(
                        live.mutations
                            .iter()
                            .all(|call| !call.starts_with("ipset destroy ")),
                        "rollback must not erase resources after a foreign chain change"
                    );
                });
            }
        }
        Ok(())
    }

    #[test]
    fn cleanup_preserves_foreign_rules_present_before_or_added_during_teardown() -> Result<()> {
        const FOREIGN: &str = "-A OWNED -d 198.51.100.0/24 -j ACCEPT";
        const REDIRECT: &str =
            "-A OWNED -p tcp -m set --match-set owned_targets dst -j REDIRECT --to-ports 9090";
        fn racing_spawn(program: &str, args: &[&str], payload: Option<&str>) -> Result<String> {
            if let ("iptables-restore", Some(transaction)) = (program, payload) {
                FIREWALL_MODEL.with(|slot| {
                    let mut model = slot.borrow_mut();
                    if model.fault == Some("race-before-detach")
                        || (model.fault == Some("race-before-delete")
                            && transaction.contains("-X OWNED"))
                    {
                        model.chains.get_mut("OWNED").unwrap().push(FOREIGN.into());
                        model.fault = None;
                    }
                });
            }
            model_spawn(program, args, payload)
        }
        for nft in [false, true] {
            for fault in [
                "already-present",
                "race-before-detach",
                "race-before-delete",
            ] {
                let mut fixture = model_fixture();
                fixture.nft_backend = nft;
                fixture.fault = Some(fault);
                let marker = ownership_rule("OWNED", "owned_targets");
                let mut rules = vec![marker.clone(), REDIRECT.into()];
                if fault == "already-present" {
                    rules.push(FOREIGN.into());
                }
                fixture.chains.insert("OWNED".into(), rules);
                fixture
                    .sets
                    .insert("owned_targets".into(), set_of(&["192.0.2.1"]));
                fixture
                    .sets
                    .insert("owned_targets_tmp".into(), HashSet::new());
                FIREWALL_MODEL.with(|slot| *slot.borrow_mut() = fixture);
                with_test_spawn(racing_spawn, || {
                    assert!(clear_rules("OWNED", "owned_targets").is_err());
                    FIREWALL_MODEL.with(|slot| {
                        let mut live = slot.borrow_mut();
                        assert!(live
                            .mutations
                            .iter()
                            .any(|call| call == "iptables -t nat -D OUTPUT -j OWNED"));
                        let rules = &live.chains["OWNED"];
                        assert!(rules.contains(&FOREIGN.to_owned()));
                        assert!(rules.contains(&marker));
                        assert_eq!(
                            rules.contains(&REDIRECT.to_owned()),
                            fault == "already-present"
                        );
                        assert_eq!(
                            live.sets.contains_key("owned_targets"),
                            fault != "race-before-delete"
                        );
                        live.chains
                            .get_mut("OWNED")
                            .unwrap()
                            .retain(|rule| rule != FOREIGN);
                    });
                    clear_rules("OWNED", "owned_targets")
                })?;
                FIREWALL_MODEL.with(|slot| {
                    let clean = slot.borrow();
                    assert_eq!(clean.chains, model_fixture().chains);
                    assert_eq!(clean.sets, model_fixture().sets);
                });
            }
        }
        Ok(())
    }

    #[test]
    fn teardown_does_not_destroy_a_new_set_under_a_released_name() -> Result<()> {
        fn concurrent_set_creation(
            program: &str,
            args: &[&str],
            payload: Option<&str>,
        ) -> Result<String> {
            let result = model_spawn(program, args, payload);
            if program == "ipset" && args.first() == Some(&"list") && result.is_err() {
                FIREWALL_MODEL.with(|slot| {
                    slot.borrow_mut()
                        .sets
                        .insert(args[1].into(), set_of(&["203.0.113.77"]));
                });
            }
            result
        }
        for (released, remaining) in [
            ("owned_targets", "owned_targets_tmp"),
            ("owned_targets_tmp", "owned_targets"),
        ] {
            let mut fixture = model_fixture();
            fixture.chains.insert(
                "OWNED".into(),
                vec![ownership_rule("OWNED", "owned_targets")],
            );
            fixture.sets.insert(remaining.into(), HashSet::new());
            FIREWALL_MODEL.with(|slot| *slot.borrow_mut() = fixture);
            with_test_spawn(concurrent_set_creation, || {
                clear_rules("OWNED", "owned_targets")
            })?;
            FIREWALL_MODEL.with(|slot| {
                let model = slot.borrow();
                let mut expected = model_fixture();
                expected
                    .sets
                    .insert(released.into(), set_of(&["203.0.113.77"]));
                assert_eq!(model.sets, expected.sets);
                assert_eq!(model.chains, expected.chains);
            });
        }
        Ok(())
    }

    #[test]
    fn partial_recovery_refuses_unconfirmed_sets_and_changed_chains() {
        for case in ["legacy", "primary", "temporary", "extra-rule"] {
            let mut fixture = model_fixture();
            fixture.chains.insert(
                "OWNED".into(),
                vec![marker_rule("OWNED", &acquisition_marker("owned_targets"))],
            );
            fixture
                .sets
                .insert("owned_targets".into(), set_of(&["192.0.2.1"]));
            let checkpoint = match case {
                "legacy" => None,
                "primary" => Some(RoutingAcquisition::Reserved),
                "temporary" => {
                    fixture
                        .sets
                        .insert("owned_targets_tmp".into(), set_of(&["198.51.100.99"]));
                    Some(RoutingAcquisition::PrimarySet)
                }
                _ => {
                    fixture
                        .chains
                        .get_mut("OWNED")
                        .unwrap()
                        .push("-A OWNED -j ACCEPT".into());
                    Some(RoutingAcquisition::BothSets)
                }
            };
            FIREWALL_MODEL.with(|model| *model.borrow_mut() = fixture.clone());
            with_test_spawn(model_spawn, || {
                assert!(clear_recorded_rules("OWNED", "owned_targets", checkpoint).is_err());
            });
            FIREWALL_MODEL.with(|model| {
                assert_eq!(
                    *model.borrow(),
                    fixture,
                    "refused {case} recovery mutated resources"
                );
            });
        }
    }

    #[test]
    fn partial_recovery_retains_checkpoint_marker_when_set_cleanup_fails() -> Result<()> {
        let mut fixture = model_fixture();
        fixture.chains.insert(
            "OWNED".into(),
            vec![marker_rule("OWNED", &acquisition_marker("owned_targets"))],
        );
        fixture.sets.insert("owned_targets".into(), HashSet::new());
        fixture
            .sets
            .insert("owned_targets_tmp".into(), HashSet::new());
        fixture.fault = Some("destroy-primary");
        FIREWALL_MODEL.with(|model| *model.borrow_mut() = fixture);
        with_test_spawn(model_spawn, || -> Result<()> {
            assert!(clear_recorded_rules(
                "OWNED",
                "owned_targets",
                Some(RoutingAcquisition::BothSets)
            )
            .is_err());
            FIREWALL_MODEL.with(|model| {
                let mut model = model.borrow_mut();
                assert!(model.chains["OWNED"]
                    .iter()
                    .any(|rule| rule.contains("rust_proxy:acquiring:")));
                assert!(model.sets.contains_key("owned_targets"));
                assert!(!model.sets.contains_key("owned_targets_tmp"));
                model.fault = None;
            });
            clear_recorded_rules("OWNED", "owned_targets", Some(RoutingAcquisition::BothSets))?;
            FIREWALL_MODEL.with(|model| {
                assert_eq!(model.borrow().chains, model_fixture().chains);
                assert_eq!(model.borrow().sets, model_fixture().sets);
            });
            Ok(())
        })
    }

    #[test]
    fn owned_refresh_retains_scratch_and_failed_cleanup_can_be_retried() -> Result<()> {
        FIREWALL_MODEL.with(|model| *model.borrow_mut() = model_fixture());
        with_test_spawn(model_spawn, || -> Result<()> {
            prepare_owned_routing("OWNED", "owned_targets", |_, _| Ok(()))?;
            FIREWALL_MODEL.with(|model| model.borrow_mut().mutations.clear());
            prepare_owned_routing("OWNED", "owned_targets", |_, _| Ok(()))?;
            FIREWALL_MODEL.with(|model| {
                assert!(
                    model.borrow().mutations.is_empty(),
                    "crash recovery must reuse confirmed ownership"
                )
            });
            sync_ipset("OWNED", "owned_targets", &set_of(&["192.0.2.1"]))?;
            sync_ipset("OWNED", "owned_targets", &set_of(&["192.0.2.2"]))?;
            FIREWALL_MODEL.with(|model| {
                let mut model = model.borrow_mut();
                assert_eq!(model.sets["owned_targets"], set_of(&["192.0.2.2"]));
                assert_eq!(model.sets["owned_targets_tmp"], set_of(&["192.0.2.1"]));
                model.fault = Some("destroy-primary");
            });
            assert!(clear_rules("OWNED", "owned_targets").is_err());
            FIREWALL_MODEL.with(|model| {
                let mut model = model.borrow_mut();
                assert!(model.chains["OWNED"]
                    .iter()
                    .any(|rule| rule.contains("rust_proxy:v1:owned_targets")));
                assert!(model.sets.contains_key("owned_targets"));
                assert!(!model.sets.contains_key("owned_targets_tmp"));
                model.fault = None;
                model.mutations.clear();
            });
            assert!(
                prepare_owned_routing("OWNED", "owned_targets", |_, _| Ok(())).is_err(),
                "missing sets cannot be reacquired under an existing final marker"
            );
            assert!(
                sync_ipset("OWNED", "owned_targets", &set_of(&["192.0.2.2"])).is_err(),
                "unchanged live members cannot hide lost scratch ownership"
            );
            assert!(sync_ipset("OWNED", "owned_targets", &set_of(&["192.0.2.3"])).is_err());
            FIREWALL_MODEL.with(|model| assert!(model.borrow().mutations.is_empty()));
            clear_rules("OWNED", "owned_targets")?;
            FIREWALL_MODEL.with(|model| model.borrow_mut().mutations.clear());
            clear_rules("OWNED", "owned_targets")?;
            FIREWALL_MODEL.with(|model| {
                let model = model.borrow();
                assert!(
                    model.mutations.is_empty(),
                    "confirmed absence must be idempotent"
                );
                assert_eq!(model.chains, model_fixture().chains);
                assert_eq!(model.sets, model_fixture().sets);
            });
            Ok(())
        })
    }
}
