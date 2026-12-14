use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::RwLock;
use tokio::time::{Duration, Instant};

use crate::config::state_dir;

// Historical counters and the separately published routing inventory can be
// larger than configuration, but must not permit unbounded input allocation.
const MAX_STATE_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Check the same descriptor that is read, following ordinary file symlinks
/// without blocking on a FIFO or reading an unbounded device. The byte limit
/// also covers files that grow after the metadata check.
fn read_persisted_bytes(path: &Path, limit: u64) -> std::io::Result<Vec<u8>> {
    use std::os::unix::fs::OpenOptionsExt;

    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY)
        .open(path)?;
    read_persisted_file(file, limit)
}

fn read_persisted_file(file: fs::File, limit: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;

    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Persisted data must be a regular file",
        ));
    }
    if metadata.len() > limit {
        return Err(persisted_size_error(limit));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(persisted_size_error(limit));
    }
    Ok(bytes)
}

fn persisted_size_error(limit: u64) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("Persisted data exceeds the {limit} byte input limit"),
    )
}

/// Never publish a generation that our own bounded readers would reject.
fn serialize_persisted_json(value: &impl Serialize) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec_pretty(value)?;
    if bytes.len() as u64 > MAX_STATE_FILE_BYTES {
        return Err(persisted_size_error(MAX_STATE_FILE_BYTES))
            .context("Refusing to publish persisted data larger than the 64 MiB limit");
    }
    Ok(bytes)
}

/// Health status of a proxy
#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum HealthStatus {
    /// Not yet checked
    #[default]
    Unknown,
    /// Passing health checks
    Healthy,
    /// Slow but working
    Degraded,
    /// Failing health checks
    Unhealthy,
}

impl std::fmt::Display for HealthStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unknown => write!(f, "unknown"),
            Self::Healthy => write!(f, "healthy"),
            Self::Degraded => write!(f, "degraded"),
            Self::Unhealthy => write!(f, "unhealthy"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct ProxyStats {
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub last_active: Option<DateTime<Utc>>,
    pub activated_at: Option<DateTime<Utc>>,
    pub ping_avg_ms: Option<f64>,
    pub ping_samples: u64,
    pub last_ping_at: Option<DateTime<Utc>>,
    /// Current health status
    #[serde(default)]
    pub health_status: HealthStatus,
    /// Number of consecutive health check failures
    #[serde(default)]
    pub consecutive_failures: u32,
    /// When the last health check was performed
    #[serde(default)]
    pub last_health_check: Option<DateTime<Utc>>,
    /// When the proxy was last known to be healthy
    #[serde(default)]
    pub last_healthy: Option<DateTime<Utc>>,
    /// Reason for the last health check failure
    #[serde(default)]
    pub last_failure_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct State {
    pub proxies: HashMap<String, ProxyStats>,
}

impl State {
    /// Observe historical counters without entering a repair transaction.
    pub fn read_only(path: &Path) -> Result<Self> {
        let bytes = match read_persisted_bytes(path, MAX_STATE_FILE_BYTES) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => return Err(error).context("Failed reading persisted state"),
        };
        serde_json::from_slice(&bytes).context("Failed parsing persisted state")
    }

    pub fn load(path: &Path) -> Result<Self> {
        match Self::read_only(path) {
            Err(error) if error.is::<serde_json::Error>() => {}
            result => return result,
        }
        // A good publication may have replaced what this reader saw. Re-read
        // under the writer lock before quarantining any canonical file.
        let transaction = crate::util::PersistenceLock::acquire(path)?;
        Self::load_locked(&transaction)
    }

    fn load_locked(transaction: &crate::util::PersistenceLock) -> Result<Self> {
        use std::os::unix::ffi::OsStrExt;
        let path = transaction.io_path();
        let bytes = match read_persisted_bytes(path, MAX_STATE_FILE_BYTES) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => return Err(error).context("Failed reading persisted state"),
        };
        match serde_json::from_slice(&bytes) {
            Ok(state) => Ok(state),
            Err(error) => {
                let from = std::ffi::CString::new(path.as_os_str().as_bytes())?;
                for _ in 0..128 {
                    let sidecar = crate::util::unique_sibling(path, "corrupt");
                    let to = std::ffi::CString::new(sidecar.as_os_str().as_bytes())?;
                    // SAFETY: both live CStrings are NUL-terminated paths; Linux
                    // RENAME_NOREPLACE prevents overwriting any earlier evidence.
                    // Linux RENAME_NOREPLACE and Darwin renamex_np(RENAME_EXCL)
                    // both refuse to overwrite an existing quarantine file.
                    if unsafe {
                        #[cfg(target_os = "linux")]
                        {
                            libc::renameat2(
                                libc::AT_FDCWD,
                                from.as_ptr(),
                                libc::AT_FDCWD,
                                to.as_ptr(),
                                libc::RENAME_NOREPLACE,
                            )
                        }
                        #[cfg(not(target_os = "linux"))]
                        {
                            libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL)
                        }
                    } == 0
                    {
                        tracing::warn!(path = %path.display(), %error, "Corrupt state quarantined; using default state");
                        return Ok(Self::default());
                    }
                    let failure = std::io::Error::last_os_error();
                    if failure.kind() != std::io::ErrorKind::AlreadyExists {
                        return Err(failure)
                            .context("Cannot quarantine corrupt state without losing its bytes");
                    }
                }
                anyhow::bail!("No unused corrupt-state quarantine filename available");
            }
        }
    }

    #[cfg(test)]
    fn save(&self, path: &Path) -> Result<()> {
        let transaction = crate::util::PersistenceLock::acquire(path)?;
        self.save_locked(&transaction)
    }

    fn save_locked(&self, transaction: &crate::util::PersistenceLock) -> Result<()> {
        transaction.write(&serialize_persisted_json(self)?)
    }

    pub fn update(path: &Path, mutate: impl FnOnce(&mut Self)) -> Result<Self> {
        let transaction = crate::util::PersistenceLock::acquire(path)?;
        let mut latest = Self::load_locked(&transaction)?;
        mutate(&mut latest);
        latest.save_locked(&transaction)?;
        Ok(latest)
    }
}

/// Counters and ping samples are additive deltas. Activity/activation use the
/// newest timestamp; only a newly recorded health observation owns health fields.
/// Unchanged cache fields never replace independent disk mutations.
fn merge_state_delta(latest: &mut State, current: &State, baseline: &State) {
    let empty = ProxyStats::default();
    for (id, update) in &current.proxies {
        let before = baseline.proxies.get(id).unwrap_or(&empty);
        let destination = latest.proxies.entry(id.clone()).or_default();
        destination.bytes_sent = destination
            .bytes_sent
            .saturating_add(update.bytes_sent.saturating_sub(before.bytes_sent));
        destination.bytes_received = destination
            .bytes_received
            .saturating_add(update.bytes_received.saturating_sub(before.bytes_received));
        destination.last_active = destination.last_active.max(update.last_active);
        if update.activated_at != before.activated_at {
            destination.activated_at = destination.activated_at.max(update.activated_at);
        }
        let samples = update.ping_samples.saturating_sub(before.ping_samples);
        if samples > 0 {
            let count = destination.ping_samples.saturating_add(samples);
            if let Some(average) = update.ping_avg_ms {
                let previous_average = before.ping_avg_ms.unwrap_or(average);
                let delta_average = average
                    + (average - previous_average) * (before.ping_samples as f64 / samples as f64);
                destination.ping_avg_ms = Some(match destination.ping_avg_ms {
                    Some(existing) => {
                        existing + (delta_average - existing) * (samples as f64 / count as f64)
                    }
                    None => delta_average,
                });
            }
            destination.ping_samples = count;
            destination.last_ping_at = destination.last_ping_at.max(update.last_ping_at);
        }
        if update.last_health_check != before.last_health_check
            && update.last_health_check >= destination.last_health_check
        {
            destination.health_status = update.health_status;
            destination.consecutive_failures = update.consecutive_failures;
            destination.last_health_check = update.last_health_check;
            destination.last_failure_reason = update.last_failure_reason.clone();
        }
        destination.last_healthy = destination.last_healthy.max(update.last_healthy);
    }
}

pub fn state_path() -> Result<PathBuf> {
    let dir = state_dir()?;
    Ok(dir.join("state.json"))
}

/// A display projection of the applied configuration. Credentials are never
/// published, and this projection must never be used to restart the daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppliedRoutingSnapshot {
    pub config: crate::config::AppConfig,
    pub config_generation: u64,
    pub routing_generation: u64,
    pub pending_restart_fields: Vec<String>,
    pub last_reload_result: String,
    pub last_reload_at: Option<DateTime<Utc>>,
    /// Watcher reloads and DNS refreshes must not acknowledge SIGHUP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_signal_reload: Option<SignalReload>,
    pub ipset_entry_count: usize,
    pub sources: Vec<RoutingSourceSnapshot>,
    #[serde(default)]
    pub route_inventory_available: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignalReload {
    pub received_boot_nanos: u64,
    pub applied: bool,
    pub config_generation: u64,
    pub routing_generation: u64,
    pub pending_restart_fields: Vec<String>,
}

impl AppliedRoutingSnapshot {
    fn acknowledge_signal(&mut self, received: Option<u64>, applied: bool) {
        if let Some(received_boot_nanos) = received {
            self.last_signal_reload = Some(SignalReload {
                received_boot_nanos,
                applied,
                config_generation: self.config_generation,
                routing_generation: self.routing_generation,
                pending_restart_fields: self.pending_restart_fields.clone(),
            });
        }
    }
}

fn display_health_origin(raw: &str) -> String {
    url::Url::parse(raw)
        .map(|url| url.origin().ascii_serialization())
        .unwrap_or_else(|_| "[invalid health URL]".into())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingSourceSnapshot {
    pub source: String,
    pub entry_count: usize,
    pub last_success_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_success_boot_nanos: Option<u64>,
    pub stale: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub start_ticks: u64,
    pub boot_id: String,
}

impl ProcessIdentity {
    pub fn current() -> Result<Self> {
        Ok(Self {
            pid: std::process::id(),
            start_ticks: process_start_ticks(std::process::id())?,
            boot_id: fs::read_to_string("/proc/sys/kernel/random/boot_id")?
                .trim()
                .into(),
        })
    }

    fn matches_live_process(&self) -> Result<bool> {
        if fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim() != self.boot_id {
            return Ok(false);
        }
        match process_status(self.pid) {
            // Zombies have released their descriptors and ownership lock.
            // Their unreaped PID is not a running daemon or reload target.
            Ok((state, ticks)) => Ok(ticks == self.start_ticks && !matches!(state, 'Z' | 'X')),
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
            {
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }
}

fn process_start_ticks(pid: u32) -> Result<u64> {
    Ok(process_status(pid)?.1)
}

fn process_status(pid: u32) -> Result<(char, u64)> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    // comm may contain spaces and parentheses. Fields following its final ')'
    // begin at field3; starttime is field22, hence index19 in this suffix.
    let mut fields = stat
        .rsplit_once(')')
        .context("Process stat has no command delimiter")?
        .1
        .split_whitespace();
    let state = fields
        .next()
        .and_then(|field| field.chars().next())
        .context("Process stat has no process state")?;
    let start_ticks = fields
        .nth(18)
        .context("Process stat has no start time")?
        .parse()
        .context("Invalid process start time")?;
    Ok((state, start_ticks))
}

pub fn boot_time_nanos() -> Result<u64> {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // Linux CLOCK_BOOTTIME includes suspend and ignores NTP steps.
    // Darwin has no CLOCK_BOOTTIME; CLOCK_MONOTONIC is the non-wall clock.
    #[cfg(target_os = "linux")]
    let clock_id = libc::CLOCK_BOOTTIME;
    #[cfg(not(target_os = "linux"))]
    let clock_id = libc::CLOCK_MONOTONIC;
    // SAFETY: time is a valid writable timespec for this scalar clock ID.
    if unsafe { libc::clock_gettime(clock_id, &mut time) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    u64::try_from(time.tv_sec)?
        .checked_mul(1_000_000_000)
        .and_then(|secs| secs.checked_add(u64::try_from(time.tv_nsec).ok()?))
        .context("Boot clock exceeds representable snapshot age")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveRuntimeSnapshot {
    pub schema_version: u32,
    pub identity: ProcessIdentity,
    pub config_path: PathBuf,
    pub sequence: u64,
    pub captured_at: DateTime<Utc>,
    pub captured_boot_nanos: u64,
    pub ready: bool,
    pub test_mode: bool,
    pub applied: AppliedRoutingSnapshot,
    pub runtime: RuntimeStateSnapshot,
    pub proxy_health: HashMap<String, ProxyStats>,
    /// Recent estimates used for routing, independent of cumulative history.
    #[serde(default)]
    pub routing_latency_ms: HashMap<String, f64>,
    pub selections: crate::load_balancer::SelectionStats,
    // Shared internally, published separately once per routing generation.
    // Heartbeats and per-connection snapshots never clone the CIDR strings.
    #[serde(skip)]
    pub routing_inventory: Option<Arc<crate::routing::AppliedRouteInventory>>,
    // Private on-disk cache validation, omitted from operator status output.
    #[serde(default, skip_serializing)]
    routing_inventory_file: Option<InventoryFile>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct InventoryFile {
    device: u64,
    inode: u64,
    bytes: u64,
    changed_secs: i64,
    changed_nanos: i64,
}

impl From<&fs::Metadata> for InventoryFile {
    fn from(metadata: &fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            bytes: metadata.len(),
            changed_secs: metadata.ctime(),
            changed_nanos: metadata.ctime_nsec(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RuntimeObservation {
    pub status: String,
    pub age_ms: Option<u64>,
    pub snapshot: Option<LiveRuntimeSnapshot>,
}

impl RuntimeObservation {
    pub fn ready(&self) -> bool {
        self.status == "ready"
    }
}

pub fn runtime_snapshot_path() -> Result<PathBuf> {
    Ok(state_dir()?.join("runtime.json"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishedRoutingInventory {
    pub schema_version: u32,
    pub identity: ProcessIdentity,
    pub config_path: PathBuf,
    pub config_generation: u64,
    pub routing_generation: u64,
    pub published_at: DateTime<Utc>,
    pub routes: crate::routing::AppliedRouteInventory,
}

#[derive(Debug, Clone, Serialize)]
pub struct RoutingInventoryObservation {
    pub status: String,
    pub snapshot: Option<PublishedRoutingInventory>,
}

fn routing_inventory_path(runtime_path: &Path) -> PathBuf {
    runtime_path.with_file_name("routing.json")
}

/// Historical source evidence for a new daemon, never a live-status observation.
/// The previous redacted configuration may establish endpoint membership only;
/// startup must use its freshly validated configuration and credentials.
#[derive(Debug, Clone)]
pub(crate) struct RestartRoutingInventory {
    pub prior_config: crate::config::AppConfig,
    pub routes: crate::routing::AppliedRouteInventory,
    published_at: DateTime<Utc>,
    validated_at: DateTime<Utc>,
    validated_boot_nanos: u64,
    success_boot_nanos: HashMap<DateTime<Utc>, Option<u64>>,
}

impl RestartRoutingInventory {
    /// Recheck age after network discovery and immediately before publication.
    /// Wall-clock rollback cannot make a source younger than the elapsed time
    /// since its original success; CLOCK_BOOTTIME on Linux includes suspend.
    pub(crate) fn source_age(&self, succeeded_at: DateTime<Utc>) -> Option<Duration> {
        self.source_age_at(succeeded_at, Utc::now(), boot_time_nanos().ok()?)
    }

    /// Preserve the original conservative anchor when a restored source is
    /// published again. Legacy sources without this proof cannot bootstrap.
    pub(crate) fn source_boot_nanos(&self, succeeded_at: DateTime<Utc>) -> Option<u64> {
        self.success_boot_nanos
            .get(&succeeded_at)
            .copied()
            .flatten()
    }

    fn source_age_at(
        &self,
        succeeded_at: DateTime<Utc>,
        now: DateTime<Utc>,
        boot_nanos: u64,
    ) -> Option<Duration> {
        if succeeded_at > self.published_at
            || now < self.validated_at
            || boot_nanos < self.validated_boot_nanos
        {
            return None;
        }
        let minimum_age =
            Duration::from_nanos(boot_nanos.checked_sub(self.source_boot_nanos(succeeded_at)?)?);
        let wall_age = now.signed_duration_since(succeeded_at).to_std().ok()?;
        Some(wall_age.max(minimum_age))
    }
}

/// Read an already-published pair while the caller owns the daemon lifetime
/// lock. Invalid history is optional startup evidence: callers log its error
/// and continue fresh discovery. Only the awaiting caller owns the persistence
/// transaction: a timed-out native read must not block fresh startup publication.
pub(crate) async fn load_restart_routing_inventory(
    config_path: &Path,
) -> Result<Option<RestartRoutingInventory>> {
    let config_path = config_path.to_path_buf();
    tokio::time::timeout(Duration::from_secs(10), async move {
        let prepared = tokio::task::spawn_blocking(move || {
            prepare_restart_routing_read(&config_path, &runtime_snapshot_path()?)
        })
        .await
        .context("Historical routing preparation worker failed")??;
        let Some((transaction, read)) = prepared else {
            return Ok(None);
        };
        let result = tokio::task::spawn_blocking(move || read_restart_routing_inventory(read))
            .await
            .context("Historical routing reader worker failed")?;
        drop(transaction);
        result
    })
    .await
    .context("Historical routing inventory exceeded its ten-second configuration I/O budget")?
}

#[cfg(test)]
fn load_restart_routing_inventory_at(
    config_path: &Path,
    runtime_path: &Path,
) -> Result<Option<RestartRoutingInventory>> {
    let Some((_transaction, read)) = prepare_restart_routing_read(config_path, runtime_path)?
    else {
        return Ok(None);
    };
    read_restart_routing_inventory(read)
}

struct RestartRoutingRead {
    config_path: PathBuf,
    runtime_path: PathBuf,
    expected_config: PathBuf,
    trusted_owners: [u32; 3],
    target: crate::util::LockedDirectoryPath,
}

/// Only acquire the transaction here. Historical file reads run after the lock
/// has transferred to the async caller, so cancellation can release it even if
/// the reader stays blocked inside an ordinary file read.
fn prepare_restart_routing_read(
    config_path: &Path,
    runtime_path: &Path,
) -> Result<Option<(crate::util::PersistenceLock, RestartRoutingRead)>> {
    use std::os::unix::fs::MetadataExt;

    // A new installation has no history. Do not create a directory merely to
    // discover that fact, or wait for a writer if the path is a special file.
    match fs::metadata(runtime_path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("Cannot inspect restart routing history"),
    }
    let expected_config = configuration_identity_path(config_path)?;
    let config_metadata = fs::metadata(&expected_config)?;
    anyhow::ensure!(
        config_metadata.is_file(),
        "Restart routing history requires a regular configuration file"
    );
    // Root, the current service identity and the configuration's operator are
    // the only accepted owners. Capability-bearing services preserve operator
    // file ownership, so requiring the current effective UID alone is wrong.
    // SAFETY: geteuid has no arguments or memory-safety preconditions.
    let trusted_owners = [0, unsafe { libc::geteuid() }, config_metadata.uid()];
    let transaction = crate::util::PersistenceLock::acquire(runtime_path)?;
    let read = RestartRoutingRead {
        config_path: config_path.to_path_buf(),
        runtime_path: runtime_path.to_path_buf(),
        expected_config,
        trusted_owners,
        target: transaction.detached_read_path(),
    };
    Ok(Some((transaction, read)))
}

fn read_restart_routing_inventory(
    read: RestartRoutingRead,
) -> Result<Option<RestartRoutingInventory>> {
    let RestartRoutingRead {
        config_path,
        runtime_path,
        expected_config,
        trusted_owners,
        target,
    } = read;
    let directory = target
        .as_ref()
        .parent()
        .context("Restart routing history has no persistence directory")?;
    validate_restart_metadata(&fs::metadata(directory)?, &trusted_owners, true)?;
    let (runtime_bytes, _) = read_restart_file(target.as_ref(), &trusted_owners)?;
    let snapshot: LiveRuntimeSnapshot =
        serde_json::from_slice(&runtime_bytes).context("Invalid restart runtime publication")?;
    anyhow::ensure!(
        snapshot.schema_version == 1,
        "Unsupported restart runtime schema"
    );
    anyhow::ensure!(
        !snapshot.test_mode,
        "Test-mode history cannot restore routing"
    );
    anyhow::ensure!(
        snapshot.config_path == expected_config,
        "Restart runtime publication belongs to another configuration"
    );
    if !snapshot.applied.route_inventory_available {
        return Ok(None);
    }
    let expected_file = snapshot
        .routing_inventory_file
        .context("Restart runtime publication has no inventory fingerprint")?;
    let inventory_path = target.sibling_target(&routing_inventory_path(target.as_ref()))?;
    let (inventory_bytes, inventory_metadata) =
        read_restart_file(&inventory_path, &trusted_owners)?;
    anyhow::ensure!(
        InventoryFile::from(&inventory_metadata) == expected_file,
        "Restart routing inventory changed after its runtime publication"
    );
    let inventory: PublishedRoutingInventory =
        serde_json::from_slice(&inventory_bytes).context("Invalid restart routing inventory")?;
    anyhow::ensure!(
        inventory.schema_version == 1,
        "Unsupported restart inventory schema"
    );
    anyhow::ensure!(
        inventory.identity == snapshot.identity && inventory.config_path == expected_config,
        "Restart routing inventory belongs to another process or configuration"
    );
    anyhow::ensure!(
        inventory.config_generation == snapshot.applied.config_generation
            && inventory.routing_generation == snapshot.applied.routing_generation
            && inventory.config_generation != 0
            && inventory.routing_generation != 0,
        "Restart routing publications name different or invalid generations"
    );
    let identity = ProcessIdentity::current()?;
    anyhow::ensure!(
        snapshot.identity.boot_id == identity.boot_id
            && snapshot.identity.pid != 0
            && snapshot.identity.start_ticks != 0
            && snapshot.identity.start_ticks <= identity.start_ticks,
        "Restart routing history has no prior process identity from this boot"
    );
    let validated_at = Utc::now();
    let validated_boot_nanos = boot_time_nanos()?;
    anyhow::ensure!(
        inventory.published_at <= snapshot.captured_at
            && snapshot.captured_at <= validated_at
            && snapshot.captured_boot_nanos <= validated_boot_nanos
            && snapshot.captured_boot_nanos != 0
            && snapshot.sequence != 0,
        "Restart routing history has future or rolled-back publication clocks"
    );
    anyhow::ensure!(
        inventory.routes.sources.iter().all(|source| {
            source
                .last_success_at
                .is_none_or(|at| at <= inventory.published_at)
        }),
        "Restart routing source success is newer than its publication"
    );
    let mut recorded_sources = HashMap::new();
    for source in &snapshot.applied.sources {
        anyhow::ensure!(
            recorded_sources
                .insert(source.source.as_str(), source)
                .is_none(),
            "Restart runtime publication repeats a routing source"
        );
    }
    let mut success_boot_nanos = HashMap::new();
    for source in &inventory.routes.sources {
        if source.kind == crate::routing::RouteSourceKind::System {
            continue;
        }
        let recorded = recorded_sources
            .remove(source.source.as_str())
            .context("Restart routing source has no unique runtime observation")?;
        anyhow::ensure!(
            recorded.entry_count == source.entries.len()
                && recorded.last_success_at == source.last_success_at
                && recorded.stale == source.stale,
            "Restart routing source differs from its runtime observation"
        );
        if let Some(success) = source.last_success_at {
            let anchor = recorded.last_success_boot_nanos;
            anyhow::ensure!(
                anchor.is_none_or(|at| at != 0 && at <= snapshot.captured_boot_nanos),
                "Restart routing source has a future or invalid success clock"
            );
            // Equal wall timestamps can belong to independent sources. Keep
            // the oldest known anchor, or refuse that timestamp if any source
            // lacks proof; a legacy row must not borrow another source's age.
            success_boot_nanos
                .entry(success)
                .and_modify(|previous: &mut Option<u64>| {
                    *previous = previous.zip(anchor).map(|(left, right)| left.min(right));
                })
                .or_insert(anchor);
        } else {
            anyhow::ensure!(
                recorded.last_success_boot_nanos.is_none(),
                "Unresolved restart source has a success clock"
            );
        }
    }
    anyhow::ensure!(
        recorded_sources.is_empty(),
        "Restart runtime publication names sources missing from its inventory"
    );
    // Do not accept a replaced directory or an alias switched while reading.
    // The pair remains historical even if its owner is stopped or has crashed;
    // deliberately do not require readiness or a currently live old process.
    target.verify_config_selection(&runtime_path)?;
    anyhow::ensure!(
        configuration_identity_path(&config_path)? == expected_config,
        "Configuration selection changed while reading restart routing history"
    );
    validate_restart_metadata(&fs::metadata(directory)?, &trusted_owners, true)?;
    Ok(Some(RestartRoutingInventory {
        prior_config: snapshot.applied.config,
        routes: inventory.routes,
        published_at: inventory.published_at,
        validated_at,
        validated_boot_nanos,
        success_boot_nanos,
    }))
}

fn validate_restart_metadata(
    metadata: &fs::Metadata,
    trusted_owners: &[u32],
    directory: bool,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    anyhow::ensure!(
        if directory {
            metadata.is_dir()
        } else {
            metadata.is_file()
        },
        "Restart routing history must use regular files in a directory"
    );
    anyhow::ensure!(
        trusted_owners.contains(&metadata.uid()) && metadata.mode() & 0o022 == 0,
        "Restart routing history must be owned by root, the service, or the configuration owner and not writable by other users"
    );
    Ok(())
}

fn read_restart_file(path: &Path, trusted_owners: &[u32]) -> Result<(Vec<u8>, fs::Metadata)> {
    use std::os::unix::fs::OpenOptionsExt;

    // Managed aliases were resolved under the directory lock. A new final
    // symlink must not redirect this descriptor outside that locked target.
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY | libc::O_NOFOLLOW)
        .open(path)
        .context("Cannot open restart routing publication")?;
    let before = file.metadata()?;
    validate_restart_metadata(&before, trusted_owners, false)?;
    let bytes = read_persisted_file(file.try_clone()?, MAX_STATE_FILE_BYTES)?;
    let after = file.metadata()?;
    let selected = fs::metadata(path)?;
    validate_restart_metadata(&after, trusted_owners, false)?;
    validate_restart_metadata(&selected, trusted_owners, false)?;
    anyhow::ensure!(
        InventoryFile::from(&before) == InventoryFile::from(&after)
            && InventoryFile::from(&after) == InventoryFile::from(&selected),
        "Restart routing publication changed while it was read"
    );
    Ok((bytes, after))
}

pub fn publish_runtime_snapshot(path: &Path, snapshot: &LiveRuntimeSnapshot) -> Result<()> {
    let transaction = crate::util::PersistenceLock::acquire(path)?;
    let path = transaction.io_path();
    let previous = match read_persisted_bytes(path, MAX_STATE_FILE_BYTES) {
        Ok(bytes) => serde_json::from_slice::<LiveRuntimeSnapshot>(&bytes).ok(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        // An unreadable snapshot may be a newer owner's sequence. Neither
        // discard it nor hold the directory lock waiting for a FIFO writer.
        Err(error) => return Err(error).context("Cannot read the previous runtime snapshot"),
    };
    if let Some(previous) = &previous {
        // A cancelled old worker must not overwrite a newer process or a
        // stopped snapshot. Process start ticks and sequence are ordered
        // within one boot; wall-clock corrections cannot invert them.
        if previous.identity.boot_id == snapshot.identity.boot_id
            && (previous.identity.start_ticks > snapshot.identity.start_ticks
                || previous.identity == snapshot.identity && previous.sequence >= snapshot.sequence)
        {
            return Ok(());
        }
    }

    #[derive(Serialize)]
    struct Publication<'a> {
        #[serde(flatten)]
        snapshot: &'a LiveRuntimeSnapshot,
        #[serde(skip_serializing_if = "Option::is_none")]
        routing_inventory_file: Option<InventoryFile>,
    }
    let mut publication = Publication {
        snapshot,
        routing_inventory_file: None,
    };
    if snapshot.applied.route_inventory_available {
        let routes_path = routing_inventory_path(path);
        let routes_target = transaction.sibling_target(&routes_path)?;
        let existing = match fs::metadata(&routes_target) {
            Ok(metadata) => {
                use std::os::unix::fs::MetadataExt;
                anyhow::ensure!(
                    metadata.is_file(),
                    "Routing inventory must be a regular file"
                );
                if metadata.nlink() > 1 && path.try_exists()? {
                    let heartbeat = fs::metadata(path)?;
                    anyhow::ensure!(
                        (metadata.dev(), metadata.ino()) != (heartbeat.dev(), heartbeat.ino()),
                        "Routing inventory must target a separate file in the same persistence directory"
                    );
                }
                Some(InventoryFile::from(&metadata))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error).context("Cannot inspect routing inventory"),
        };
        let same_generation = previous.as_ref().is_some_and(|previous| {
            previous.identity == snapshot.identity
                && previous.config_path == snapshot.config_path
                && previous.applied.config_generation == snapshot.applied.config_generation
                && previous.applied.routing_generation == snapshot.applied.routing_generation
                && previous.applied.route_inventory_available
                && existing.is_some()
                && previous.routing_inventory_file == existing
        });
        publication.routing_inventory_file = existing;
        if !same_generation {
            // Check the bounded heartbeat before changing its sidecar.
            serialize_persisted_json(&publication)?;
            let routes = snapshot
                .routing_inventory
                .as_ref()
                .context("Applied routing inventory is missing from publication")?;
            let inventory = PublishedRoutingInventory {
                schema_version: 1,
                identity: snapshot.identity.clone(),
                config_path: snapshot.config_path.clone(),
                config_generation: snapshot.applied.config_generation,
                routing_generation: snapshot.applied.routing_generation,
                published_at: snapshot.captured_at,
                routes: routes.as_ref().clone(),
            };
            // Publish the inventory before the small heartbeat under the same
            // directory lock. A racing reader refuses mismatched generations.
            let file = crate::util::atomic_write_resolved(
                &routes_target,
                &serialize_persisted_json(&inventory)?,
            )?;
            publication.routing_inventory_file = Some(InventoryFile::from(&file.metadata()?));
        }
    }
    transaction.write(&serialize_persisted_json(&publication)?)
}

pub fn observe_routing_inventory(runtime: &RuntimeObservation) -> RoutingInventoryObservation {
    // The sidecar belongs beside the runtime publication's captured target,
    // including when runtime.json itself is a managed symlink.
    match runtime_snapshot_path().and_then(|path| crate::util::publication_path(&path)) {
        Ok(path) => observe_routing_inventory_at(runtime, &routing_inventory_path(&path)),
        Err(_) => RoutingInventoryObservation {
            status: "unavailable".into(),
            snapshot: None,
        },
    }
}

fn observe_routing_inventory_at(
    runtime: &RuntimeObservation,
    path: &Path,
) -> RoutingInventoryObservation {
    let unavailable = |status: &str| RoutingInventoryObservation {
        status: status.into(),
        snapshot: None,
    };
    if !runtime.ready() {
        return unavailable("runtime_unavailable");
    }
    let Some(live) = runtime.snapshot.as_ref() else {
        return unavailable("runtime_unavailable");
    };
    if live.test_mode {
        return unavailable("test_mode");
    }
    // DNS may have taken time since the caller observed the heartbeat. Never
    // revive a stale or exited daemon merely because its inventory remains.
    let fresh = boot_time_nanos()
        .ok()
        .and_then(|now| now.checked_sub(live.captured_boot_nanos))
        .is_some_and(|age| age <= 5_000_000_000);
    if !fresh || !live.identity.matches_live_process().unwrap_or(false) {
        return unavailable("runtime_unavailable");
    }
    if !live.applied.route_inventory_available {
        return unavailable("not_published");
    }
    let bytes = match read_persisted_bytes(path, MAX_STATE_FILE_BYTES) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return unavailable("missing");
        }
        Err(_) => return unavailable("unavailable"),
    };
    let inventory: PublishedRoutingInventory = match serde_json::from_slice(&bytes) {
        Ok(inventory) => inventory,
        Err(_) => return unavailable("invalid"),
    };
    if inventory.schema_version != 1 {
        return unavailable("unsupported");
    }
    if inventory.identity != live.identity || inventory.config_path != live.config_path {
        return unavailable("foreign");
    }
    if inventory.config_generation != live.applied.config_generation
        || inventory.routing_generation != live.applied.routing_generation
    {
        return unavailable("generation_mismatch");
    }
    RoutingInventoryObservation {
        status: "available".into(),
        snapshot: Some(inventory),
    }
}

pub fn observe_runtime(config_path: &Path) -> RuntimeObservation {
    match runtime_snapshot_path() {
        Ok(path) => observe_runtime_at(config_path, &path),
        Err(_) => RuntimeObservation {
            status: "unavailable".into(),
            age_ms: None,
            snapshot: None,
        },
    }
}

/// A configuration path whose filesystem identity has already been resolved.
/// Snapshot capture accepts only this prepared value so it never performs
/// native configuration I/O while holding the routing generation gate.
pub(crate) struct ConfigurationIdentity(PathBuf);

/// Resolve identity before entering an async snapshot's generation gate.
/// Daemon callers run this native filesystem work through their bounded reader.
pub(crate) fn configuration_identity(path: &Path) -> Result<ConfigurationIdentity> {
    configuration_identity_path(path).map(ConfigurationIdentity)
}

/// Configuration identity follows the file that the daemon actually reads,
/// regardless of relative paths, directory aliases or a final-file symlink.
/// Persistence publication deliberately retains different path semantics.
fn configuration_identity_path(path: &Path) -> Result<PathBuf> {
    let path = crate::util::publication_path(path)?;
    match fs::canonicalize(&path) {
        Ok(resolved) => Ok(resolved),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // Editors may temporarily remove an ordinary configuration file.
            // Keep the last-good daemon observable without inventing identity
            // for a missing ancestor or an unresolved final-file symlink.
            let absolute = std::path::absolute(&path)?;
            let filename = absolute
                .file_name()
                .context("Configuration identity must name a file")?;
            let parent = absolute
                .parent()
                .context("Configuration identity has no parent")?;
            Ok(fs::canonicalize(parent)
                .context("Cannot resolve configuration identity directory")?
                .join(filename))
        }
        Err(error) => Err(error).context("Cannot resolve configuration identity"),
    }
}

pub struct ReloadRequest {
    pub identity: ProcessIdentity,
    sent_after_boot_nanos: u64,
    config_path: PathBuf,
}

impl ReloadRequest {
    /// Use the daemon's receipt clock, not the time a snapshot was written.
    /// A signal already being processed or an unrelated watcher publication
    /// can finish after this command starts without satisfying its request.
    fn acknowledged(&self, observation: RuntimeObservation) -> Result<Option<SignalReload>> {
        let ready = observation.ready();
        let Some(snapshot) = observation.snapshot else {
            return Ok(None);
        };
        anyhow::ensure!(
            snapshot.identity == self.identity && snapshot.config_path == self.config_path,
            "Daemon identity or configuration changed while waiting for reload"
        );
        anyhow::ensure!(
            !matches!(observation.status.as_str(), "dead" | "stopped"),
            "Daemon stopped before confirming the reload"
        );
        Ok(snapshot.applied.last_signal_reload.filter(|ack| {
            ready
                && ack.received_boot_nanos > self.sent_after_boot_nanos
                && ack.received_boot_nanos <= snapshot.captured_boot_nanos
                && ack.config_generation <= snapshot.applied.config_generation
                && ack.routing_generation <= snapshot.applied.routing_generation
        }))
    }

    pub async fn wait(&self, path: &Path) -> Result<SignalReload> {
        loop {
            // Bound the caller's wait even if the native observation stalls.
            // There is never more than one outstanding reader per invocation.
            let path = path.to_path_buf();
            let observation = tokio::task::spawn_blocking(move || observe_runtime(&path))
                .await
                .context("Reload observation worker failed")?;
            if let Some(ack) = self.acknowledged(observation)? {
                return Ok(ack);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// Signal only the process identified by a fresh, config-bound runtime
/// snapshot. A numeric pidfile alone cannot distinguish a recycled PID from
/// the daemon that originally wrote it.
pub async fn request_runtime_reload(
    config_path: &Path,
    deadline: tokio::time::Instant,
) -> Result<ReloadRequest> {
    // Preparation only reads native state and opens a stable process handle.
    // A deadline can abandon this worker without sending a signal later when
    // a stalled filesystem recovers. Only the awaiting caller may signal.
    let path = config_path.to_path_buf();
    let prepared = tokio::task::spawn_blocking(move || prepare_runtime_reload(&path));
    let (snapshot, process) = tokio::time::timeout_at(deadline, prepared)
        .await
        .context("Timed out identifying the daemon; no reload signal was sent")?
        .context("Reload identity worker failed")??;
    if tokio::time::Instant::now() >= deadline {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "Timed out identifying the daemon; no reload signal was sent",
        )
        .into());
    }
    let sent_after_boot_nanos = boot_time_nanos()?;
    anyhow::ensure!(
        sent_after_boot_nanos
            .checked_sub(snapshot.captured_boot_nanos)
            .is_some_and(|age| age <= 5_000_000_000),
        "Daemon snapshot became stale while identifying the process; no reload signal was sent"
    );
    process.signal(libc::SIGHUP)?;
    Ok(ReloadRequest {
        identity: snapshot.identity,
        sent_after_boot_nanos,
        config_path: snapshot.config_path,
    })
}

fn prepare_runtime_reload(config_path: &Path) -> Result<(LiveRuntimeSnapshot, IdentifiedProcess)> {
    let observation = observe_runtime(config_path);
    anyhow::ensure!(
        observation.ready(),
        "Cannot reload daemon: runtime identity is {} for {}; start the daemon or wait for its live snapshot",
        observation.status,
        config_path.display()
    );
    let snapshot = observation
        .snapshot
        .context("Ready daemon observation has no runtime snapshot")?;
    let process = IdentifiedProcess::open(&snapshot.identity)?;
    Ok((snapshot, process))
}

#[cfg(test)]
fn signal_identified_process(identity: &ProcessIdentity, signal: libc::c_int) -> Result<()> {
    IdentifiedProcess::open(identity)?.signal(signal)
}

struct IdentifiedProcess {
    #[cfg(target_os = "linux")]
    handle: std::os::fd::OwnedFd,
}

impl IdentifiedProcess {
    fn open(identity: &ProcessIdentity) -> Result<Self> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = identity;
            anyhow::bail!("safe reload requires Linux pidfd support");
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::{FromRawFd, OwnedFd};

            let pid = libc::pid_t::try_from(identity.pid).context("Invalid daemon process ID")?;
            anyhow::ensure!(pid > 0, "Invalid daemon process ID");
            // SAFETY: pid and flags are scalar syscall arguments. On success the
            // returned descriptor is owned here and is closed by OwnedFd.
            let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
            if raw < 0 {
                return Err(std::io::Error::last_os_error()).context(
                    "Cannot acquire stable daemon process handle; safe reload requires Linux pidfd support",
                );
            }
            // SAFETY: pidfd_open returned a new, valid descriptor, transferred once.
            let handle = unsafe { OwnedFd::from_raw_fd(raw as libc::c_int) };
            // Recheck after opening the handle: the numeric PID may have been reused
            // between observing the runtime snapshot and pidfd_open. Once verified,
            // the handle cannot be retargeted if the daemon exits before signaling.
            anyhow::ensure!(
                identity.matches_live_process()?,
                "Daemon process identity changed; refusing to signal PID {}",
                identity.pid
            );
            Ok(Self { handle })
        }
    }

    /// The signal path performs no filesystem reads or numeric-PID lookup.
    fn signal(&self, signal: libc::c_int) -> Result<()> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = signal;
            anyhow::bail!("safe reload requires Linux pidfd support");
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            // SAFETY: process is a live owned pidfd; null siginfo requests ordinary
            // signal semantics, and zero flags select exactly that process.
            let result = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    self.handle.as_raw_fd(),
                    signal,
                    std::ptr::null::<libc::siginfo_t>(),
                    0_u32,
                )
            };
            if result != 0 {
                return Err(std::io::Error::last_os_error())
                    .context("Failed signaling identified daemon process");
            }
            Ok(())
        }
    }
}

fn observe_runtime_at(config_path: &Path, runtime_path: &Path) -> RuntimeObservation {
    let observation = || -> Result<RuntimeObservation> {
        let bytes = match read_persisted_bytes(runtime_path, MAX_STATE_FILE_BYTES) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(RuntimeObservation {
                    status: "absent".into(),
                    age_ms: None,
                    snapshot: None,
                });
            }
            Err(error) => return Err(error.into()),
        };
        let snapshot: LiveRuntimeSnapshot = serde_json::from_slice(&bytes)?;
        let expected = configuration_identity_path(config_path)?;
        if snapshot.schema_version != 1 || snapshot.config_path != expected {
            return Ok(RuntimeObservation {
                status: "foreign".into(),
                age_ms: None,
                snapshot: None,
            });
        }
        if !snapshot.identity.matches_live_process()? {
            return Ok(RuntimeObservation {
                status: "dead".into(),
                age_ms: None,
                snapshot: Some(snapshot),
            });
        }
        let age = boot_time_nanos()?.checked_sub(snapshot.captured_boot_nanos);
        let status = if age.is_none_or(|age| age > 5_000_000_000) {
            "stale"
        } else if !snapshot.ready {
            "stopped"
        } else {
            listener_observation_status(process_owns_listener(
                snapshot.identity.pid,
                snapshot.applied.config.settings.listen_port,
            ))?
        };
        Ok(RuntimeObservation {
            status: status.into(),
            age_ms: age.map(|age| age / 1_000_000),
            snapshot: Some(snapshot),
        })
    };
    observation().unwrap_or(RuntimeObservation {
        status: "unavailable".into(),
        age_ms: None,
        snapshot: None,
    })
}

fn listener_observation_status(listener: Result<bool>) -> Result<&'static str> {
    match listener {
        Ok(true) => Ok("ready"),
        Ok(false) => Ok("listener_missing"),
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::PermissionDenied) =>
        {
            // Config identity, process birth and freshness already matched.
            // Another UID's descriptor inventory may be private even when its
            // published state is readable. Retain that report for display,
            // while ready() remains false for every operational consumer.
            Ok("permission_limited")
        }
        Err(error) => Err(error),
    }
}

fn process_owns_listener(pid: u32, port: u16) -> Result<bool> {
    let mut sockets = std::collections::HashSet::new();
    for entry in fs::read_dir(format!("/proc/{pid}/fd"))? {
        let entry = entry?;
        // A concurrently closing descriptor can disappear after enumeration.
        let link = match fs::read_link(entry.path()) {
            Ok(link) => link,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        {
            if let Some(inode) = link
                .to_str()
                .and_then(|link| link.strip_prefix("socket:["))
                .and_then(|link| link.strip_suffix(']'))
            {
                sockets.insert(inode.to_owned());
            }
        }
    }
    let local = format!("0100007F:{port:04X}");
    Ok(fs::read_to_string(format!("/proc/{pid}/net/tcp"))?
        .lines()
        .skip(1)
        .any(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            fields.len() > 9
                && fields[1].eq_ignore_ascii_case(&local)
                && fields[3] == "0A"
                && sockets.contains(fields[9])
        }))
}

fn add_ping_sample(stats: &mut ProxyStats, ms: f64, at: DateTime<Utc>) -> bool {
    if !ms.is_finite() || ms < 0.0 {
        return false;
    }
    let count = stats.ping_samples.saturating_add(1);
    stats.ping_avg_ms = Some(
        stats
            .ping_avg_ms
            .map_or(ms, |avg| avg + (ms - avg) / count as f64),
    );
    stats.ping_samples = count;
    stats.last_ping_at = Some(at);
    true
}

/// Historical averages remain useful for reporting, but must not make routing
/// unresponsive after a long uptime. Keep the recent estimator in the same
/// immutable observation generation as endpoint health, never in disk state.
#[derive(Clone, Default)]
struct LiveProxyStats {
    stats: ProxyStats,
    latency_ewma_ms: Option<f64>,
}

impl LiveProxyStats {
    fn record_ping(&mut self, ms: f64, at: DateTime<Utc>) {
        if add_ping_sample(&mut self.stats, ms, at) {
            // Each valid observation contributes one quarter of the estimate.
            // Eight new samples therefore account for about 90% of its value,
            // irrespective of how many measurements preceded them.
            self.latency_ewma_ms = Some(
                self.latency_ewma_ms
                    .map_or(ms, |recent| recent + (ms - recent) * 0.25),
            );
        }
    }
}

#[derive(Default)]
struct TrafficDelta {
    sent: u64,
    received: u64,
    last_active: Option<DateTime<Utc>>,
}

/// Completed socket writes remain owned by the store even if the tunnel is
/// cancelled. Recording never awaits a state lock or spawns background work.
#[derive(Clone, Default)]
pub(crate) struct TrafficRecorder {
    pending: Arc<parking_lot::Mutex<TrafficDelta>>,
}

impl TrafficRecorder {
    pub(crate) fn record(&self, sent: u64, received: u64) {
        if sent == 0 && received == 0 {
            return;
        }
        let now = Utc::now();
        let mut pending = self.pending.lock();
        pending.sent = pending.sent.saturating_add(sent);
        pending.received = pending.received.saturating_add(received);
        pending.last_active = pending.last_active.max(Some(now));
    }
}

#[derive(Clone)]
pub struct StateStore {
    inner: Arc<RwLock<State>>,
    traffic: Arc<parking_lot::Mutex<HashMap<String, TrafficRecorder>>>,
    // Routing observations belong to this daemon/configuration, rather than
    // to persisted historical counters that a flush can merge back in.
    live: Arc<RwLock<Arc<HashMap<String, LiveProxyStats>>>>,
    persisted: Arc<tokio::sync::Mutex<State>>,
    flush_task: Arc<tokio::sync::Mutex<Option<tokio::task::JoinHandle<Result<()>>>>>,
    path: Option<PathBuf>,
}

impl StateStore {
    pub async fn load() -> Result<Self> {
        let path = state_path()?;
        let read_path = path.clone();
        let state = tokio::task::spawn_blocking(move || State::load(&read_path)).await??;
        Ok(Self {
            traffic: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            live: Arc::default(),
            persisted: Arc::new(tokio::sync::Mutex::new(state.clone())),
            flush_task: Arc::new(tokio::sync::Mutex::new(None)),
            inner: Arc::new(RwLock::new(state)),
            path: Some(path),
        })
    }

    /// Build routing inputs from one identity-checked live observation. This
    /// projection has no persistence destination and never restores historical
    /// health or cumulative ping averages as current routing evidence.
    pub fn from_live_observation(snapshot: Option<&LiveRuntimeSnapshot>) -> Self {
        let mut observations = HashMap::new();
        if let Some(snapshot) = snapshot {
            for proxy in &snapshot.applied.config.proxies {
                observations.insert(
                    proxy.id.clone(),
                    LiveProxyStats {
                        stats: snapshot
                            .proxy_health
                            .get(&proxy.id)
                            .cloned()
                            .unwrap_or_default(),
                        latency_ewma_ms: snapshot
                            .routing_latency_ms
                            .get(&proxy.id)
                            .copied()
                            .filter(|latency| latency.is_finite() && *latency >= 0.0),
                    },
                );
            }
        }
        Self {
            traffic: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            live: Arc::new(RwLock::new(Arc::new(observations))),
            inner: Arc::new(RwLock::new(State::default())),
            persisted: Arc::new(tokio::sync::Mutex::new(State::default())),
            flush_task: Arc::new(tokio::sync::Mutex::new(None)),
            path: None,
        }
    }

    /// Create an in-memory StateStore for testing (no file persistence)
    #[cfg(test)]
    pub fn new_for_testing() -> Self {
        Self {
            traffic: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            live: Arc::default(),
            inner: Arc::new(RwLock::new(State::default())),
            persisted: Arc::new(tokio::sync::Mutex::new(State::default())),
            flush_task: Arc::new(tokio::sync::Mutex::new(None)),
            path: Some(PathBuf::from("/tmp/test-state.json")),
        }
    }

    pub async fn record_activated(&self, proxy_id: &str, at: DateTime<Utc>) {
        let mut state = self.inner.write().await;
        let stats = state.proxies.entry(proxy_id.to_string()).or_default();
        stats.activated_at = Some(at);
        stats.last_active = Some(at);
    }

    pub(crate) fn has_established_tunnel(&self) -> bool {
        !self.traffic.lock().is_empty()
    }

    /// Cache once per tunnel: each write takes only its proxy's short lock.
    pub(crate) fn traffic_recorder(&self, proxy_id: &str) -> TrafficRecorder {
        self.traffic
            .lock()
            .entry(proxy_id.to_string())
            .or_default()
            .clone()
    }

    #[cfg(test)]
    pub async fn record_traffic(&self, proxy_id: &str, sent: u64, received: u64) {
        self.traffic_recorder(proxy_id).record(sent, received);
        self.collect_traffic().await;
    }

    async fn collect_traffic(&self) {
        // Take the async lock before any delta. The transfer then has no
        // suspension point, so cancellation cannot drop a partially applied batch.
        let mut state = self.inner.write().await;
        for (proxy_id, recorder) in self.traffic.lock().iter() {
            let mut pending = recorder.pending.lock();
            if pending.sent == 0 && pending.received == 0 {
                continue;
            }
            let delta = std::mem::take(&mut *pending);
            let stats = state.proxies.entry(proxy_id.clone()).or_default();
            stats.bytes_sent = stats.bytes_sent.saturating_add(delta.sent);
            stats.bytes_received = stats.bytes_received.saturating_add(delta.received);
            stats.last_active = stats.last_active.max(delta.last_active);
        }
    }

    pub async fn record_ping(&self, proxy_id: &str, ms: f64) {
        let now = Utc::now();
        let mut live = self.live.write().await;
        Arc::make_mut(&mut live)
            .entry(proxy_id.to_string())
            .or_default()
            .record_ping(ms, now);
        let mut state = self.inner.write().await;
        let stats = state.proxies.entry(proxy_id.to_string()).or_default();
        add_ping_sample(stats, ms, now);
    }

    /// Record the result of a health check for a proxy
    #[allow(dead_code)]
    pub async fn record_health_check(
        &self,
        proxy_id: &str,
        success: bool,
        latency_ms: Option<f64>,
        failure_reason: Option<String>,
        threshold: u32,
    ) {
        let now = Utc::now();
        let mut live = self.live.write().await;
        let observation = Arc::make_mut(&mut live)
            .entry(proxy_id.to_string())
            .or_default();
        let stats = &mut observation.stats;

        stats.last_health_check = Some(now);

        if success {
            stats.consecutive_failures = 0;
            stats.last_healthy = Some(now);
            stats.last_failure_reason = None;
            stats.health_status = HealthStatus::Healthy;
        } else {
            stats.consecutive_failures = stats.consecutive_failures.saturating_add(1);
            stats.last_failure_reason = failure_reason;

            if stats.consecutive_failures >= threshold {
                stats.health_status = HealthStatus::Unhealthy;
            }
        }
        // Both health checks and ordinary pings contribute current latency;
        // failed checks still publish health without inventing a measurement.
        if success {
            if let Some(ms) = latency_ms {
                observation.record_ping(ms, now);
            }
        }
        let stats = &observation.stats;
        let mut state = self.inner.write().await;
        let history = state.proxies.entry(proxy_id.to_string()).or_default();
        history.last_health_check = stats.last_health_check;
        history.health_status = stats.health_status;
        history.consecutive_failures = stats.consecutive_failures;
        history
            .last_failure_reason
            .clone_from(&stats.last_failure_reason);
        history.last_healthy = history.last_healthy.max(stats.last_healthy);
        if success {
            if let Some(ms) = latency_ms {
                add_ping_sample(history, ms, now);
            }
        }
    }

    /// Get the current health status of a proxy
    #[allow(dead_code)]
    pub async fn get_health_status(&self, proxy_id: &str) -> HealthStatus {
        self.health_status_and_failures(proxy_id).await.0
    }

    /// Read the thresholded status and the current failure streak together.
    /// Neither value may come from historical counters after a restart or
    /// endpoint change.
    pub(crate) async fn health_status_and_failures(&self, proxy_id: &str) -> (HealthStatus, u32) {
        let state = self.live.read().await;
        state
            .get(proxy_id)
            .map(|s| (s.stats.health_status, s.stats.consecutive_failures))
            .unwrap_or_default()
    }

    /// Recovery requires the latest live probe to have succeeded. The health
    /// failure threshold deliberately tolerates individual failures for an
    /// active proxy, but that tolerance must not qualify it for failback.
    pub async fn latest_health_check_succeeded(&self, proxy_id: &str) -> bool {
        self.health_status_and_failures(proxy_id).await == (HealthStatus::Healthy, 0)
    }

    /// Get a list of proxy IDs that are currently healthy
    #[allow(dead_code)]
    pub async fn get_healthy_proxies(&self) -> Vec<String> {
        let state = self.live.read().await;
        state
            .iter()
            .filter(|(_, stats)| stats.stats.health_status == HealthStatus::Healthy)
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Get all proxy stats for display
    #[allow(dead_code)]
    pub async fn get_all_stats(&self) -> HashMap<String, ProxyStats> {
        self.collect_traffic().await;
        let state = self.inner.read().await;
        state.proxies.clone()
    }

    /// Get the recent latency estimate used by LeastLatency load balancing.
    /// Historical ping averages remain available through get_all_stats().
    #[allow(dead_code)]
    pub async fn get_latency(&self, proxy_id: &str) -> Option<f64> {
        let state = self.live.read().await;
        state.get(proxy_id).and_then(|s| s.latency_ewma_ms)
    }

    /// Get the proxy ID that was most recently healthy (used by UseLast degradation policy)
    pub async fn get_last_healthy_proxy(&self) -> Option<String> {
        let state = self.live.read().await;
        state
            .iter()
            .filter_map(|(id, stats)| stats.stats.last_healthy.map(|ts| (id.clone(), ts)))
            .max_by_key(|(_, ts)| *ts)
            .map(|(id, _)| id)
    }

    /// Forget endpoint-specific eligibility while preserving all historical
    /// byte, activation and ping records. Persisted merges cannot resurrect it.
    pub async fn invalidate_observations(&self, proxy_ids: &[String]) {
        let mut live = self.live.write().await;
        for id in proxy_ids {
            if live.contains_key(id) {
                Arc::make_mut(&mut live).remove(id);
            }
        }
    }

    /// Admissions in the same observation generation share the table. Writers
    /// copy it only if an in-flight routing decision still uses the old version.
    /// Traffic still updates the shared durable counters through inner.
    pub async fn routing_snapshot(&self) -> Self {
        let mut snapshot = self.clone();
        snapshot.live = Arc::new(RwLock::new(self.live.read().await.clone()));
        snapshot
    }

    pub async fn flush(&self) -> Result<()> {
        anyhow::ensure!(
            self.path.is_some(),
            "Live observation state has no persistence path"
        );
        let mut task = self.flush_task.lock().await;
        if let Some(pending) = task.as_mut() {
            // A cancelled caller leaves the owned worker intact. Adopt its
            // completion and bookkeeping before taking another dirty snapshot.
            let result = pending.await;
            *task = None;
            result.context("Pending persistence worker failed")??;
        }
        let store = self.clone();
        *task = Some(tokio::spawn(async move { store.flush_snapshot().await }));
        let result = task.as_mut().context("Persistence worker missing")?.await;
        *task = None;
        result.context("Persistence worker failed")?
    }

    async fn flush_snapshot(&self) -> Result<()> {
        let path = self
            .path
            .clone()
            .context("Live observation state has no persistence path")?;
        // Serialize this store's commits; traffic/health can keep updating inner
        // while filesystem work runs on the blocking pool.
        let mut persisted = self.persisted.lock().await;
        let before = persisted.clone();
        self.collect_traffic().await;
        let snapshot = self.inner.read().await.clone();
        let published_snapshot = snapshot.clone();
        let published = tokio::task::spawn_blocking(move || {
            State::update(&path, |latest| {
                merge_state_delta(latest, &snapshot, &before)
            })
        })
        .await??;
        let mut current = self.inner.write().await;
        let mut combined = published.clone();
        // Keep every update recorded while the snapshot was being committed.
        merge_state_delta(&mut combined, &current, &published_snapshot);
        *current = combined;
        *persisted = published;
        Ok(())
    }

    pub fn start_flush_loop(self: Arc<Self>, interval: Duration) -> tokio::task::JoinHandle<()> {
        let store = self.clone();
        tokio::spawn(async move {
            let mut next = Instant::now() + interval;
            loop {
                tokio::time::sleep_until(next).await;
                if let Err(err) = store.flush().await {
                    tracing::warn!("State flush failed: {err}");
                }
                next += interval;
            }
        })
    }
}

/// Runtime state that can change during daemon operation.
/// Separate from Config (user intent) and StateStore (persistent stats).
/// This manages dynamic proxy switching for failover/failback.
#[derive(Debug, Clone)]
struct RuntimeStateInner {
    // In-flight connections pin their generation, including its target and source lists.
    applied: Option<Arc<AppliedRoutingSnapshot>>,
    queued_sighup: Option<u64>,
    staging_sighup: Option<u64>,
    routing_inventory: Option<Arc<crate::routing::AppliedRouteInventory>>,
    ready: bool,
    observation_sequence: u64,
    /// Currently effective proxy (may differ from config during failover)
    effective_proxy: Option<String>,
    /// Original active proxy from config (for failback)
    original_proxy: Option<String>,
    /// When current failover state began (None if no active failover)
    failover_at: Option<DateTime<Utc>>,
    /// When last failover/failback occurred (for min interval check)
    last_switch_at: Option<DateTime<Utc>>,
    /// Monotonic start of uninterrupted recovery (for failback delay).
    recovery_detected_at: Option<Instant>,
    /// When all proxies first became unhealthy
    all_unhealthy_since: Option<DateTime<Utc>>,
    /// Monotonic timing controls policy activation; UTC is display metadata.
    degradation_started_at: Option<Instant>,
    /// None also represents an unrepresentably distant (never due) deadline.
    degradation_deadline: Option<Instant>,
    /// Whether degradation policy is currently active
    degradation_active: bool,
    /// True once the daemon has applied live ipset/iptables rules. Test-mode
    /// daemons leave this false so policy paths skip firewall-coupled guards.
    firewall_active: bool,
    /// Firewall mark exempting the daemon's own direct-connect sockets from
    /// the REDIRECT rule (see iptables::SelfExemption::Mark). None means no
    /// self-exemption is installable and Direct fallback must be refused.
    direct_bypass_mark: Option<u32>,
}

/// Thread-safe runtime state for dynamic proxy management
#[derive(Clone)]
pub struct RuntimeState {
    inner: Arc<RwLock<RuntimeStateInner>>,
    configuration_gate: Arc<RwLock<()>>,
    /// Captured connection generations evaluate their deadline independently
    /// without emitting duplicate daemon-wide transition events.
    emit_degradation_events: bool,
}

impl RuntimeState {
    /// Create from the active proxy ID on daemon startup
    pub fn new(active_proxy: Option<String>) -> Self {
        Self {
            configuration_gate: Arc::new(RwLock::new(())),
            emit_degradation_events: true,
            inner: Arc::new(RwLock::new(RuntimeStateInner {
                applied: None,
                queued_sighup: None,
                staging_sighup: None,
                routing_inventory: None,
                ready: false,
                observation_sequence: 0,
                effective_proxy: active_proxy.clone(),
                original_proxy: active_proxy,
                failover_at: None,
                last_switch_at: None,
                recovery_detected_at: None,
                all_unhealthy_since: None,
                degradation_started_at: None,
                degradation_deadline: None,
                degradation_active: false,
                firewall_active: false,
                direct_bypass_mark: None,
            })),
        }
    }

    pub fn configuration_gate(&self) -> Arc<RwLock<()>> {
        self.configuration_gate.clone()
    }

    pub(crate) async fn configuration_generation(&self) -> Result<u64> {
        self.inner
            .read()
            .await
            .applied
            .as_ref()
            .map(|applied| applied.config_generation)
            .context("Runtime configuration not initialized")
    }

    pub async fn queue_sighup(&self, received_boot_nanos: u64) {
        self.inner.write().await.queued_sighup = Some(received_boot_nanos);
    }

    pub async fn begin_reload(&self) {
        // A newer edit can supersede an in-progress stage. Carry its signal
        // to the replacement stage, but never attach a signal that arrived
        // during publication to a configuration read before its arrival.
        let mut inner = self.inner.write().await;
        if let Some(received) = inner.queued_sighup.take() {
            inner.staging_sighup = Some(received);
        }
    }

    pub async fn record_applied_config(
        &self,
        config: &crate::config::AppConfig,
        pending_restart_fields: Vec<String>,
        sources: Vec<RoutingSourceSnapshot>,
        ipset_entry_count: usize,
        reload: bool,
        routing_inventory: Option<crate::routing::AppliedRouteInventory>,
    ) {
        let mut projected = config.clone();
        for proxy in &mut projected.proxies {
            *proxy = proxy.redacted();
            proxy.auth = crate::config::ProxyAuth::default();
            proxy.health_check_url = proxy.health_check_url.as_deref().map(display_health_origin);
        }
        if let crate::config::HealthCheckTarget::Get { url } =
            &mut projected.settings.health_check_target
        {
            *url = display_health_origin(url);
        }
        let mut inner = self.inner.write().await;
        let previous = inner.applied.as_ref();
        let first = previous.is_none();
        let mut next = AppliedRoutingSnapshot {
            config: projected,
            config_generation: previous
                .map_or(0, |previous| previous.config_generation)
                .saturating_add(u64::from(first || reload)),
            routing_generation: previous
                .map_or(0, |previous| previous.routing_generation)
                .saturating_add(1),
            pending_restart_fields,
            last_reload_result: if reload {
                "applied".into()
            } else {
                previous.map_or_else(
                    || "never".into(),
                    |previous| previous.last_reload_result.clone(),
                )
            },
            last_reload_at: if reload {
                Some(Utc::now())
            } else {
                previous.and_then(|previous| previous.last_reload_at)
            },
            last_signal_reload: previous.and_then(|previous| previous.last_signal_reload.clone()),
            ipset_entry_count,
            sources,
            route_inventory_available: routing_inventory.is_some(),
        };
        if reload {
            next.acknowledge_signal(inner.staging_sighup.take(), true);
        }
        inner.applied = Some(Arc::new(next));
        inner.routing_inventory = routing_inventory.map(Arc::new);
    }

    pub async fn record_reload_rejected(&self) {
        let mut inner = self.inner.write().await;
        let received = inner.staging_sighup.take();
        if let Some(applied) = &mut inner.applied {
            let applied = Arc::make_mut(applied);
            applied.last_reload_result = "rejected".into();
            applied.last_reload_at = Some(Utc::now());
            applied.acknowledge_signal(received, false);
        }
    }

    pub async fn set_ready(&self, ready: bool) {
        self.inner.write().await.ready = ready;
    }

    pub async fn pending_restart_fields(&self) -> Vec<String> {
        self.inner
            .read()
            .await
            .applied
            .as_ref()
            .map(|applied| applied.pending_restart_fields.clone())
            .unwrap_or_default()
    }

    pub(crate) async fn capture_live_snapshot(
        &self,
        identity: ProcessIdentity,
        config_path: ConfigurationIdentity,
        state: &StateStore,
        selections: crate::load_balancer::SelectionStats,
        test_mode: bool,
    ) -> Result<LiveRuntimeSnapshot> {
        let ConfigurationIdentity(config_path) = config_path;
        let observations = state.live.read().await.clone();
        let mut inner = self.inner.write().await;
        let applied = inner
            .applied
            .clone()
            .context("Runtime configuration not initialized")?;
        reconcile_degradation_deadline(&mut inner, self.emit_degradation_events);
        inner.observation_sequence = inner.observation_sequence.saturating_add(1);
        let sequence = inner.observation_sequence;
        let ready = inner.ready;
        let runtime = runtime_status_snapshot(&inner);
        let routing_inventory = inner.routing_inventory.clone();
        drop(inner);

        // The public surface publishes typed health observations, never opaque
        // transport error text that could carry credentials or a health path.
        let mut health = HashMap::new();
        let mut routing_latency_ms = HashMap::new();
        for proxy in &applied.config.proxies {
            let Some(observation) = observations.get(&proxy.id) else {
                continue;
            };
            health.insert(
                proxy.id.clone(),
                ProxyStats {
                    last_failure_reason: None,
                    ..observation.stats.clone()
                },
            );
            if let Some(latency) = observation.latency_ewma_ms {
                routing_latency_ms.insert(proxy.id.clone(), latency);
            }
        }
        Ok(LiveRuntimeSnapshot {
            schema_version: 1,
            identity,
            config_path,
            sequence,
            captured_at: Utc::now(),
            captured_boot_nanos: boot_time_nanos()?,
            ready,
            test_mode,
            applied: (*applied).clone(),
            runtime,
            proxy_health: health,
            routing_latency_ms,
            selections,
            routing_inventory,
            routing_inventory_file: None,
        })
    }

    pub async fn routing_snapshot(&self) -> Self {
        let mut inner = self.inner.write().await;
        reconcile_degradation_deadline(&mut inner, self.emit_degradation_events);
        Self {
            inner: Arc::new(RwLock::new(inner.clone())),
            configuration_gate: self.configuration_gate.clone(),
            emit_degradation_events: false,
        }
    }

    /// Owner holds configuration_gate exclusively through kernel publication,
    /// observation invalidation, this rebase and the config-bus commit.
    pub async fn rebase(&self, active_proxy: Option<String>) {
        let mut inner = self.inner.write().await;
        inner.effective_proxy = active_proxy.clone();
        inner.original_proxy = active_proxy;
        inner.failover_at = None;
        inner.last_switch_at = Some(Utc::now());
        inner.recovery_detected_at = None;
        if inner.degradation_active && self.emit_degradation_events {
            tracing::info!("Degradation mode deactivated, configuration rebased");
        }
        inner.all_unhealthy_since = None;
        inner.degradation_started_at = None;
        inner.degradation_deadline = None;
        inner.degradation_active = false;
    }

    /// Record the daemon's firewall posture, fixed for the process lifetime:
    /// whether live REDIRECT rules exist and which mark (if any) exempts our
    /// own direct-connect sockets. Called once by run_daemon before tasks spawn.
    pub async fn set_firewall_context(&self, active: bool, bypass_mark: Option<u32>) {
        let mut inner = self.inner.write().await;
        inner.firewall_active = active;
        inner.direct_bypass_mark = bypass_mark;
    }

    /// Firewall context snapshot: (rules live, self-exemption mark).
    pub async fn firewall_context(&self) -> (bool, Option<u32>) {
        let inner = self.inner.read().await;
        (inner.firewall_active, inner.direct_bypass_mark)
    }

    /// Get currently effective proxy ID (may be failover target)
    pub async fn get_effective_proxy(&self) -> Option<String> {
        let inner = self.inner.read().await;
        inner.effective_proxy.clone()
    }

    /// Get the original proxy ID from config (for failback reference)
    pub async fn get_original_proxy(&self) -> Option<String> {
        let inner = self.inner.read().await;
        inner.original_proxy.clone()
    }

    /// Check if we're currently in a failover state
    pub async fn is_failed_over(&self) -> bool {
        let inner = self.inner.read().await;
        inner.failover_at.is_some()
    }

    /// Get failover timestamp if in failover state
    #[allow(dead_code)] // Will be used by status command
    pub async fn get_failover_at(&self) -> Option<DateTime<Utc>> {
        let inner = self.inner.read().await;
        inner.failover_at
    }

    /// Perform failover to a new proxy
    pub async fn failover_to(&self, new_proxy: &str) {
        let now = Utc::now();
        let mut inner = self.inner.write().await;
        let previous = inner.effective_proxy.replace(new_proxy.to_string());
        // If a backup fails, its healthy replacement may be the original.
        // That emergency switch ends failover even with auto_failback disabled.
        inner.failover_at = (inner.original_proxy.as_deref() != Some(new_proxy)).then_some(now);
        inner.last_switch_at = Some(now);
        inner.recovery_detected_at = None;

        tracing::info!(
            from = ?previous,
            to = new_proxy,
            "Failover performed"
        );
    }

    /// Perform failback to original proxy
    pub async fn failback(&self) {
        let now = Utc::now();
        let mut inner = self.inner.write().await;
        let original = inner.original_proxy.clone();
        inner.effective_proxy = original.clone();
        inner.failover_at = None;
        inner.last_switch_at = Some(now);
        inner.recovery_detected_at = None;

        tracing::info!(
            to = ?original,
            "Failback performed"
        );
    }

    /// Record that original proxy has recovered (start failback timer)
    pub async fn record_recovery_detected(&self) {
        let mut inner = self.inner.write().await;
        if inner.recovery_detected_at.is_none() {
            inner.recovery_detected_at = Some(Instant::now());
            tracing::debug!(
                proxy = ?inner.original_proxy,
                "Original proxy recovery detected, starting failback timer"
            );
        }
    }

    /// Clear recovery detection (original failed again)
    pub async fn clear_recovery_detected(&self) {
        let mut inner = self.inner.write().await;
        if inner.recovery_detected_at.is_some() {
            inner.recovery_detected_at = None;
            tracing::debug!(
                proxy = ?inner.original_proxy,
                "Original proxy recovery cleared (failed again)"
            );
        }
    }

    #[cfg(test)]
    pub async fn update_degradation_state(
        &self,
        healthy_proxies: &[String],
        delay_secs: u64,
    ) -> bool {
        self.update_degradation_availability(!healthy_proxies.is_empty(), delay_secs)
            .await
    }

    /// Update the grace period when normal routing loses or regains an eligible proxy.
    pub async fn update_degradation_availability(&self, available: bool, delay_secs: u64) -> bool {
        let mut inner = self.inner.write().await;
        let previous = inner.degradation_active;

        if !available {
            if inner.degradation_started_at.is_none() {
                inner.all_unhealthy_since = Some(Utc::now());
                inner.degradation_started_at = Some(Instant::now());
                if self.emit_degradation_events {
                    tracing::warn!("All proxies unhealthy, starting degradation delay");
                }
            }
            // Recompute from the original failure instant when a live reload
            // changes the grace period. Overflow means the deadline cannot be
            // reached, not that a huge delay should activate immediately.
            inner.degradation_deadline = inner
                .degradation_started_at
                .and_then(|since| since.checked_add(Duration::from_secs(delay_secs)));
            reconcile_degradation_deadline(&mut inner, self.emit_degradation_events);
        } else {
            if inner.degradation_active && self.emit_degradation_events {
                tracing::info!("Degradation mode deactivated, healthy proxy available");
            }
            inner.all_unhealthy_since = None;
            inner.degradation_started_at = None;
            inner.degradation_deadline = None;
            inner.degradation_active = false;
        }

        previous != inner.degradation_active
    }

    /// Check if degradation policy is currently active.
    #[allow(dead_code)] // Will be used by status/diagnostics
    pub async fn is_degraded(&self) -> bool {
        let mut inner = self.inner.write().await;
        reconcile_degradation_deadline(&mut inner, self.emit_degradation_events);
        inner.degradation_active
    }

    /// Get degradation status for display.
    #[allow(dead_code)] // Will be used by status/diagnostics
    pub async fn get_degradation_status(&self) -> Option<DegradationStatus> {
        let mut inner = self.inner.write().await;
        reconcile_degradation_deadline(&mut inner, self.emit_degradation_events);
        inner.all_unhealthy_since.map(|since| DegradationStatus {
            unhealthy_since: since,
            active: inner.degradation_active,
        })
    }

    /// Monotonic deadline for this uninterrupted recovery window. An
    /// unrepresentable delay cannot authorize a switch or arm a timer.
    pub async fn failback_deadline(&self, delay_secs: u64) -> Option<Instant> {
        self.inner
            .read()
            .await
            .recovery_detected_at
            .and_then(|started| started.checked_add(Duration::from_secs(delay_secs)))
    }

    pub async fn failback_delay_passed(&self, delay_secs: u64) -> bool {
        self.failback_deadline(delay_secs)
            .await
            .is_some_and(|deadline| deadline <= Instant::now())
    }

    /// Check if enough time has passed since last switch (flapping prevention)
    #[allow(dead_code)] // Will be used for flapping prevention
    pub async fn can_switch(&self, min_interval_secs: u64) -> bool {
        let inner = self.inner.read().await;
        inner
            .last_switch_at
            .map(|t| {
                Utc::now().signed_duration_since(t).num_seconds().max(0) as u64 >= min_interval_secs
            })
            .unwrap_or(true)
    }

    /// Get a snapshot of runtime state for status display
    #[allow(dead_code)] // Will be used by status command
    pub async fn get_status_snapshot(&self) -> RuntimeStateSnapshot {
        let mut inner = self.inner.write().await;
        reconcile_degradation_deadline(&mut inner, self.emit_degradation_events);
        runtime_status_snapshot(&inner)
    }
}

/// Policy readiness follows elapsed monotonic time, even between health rounds.
/// Only the live owner emits events; connection snapshots retain their admitted
/// generation and deadline without announcing a second global transition.
fn reconcile_degradation_deadline(inner: &mut RuntimeStateInner, emit_events: bool) {
    if inner
        .applied
        .as_ref()
        .is_some_and(|applied| !applied.config.settings.health_check_enabled)
    {
        if inner.degradation_active && emit_events {
            tracing::info!("Degradation mode deactivated, health checks disabled");
        }
        inner.all_unhealthy_since = None;
        inner.degradation_started_at = None;
        inner.degradation_deadline = None;
        inner.degradation_active = false;
        return;
    }
    let now = Instant::now();
    let active = inner
        .degradation_deadline
        .is_some_and(|deadline| now >= deadline);
    if active != inner.degradation_active && emit_events {
        if active {
            let elapsed = inner
                .degradation_started_at
                .map_or(Duration::ZERO, |since| now.saturating_duration_since(since));
            tracing::warn!(
                elapsed_secs = elapsed.as_secs(),
                "Degradation mode activated"
            );
        } else {
            tracing::info!("Degradation mode deferred by configured delay");
        }
    }
    inner.degradation_active = active;
}

fn runtime_status_snapshot(inner: &RuntimeStateInner) -> RuntimeStateSnapshot {
    RuntimeStateSnapshot {
        effective_proxy: inner.effective_proxy.clone(),
        original_proxy: inner.original_proxy.clone(),
        is_failed_over: inner.failover_at.is_some(),
        failover_at: inner.failover_at,
        last_switch_at: inner.last_switch_at,
        degradation_active: inner.degradation_active,
        all_unhealthy_since: inner.all_unhealthy_since,
    }
}

/// Snapshot of runtime state for display purposes
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(dead_code)] // Will be used by status command
pub struct RuntimeStateSnapshot {
    pub effective_proxy: Option<String>,
    pub original_proxy: Option<String>,
    pub is_failed_over: bool,
    pub failover_at: Option<DateTime<Utc>>,
    pub last_switch_at: Option<DateTime<Utc>>,
    pub degradation_active: bool,
    pub all_unhealthy_since: Option<DateTime<Utc>>,
}

/// Degradation status for display/diagnostics.
#[derive(Debug, Clone)]
#[allow(dead_code)] // Will be used by status/diagnostics
pub struct DegradationStatus {
    pub unhealthy_since: DateTime<Utc>,
    pub active: bool,
}

// =============================================================================
// Pidfile — single-daemon guarantee and crash detection
// =============================================================================

/// Default pidfile path. Lives on tmpfs; written by the daemon at startup,
/// removed on graceful exit, left behind by crashes (which is the point:
/// a leftover file with a dead pid proves the previous run died).
pub const DEFAULT_PID_PATH: &str = "/run/rust_proxy.pid";

/// The lock inode stays in place across restarts. Removing a locked file would
/// let a second process lock a different inode and become a second owner.
pub const DEFAULT_LOCK_PATH: &str = "/run/rust_proxy.lock";

/// Written before the first firewall mutation and retained until cleanup
/// succeeds. Unlike a live-status snapshot, this is an ownership record: a
/// restart must recover these names even if the configuration has changed.
pub const DEFAULT_FIREWALL_RECEIPT_PATH: &str = "/run/rust_proxy.firewall.json";

/// Linux network namespaces can share both the boot ID and the /run mount.
/// The nsfs device and inode together identify the firewall we operated on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct NetworkNamespace {
    device: u64,
    inode: u64,
}

impl NetworkNamespace {
    fn current() -> Result<Self> {
        use std::os::unix::fs::MetadataExt;

        let metadata = fs::metadata("/proc/thread-self/ns/net")
            .context("Cannot identify the current Linux network namespace")?;
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallReceipt {
    pub schema_version: u32,
    pub identity: ProcessIdentity,
    pub config_path: PathBuf,
    pub chain_name: String,
    pub ipset_name: String,
    pub listen_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    network_namespace: Option<NetworkNamespace>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) firewall_backend: Option<crate::iptables::FirewallBackend>,
    /// Older receipts omit this field and cannot establish ownership of
    /// partially acquired sets. A final kernel marker remains sufficient.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acquisition: Option<crate::iptables::RoutingAcquisition>,
}

impl FirewallReceipt {
    /// The caller supplies the resolved path from the admitted configuration
    /// transaction. Receipt creation must never reopen the watched alias.
    pub fn new(resolved_path: &Path, settings: &crate::config::Settings) -> Result<Self> {
        let receipt = Self {
            schema_version: 2,
            identity: ProcessIdentity::current()?,
            network_namespace: Some(NetworkNamespace::current()?),
            firewall_backend: None,
            config_path: resolved_path.to_path_buf(),
            chain_name: settings.chain_name.clone(),
            ipset_name: settings.ipset_name.clone(),
            listen_port: settings.listen_port,
            acquisition: Some(crate::iptables::RoutingAcquisition::Reserved),
        };
        receipt.validate()?;
        Ok(receipt)
    }

    /// The exclusive acquisition preflight identifies the kernel firewall. Bind
    /// its result before publishing the first durable Reserved checkpoint.
    pub(crate) fn bind_backend(&mut self, backend: crate::iptables::FirewallBackend) {
        self.schema_version = 3;
        self.firewall_backend = Some(backend);
    }

    fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            matches!(self.schema_version, 1..=3),
            "Unsupported firewall ownership record version"
        );
        anyhow::ensure!(
            (self.schema_version == 3) == self.firewall_backend.is_some(),
            "Invalid backend in firewall ownership record"
        );
        anyhow::ensure!(
            match (self.schema_version, self.network_namespace) {
                (1, None) => true,
                (2 | 3, Some(namespace)) => namespace.inode != 0,
                _ => false,
            },
            "Invalid network namespace in firewall ownership record"
        );
        anyhow::ensure!(
            self.identity.pid > 0
                && self.identity.pid <= i32::MAX as u32
                && self.identity.start_ticks > 0
                && !self.identity.boot_id.is_empty()
                && self.config_path.is_absolute()
                && self.listen_port != 0,
            "Invalid firewall ownership record"
        );
        crate::iptables::validate_chain_name(&self.chain_name)?;
        crate::iptables::validate_ipset_name(&self.ipset_name)?;
        Ok(())
    }

    pub fn owner_is_live(&self) -> Result<bool> {
        self.identity.matches_live_process()
    }

    /// A receipt from another boot cannot establish ownership of this boot's
    /// kernel objects. /run normally disappears on reboot, but copied records
    /// must not authorize deletion of unrelated rules with the same names.
    pub fn is_current_boot(&self) -> Result<bool> {
        Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim() == self.identity.boot_id)
    }

    pub fn require_network_namespace(&self) -> Result<()> {
        if let Some(owner) = self.network_namespace {
            let current = NetworkNamespace::current()?;
            anyhow::ensure!(
                current == owner,
                "Recorded firewall belongs to network namespace {}:{}; current namespace is {}:{}. Retry in the owning network namespace",
                owner.device, owner.inode, current.device, current.inode
            );
        }
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Option<Self>> {
        Self::load_for_owner(path, crate::iptables::firewall_receipt_owner()?)
    }

    fn load_for_owner(path: &Path, owner: u32) -> Result<Option<Self>> {
        use std::io::Read;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let file = match fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).context("Failed reading firewall ownership record"),
        };
        let metadata = file.metadata()?;
        // Root and capability-based services share root-owned recovery records.
        // A plain rootless fixture expects only its own private local receipt.
        anyhow::ensure!(
            metadata.is_file() && metadata.uid() == owner && metadata.mode() & 0o022 == 0,
            "Firewall ownership record must be a private regular file owned by UID {owner}"
        );
        let mut bytes = Vec::new();
        file.take(16 * 1024 + 1).read_to_end(&mut bytes)?;
        anyhow::ensure!(
            bytes.len() <= 16 * 1024,
            "Firewall ownership record is too large"
        );
        let receipt: Self = serde_json::from_slice(&bytes)
            .context("Invalid firewall ownership record; refusing to discard recovery evidence")?;
        receipt.validate()?;
        Ok(Some(receipt))
    }

    /// The caller must hold the process-lifetime ownership lock. Never replace
    /// an earlier receipt: its resources must be recovered successfully first.
    pub fn publish(&self, path: &Path, _ownership: &DaemonOwnership) -> Result<()> {
        self.validate()?;
        anyhow::ensure!(
            Self::load(path)?.is_none(),
            "Unrecovered firewall ownership record exists"
        );
        crate::util::atomic_create_durable(path, &serde_json::to_vec_pretty(self)?)
    }

    /// Preserve the exact set-creation acknowledgement across a crash. Publish
    /// before the next kernel mutation, while holding the same lifetime lock;
    /// never advance a stale owner's receipt or overwrite changed evidence.
    pub fn record_acquisition(
        &mut self,
        path: &Path,
        acquisition: crate::iptables::RoutingAcquisition,
        _ownership: &DaemonOwnership,
    ) -> Result<()> {
        use crate::iptables::RoutingAcquisition::{BothSets, PrimarySet, Reserved};

        anyhow::ensure!(
            self.identity == ProcessIdentity::current()?
                && Self::load(path)?.as_ref() == Some(&*self),
            "Firewall ownership changed before acquisition checkpoint"
        );
        anyhow::ensure!(
            matches!(
                (self.acquisition, acquisition),
                (Some(Reserved), PrimarySet | BothSets) | (Some(PrimarySet), BothSets)
            ),
            "Invalid firewall acquisition checkpoint transition"
        );
        let mut next = self.clone();
        next.acquisition = Some(acquisition);
        // A failed directory sync can leave `next` visible on disk. Keep our
        // acknowledged checkpoint unchanged and abort acquisition; recovery
        // must inspect the retained record instead of retrying a stale write.
        crate::util::atomic_write_durable(path, &serde_json::to_vec_pretty(&next)?)?;
        *self = next;
        Ok(())
    }

    pub fn remove(&self, path: &Path, _ownership: &DaemonOwnership) -> Result<()> {
        if let Some(recorded) = Self::load(path)? {
            anyhow::ensure!(
                recorded == *self,
                "Firewall ownership changed during cleanup"
            );
            fs::remove_file(path).context("Failed removing recovered firewall ownership record")?;
        }
        Ok(())
    }
}

pub struct DaemonOwnership {
    lock: fs::File,
    owner_pid: u32,
}

impl Drop for DaemonOwnership {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;

        // A helper between fork and exec still holds the same open file
        // description. Closing our copy alone can delay the next daemon.
        // Only the acquiring process may release ownership explicitly.
        if self.owner_pid == std::process::id() {
            // SAFETY: the file is open for the duration of this call.
            if unsafe { libc::flock(self.lock.as_raw_fd(), libc::LOCK_UN) } != 0 {
                tracing::warn!(error = %std::io::Error::last_os_error(), "Failed releasing daemon ownership");
            }
        }
    }
}

impl DaemonOwnership {
    pub fn acquire(path: &std::path::Path) -> Result<Self> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;

        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .with_context(|| format!("Failed opening daemon ownership lock {}", path.display()))?;
        // SAFETY: the descriptor belongs to a live File. flock does not borrow
        // memory, and closing this File releases ownership even after a crash.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "Cannot acquire daemon ownership at {}; another daemon may be running",
                    path.display()
                )
            });
        }
        Ok(Self {
            lock,
            owner_pid: std::process::id(),
        })
    }
}

/// What to do about an existing pidfile before starting a daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PidfileDecision {
    /// No usable existing record: start.
    Start,
    /// File holds `pid` of a LIVE process: another daemon owns the rules.
    Refuse(u32),
    /// File held `pid` of a DEAD process: a crashed predecessor left it
    /// behind (along with likely-stale firewall rules). Safe to take over
    /// after clearing that state.
    TakeOver(u32),
}

/// Decide the action for an existing pidfile. Pure so tests can inject any
/// liveness probe.
pub fn decide_pidfile_action<F>(existing_pid: Option<u32>, is_alive: F) -> PidfileDecision
where
    F: FnOnce(u32) -> bool,
{
    match existing_pid {
        None => PidfileDecision::Start,
        Some(pid) if is_alive(pid) => PidfileDecision::Refuse(pid),
        Some(pid) => PidfileDecision::TakeOver(pid),
    }
}

/// Read a pid from `path`; None if missing or unparseable (both treated as
/// "no usable record").
pub fn read_pidfile(path: &std::path::Path) -> Option<u32> {
    let bytes = read_persisted_bytes(path, 64).ok()?;
    parse_pidfile(&bytes)
}

fn parse_pidfile(bytes: &[u8]) -> Option<u32> {
    let content = std::str::from_utf8(bytes).ok()?;
    content
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|pid| *pid > 0 && *pid <= i32::MAX as u32)
}

/// Publish into the vacancy established by stale recovery. A claimant that
/// arrives during network discovery must survive our later startup admission.
pub fn write_pidfile(path: &std::path::Path, pid: u32) -> anyhow::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    anyhow::ensure!(
        pid > 0 && pid <= i32::MAX as u32,
        "Pidfile requires a positive process ID"
    );
    let dir = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    std::fs::create_dir_all(dir)?;
    let mut staged = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o666))
        .tempfile_in(dir)?;
    writeln!(staged, "{pid}")?;
    staged.as_file().sync_all()?;
    staged
        .persist_noclobber(path)
        .with_context(|| format!("Failed claiming daemon pidfile {}", path.display()))?;
    Ok(())
}

/// Remove the pidfile if present; missing is success.
pub fn remove_pidfile(path: &std::path::Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => {
            Err(error).with_context(|| format!("Failed removing daemon pidfile {}", path.display()))
        }
    }
}

/// A legacy PID can authorize recovery only when its literal path contains
/// a valid, bounded regular file. Only a missing entry establishes absence.
pub fn inspect_pidfile(path: &Path) -> Result<Option<u32>> {
    use std::os::unix::fs::OpenOptionsExt;

    let inspect = || {
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY)
            .open(path)?;
        read_persisted_file(file, 64)
    };
    let bytes = match inspect() {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("Cannot verify daemon pidfile {}", path.display()));
        }
    };
    let pid = parse_pidfile(&bytes)
        .with_context(|| format!("Invalid process ID in daemon pidfile {}", path.display()))?;
    Ok(Some(pid))
}

/// Finalize only the expected PID while holding the daemon ownership lock.
/// An absent file is already clean; invalid or changed evidence must prevent
/// release of the firewall receipt so a later cleanup can retry safely.
pub fn remove_owned_pidfile(path: &Path, expected_pid: u32) -> Result<()> {
    let Some(pid) = inspect_pidfile(path)? else {
        return Ok(());
    };
    anyhow::ensure!(
        pid == expected_pid,
        "Daemon pidfile {} no longer identifies expected owner {expected_pid}; preserving it and recovery evidence",
        path.display()
    );
    remove_pidfile(path)
}

/// True when `pid` refers to a live process. `kill(pid, 0)` returns EPERM
/// for a live process we lack permission to signal — that still counts as
/// alive.
pub fn process_alive(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if pid <= 0 {
        return false;
    }
    // SAFETY: kill(2) with signal 0 performs permission/liveness checks only;
    // no signal is delivered and no state is mutated.
    let rc = unsafe { libc::kill(pid, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn reload_signal_refuses_without_pidfd() {
        let identity = ProcessIdentity {
            pid: std::process::id(),
            start_ticks: 1,
            boot_id: "darwin-test".into(),
        };
        let error = signal_identified_process(&identity, 0)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("safe reload requires Linux pidfd support"),
            "{error}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn state_transaction_keeps_original_target_when_symlink_is_retargeted() -> Result<()> {
        use std::os::unix::fs::symlink;

        for directory_alias in [false, true] {
            let work = tempfile::tempdir()?.keep();
            let first_dir = work.join("first");
            let second_dir = work.join("second");
            fs::create_dir_all(&first_dir)?;
            fs::create_dir_all(&second_dir)?;
            let first_path = first_dir.join("state.json");
            let second_path = second_dir.join("state.json");
            State::update(&first_path, |state| {
                state.proxies.entry("first".into()).or_default().bytes_sent = 11;
            })?;
            State::update(&second_path, |state| {
                state.proxies.entry("second".into()).or_default().bytes_sent = 77;
            })?;
            let alias = work.join("current");
            let next = work.join("next");
            let (first_target, second_target) = if directory_alias {
                (&first_dir, &second_dir)
            } else {
                (&first_path, &second_path)
            };
            symlink(first_target, &alias)?;
            let requested = if directory_alias {
                alias.join("state.json")
            } else {
                alias.clone()
            };

            let mut independent = Ok(());
            let captured = State::update(&requested, |state| {
                independent = (|| -> Result<()> {
                    symlink(second_target, &next)?;
                    fs::rename(&next, &alias)?;
                    // This update owns the new directory lock and commits
                    // before the old transaction finishes its publication.
                    State::update(&requested, |latest| {
                        latest
                            .proxies
                            .entry("second".into())
                            .or_default()
                            .bytes_sent += 5;
                    })?;
                    Ok(())
                })();
                state.proxies.entry("first".into()).or_default().bytes_sent += 3;
            })?;
            independent?;

            assert_eq!(captured.proxies["first"].bytes_sent, 14);
            let first = State::load(&first_path)?;
            let second = State::load(&second_path)?;
            assert_eq!(first.proxies.len(), 1);
            assert_eq!(first.proxies["first"].bytes_sent, 14);
            assert_eq!(second.proxies.len(), 1);
            assert_eq!(second.proxies["second"].bytes_sent, 82);
            assert_eq!(State::load(&requested)?.proxies["second"].bytes_sent, 82);
            assert!(fs::symlink_metadata(&alias)?.file_type().is_symlink());
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rotated_state_directory_preserves_both_writers_counters() -> Result<()> {
        let work = tempfile::tempdir()?;
        let live = work.path().join("live");
        let retired = work.path().join("retired");
        let path = live.join("state.json");
        State::update(&path, |state| {
            state
                .proxies
                .entry("original".into())
                .or_default()
                .bytes_sent = 11;
        })?;

        let mut rotation = Ok(());
        State::update(&path, |original| {
            rotation = (|| -> Result<()> {
                fs::rename(&live, &retired)?;
                State::update(&path, |new| {
                    new.proxies
                        .entry("replacement".into())
                        .or_default()
                        .bytes_sent = 97;
                })?;
                Ok(())
            })();
            original.proxies.get_mut("original").unwrap().bytes_sent += 3;
        })?;
        rotation?;
        let old = State::read_only(&retired.join("state.json"))?;
        let new = State::read_only(&path)?;
        assert_eq!(old.proxies.len(), 1);
        assert_eq!(old.proxies["original"].bytes_sent, 14);
        assert_eq!(new.proxies.len(), 1);
        assert_eq!(new.proxies["replacement"].bytes_sent, 97);
        Ok(())
    }

    #[test]
    fn pidfd_signaling_rechecks_birth_and_boot_before_delivery() -> Result<()> {
        let identity = ProcessIdentity::current()?;
        // Signal zero exercises the actual pidfd syscall without installing
        // a process-wide handler or disrupting other tests.
        signal_identified_process(&identity, 0)?;
        let mut reused = identity.clone();
        reused.start_ticks = reused.start_ticks.saturating_add(1);
        assert!(signal_identified_process(&reused, 0)
            .unwrap_err()
            .to_string()
            .contains("identity changed"));
        let mut previous_boot = identity.clone();
        previous_boot.boot_id = "previous-boot".into();
        assert!(signal_identified_process(&previous_boot, 0).is_err());
        let mut invalid = identity;
        invalid.pid = 0;
        assert!(signal_identified_process(&invalid, 0).is_err());
        Ok(())
    }

    async fn live_fixture(config_path: &Path, port: u16) -> Result<LiveRuntimeSnapshot> {
        let runtime = RuntimeState::new(Some("live-observer".into()));
        let config = crate::config::AppConfig {
            active_proxy: Some("live-observer".into()),
            settings: crate::config::Settings {
                listen_port: port,
                ..crate::config::Settings::default()
            },
            ..crate::config::AppConfig::default()
        };
        runtime
            .record_applied_config(&config, Vec::new(), Vec::new(), 0, false, None)
            .await;
        runtime.set_ready(true).await;
        runtime
            .capture_live_snapshot(
                ProcessIdentity::current()?,
                configuration_identity(config_path)?,
                &StateStore::new_for_testing(),
                crate::load_balancer::LoadBalancer::new().get_stats(),
                true,
            )
            .await
    }

    #[tokio::test]
    async fn signal_ack_follows_the_read_that_started_after_receipt() -> Result<()> {
        let runtime = RuntimeState::new(None);
        let apply = async |reload| {
            runtime
                .record_applied_config(&Default::default(), Vec::new(), Vec::new(), 0, reload, None)
                .await;
        };
        apply(false).await;
        // A watcher read already in flight cannot satisfy a subsequent signal.
        runtime.begin_reload().await;
        runtime.queue_sighup(10).await;
        apply(true).await;
        let snapshot = async || runtime.inner.read().await.applied.clone().unwrap();
        assert!(snapshot().await.last_signal_reload.is_none());

        runtime.begin_reload().await;
        // The signaled stage was superseded by a newer edit before publication.
        runtime.begin_reload().await;
        runtime.queue_sighup(20).await;
        runtime.record_reload_rejected().await;
        let rejected = snapshot().await;
        let ack = rejected.last_signal_reload.as_ref().unwrap();
        assert_eq!(ack.received_boot_nanos, 10);
        assert!(!ack.applied);
        assert_eq!(ack.config_generation, 2);

        // A periodic verification cannot acknowledge an outstanding signal.
        apply(false).await;
        assert_eq!(
            snapshot()
                .await
                .last_signal_reload
                .as_ref()
                .unwrap()
                .received_boot_nanos,
            10
        );
        runtime.begin_reload().await;
        apply(true).await;
        runtime.begin_reload().await;
        runtime.record_reload_rejected().await;
        let current = snapshot().await;
        let ack = current.last_signal_reload.as_ref().unwrap();
        assert_eq!(current.last_reload_result, "rejected");
        assert!(ack.applied);
        assert_eq!(ack.config_generation, 3);
        assert_eq!(ack.received_boot_nanos, 20);
        Ok(())
    }

    #[tokio::test]
    async fn live_observer_checks_real_listener_birth_config_and_freshness() -> Result<()> {
        let work = tempfile::tempdir()?.keep();
        let config = work.join("config.toml");
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let snapshot = live_fixture(&config, listener.local_addr()?.port()).await?;
        let path = work.join("live.json");
        assert_eq!(observe_runtime_at(&config, &path).status, "absent");
        publish_runtime_snapshot(&path, &snapshot)?;
        assert_eq!(observe_runtime_at(&config, &path).status, "ready");
        assert!(observe_runtime_at(&config, &path).ready());
        assert_eq!(
            observe_runtime_at(&work.join("different.toml"), &path).status,
            "foreign"
        );
        let mut reused = snapshot.clone();
        reused.identity.start_ticks += 1;
        let reused_path = work.join("reused.json");
        publish_runtime_snapshot(&reused_path, &reused)?;
        assert_eq!(observe_runtime_at(&config, &reused_path).status, "dead");
        let mut stale = snapshot.clone();
        stale.captured_boot_nanos = boot_time_nanos()?
            .checked_sub(6_000_000_000)
            .unwrap_or(u64::MAX);
        let stale_path = work.join("stale.json");
        publish_runtime_snapshot(&stale_path, &stale)?;
        assert_eq!(observe_runtime_at(&config, &stale_path).status, "stale");
        drop(listener);
        assert_eq!(
            observe_runtime_at(&config, &path).status,
            "listener_missing"
        );
        assert!(!observe_runtime_at(&config, &path).ready());
        let malformed = work.join("malformed.json");
        fs::write(&malformed, b"{invalid")?;
        assert_eq!(
            observe_runtime_at(&config, &malformed).status,
            "unavailable"
        );
        Ok(())
    }

    #[test]
    fn listener_observation_only_retains_permission_denials() -> Result<()> {
        assert_eq!(listener_observation_status(Ok(true))?, "ready");
        assert_eq!(listener_observation_status(Ok(false))?, "listener_missing");
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            listener_observation_status(
                Err(anyhow::Error::new(denied).context("descriptor scan"))
            )?,
            "permission_limited"
        );
        for kind in [
            std::io::ErrorKind::NotFound,
            std::io::ErrorKind::InvalidData,
            std::io::ErrorKind::Other,
        ] {
            let error =
                listener_observation_status(Err(std::io::Error::from(kind).into())).unwrap_err();
            assert_eq!(error.downcast_ref::<std::io::Error>().unwrap().kind(), kind);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn restricted_listener_child(work: &Path) -> Result<()> {
        use std::io::Read;

        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let identity = ProcessIdentity::current()?;
        crate::util::atomic_write_resolved(
            &work.join("child.json"),
            &serde_json::to_vec(&(identity, listener.local_addr()?.port()))?,
        )?;
        let mut command = [0];
        std::io::stdin().read_exact(&mut command)?;
        anyhow::ensure!(command == *b"r", "Unexpected listener fixture command");
        // SAFETY: only this separately spawned test process changes its own
        // dumpability. The parent test runner and host credentials are intact.
        if unsafe {
            libc::prctl(
                libc::PR_SET_DUMPABLE,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error()).context("Could not restrict child /proc");
        }
        fs::write(work.join("restricted"), b"ready")?;
        // The pipe keeps the real listener alive until the parent releases it.
        let _ = std::io::stdin().read(&mut command)?;
        drop(listener);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn live_observer_retains_permission_limited_publication_without_trusting_it() -> Result<()>
    {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        use std::process::{Child, Command, Stdio};

        const CHILD_WORK: &str = "RUST_PROXY_RESTRICTED_LISTENER_CHILD";
        if let Some(work) = std::env::var_os(CHILD_WORK) {
            return restricted_listener_child(Path::new(&work));
        }

        struct ListenerChild(Child);
        impl Drop for ListenerChild {
            fn drop(&mut self) {
                drop(self.0.stdin.take());
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let work = tempfile::tempdir()?;
        let config = work.path().join("config.toml");
        let path = work.path().join("runtime.json");
        let mut child = ListenerChild(
            Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "state::tests::live_observer_retains_permission_limited_publication_without_trusting_it",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(CHILD_WORK, work.path())
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()?,
        );
        let (identity, port): (ProcessIdentity, u16) =
            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    anyhow::ensure!(
                        child.0.try_wait()?.is_none(),
                        "Listener child exited before publishing its identity"
                    );
                    match fs::read(work.path().join("child.json")) {
                        Ok(bytes) => return serde_json::from_slice(&bytes).map_err(Into::into),
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error.into()),
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await??;
        let mut snapshot =
            snapshot_with_inventory(live_fixture(&config, port).await?, &["192.0.2.7"]);
        snapshot.identity = identity;
        publish_runtime_snapshot(&path, &snapshot)?;
        let initial = observe_runtime_at(&config, &path);
        assert!(
            initial.ready(),
            "same-user listener must initially be verified"
        );
        assert_eq!(
            observe_routing_inventory_at(&initial, &routing_inventory_path(&path)).status,
            "available"
        );

        child
            .0
            .stdin
            .as_mut()
            .context("Listener child has no control pipe")?
            .write_all(b"r")?;
        tokio::time::timeout(Duration::from_secs(3), async {
            while !work.path().join("restricted").is_file() {
                anyhow::ensure!(
                    child.0.try_wait()?.is_none(),
                    "Listener child exited before restricting its descriptor inventory"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        let denied = process_owns_listener(snapshot.identity.pid, port)
            .expect_err("the rootless observer must be denied access to the nondumpable child");
        assert_eq!(
            denied.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        snapshot.sequence += 1;
        snapshot.captured_boot_nanos = boot_time_nanos()?;
        publish_runtime_snapshot(&path, &snapshot)?;
        let observed = observe_runtime_at(&config, &path);
        assert_eq!(observed.status, "permission_limited");
        assert!(!observed.ready());
        assert!(observed.age_ms.is_some_and(|age| age <= 5_000));
        let reported = observed
            .snapshot
            .as_ref()
            .context("published report was discarded")?;
        assert_eq!(reported.identity, snapshot.identity);
        assert_eq!(reported.sequence, snapshot.sequence);
        assert_eq!(
            reported.runtime.effective_proxy.as_deref(),
            Some("live-observer")
        );
        let inventory = observe_routing_inventory_at(&observed, &routing_inventory_path(&path));
        assert_eq!(inventory.status, "runtime_unavailable");
        assert!(inventory.snapshot.is_none());

        let mut stopped = snapshot.clone();
        stopped.ready = false;
        let mut stale = snapshot.clone();
        stale.captured_boot_nanos = boot_time_nanos()?
            .checked_sub(6_000_000_000)
            .unwrap_or(u64::MAX);
        let mut foreign = snapshot.clone();
        foreign.config_path = work.path().join("different.toml");
        let mut dead = snapshot.clone();
        dead.identity.start_ticks += 1;
        for (changed, expected, retained) in [
            (stopped, "stopped", true),
            (stale, "stale", true),
            (foreign, "foreign", false),
            (dead, "dead", true),
        ] {
            let rejected_path = work.path().join(format!("{expected}.json"));
            publish_runtime_snapshot(&rejected_path, &changed)?;
            let rejected = observe_runtime_at(&config, &rejected_path);
            assert_eq!(rejected.status, expected);
            assert!(!rejected.ready());
            assert_eq!(rejected.snapshot.is_some(), retained);
        }

        // Permission denial while reading the snapshot is still unavailable:
        // only a denied listener check may retain already validated contents.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000))?;
        let unreadable = observe_runtime_at(&config, &path);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        assert_eq!(unreadable.status, "unavailable");
        assert!(unreadable.snapshot.is_none());

        drop(child.0.stdin.take());
        let exited = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Some(status) = child.0.try_wait()? {
                    return Ok::<_, anyhow::Error>(status);
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await??;
        assert!(exited.success(), "listener fixture failed: {exited}");
        Ok(())
    }

    #[tokio::test]
    async fn stale_publisher_cannot_resurrect_a_stopped_snapshot() -> Result<()> {
        let work = tempfile::tempdir()?.keep();
        let config = work.join("config.toml");
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let snapshot = live_fixture(&config, listener.local_addr()?.port()).await?;
        let path = work.join("runtime.json");
        let mut stopped = snapshot.clone();
        stopped.ready = false;
        stopped.sequence += 1;
        publish_runtime_snapshot(&path, &stopped)?;
        publish_runtime_snapshot(&path, &snapshot)?;
        let observed = observe_runtime_at(&config, &path);
        assert_eq!(observed.status, "stopped");
        assert_eq!(observed.snapshot.unwrap().sequence, stopped.sequence);
        Ok(())
    }

    #[tokio::test]
    async fn pending_connections_share_large_target_lists_and_pin_their_generation() {
        let runtime = RuntimeState::new(None);
        let config = crate::config::AppConfig {
            targets: (0..8192)
                .map(|index| crate::config::TargetSpec::Simple(format!("target-{index}.example")))
                .collect(),
            ..Default::default()
        };
        let sources = config
            .targets
            .iter()
            .map(|target| RoutingSourceSnapshot {
                source: target.domain().into(),
                entry_count: 1,
                last_success_at: None,
                last_success_boot_nanos: None,
                stale: false,
            })
            .collect();
        runtime
            .record_applied_config(&config, Vec::new(), sources, 8192, false, None)
            .await;
        let first = runtime.routing_snapshot().await;
        let first_generation = first.inner.read().await;
        let expected = first_generation.applied.as_ref().unwrap();
        let targets = &expected.config.targets;
        let mut pending = Vec::new();
        for _ in 0..128 {
            let connection = runtime.routing_snapshot().await;
            {
                let inner = connection.inner.read().await;
                let applied = inner.applied.as_ref().unwrap();
                assert_eq!(applied.config.targets.as_ptr(), targets.as_ptr());
                assert_eq!(applied.sources.as_ptr(), expected.sources.as_ptr());
            }
            pending.push(connection);
        }

        runtime.record_reload_rejected().await;
        assert_eq!(expected.last_reload_result, "never");
        {
            let active = runtime.inner.read().await;
            let applied = active.applied.as_ref().unwrap();
            assert_eq!(applied.last_reload_result, "rejected");
        }
        runtime
            .record_applied_config(&Default::default(), Vec::new(), Vec::new(), 0, true, None)
            .await;
        assert_eq!(runtime.configuration_generation().await.unwrap(), 2);
        for connection in pending {
            assert_eq!(connection.configuration_generation().await.unwrap(), 1);
        }
        assert_eq!(expected.config.targets.len(), 8192);
        assert_eq!(expected.sources.len(), 8192);
    }

    #[tokio::test]
    async fn runtime_projection_strips_auth_and_health_paths_and_preserves_generations(
    ) -> Result<()> {
        let runtime = RuntimeState::new(Some("public-observer".into()));
        let config = crate::config::AppConfig {
            proxies: vec![crate::config::ProxyConfig {
                id: "public-observer".into(),
                url: "http://public-user:public-password@127.0.0.1:12345".into(),
                auth: crate::config::ProxyAuth { username: Some("public-config-user".into()), password: Some("public-config-password".into()), username_env: Some("PUBLIC_OBSERVER_USER".into()), password_env: Some("PUBLIC_OBSERVER_PASSWORD".into()) },
                health_check_url: Some("https://public-user:public-password@health.invalid/private-health-path?private-key=123".into()),
                priority: None,
                weight: 100,
            }],
            settings: crate::config::Settings {
                health_check_target: crate::config::HealthCheckTarget::Get {
                    url: "https://global-user:global-password@global.invalid/global-private-path?global-private-key=123".into(),
                },
                ..crate::config::Settings::default()
            },
            ..crate::config::AppConfig::default()
        };
        runtime
            .record_applied_config(
                &config,
                vec!["listen_port".into()],
                Vec::new(),
                1,
                false,
                None,
            )
            .await;
        runtime.record_reload_rejected().await;
        let state = StateStore::new_for_testing();
        state
            .record_health_check(
                "public-observer",
                false,
                None,
                Some("opaque-private-error".into()),
                1,
            )
            .await;
        let snapshot = runtime
            .capture_live_snapshot(
                ProcessIdentity::current()?,
                configuration_identity(Path::new("/tmp/public-observer-config"))?,
                &state,
                crate::load_balancer::LoadBalancer::new().get_stats(),
                true,
            )
            .await?;
        let text = serde_json::to_string(&snapshot)?;
        for private in [
            "public-user",
            "public-password",
            "public-config-user",
            "public-config-password",
            "PUBLIC_OBSERVER_USER",
            "PUBLIC_OBSERVER_PASSWORD",
            "private-health-path",
            "private-key",
            "global-user",
            "global-password",
            "global-private-path",
            "global-private-key",
            "opaque-private-error",
        ] {
            assert!(
                !text.contains(private),
                "published credential/path token {private}"
            );
        }
        assert_eq!(
            snapshot.applied.config.proxies[0]
                .health_check_url
                .as_deref(),
            Some("https://health.invalid")
        );
        assert_eq!(snapshot.applied.config_generation, 1);
        assert_eq!(snapshot.applied.routing_generation, 1);
        assert_eq!(snapshot.applied.last_reload_result, "rejected");
        runtime
            .record_applied_config(&config, Vec::new(), Vec::new(), 2, true, None)
            .await;
        let next = runtime
            .capture_live_snapshot(
                ProcessIdentity::current()?,
                configuration_identity(Path::new("/tmp/public-observer-config"))?,
                &StateStore::new_for_testing(),
                crate::load_balancer::LoadBalancer::new().get_stats(),
                true,
            )
            .await?;
        assert_eq!(next.applied.config_generation, 2);
        assert_eq!(next.applied.routing_generation, 2);
        assert_eq!(next.applied.last_reload_result, "applied");
        assert!(next.applied.pending_restart_fields.is_empty());
        Ok(())
    }

    fn store_at(path: PathBuf) -> Result<StateStore> {
        let initial = State::load(&path)?;
        Ok(StateStore {
            traffic: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            live: Arc::default(),
            inner: Arc::new(RwLock::new(initial.clone())),
            persisted: Arc::new(tokio::sync::Mutex::new(initial)),
            flush_task: Arc::new(tokio::sync::Mutex::new(None)),
            path: Some(path),
        })
    }

    #[tokio::test]
    async fn completed_write_deltas_survive_dropped_routing_snapshot_and_flush_once() -> Result<()>
    {
        let work = tempfile::tempdir()?.keep();
        let path = work.join("state.json");
        let store = store_at(path.clone())?;
        let admitted = store.routing_snapshot().await;
        let recorder = admitted.traffic_recorder("streaming");
        recorder.record(11, 13);
        drop(recorder);
        drop(admitted);

        // Live reads see bytes even though no tunnel-completion callback ran.
        let live = store.get_all_stats().await;
        assert_eq!(
            (
                live["streaming"].bytes_sent,
                live["streaming"].bytes_received
            ),
            (11, 13)
        );
        assert!(live["streaming"].last_active.is_some());

        // Independently published counters still merge with the pending delta.
        State::update(&path, |state| {
            let stats = state.proxies.entry("streaming".into()).or_default();
            stats.bytes_sent = 5;
            stats.bytes_received = 7;
        })?;
        store.flush().await?;
        store.flush().await?;
        let disk = State::load(&path)?;
        assert_eq!(
            (
                disk.proxies["streaming"].bytes_sent,
                disk.proxies["streaming"].bytes_received
            ),
            (16, 20)
        );
        assert_eq!(
            store.get_all_stats().await["streaming"],
            disk.proxies["streaming"]
        );
        Ok(())
    }

    #[tokio::test]
    async fn completed_writes_during_cancelled_flush_remain_pending_for_next_publication(
    ) -> Result<()> {
        let work = tempfile::tempdir()?.keep();
        let path = work.join("state.json");
        let store = store_at(path.clone())?;
        let recorder = store.traffic_recorder("streaming-during-flush");
        recorder.record(10, 20);
        let gate = crate::util::PersistenceLock::acquire(&path)?;
        let calling_store = store.clone();
        let caller = tokio::spawn(async move { calling_store.flush().await });
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if store.persisted.try_lock().is_err() {
                break;
            }
            anyhow::ensure!(
                Instant::now() < deadline,
                "flush never captured its owned snapshot"
            );
            tokio::task::yield_now().await;
        }
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        // This synchronous write cannot be lost with the cancelled caller.
        recorder.record(7, 11);
        drop(recorder);
        drop(gate);
        store.flush().await?;
        store.flush().await?;
        let disk = State::load(&path)?;
        let stats = &disk.proxies["streaming-during-flush"];
        assert_eq!((stats.bytes_sent, stats.bytes_received), (17, 31));
        assert_eq!(
            store.get_all_stats().await["streaming-during-flush"],
            *stats
        );
        Ok(())
    }

    #[tokio::test]
    async fn admissions_share_observations_until_a_live_update() {
        let store = StateStore::new_for_testing();
        store
            .record_health_check("edge", true, Some(12.0), None, 1)
            .await;
        let first = store.routing_snapshot().await;
        let second = store.routing_snapshot().await;
        let admitted_table = first.live.read().await.clone();
        assert!(Arc::ptr_eq(&admitted_table, &*second.live.read().await));
        store.invalidate_observations(&["unknown".into()]).await;
        assert!(Arc::ptr_eq(&admitted_table, &*store.live.read().await));

        store
            .record_health_check("edge", false, None, Some("offline".into()), 1)
            .await;
        assert_eq!(first.get_health_status("edge").await, HealthStatus::Healthy);
        assert_eq!(second.get_latency("edge").await, Some(12.0));
        assert_eq!(
            store.get_health_status("edge").await,
            HealthStatus::Unhealthy
        );
        assert!(!Arc::ptr_eq(&admitted_table, &*store.live.read().await));

        // Unobserved writes reuse the table, even with an older generation alive.
        let current = Arc::as_ptr(&*store.live.read().await);
        store.record_ping("edge", 24.0).await;
        assert_eq!(Arc::as_ptr(&*store.live.read().await), current);
        assert_eq!(first.get_latency("edge").await, Some(12.0));
    }

    #[tokio::test]
    async fn recent_latency_adapts_without_replacing_historical_ping_statistics() -> Result<()> {
        let work = tempfile::tempdir()?.keep();
        let path = work.join("state.json");
        let store = store_at(path.clone())?;
        for _ in 0..1000 {
            store.record_ping("changing", 10.0).await;
        }
        let admitted = store.routing_snapshot().await;

        for _ in 0..8 {
            store
                .record_health_check("changing", true, Some(1000.0), None, 1)
                .await;
        }
        assert!(store.get_latency("changing").await.unwrap() > 900.0);
        assert_eq!(admitted.get_latency("changing").await, Some(10.0));
        let history = &store.get_all_stats().await["changing"];
        assert_eq!(history.ping_samples, 1008);
        assert!((history.ping_avg_ms.unwrap() - 18_000.0 / 1008.0).abs() < 1e-9);

        for _ in 0..8 {
            store.record_ping("changing", 10.0).await;
        }
        assert!(store.get_latency("changing").await.unwrap() < 100.0);
        store.flush().await?;
        let reopened = store_at(path)?;
        assert_eq!(reopened.get_latency("changing").await, None);
        let persisted = &reopened.get_all_stats().await["changing"];
        assert_eq!(persisted.ping_samples, 1016);
        assert!((persisted.ping_avg_ms.unwrap() - 18_080.0 / 1016.0).abs() < 1e-9);
        Ok(())
    }

    #[tokio::test]
    async fn live_observation_projection_preserves_health_and_recent_routing_inputs() -> Result<()>
    {
        let work = tempfile::tempdir()?.keep();
        let source = StateStore::new_for_testing();
        source
            .record_health_check("unhealthy", true, Some(1.0), None, 1)
            .await;
        source
            .record_health_check(
                "unhealthy",
                false,
                None,
                Some("controlled failure".into()),
                1,
            )
            .await;
        source
            .record_health_check("degraded", true, Some(2.0), None, 1)
            .await;
        source.record_ping("history-only", 0.25).await;
        let config = crate::config::AppConfig {
            active_proxy: Some("degraded".into()),
            proxies: [
                "unhealthy",
                "degraded",
                "history-only",
                "unknown",
                "zero",
                "negative",
                "nan",
                "infinite",
            ]
            .into_iter()
            .map(|id| crate::config::ProxyConfig {
                id: id.into(),
                url: "http://127.0.0.1:12345".into(),
                auth: crate::config::ProxyAuth::default(),
                health_check_url: None,
                priority: None,
                weight: 100,
            })
            .collect(),
            ..crate::config::AppConfig::default()
        };
        let runtime = RuntimeState::new(config.active_proxy.clone());
        runtime
            .record_applied_config(&config, Vec::new(), Vec::new(), 0, false, None)
            .await;
        runtime.set_ready(true).await;
        let mut snapshot = runtime
            .capture_live_snapshot(
                ProcessIdentity::current()?,
                configuration_identity(&work.join("config.toml"))?,
                &source,
                crate::load_balancer::LoadBalancer::new().get_stats(),
                true,
            )
            .await?;
        let recent = Utc::now();
        let unhealthy = snapshot.proxy_health.get_mut("unhealthy").unwrap();
        unhealthy.ping_avg_ms = Some(0.5);
        unhealthy.last_healthy = Some(recent - chrono::Duration::seconds(20));
        let degraded = snapshot.proxy_health.get_mut("degraded").unwrap();
        degraded.health_status = HealthStatus::Degraded;
        degraded.ping_avg_ms = Some(9000.0);
        degraded.last_healthy = Some(recent);
        // The published estimate, not historical averages or reconstructed
        // success/failure events, must determine the projected routing input.
        snapshot.routing_latency_ms.insert("unhealthy".into(), 88.0);
        snapshot.routing_latency_ms.insert("degraded".into(), 9.0);
        snapshot.routing_latency_ms.remove("history-only");
        for (id, latency) in [
            ("zero", 0.0),
            ("negative", -1.0),
            ("nan", f64::NAN),
            ("infinite", f64::INFINITY),
        ] {
            snapshot.routing_latency_ms.insert(id.into(), latency);
        }
        // Stale map entries outside the applied proxy set must not affect
        // eligibility, latency, or UseLast's most-recently-healthy choice.
        snapshot.proxy_health.insert(
            "removed".into(),
            ProxyStats {
                health_status: HealthStatus::Healthy,
                last_healthy: Some(recent + chrono::Duration::seconds(20)),
                ..ProxyStats::default()
            },
        );
        snapshot.routing_latency_ms.insert("removed".into(), 0.01);

        let projected = StateStore::from_live_observation(Some(&snapshot));
        assert_eq!(
            projected.get_health_status("unhealthy").await,
            HealthStatus::Unhealthy
        );
        assert_eq!(
            projected.get_health_status("degraded").await,
            HealthStatus::Degraded
        );
        assert_eq!(
            projected.get_health_status("unknown").await,
            HealthStatus::Unknown
        );
        assert_eq!(
            projected.get_health_status("removed").await,
            HealthStatus::Unknown
        );
        assert_eq!(projected.get_latency("unhealthy").await, Some(88.0));
        assert_eq!(projected.get_latency("degraded").await, Some(9.0));
        assert_eq!(projected.get_latency("zero").await, Some(0.0));
        for id in [
            "history-only",
            "unknown",
            "negative",
            "nan",
            "infinite",
            "removed",
        ] {
            assert_eq!(projected.get_latency(id).await, None, "{id}");
        }
        assert_eq!(
            projected.get_last_healthy_proxy().await.as_deref(),
            Some("degraded")
        );
        assert!(projected.get_healthy_proxies().await.is_empty());
        let observations = projected.live.read().await;
        assert_eq!(observations.len(), config.proxies.len());
        for id in ["unhealthy", "degraded", "history-only"] {
            assert_eq!(observations[id].stats, snapshot.proxy_health[id]);
        }
        assert_eq!(observations["unknown"].stats, ProxyStats::default());
        Ok(())
    }

    #[tokio::test]
    async fn absent_live_observation_is_unknown_and_cannot_start_persistence() -> Result<()> {
        let projected = StateStore::from_live_observation(None);
        assert!(projected.path.is_none());
        assert!(projected.live.read().await.is_empty());
        assert!(projected.get_all_stats().await.is_empty());
        assert_eq!(
            projected.get_health_status("previously-healthy").await,
            HealthStatus::Unknown
        );
        assert_eq!(projected.get_latency("previously-healthy").await, None);
        assert_eq!(projected.get_last_healthy_proxy().await, None);

        // Holding every persistence gate proves refusal happens before any
        // worker is spawned or lock is awaited; a dummy filename is not safe.
        let pending = projected.flush_task.lock().await;
        let persisted = projected.persisted.lock().await;
        let inner = projected.inner.write().await;
        let error = tokio::time::timeout(Duration::from_secs(1), projected.flush())
            .await
            .context("Live projection waited for a persistence lock")?
            .unwrap_err();
        assert!(error.to_string().contains("no persistence path"));
        assert!(pending.is_none());
        assert!(persisted.proxies.is_empty());
        assert!(inner.proxies.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn live_snapshot_exposes_routing_latency_without_restoring_stale_history() -> Result<()> {
        let state = StateStore::new_for_testing();
        for _ in 0..1000 {
            state.record_ping("changing", 10.0).await;
        }
        for _ in 0..8 {
            state
                .record_health_check("changing", true, Some(1000.0), None, 1)
                .await;
        }
        state.record_ping("zero", 0.0).await;
        state.record_ping("invalid", f64::NAN).await;
        state.record_ping("removed", 1.0).await;
        let mut config = crate::config::AppConfig {
            proxies: ["changing", "zero", "invalid", "unknown"]
                .into_iter()
                .map(|id| crate::config::ProxyConfig {
                    id: id.into(),
                    url: "http://127.0.0.1:12345".into(),
                    auth: crate::config::ProxyAuth::default(),
                    health_check_url: None,
                    priority: None,
                    weight: 100,
                })
                .collect(),
            ..crate::config::AppConfig::default()
        };
        let runtime = RuntimeState::new(None);
        runtime
            .record_applied_config(&config, Vec::new(), Vec::new(), 1, false, None)
            .await;
        let snapshot = runtime
            .capture_live_snapshot(
                ProcessIdentity::current()?,
                configuration_identity(Path::new("/tmp/live-latency-config.toml"))?,
                &state,
                crate::load_balancer::LoadBalancer::new().get_stats(),
                true,
            )
            .await?;
        assert_eq!(snapshot.routing_latency_ms.len(), 2);
        assert_eq!(snapshot.routing_latency_ms["zero"], 0.0);
        assert_eq!(
            Some(snapshot.routing_latency_ms["changing"]),
            state.get_latency("changing").await
        );
        assert!(snapshot.routing_latency_ms["changing"] > 900.0);
        assert!(snapshot.proxy_health["changing"].ping_avg_ms.unwrap() < 20.0);
        assert_eq!(snapshot.proxy_health["changing"].ping_samples, 1008);
        assert!(!snapshot.proxy_health.contains_key("removed"));

        // Existing heartbeat files remain readable after adding the field;
        // historical health statistics cannot fill a missing live estimate.
        let mut old_format = serde_json::to_value(&snapshot)?;
        old_format
            .as_object_mut()
            .unwrap()
            .remove("routing_latency_ms");
        let old_snapshot: LiveRuntimeSnapshot = serde_json::from_value(old_format)?;
        assert!(old_snapshot.routing_latency_ms.is_empty());
        assert_eq!(old_snapshot.proxy_health["changing"].ping_samples, 1008);

        // Reload invalidates a replaced endpoint and removes a deleted proxy.
        // Neither may reappear in the next generation's routing observations.
        state.invalidate_observations(&["changing".into()]).await;
        config.proxies[0].url = "http://127.0.0.1:23456".into();
        config.proxies.retain(|proxy| proxy.id != "zero");
        runtime
            .record_applied_config(&config, Vec::new(), Vec::new(), 2, true, None)
            .await;
        let next = runtime
            .capture_live_snapshot(
                ProcessIdentity::current()?,
                configuration_identity(Path::new("/tmp/live-latency-config.toml"))?,
                &state,
                crate::load_balancer::LoadBalancer::new().get_stats(),
                true,
            )
            .await?;
        assert!(next.routing_latency_ms.is_empty());
        assert_eq!(next.applied.config_generation, 2);
        assert_eq!(state.get_all_stats().await["changing"].ping_samples, 1008);
        assert_eq!(snapshot.routing_latency_ms.len(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn invalid_latency_samples_do_not_poison_routing_or_historical_averages() {
        let store = StateStore::new_for_testing();
        for invalid in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0] {
            store.record_ping("invalid", invalid).await;
            store
                .record_health_check("invalid", true, Some(invalid), None, 1)
                .await;
        }
        assert_eq!(store.get_latency("invalid").await, None);
        let history = &store.get_all_stats().await["invalid"];
        assert_eq!(history.ping_samples, 0);
        assert_eq!(history.ping_avg_ms, None);
        assert_eq!(history.last_ping_at, None);

        store.record_ping("invalid", 20.0).await;
        let last_ping = store.get_all_stats().await["invalid"].last_ping_at;
        store.record_ping("invalid", f64::NAN).await;
        store
            .record_health_check("invalid", true, Some(-5.0), None, 1)
            .await;
        assert_eq!(store.get_latency("invalid").await, Some(20.0));
        let history = &store.get_all_stats().await["invalid"];
        assert_eq!(history.ping_avg_ms, Some(20.0));
        assert_eq!(history.ping_samples, 1);
        assert_eq!(history.last_ping_at, last_ping);
        assert_eq!(history.health_status, HealthStatus::Healthy);

        store.record_ping("bounds", f64::MAX).await;
        store.record_ping("bounds", 0.0).await;
        let estimate = store.get_latency("bounds").await.unwrap();
        assert!(estimate.is_finite() && estimate > 0.0 && estimate < f64::MAX);
        store.record_ping("zero", 0.0).await;
        assert_eq!(store.get_latency("zero").await, Some(0.0));
    }

    #[tokio::test]
    async fn invalidated_observations_stay_invalid_after_flush_and_old_snapshot_is_frozen(
    ) -> Result<()> {
        let work = tempfile::tempdir()?.keep();
        let store = store_at(work.join("state.json"))?;
        store.record_activated("endpoint", Utc::now()).await;
        store.record_traffic("endpoint", 10, 20).await;
        store
            .record_health_check("endpoint", true, Some(100.0), None, 2)
            .await;
        store.record_ping("endpoint", 200.0).await;
        let snapshot = store.routing_snapshot().await;
        assert_eq!(store.get_latency("endpoint").await, Some(125.0));
        store.invalidate_observations(&["endpoint".into()]).await;
        store.flush().await?;
        assert_eq!(
            store.get_health_status("endpoint").await,
            HealthStatus::Unknown
        );
        assert_eq!(store.get_latency("endpoint").await, None);
        assert!(store.get_last_healthy_proxy().await.is_none());
        assert_eq!(
            snapshot.get_health_status("endpoint").await,
            HealthStatus::Healthy
        );
        assert_eq!(snapshot.get_latency("endpoint").await, Some(125.0));
        let history = store.get_all_stats().await;
        assert_eq!(
            (
                history["endpoint"].bytes_sent,
                history["endpoint"].bytes_received
            ),
            (10, 20)
        );
        assert!(history["endpoint"].activated_at.is_some());
        assert_eq!(history["endpoint"].ping_samples, 2);
        assert_eq!(history["endpoint"].ping_avg_ms, Some(150.0));
        store.record_ping("endpoint", 5.0).await;
        assert_eq!(store.get_latency("endpoint").await, Some(5.0));
        store
            .record_health_check(
                "endpoint",
                false,
                None,
                Some("new endpoint failure".into()),
                2,
            )
            .await;
        assert_eq!(
            store.get_health_status("endpoint").await,
            HealthStatus::Unknown
        );
        store
            .record_health_check(
                "endpoint",
                false,
                None,
                Some("second new failure".into()),
                2,
            )
            .await;
        assert_eq!(
            store.get_health_status("endpoint").await,
            HealthStatus::Unhealthy
        );
        store.flush().await?;
        assert_eq!(
            store.get_health_status("endpoint").await,
            HealthStatus::Unhealthy
        );
        Ok(())
    }

    #[tokio::test]
    async fn increasing_degradation_delay_defers_existing_activation_without_overflow() {
        let runtime = RuntimeState::new(None);
        assert!(runtime.update_degradation_state(&[], 0).await);
        assert!(runtime.is_degraded().await);
        assert!(runtime.update_degradation_state(&[], u64::MAX).await);
        assert!(!runtime.is_degraded().await);
        assert!(runtime.update_degradation_state(&[], 0).await);
        assert!(
            runtime
                .update_degradation_state(&["available".into()], 0)
                .await
        );
        assert!(!runtime.is_degraded().await);
    }

    #[tokio::test]
    async fn degradation_deadline_expires_on_reads_without_another_health_round() -> Result<()> {
        let runtime = RuntimeState::new(None);
        runtime
            .record_applied_config(
                &crate::config::AppConfig::default(),
                Vec::new(),
                Vec::new(),
                0,
                false,
                None,
            )
            .await;
        assert!(!runtime.update_degradation_state(&[], 1).await);
        // A forward wall-clock jump must neither postpone nor trigger policy.
        // The persisted UTC timestamp remains display metadata only.
        runtime.inner.write().await.all_unhealthy_since =
            Some(Utc::now() + chrono::Duration::days(1));
        let connection = runtime.routing_snapshot().await;
        assert!(!connection.is_degraded().await);
        tokio::time::sleep(Duration::from_millis(1100)).await;

        assert!(connection.is_degraded().await);
        assert!(connection.get_status_snapshot().await.degradation_active);
        // A copied connection generation cannot mutate the live owner's
        // transition state or emit its daemon-wide activation event.
        assert!(!runtime.inner.read().await.degradation_active);
        let published = runtime
            .capture_live_snapshot(
                ProcessIdentity::current()?,
                configuration_identity(Path::new("/deadline-test-config.toml"))?,
                &StateStore::new_for_testing(),
                crate::load_balancer::LoadBalancer::new().get_stats(),
                true,
            )
            .await?;
        assert!(published.runtime.degradation_active);
        assert_eq!(published.applied.config_generation, 1);
        assert!(runtime.get_degradation_status().await.unwrap().active);
        assert!(runtime.is_degraded().await);
        Ok(())
    }

    #[tokio::test]
    async fn degradation_delay_changes_keep_the_original_failure_instant() {
        let runtime = RuntimeState::new(None);
        assert!(!runtime.update_degradation_state(&[], 1).await);
        let unhealthy_since = runtime
            .get_degradation_status()
            .await
            .unwrap()
            .unhealthy_since;
        assert!(!runtime.update_degradation_state(&[], 60).await);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(!runtime.is_degraded().await);

        // Shortening the pending delay uses the already elapsed unhealthy
        // period; it must not start a fresh one-second grace on reload.
        assert!(runtime.update_degradation_state(&[], 1).await);
        assert!(runtime.is_degraded().await);
        assert_eq!(
            runtime
                .get_degradation_status()
                .await
                .unwrap()
                .unhealthy_since,
            unhealthy_since
        );
        assert!(runtime.update_degradation_state(&[], 60).await);
        assert!(!runtime.is_degraded().await);
    }

    #[tokio::test]
    async fn recovery_and_rebase_cancel_pending_and_expired_degradation_deadlines() {
        let pending = RuntimeState::new(None);
        pending.update_degradation_state(&[], 1).await;
        let admitted = pending.routing_snapshot().await;
        pending
            .update_degradation_state(&["recovered".into()], 1)
            .await;

        let expired = RuntimeState::new(None);
        expired.update_degradation_state(&[], 0).await;
        expired
            .update_degradation_state(&["recovered".into()], 0)
            .await;

        let rebased = RuntimeState::new(None);
        rebased.update_degradation_state(&[], 1).await;
        rebased.rebase(Some("new-generation".into())).await;
        tokio::time::sleep(Duration::from_millis(1100)).await;
        for runtime in [&pending, &expired, &rebased] {
            assert!(!runtime.is_degraded().await);
            assert!(runtime.get_degradation_status().await.is_none());
            let snapshot = runtime.get_status_snapshot().await;
            assert!(!snapshot.degradation_active);
            assert!(snapshot.all_unhealthy_since.is_none());
        }
        // Work already admitted retains its own health/config generation.
        assert!(admitted.is_degraded().await);
    }

    #[tokio::test]
    async fn disabled_health_config_cannot_reactivate_a_degradation_deadline() {
        let runtime = RuntimeState::new(None);
        runtime.update_degradation_state(&[], 0).await;
        let admitted = runtime.routing_snapshot().await;
        let config = crate::config::AppConfig {
            settings: crate::config::Settings {
                health_check_enabled: false,
                ..crate::config::Settings::default()
            },
            ..crate::config::AppConfig::default()
        };
        runtime
            .record_applied_config(&config, Vec::new(), Vec::new(), 0, true, None)
            .await;
        assert!(!runtime.is_degraded().await);
        assert!(runtime.get_degradation_status().await.is_none());
        assert!(!runtime.update_degradation_state(&[], 0).await);
        assert!(!runtime.routing_snapshot().await.is_degraded().await);
        assert!(admitted.is_degraded().await);
    }

    #[tokio::test]
    async fn runtime_rebase_resets_failback_and_degradation_but_preserves_socket_safety() {
        let runtime = RuntimeState::new(Some("first".into()));
        runtime.set_firewall_context(true, Some(0x1234)).await;
        runtime.failover_to("second").await;
        runtime.record_recovery_detected().await;
        runtime.update_degradation_state(&[], 0).await;
        let snapshot = runtime.routing_snapshot().await;
        runtime.rebase(Some("third".into())).await;
        assert_eq!(
            runtime.get_effective_proxy().await.as_deref(),
            Some("third")
        );
        assert_eq!(runtime.get_original_proxy().await.as_deref(), Some("third"));
        assert!(!runtime.is_failed_over().await);
        assert!(!runtime.is_degraded().await);
        assert_eq!(runtime.firewall_context().await, (true, Some(0x1234)));
        assert_eq!(
            snapshot.get_effective_proxy().await.as_deref(),
            Some("second")
        );
        assert_eq!(
            snapshot.get_original_proxy().await.as_deref(),
            Some("first")
        );
        assert!(snapshot.is_failed_over().await);
        assert!(snapshot.is_degraded().await);
    }

    #[tokio::test]
    async fn stale_daemon_snapshot_preserves_cli_activation_and_adds_only_dirty_counters(
    ) -> Result<()> {
        let work = tempfile::tempdir()?;
        let path = work.path().join("state.json");
        State::update(&path, |state| {
            state.proxies.insert(
                "shared".into(),
                ProxyStats {
                    bytes_sent: 100,
                    bytes_received: 200,
                    ping_avg_ms: Some(20.0),
                    ping_samples: 1,
                    ..ProxyStats::default()
                },
            );
        })?;
        let store = store_at(path.clone())?;
        store.record_traffic("shared", 5, 7).await;
        store.record_ping("shared", 40.0).await;
        store
            .record_health_check("shared", false, None, Some("outage".into()), 1)
            .await;
        let activation = Utc::now() + chrono::Duration::seconds(60);
        State::update(&path, |state| {
            let stats = state.proxies.get_mut("shared").unwrap();
            stats.activated_at = Some(activation);
            stats.last_active = Some(activation);
            state
                .proxies
                .insert("independent-cli".into(), ProxyStats::default());
        })?;
        store.flush().await?;
        store.flush().await?; // Repeated flush cannot reapply acknowledged deltas.
        let disk = State::load(&path)?;
        let stats = &disk.proxies["shared"];
        assert_eq!((stats.bytes_sent, stats.bytes_received), (105, 207));
        assert_eq!(stats.activated_at, Some(activation));
        assert_eq!(stats.last_active, Some(activation));
        assert_eq!(stats.ping_samples, 2);
        assert_eq!(stats.ping_avg_ms, Some(30.0));
        assert_eq!(stats.health_status, HealthStatus::Unhealthy);
        assert_eq!(stats.last_failure_reason.as_deref(), Some("outage"));
        assert!(disk.proxies.contains_key("independent-cli"));
        assert_eq!(store.get_all_stats().await["shared"], *stats);
        Ok(())
    }

    #[tokio::test]
    async fn independent_stale_stores_merge_counter_and_ping_sample_deltas_once() -> Result<()> {
        let work = tempfile::tempdir()?;
        let path = work.path().join("state.json");
        State::update(&path, |state| {
            state.proxies.insert(
                "shared".into(),
                ProxyStats {
                    bytes_sent: 1,
                    bytes_received: 2,
                    ping_avg_ms: Some(10.0),
                    ping_samples: 1,
                    ..ProxyStats::default()
                },
            );
        })?;
        let first = store_at(path.clone())?;
        let second = store_at(path.clone())?;
        first.record_traffic("shared", 3, 4).await;
        second.record_traffic("shared", 5, 6).await;
        first.record_ping("shared", 30.0).await;
        second.record_ping("shared", 50.0).await;
        let (a, b) = tokio::join!(first.flush(), second.flush());
        a?;
        b?;
        first.flush().await?;
        second.flush().await?;
        let disk = State::load(&path)?;
        let stats = &disk.proxies["shared"];
        assert_eq!((stats.bytes_sent, stats.bytes_received), (9, 12));
        assert_eq!(stats.ping_samples, 3);
        assert!((stats.ping_avg_ms.unwrap() - 30.0).abs() < 1e-9);
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_flush_caller_cannot_double_apply_commit_or_drop_inflight_traffic(
    ) -> Result<()> {
        let work = tempfile::tempdir()?;
        let path = work.path().join("state.json");
        let store = store_at(path.clone())?;
        store.record_traffic("shared", 10, 20).await;
        let gate = crate::util::PersistenceLock::acquire(&path)?;
        let calling_store = store.clone();
        let caller = tokio::spawn(async move { calling_store.flush().await });
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if store.persisted.try_lock().is_err() {
                break;
            }
            anyhow::ensure!(
                Instant::now() < deadline,
                "flush never captured its owned snapshot"
            );
            tokio::task::yield_now().await;
        }
        // This current-thread runtime observes the worker after it yielded on
        // filesystem I/O; its dirty snapshot exists and publication is gated.
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        store.record_traffic("shared", 7, 11).await;
        drop(gate);
        store.flush().await?;
        let disk = State::load(&path)?;
        assert_eq!(
            (
                disk.proxies["shared"].bytes_sent,
                disk.proxies["shared"].bytes_received
            ),
            (17, 31)
        );
        assert_eq!(
            store.get_all_stats().await["shared"],
            disk.proxies["shared"]
        );
        Ok(())
    }

    #[tokio::test]
    async fn failed_publication_keeps_old_bytes_and_pending_deltas_for_retry() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        // The workspace's existing CLI seam requires a non-root test actor.
        anyhow::ensure!(
            unsafe { libc::geteuid() } != 0,
            "publication-permission control requires non-root"
        );
        let work = tempfile::tempdir()?;
        let path = work.path().join("state.json");
        State::default().save(&path)?;
        let original = fs::read(&path)?;
        let store = store_at(path.clone())?;
        store.record_traffic("shared", 11, 13).await;
        fs::set_permissions(work.path(), fs::Permissions::from_mode(0o500))?;
        let failed = store.flush().await;
        fs::set_permissions(work.path(), fs::Permissions::from_mode(0o700))?;
        assert!(failed.is_err());
        assert_eq!(fs::read(&path)?, original);
        store.record_traffic("shared", 5, 7).await;
        store.flush().await?;
        let disk = State::load(&path)?;
        assert_eq!(
            (
                disk.proxies["shared"].bytes_sent,
                disk.proxies["shared"].bytes_received
            ),
            (16, 20)
        );
        Ok(())
    }

    #[test]
    fn unreadable_state_is_an_error_and_cannot_be_misclassified_as_corrupt() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        anyhow::ensure!(
            unsafe { libc::geteuid() } != 0,
            "state read-permission control requires non-root"
        );
        let work = tempfile::tempdir()?;
        let path = work.path().join("state.json");
        State::default().save(&path)?;
        let original = fs::read(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000))?;
        let failed = State::load(&path);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        assert!(failed.is_err());
        assert_eq!(fs::read(&path)?, original);
        assert_eq!(
            fs::read_dir(work.path())?.count(),
            1,
            "read failure created a false quarantine"
        );
        Ok(())
    }

    #[test]
    fn persisted_reads_bound_input_without_quarantining_io_failures() -> Result<()> {
        let work = tempfile::tempdir()?.keep();
        let path = work.join("state.json");
        let alias = work.join("state-alias.json");
        fs::write(&path, br#"{"proxies":{}}"#)?;
        std::os::unix::fs::symlink(&path, &alias)?;
        assert!(State::load(&alias)?.proxies.is_empty());
        let bytes = fs::read(&path)?;
        assert_eq!(read_persisted_bytes(&alias, bytes.len() as u64)?, bytes);
        assert_eq!(
            read_persisted_bytes(&alias, bytes.len() as u64 - 1)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );

        let replacement = work.join("replacement.json");
        let mut changed = State::default();
        changed.proxies.insert(
            "changed".into(),
            ProxyStats {
                bytes_sent: 7,
                ..ProxyStats::default()
            },
        );
        fs::write(&replacement, serde_json::to_vec(&changed)?)?;
        fs::rename(&path, work.join("previous.json"))?;
        fs::rename(&replacement, &path)?;
        assert_eq!(State::load(&alias)?.proxies["changed"].bytes_sent, 7);
        assert!(fs::symlink_metadata(&alias)?.file_type().is_symlink());

        for nonregular in [work.as_path(), Path::new("/dev/zero")] {
            assert_eq!(
                read_persisted_bytes(nonregular, MAX_STATE_FILE_BYTES)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::InvalidInput
            );
        }
        let large = work.join("oversized.json");
        let file = fs::File::create(&large)?;
        file.set_len(MAX_STATE_FILE_BYTES + 1)?;
        let count = fs::read_dir(&work)?.count();
        for result in [
            State::load(&large),
            State::update(&large, |_| panic!("unreadable state reached mutation")),
        ] {
            let error = result.unwrap_err();
            assert!(format!("{error:#}").contains("byte input limit"));
        }
        assert_eq!(fs::metadata(&large)?.len(), MAX_STATE_FILE_BYTES + 1);
        assert_eq!(fs::read_dir(&work)?.count(), count);

        // procfs advertises zero bytes while returning a longer regular-file
        // stream. This exercises the actual read cap, not just metadata.len().
        #[cfg(target_os = "linux")]
        assert_eq!(
            read_persisted_bytes(Path::new("/proc/self/stat"), 1)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );
        Ok(())
    }

    #[tokio::test]
    async fn persisted_fifo_reads_fail_promptly_without_stranding_publication_locks() -> Result<()>
    {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::FileTypeExt;

        let work = tempfile::tempdir()?.keep();
        let fifo = work.join("blocked.json");
        let alias = work.join("alias.json");
        let name = std::ffi::CString::new(fifo.as_os_str().as_bytes())?;
        // SAFETY: a live terminated pathname inside the test-owned directory.
        anyhow::ensure!(
            unsafe { libc::mkfifo(name.as_ptr(), 0o600) } == 0,
            "create state FIFO"
        );
        std::os::unix::fs::symlink(&fifo, &alias)?;
        let config = work.join("config.toml");
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let snapshot = snapshot_with_inventory(
            live_fixture(&config, listener.local_addr()?.port()).await?,
            &["192.0.2.7"],
        );
        let (sender, receiver) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let check = || -> Result<()> {
                let runtime = RuntimeObservation {
                    status: "ready".into(),
                    age_ms: Some(0),
                    snapshot: Some(snapshot.clone()),
                };
                for path in [&fifo, &alias] {
                    for result in [
                        State::load(path),
                        State::update(path, |_| panic!("FIFO reached mutation")),
                    ] {
                        assert!(format!("{:#}", result.unwrap_err()).contains("regular file"));
                    }
                    assert!(read_pidfile(path).is_none());
                    assert_eq!(observe_runtime_at(&config, path).status, "unavailable");
                    assert_eq!(
                        observe_routing_inventory_at(&runtime, path).status,
                        "unavailable"
                    );
                    assert!(format!(
                        "{:#}",
                        publish_runtime_snapshot(path, &snapshot).unwrap_err()
                    )
                    .contains("regular file"));
                }
                assert!(fs::metadata(&fifo)?.file_type().is_fifo());
                assert!(fs::symlink_metadata(&alias)?.file_type().is_symlink());
                assert!(!fs::read_dir(&work)?.any(|entry| entry
                    .is_ok_and(|entry| entry.file_name().to_string_lossy().contains(".corrupt-"))));
                // Both failing writers acquired this directory; neither may
                // strand it or mutate the original FIFO to enable recovery.
                State::update(&work.join("recovered.json"), |_| {})?;
                Ok(())
            };
            let _ = sender.send(check());
        });
        receiver
            .recv_timeout(std::time::Duration::from_secs(2))
            .context("persisted reader waited for a FIFO writer")??;
        worker
            .join()
            .map_err(|_| anyhow::anyhow!("persisted reader worker panicked"))?;
        Ok(())
    }

    #[tokio::test]
    async fn runtime_publication_preserves_an_unreadable_previous_generation() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        anyhow::ensure!(
            unsafe { libc::geteuid() } != 0,
            "read-permission control requires non-root"
        );
        let work = tempfile::tempdir()?.keep();
        let path = work.join("runtime.json");
        let routes_path = routing_inventory_path(&path);
        let config = work.join("config.toml");
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let snapshot = snapshot_with_inventory(
            live_fixture(&config, listener.local_addr()?.port()).await?,
            &["192.0.2.7"],
        );
        publish_runtime_snapshot(&path, &snapshot)?;
        let original = fs::read(&path)?;
        let original_routes = fs::read(&routes_path)?;
        let original_permissions = fs::metadata(&path)?.permissions();
        let mut next = snapshot_with_inventory(snapshot, &["198.51.100.19"]);
        next.sequence += 1;
        next.applied.routing_generation += 1;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000))?;
        let rejected = publish_runtime_snapshot(&path, &next);
        // Restore the fixture before any assertion can unwind.
        fs::set_permissions(&path, original_permissions)?;
        let rejected = rejected.expect_err("unreadable sequence was silently replaced");
        assert!(format!("{rejected:#}").contains("Cannot read the previous runtime snapshot"));
        assert_eq!(fs::read(&path)?, original);
        assert_eq!(fs::read(&routes_path)?, original_routes);

        // Retrying the same candidate must release the failed transaction's
        // directory lock and advance both publications together.
        next.captured_boot_nanos = boot_time_nanos()?;
        publish_runtime_snapshot(&path, &next)?;
        let observed = observe_runtime_at(&config, &path);
        assert!(observed.ready());
        assert_eq!(observed.snapshot.as_ref().unwrap().sequence, next.sequence);
        let inventory = observe_routing_inventory_at(&observed, &routes_path);
        assert_eq!(inventory.status, "available");
        let inventory = inventory
            .snapshot
            .context("missing replacement inventory")?;
        assert_eq!(
            inventory.routing_generation,
            next.applied.routing_generation
        );
        assert_eq!(inventory.routes.sources[0].entries, vec!["198.51.100.19"]);
        Ok(())
    }

    #[tokio::test]
    async fn runtime_publication_preserves_fifo_routing_inventory_and_prior_runtime() -> Result<()>
    {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::FileTypeExt;
        let work = tempfile::tempdir()?.keep();
        let path = work.join("runtime.json");
        let routes_path = routing_inventory_path(&path);
        let config = work.join("config.toml");
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let snapshot = snapshot_with_inventory(
            live_fixture(&config, listener.local_addr()?.port()).await?,
            &["192.0.2.7"],
        );
        publish_runtime_snapshot(&path, &snapshot)?;
        let original = fs::read(&path)?;
        let saved_routes = work.join("routing.previous.json");
        fs::rename(&routes_path, &saved_routes)?;
        let fifo_path = std::ffi::CString::new(routes_path.as_os_str().as_bytes())?;
        // SAFETY: the path is a valid NUL-terminated string in this fixture.
        anyhow::ensure!(
            unsafe { libc::mkfifo(fifo_path.as_ptr(), 0o600) } == 0,
            "cannot create routing FIFO: {}",
            std::io::Error::last_os_error()
        );
        let mut next = snapshot_with_inventory(snapshot, &["198.51.100.19"]);
        next.sequence += 1;
        next.applied.routing_generation += 1;
        let rejected = publish_runtime_snapshot(&path, &next)
            .expect_err("routing publication silently replaced a FIFO");
        assert!(format!("{rejected:#}").contains("Routing inventory must be a regular file"));
        assert!(fs::symlink_metadata(&routes_path)?.file_type().is_fifo());
        assert_eq!(fs::read(&path)?, original);

        // Preserve the special-file fixture, repair its path, and prove the
        // failed publication released the lock for a complete retry.
        fs::rename(&routes_path, work.join("routing.fifo-preserved"))?;
        fs::rename(&saved_routes, &routes_path)?;
        next.captured_boot_nanos = boot_time_nanos()?;
        publish_runtime_snapshot(&path, &next)?;
        let observed = observe_runtime_at(&config, &path);
        assert!(observed.ready());
        assert_eq!(observed.snapshot.as_ref().unwrap().sequence, next.sequence);
        let inventory = observe_routing_inventory_at(&observed, &routes_path);
        assert_eq!(inventory.status, "available");
        let inventory = inventory
            .snapshot
            .context("missing replacement inventory")?;
        assert_eq!(
            inventory.routing_generation,
            next.applied.routing_generation
        );
        assert_eq!(inventory.routes.sources[0].entries, vec!["198.51.100.19"]);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    struct OpenWatch {
        observer: fs::File,
    }

    /// inotify IN_OPEN is the Linux signal that the reader has seen the corrupt
    /// bytes. The descriptor stays owned until the event is consumed.
    #[cfg(target_os = "linux")]
    impl OpenWatch {
        fn arm(path: &Path) -> Result<Self> {
            use std::os::fd::FromRawFd;
            use std::os::unix::ffi::OsStrExt;
            // SAFETY: initializes an owned inotify descriptor with close-on-exec.
            let descriptor = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
            anyhow::ensure!(
                descriptor >= 0,
                "cannot observe corrupt reader's actual file open"
            );
            // SAFETY: descriptor ownership is transferred exactly once to this File.
            let observer = unsafe { fs::File::from_raw_fd(descriptor) };
            let name = std::ffi::CString::new(path.as_os_str().as_bytes())?;
            // SAFETY: live descriptor and NUL-terminated pathname, valid event mask.
            anyhow::ensure!(
                unsafe { libc::inotify_add_watch(descriptor, name.as_ptr(), libc::IN_OPEN) } >= 0,
                "cannot watch state file"
            );
            Ok(Self { observer })
        }

        fn wait_until_opened(&mut self) -> Result<()> {
            use std::io::Read;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
            let mut event = [0; 64];
            loop {
                match self.observer.read(&mut event) {
                    Ok(n) if n >= 16 => return Ok(()),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                    outcome => anyhow::bail!("unexpected state-open observation: {outcome:?}"),
                }
                anyhow::ensure!(
                    std::time::Instant::now() < deadline,
                    "reader did not open old corrupt bytes"
                );
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
    }

    // Darwin's kqueue vnode filter has no open event (sys/event.h stops at
    // NOTE_LEASE_RELEASE). This race is observed with inotify IN_OPEN, so it
    // stays Linux-only instead of sleeping and hoping.
    #[cfg(target_os = "linux")]
    #[test]
    fn corrupt_reader_rechecks_after_a_complete_concurrent_publication() -> Result<()> {
        let work = tempfile::tempdir()?;
        let path = work.path().join("state.json");
        fs::write(&path, b"corrupt-before-writer")?;
        let gate = crate::util::PersistenceLock::acquire(&path)?;
        let mut watch = OpenWatch::arm(&path)?;
        let reader_path = path.clone();
        let reader = std::thread::spawn(move || State::load(&reader_path));
        watch.wait_until_opened()?;
        let mut good = State::default();
        good.proxies.insert(
            "published".into(),
            ProxyStats {
                bytes_sent: 77,
                ..ProxyStats::default()
            },
        );
        // The controller already holds the real transaction lock.
        good.save_locked(&gate)?;
        drop(gate);
        let loaded = reader
            .join()
            .map_err(|_| anyhow::anyhow!("state reader panicked"))??;
        assert_eq!(loaded.proxies["published"].bytes_sent, 77);
        assert_eq!(State::load(&path)?.proxies["published"].bytes_sent, 77);
        assert_eq!(
            fs::read_dir(work.path())?.count(),
            1,
            "reader quarantined a good publication"
        );
        Ok(())
    }

    #[test]
    fn repeated_corruption_preserves_every_original_quarantine_and_file_alias() -> Result<()> {
        use std::os::unix::fs::symlink;
        let work = tempfile::tempdir()?;
        let path = work.path().join("state.json");
        let alias = work.path().join("alias.json");
        symlink(&path, &alias)?;
        for bytes in [b"first-corrupt".as_slice(), b"second-corrupt".as_slice()] {
            fs::write(&path, bytes)?;
            assert!(State::load(&alias)?.proxies.is_empty());
            assert!(fs::symlink_metadata(&alias)?.file_type().is_symlink());
            assert!(!path.exists());
        }
        let mut saved: Vec<_> = fs::read_dir(work.path())?
            .filter_map(|entry| {
                let path = entry.ok()?.path();
                path.file_name()?
                    .to_string_lossy()
                    .starts_with("state.json.corrupt-")
                    .then(|| fs::read(path).unwrap())
            })
            .collect();
        saved.sort();
        assert_eq!(
            saved,
            vec![b"first-corrupt".to_vec(), b"second-corrupt".to_vec()]
        );
        Ok(())
    }

    // RuntimeState degradation tracking tests

    #[tokio::test]
    async fn test_runtime_state_initial_not_degraded() {
        let state = RuntimeState::new(Some("proxy-a".to_string()));
        assert!(!state.is_degraded().await);
    }

    #[tokio::test]
    async fn test_runtime_state_degradation_delay_debounces() {
        let state = RuntimeState::new(Some("proxy-a".to_string()));
        let delay_secs = 2;

        // All proxies become unhealthy - should not immediately degrade
        let healthy: Vec<String> = vec![];
        let changed = state.update_degradation_state(&healthy, delay_secs).await;
        assert!(!changed); // Not yet degraded
        assert!(!state.is_degraded().await);
    }

    #[tokio::test]
    async fn test_runtime_state_degradation_activates_after_delay() {
        let state = RuntimeState::new(Some("proxy-a".to_string()));
        let delay_secs = 0; // Zero delay means immediate activation

        // With zero delay, degradation should activate immediately
        let healthy: Vec<String> = vec![];
        let _changed = state.update_degradation_state(&healthy, delay_secs).await;
        assert!(state.is_degraded().await);
    }

    #[tokio::test]
    async fn test_runtime_state_recovery_resets_degradation() {
        let state = RuntimeState::new(Some("proxy-a".to_string()));

        // First, trigger degradation with zero delay
        let empty: Vec<String> = vec![];
        state.update_degradation_state(&empty, 0).await;
        assert!(state.is_degraded().await);

        // Now a proxy becomes healthy - should reset
        let healthy = vec!["proxy-a".to_string()];
        state.update_degradation_state(&healthy, 0).await;
        assert!(!state.is_degraded().await);
    }

    #[tokio::test]
    async fn test_runtime_state_degradation_status_tracking() {
        let state = RuntimeState::new(Some("proxy-a".to_string()));

        // Initially no degradation status
        assert!(state.get_degradation_status().await.is_none());

        // After all unhealthy, should have status
        let empty: Vec<String> = vec![];
        state.update_degradation_state(&empty, 5).await;
        let status = state.get_degradation_status().await;
        assert!(status.is_some());
        let status = status.unwrap();
        assert!(!status.active); // Not yet active (delay not elapsed)
    }

    #[tokio::test]
    async fn test_runtime_state_failover_tracking() {
        let state = RuntimeState::new(Some("proxy-a".to_string()));

        // Initially not failed over
        assert!(!state.is_failed_over().await);
        assert_eq!(
            state.get_effective_proxy().await,
            Some("proxy-a".to_string())
        );

        // Perform failover
        state.failover_to("proxy-b").await;
        assert!(state.is_failed_over().await);
        assert_eq!(
            state.get_effective_proxy().await,
            Some("proxy-b".to_string())
        );
        assert_eq!(
            state.get_original_proxy().await,
            Some("proxy-a".to_string())
        );

        // Perform failback
        state.failback().await;
        assert!(!state.is_failed_over().await);
        assert_eq!(
            state.get_effective_proxy().await,
            Some("proxy-a".to_string())
        );
    }

    #[tokio::test]
    async fn test_runtime_state_failback_delay() {
        let state = RuntimeState::new(Some("proxy-a".to_string()));

        // Initially failback delay has not passed (no recovery detected)
        assert!(!state.failback_delay_passed(5).await);

        // Record recovery
        state.record_recovery_detected().await;

        // With 0 delay, should pass immediately
        assert!(state.failback_delay_passed(0).await);
        // Large configured delays must not wrap into negative signed seconds
        // and authorize an immediate failback/switch.
        assert!(!state.failback_delay_passed(u64::MAX).await);
        state.rebase(Some("proxy-a".into())).await;
        assert!(state.can_switch(0).await);
        assert!(!state.can_switch(u64::MAX).await);
    }

    #[tokio::test]
    async fn failback_recovery_uses_monotonic_elapsed_time_and_keeps_its_first_success() {
        let state = RuntimeState::new(Some("primary".into()));
        state.failover_to("secondary").await;
        let started = Instant::now() - Duration::from_secs(2);
        {
            let mut inner = state.inner.write().await;
            inner.recovery_detected_at = Some(started);
            // UTC timestamps remain display metadata, even after a wall-clock jump.
            inner.last_switch_at = Some(Utc::now() + chrono::Duration::hours(24));
        }
        state.record_recovery_detected().await;
        assert_eq!(state.inner.read().await.recovery_detected_at, Some(started));
        assert!(state.failback_delay_passed(1).await);
        assert!(!state.failback_delay_passed(60).await);
        assert!(!state.failback_delay_passed(u64::MAX).await);
        state.clear_recovery_detected().await;
        state.record_recovery_detected().await;
        assert!(!state.failback_delay_passed(1).await);
        assert!(state.failback_delay_passed(0).await);
    }

    #[tokio::test]
    async fn test_runtime_state_recovery_detection_cleared() {
        let state = RuntimeState::new(Some("proxy-a".to_string()));

        // Record recovery
        state.record_recovery_detected().await;
        assert!(state.failback_delay_passed(0).await);

        // Clear recovery (proxy failed again)
        state.clear_recovery_detected().await;
        assert!(!state.failback_delay_passed(0).await);
    }

    #[tokio::test]
    async fn test_runtime_state_snapshot() {
        let state = RuntimeState::new(Some("proxy-a".to_string()));

        // Get initial snapshot
        let snapshot = state.get_status_snapshot().await;
        assert_eq!(snapshot.effective_proxy, Some("proxy-a".to_string()));
        assert_eq!(snapshot.original_proxy, Some("proxy-a".to_string()));
        assert!(!snapshot.is_failed_over);
        assert!(!snapshot.degradation_active);
        assert!(snapshot.all_unhealthy_since.is_none());
    }

    // StateStore tests

    #[tokio::test]
    async fn test_state_store_last_healthy_proxy() {
        let store = StateStore::new_for_testing();

        // Initially no last healthy proxy
        assert!(store.get_last_healthy_proxy().await.is_none());

        // Record a health check success
        store
            .record_health_check("proxy-a", true, Some(50.0), None, 3)
            .await;

        // Now should have last healthy proxy
        assert_eq!(
            store.get_last_healthy_proxy().await,
            Some("proxy-a".to_string())
        );
    }

    #[tokio::test]
    async fn test_state_store_health_status_tracking() {
        let store = StateStore::new_for_testing();

        // Initially unknown status
        assert_eq!(
            store.get_health_status("proxy-a").await,
            HealthStatus::Unknown
        );

        // Record success - should become healthy
        store
            .record_health_check("proxy-a", true, Some(50.0), None, 3)
            .await;
        assert_eq!(
            store.get_health_status("proxy-a").await,
            HealthStatus::Healthy
        );

        // Record failures - after threshold should become unhealthy
        for _ in 0..3 {
            store
                .record_health_check("proxy-a", false, None, Some("timeout".to_string()), 3)
                .await;
        }
        assert_eq!(
            store.get_health_status("proxy-a").await,
            HealthStatus::Unhealthy
        );
    }

    #[tokio::test]
    async fn test_state_store_healthy_proxies_list() {
        let store = StateStore::new_for_testing();

        // No healthy proxies initially
        assert!(store.get_healthy_proxies().await.is_empty());

        // Add some healthy proxies
        store
            .record_health_check("proxy-a", true, Some(50.0), None, 3)
            .await;
        store
            .record_health_check("proxy-b", true, Some(60.0), None, 3)
            .await;

        let healthy = store.get_healthy_proxies().await;
        assert_eq!(healthy.len(), 2);
        assert!(healthy.contains(&"proxy-a".to_string()));
        assert!(healthy.contains(&"proxy-b".to_string()));
    }

    #[test]
    fn test_health_status_display() {
        assert_eq!(format!("{}", HealthStatus::Unknown), "unknown");
        assert_eq!(format!("{}", HealthStatus::Healthy), "healthy");
        assert_eq!(format!("{}", HealthStatus::Degraded), "degraded");
        assert_eq!(format!("{}", HealthStatus::Unhealthy), "unhealthy");
    }

    #[test]
    fn test_state_save_load_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");

        let mut state = State::default();
        state
            .proxies
            .insert("proxy-a".to_string(), ProxyStats::default());
        state.save(&path).unwrap();

        let loaded = State::load(&path).unwrap();
        // Compare via canonical serialization (State does not derive PartialEq).
        assert_eq!(
            serde_json::to_string_pretty(&loaded).unwrap(),
            serde_json::to_string_pretty(&state).unwrap()
        );
    }

    #[test]
    fn test_state_load_recovers_from_corrupt_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        std::fs::write(&path, "{ this is not valid json").unwrap();

        let loaded = State::load(&path).unwrap();
        assert_eq!(loaded.proxies.len(), 0);

        let mut sidecars: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("state.json.corrupt-"))
            .collect();
        sidecars.sort();
        assert_eq!(sidecars.len(), 1, "exactly one corrupt sidecar expected");
        let kept = std::fs::read_to_string(dir.path().join(&sidecars[0])).unwrap();
        assert_eq!(kept, "{ this is not valid json", "original bytes preserved");
        assert!(
            !path.exists(),
            "corrupt file moved aside, not left in place"
        );
    }

    #[test]
    fn test_state_double_save_leaves_valid_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");

        for i in 0..2 {
            let mut state = State::default();
            state
                .proxies
                .insert(format!("proxy-{}", i), ProxyStats::default());
            state.save(&path).unwrap();
        }

        let entries: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["state.json"], "no temp files may linger");
        let loaded = State::load(&path).unwrap();
        assert!(loaded.proxies.contains_key("proxy-1"));
    }

    #[test]
    fn firewall_receipt_preserves_identity_until_matching_cleanup() -> Result<()> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let work = tempfile::tempdir()?.keep();
        let config_path = work.join("config.toml");
        let receipt_path = work.join("firewall.json");
        fs::write(&config_path, "targets = []")?;
        let ownership = DaemonOwnership::acquire(&work.join("daemon.lock"))?;
        let receipt = FirewallReceipt::new(&config_path, &crate::config::Settings::default())?;
        assert!(receipt.owner_is_live()?);
        assert!(receipt.is_current_boot()?);
        receipt.publish(&receipt_path, &ownership)?;
        assert_eq!(FirewallReceipt::load(&receipt_path)?, Some(receipt.clone()));
        assert_eq!(
            receipt_path.metadata()?.uid(),
            crate::iptables::firewall_receipt_owner()?
        );
        assert_eq!(receipt_path.metadata()?.permissions().mode() & 0o777, 0o600);
        let original = fs::read(&receipt_path)?;

        let mut other = receipt.clone();
        other.ipset_name = "different_routes".into();
        assert!(other.publish(&receipt_path, &ownership).is_err());
        assert!(other.remove(&receipt_path, &ownership).is_err());
        assert_eq!(fs::read(&receipt_path)?, original);
        receipt.remove(&receipt_path, &ownership)?;
        assert!(FirewallReceipt::load(&receipt_path)?.is_none());
        Ok(())
    }

    #[test]
    fn firewall_receipt_rejects_a_different_required_owner_without_mutating_evidence() -> Result<()>
    {
        use crate::iptables::RoutingAcquisition::PrimarySet;
        use std::os::unix::fs::MetadataExt;

        let work = tempfile::tempdir()?;
        let config_path = work.path().join("config.toml");
        let receipt_path = work.path().join("firewall.json");
        fs::write(&config_path, "targets = []")?;
        let ownership = DaemonOwnership::acquire(&work.path().join("daemon.lock"))?;
        let mut receipt = FirewallReceipt::new(&config_path, &crate::config::Settings::default())?;
        receipt.publish(&receipt_path, &ownership)?;
        let expected_owner = crate::iptables::firewall_receipt_owner()?;
        let foreign_owner = if expected_owner == 0 { 1 } else { 0 };
        let original = fs::read(&receipt_path)?;
        let metadata = fs::metadata(&receipt_path)?;
        let error = FirewallReceipt::load_for_owner(&receipt_path, foreign_owner).unwrap_err();
        assert!(format!("{error:#}").contains("owned by UID"));
        assert_eq!(fs::read(&receipt_path)?, original);
        assert_eq!(fs::metadata(&receipt_path)?.ino(), metadata.ino());
        assert_eq!(metadata.uid(), expected_owner);
        assert_eq!(metadata.mode() & 0o777, 0o600);
        assert_eq!(FirewallReceipt::load(&receipt_path)?, Some(receipt.clone()));

        receipt.record_acquisition(&receipt_path, PrimarySet, &ownership)?;
        let checkpoint = fs::metadata(&receipt_path)?;
        assert_ne!(checkpoint.ino(), metadata.ino());
        assert_eq!(checkpoint.uid(), expected_owner);
        assert_eq!(checkpoint.gid(), metadata.gid());
        assert_eq!(checkpoint.mode() & 0o777, 0o600);
        assert_eq!(checkpoint.nlink(), 1);
        assert!(FirewallReceipt::load_for_owner(&receipt_path, foreign_owner).is_err());
        assert_eq!(FirewallReceipt::load(&receipt_path)?, Some(receipt));
        Ok(())
    }

    #[test]
    fn firewall_receipt_sync_failures_preserve_visible_ownership_evidence() -> Result<()> {
        use crate::util::{with_publication_sync_hook, PublicationSyncPoint};
        use std::os::unix::fs::MetadataExt;

        for failed_point in [PublicationSyncPoint::File, PublicationSyncPoint::Directory] {
            let work = tempfile::tempdir()?.keep();
            let config_path = work.join("config.toml");
            let receipt_path = work.join("firewall.json");
            fs::write(&config_path, "targets = []")?;
            let ownership = DaemonOwnership::acquire(&work.join("daemon.lock"))?;
            let receipt = FirewallReceipt::new(&config_path, &crate::config::Settings::default())?;
            let target = receipt_path.clone();
            let error = with_publication_sync_hook(
                move |path, point| {
                    if path == target.as_path() && point == failed_point {
                        Err(std::io::Error::from_raw_os_error(libc::EIO))
                    } else {
                        Ok(())
                    }
                },
                || receipt.publish(&receipt_path, &ownership),
            )
            .unwrap_err();

            if failed_point == PublicationSyncPoint::File {
                assert!(FirewallReceipt::load(&receipt_path)?.is_none());
                assert_eq!(fs::read_dir(&work)?.count(), 2);
                // Before commit, retrying creates the first receipt normally.
                receipt.publish(&receipt_path, &ownership)?;
            } else {
                assert!(format!("{error:#}").contains("committed but directory durability"));
                assert_eq!(FirewallReceipt::load(&receipt_path)?, Some(receipt.clone()));
                let committed = fs::read(&receipt_path)?;
                assert!(receipt.publish(&receipt_path, &ownership).is_err());
                let mut foreign = receipt.clone();
                foreign.identity.start_ticks += 1;
                assert!(foreign.remove(&receipt_path, &ownership).is_err());
                assert_eq!(fs::read(&receipt_path)?, committed);
            }
            let metadata = fs::metadata(&receipt_path)?;
            assert_eq!(metadata.uid(), crate::iptables::firewall_receipt_owner()?);
            assert_eq!(metadata.mode() & 0o777, 0o600);
            assert_eq!(metadata.nlink(), 1, "ownership staging link was retained");
            assert_eq!(fs::read_dir(&work)?.count(), 3);
        }
        Ok(())
    }

    #[test]
    fn firewall_checkpoint_sync_failure_does_not_acknowledge_or_overwrite_a_new_generation(
    ) -> Result<()> {
        use crate::iptables::RoutingAcquisition::{BothSets, PrimarySet, Reserved};
        use crate::util::{with_publication_sync_hook, PublicationSyncPoint};
        use std::os::unix::fs::MetadataExt;

        for failed_point in [PublicationSyncPoint::File, PublicationSyncPoint::Directory] {
            let work = tempfile::tempdir()?.keep();
            let config_path = work.join("config.toml");
            let receipt_path = work.join("firewall.json");
            fs::write(&config_path, "targets = []")?;
            let ownership = DaemonOwnership::acquire(&work.join("daemon.lock"))?;
            let mut receipt =
                FirewallReceipt::new(&config_path, &crate::config::Settings::default())?;
            receipt.publish(&receipt_path, &ownership)?;
            let original = fs::read(&receipt_path)?;
            let original_metadata = fs::metadata(&receipt_path)?;
            let original_identity = receipt.identity.clone();
            let target = receipt_path.clone();
            let error = with_publication_sync_hook(
                move |path, point| {
                    if path == target.as_path() && point == failed_point {
                        Err(std::io::Error::from_raw_os_error(libc::EIO))
                    } else {
                        Ok(())
                    }
                },
                || receipt.record_acquisition(&receipt_path, PrimarySet, &ownership),
            )
            .unwrap_err();
            assert_eq!(receipt.acquisition, Some(Reserved));
            assert_eq!(receipt.identity, original_identity);

            if failed_point == PublicationSyncPoint::File {
                assert_eq!(fs::read(&receipt_path)?, original);
                assert_eq!(FirewallReceipt::load(&receipt_path)?, Some(receipt.clone()));
                receipt.record_acquisition(&receipt_path, PrimarySet, &ownership)?;
            } else {
                assert!(format!("{error:#}").contains("committed but directory durability"));
                let committed = fs::read(&receipt_path)?;
                let mut recorded = FirewallReceipt::load(&receipt_path)?.unwrap();
                assert_eq!(recorded.acquisition, Some(PrimarySet));
                assert_eq!(recorded.identity, original_identity);
                assert!(receipt
                    .record_acquisition(&receipt_path, BothSets, &ownership)
                    .is_err());
                assert!(receipt.remove(&receipt_path, &ownership).is_err());
                assert_eq!(fs::read(&receipt_path)?, committed);
                // An explicit reread reconciles the visible checkpoint. The
                // stale in-memory owner could not silently replace it above.
                recorded.record_acquisition(&receipt_path, BothSets, &ownership)?;
            }
            let metadata = fs::metadata(&receipt_path)?;
            assert_eq!(
                (metadata.uid(), metadata.gid(), metadata.mode()),
                (
                    original_metadata.uid(),
                    original_metadata.gid(),
                    original_metadata.mode()
                )
            );
            assert_eq!(metadata.nlink(), 1);
            assert_eq!(fs::read_dir(&work)?.count(), 3);
        }
        Ok(())
    }

    #[test]
    fn firewall_receipt_creation_preserves_a_record_raced_after_admission() -> Result<()> {
        use crate::util::{with_publication_sync_hook, PublicationSyncPoint};
        use std::io::Write;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

        let work = tempfile::tempdir()?.keep();
        let config_path = work.join("config.toml");
        let receipt_path = work.join("firewall.json");
        fs::write(&config_path, "targets = []")?;
        let ownership = DaemonOwnership::acquire(&work.join("daemon.lock"))?;
        let receipt = FirewallReceipt::new(&config_path, &crate::config::Settings::default())?;
        let mut foreign = receipt.clone();
        foreign.identity.start_ticks += 1;
        foreign.ipset_name = "foreign_routes".into();
        let foreign_bytes = serde_json::to_vec_pretty(&foreign)?;
        let injected = foreign_bytes.clone();
        let target = receipt_path.clone();
        let error = with_publication_sync_hook(
            move |path, point| {
                if path == target.as_path() && point == PublicationSyncPoint::File {
                    // The initial receipt admission and metadata probe already
                    // found no file. Claim its name before the actual commit.
                    let mut file = fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(path)?;
                    file.write_all(&injected)?;
                    file.sync_all()?;
                }
                Ok(())
            },
            || receipt.publish(&receipt_path, &ownership),
        )
        .unwrap_err();
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::AlreadyExists
        );
        assert_eq!(FirewallReceipt::load(&receipt_path)?, Some(foreign));
        assert!(receipt.publish(&receipt_path, &ownership).is_err());
        assert!(receipt.remove(&receipt_path, &ownership).is_err());
        assert_eq!(fs::read(&receipt_path)?, foreign_bytes);
        let metadata = fs::metadata(&receipt_path)?;
        // SAFETY: this reads the test process's effective credentials.
        assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
        assert_eq!(metadata.mode() & 0o777, 0o600);
        assert_eq!(metadata.nlink(), 1);
        assert_eq!(fs::read_dir(&work)?.count(), 3);
        Ok(())
    }

    #[test]
    fn firewall_acquisition_checkpoints_preserve_identity_and_cannot_regress() -> Result<()> {
        use crate::iptables::RoutingAcquisition::{BothSets, PrimarySet, Reserved};

        let work = tempfile::tempdir()?;
        let config_path = work.path().join("config.toml");
        let receipt_path = work.path().join("firewall.json");
        fs::write(&config_path, "targets = []")?;
        let ownership = DaemonOwnership::acquire(&work.path().join("daemon.lock"))?;
        let mut receipt = FirewallReceipt::new(&config_path, &crate::config::Settings::default())?;
        receipt.publish(&receipt_path, &ownership)?;
        let mut stale = receipt.clone();
        receipt.record_acquisition(&receipt_path, PrimarySet, &ownership)?;
        assert_eq!(FirewallReceipt::load(&receipt_path)?, Some(receipt.clone()));
        let primary = fs::read(&receipt_path)?;
        assert!(stale
            .record_acquisition(&receipt_path, BothSets, &ownership)
            .is_err());
        assert!(receipt
            .record_acquisition(&receipt_path, Reserved, &ownership)
            .is_err());
        assert_eq!(fs::read(&receipt_path)?, primary);

        receipt.record_acquisition(&receipt_path, BothSets, &ownership)?;
        let complete = fs::read(&receipt_path)?;
        assert!(receipt
            .record_acquisition(&receipt_path, PrimarySet, &ownership)
            .is_err());
        assert_eq!(fs::read(&receipt_path)?, complete);
        assert_eq!(FirewallReceipt::load(&receipt_path)?, Some(receipt.clone()));

        // A receipt written before checkpoints existed remains readable, but
        // supplies no additional authority to delete partially acquired sets.
        let mut legacy = serde_json::to_value(&receipt)?;
        legacy["schema_version"] = 1.into();
        legacy.as_object_mut().unwrap().remove("network_namespace");
        legacy.as_object_mut().unwrap().remove("acquisition");
        fs::write(&receipt_path, serde_json::to_vec(&legacy)?)?;
        let legacy = FirewallReceipt::load(&receipt_path)?.unwrap();
        assert_eq!(legacy.acquisition, None);
        assert_eq!(legacy.identity, receipt.identity);
        legacy.require_network_namespace()?;
        Ok(())
    }

    #[test]
    fn firewall_receipt_rejects_unsafe_or_corrupt_recovery_evidence() -> Result<()> {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let work = tempfile::tempdir()?.keep();
        let config_path = work.join("config.toml");
        let receipt_path = work.join("firewall.json");
        fs::write(&config_path, "targets = []")?;
        let ownership = DaemonOwnership::acquire(&work.join("daemon.lock"))?;
        let receipt = FirewallReceipt::new(&config_path, &crate::config::Settings::default())?;
        receipt.publish(&receipt_path, &ownership)?;
        let original = fs::read(&receipt_path)?;

        let link = work.join("receipt-link.json");
        symlink(&receipt_path, &link)?;
        assert!(FirewallReceipt::load(&link).is_err());
        assert!(FirewallReceipt::load(&work).is_err());
        fs::set_permissions(&receipt_path, fs::Permissions::from_mode(0o622))?;
        assert!(FirewallReceipt::load(&receipt_path).is_err());
        fs::set_permissions(&receipt_path, fs::Permissions::from_mode(0o600))?;

        let mut unsupported = receipt.clone();
        unsupported.schema_version = 4;
        let mut missing_backend = receipt.clone();
        missing_backend.schema_version = 3;
        let mut downgraded = receipt.clone();
        downgraded.firewall_backend = Some(crate::iptables::FirewallBackend::NfTables);
        let mut builtin = receipt.clone();
        builtin.chain_name = "OUTPUT".into();
        let mut absent_namespace = receipt.clone();
        absent_namespace.network_namespace = None;
        let mut invalid_namespace = receipt.clone();
        invalid_namespace.network_namespace.as_mut().unwrap().inode = 0;
        for invalid in [
            b"{ incomplete".to_vec(),
            vec![b' '; 16 * 1024 + 1],
            serde_json::to_vec(&unsupported)?,
            serde_json::to_vec(&missing_backend)?,
            serde_json::to_vec(&downgraded)?,
            serde_json::to_vec(&builtin)?,
            serde_json::to_vec(&absent_namespace)?,
            serde_json::to_vec(&invalid_namespace)?,
        ] {
            fs::write(&receipt_path, &invalid)?;
            assert!(FirewallReceipt::load(&receipt_path).is_err());
            assert!(receipt.publish(&receipt_path, &ownership).is_err());
            assert_eq!(fs::read(&receipt_path)?, invalid);
        }
        fs::write(&receipt_path, original)?;
        assert_eq!(FirewallReceipt::load(&receipt_path)?, Some(receipt));
        Ok(())
    }

    #[test]
    fn unreaped_exited_owner_is_not_a_live_daemon() -> Result<()> {
        use std::process::{Command, Stdio};

        let mut child = Command::new("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()?;
        let outcome = (|| -> Result<()> {
            let identity = ProcessIdentity {
                pid: child.id(),
                start_ticks: process_start_ticks(child.id())?,
                boot_id: ProcessIdentity::current()?.boot_id,
            };
            assert!(identity.matches_live_process()?);
            drop(child.stdin.take());
            let started = std::time::Instant::now();
            while !matches!(process_status(child.id())?.0, 'Z' | 'X') {
                anyhow::ensure!(
                    started.elapsed() < std::time::Duration::from_secs(3),
                    "Child did not exit after its input closed"
                );
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            assert!(!identity.matches_live_process()?);
            Ok(())
        })();
        let _ = child.kill();
        child.wait()?;
        outcome
    }

    #[test]
    fn test_decide_pidfile_action_all_cases() {
        // No file: start.
        assert_eq!(
            decide_pidfile_action(None, |_| true),
            PidfileDecision::Start
        );
        // Live owner: refuse.
        assert_eq!(
            decide_pidfile_action(Some(4242), |pid| pid == 4242),
            PidfileDecision::Refuse(4242)
        );
        // Dead owner (crash): take over.
        assert_eq!(
            decide_pidfile_action(Some(4242), |_| false),
            PidfileDecision::TakeOver(4242)
        );
    }

    #[test]
    fn test_pidfile_write_read_remove_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rust_proxy.pid");

        assert_eq!(read_pidfile(&path), None, "missing file reads as None");

        write_pidfile(&path, 12345).unwrap();
        assert_eq!(read_pidfile(&path), Some(12345));

        // Startup may publish only after recovery releases the prior PID.
        assert!(write_pidfile(&path, 999).is_err());
        assert_eq!(read_pidfile(&path), Some(12345));
        remove_owned_pidfile(&path, 12345).unwrap();
        write_pidfile(&path, 999).unwrap();
        assert_eq!(read_pidfile(&path), Some(999));

        remove_pidfile(&path).unwrap();
        assert_eq!(read_pidfile(&path), None);
    }

    #[test]
    fn pidfile_cleanup_distinguishes_absence_from_real_removal_failure() -> Result<()> {
        let work = tempfile::tempdir()?.keep();
        remove_pidfile(&work.join("absent.pid"))?;
        let not_a_file = work.join("not-a-file.pid");
        fs::create_dir(&not_a_file)?;
        assert!(remove_pidfile(&not_a_file).is_err());
        assert!(not_a_file.is_dir());
        Ok(())
    }

    #[test]
    fn owned_pidfile_cleanup_is_strict_and_idempotent() -> Result<()> {
        use std::os::unix::fs::symlink;

        let work = tempfile::tempdir()?;
        let owned = work.path().join("owned.pid");
        remove_owned_pidfile(&owned, 4242)?;
        write_pidfile(&owned, 4242)?;
        remove_owned_pidfile(&owned, 4242)?;
        assert!(!owned.exists());
        remove_owned_pidfile(&owned, 4242)?;

        let oversized = [b'1'; 65];
        let cases: [(&str, &[u8]); 7] = [
            ("changed", b"4243\n"),
            ("malformed", b"not-a-pid\n"),
            ("zero", b"0\n"),
            ("negative", b"-1\n"),
            ("out-of-range", b"2147483648\n"),
            ("invalid-utf8", &[0xff, b'\n']),
            ("oversized", &oversized),
        ];
        for (case, bytes) in cases {
            let path = work.path().join(format!("{case}.pid"));
            fs::write(&path, bytes)?;
            assert!(remove_owned_pidfile(&path, 4242).is_err(), "{case}");
            assert_eq!(
                fs::read(&path)?,
                bytes,
                "{case}: changed evidence was removed"
            );
        }

        let directory = work.path().join("directory.pid");
        fs::create_dir(&directory)?;
        assert!(remove_owned_pidfile(&directory, 4242).is_err());
        assert!(directory.is_dir());

        // Neither a matching target nor an absent target makes a replaced
        // PID symlink safe to remove. Ordinary state-file aliases still work.
        let target = work.path().join("target.pid");
        write_pidfile(&target, 4242)?;
        for (name, destination) in [
            ("matching-link.pid", target.clone()),
            ("dangling-link.pid", work.path().join("missing.pid")),
        ] {
            let path = work.path().join(name);
            symlink(&destination, &path)?;
            assert!(remove_owned_pidfile(&path, 4242).is_err(), "{name}");
            assert_eq!(fs::read_link(&path)?, destination);
        }
        assert_eq!(read_pidfile(&target), Some(4242));
        Ok(())
    }

    #[test]
    fn test_read_pidfile_tolerates_garbage() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("garbage.pid");
        std::fs::write(&path, "not-a-pid\n").unwrap();
        assert_eq!(read_pidfile(&path), None);
        for invalid in ["0", "4294967295", "2147483648", "-1"] {
            std::fs::write(&path, invalid).unwrap();
            assert_eq!(
                read_pidfile(&path),
                None,
                "a process-group selector is never a PID"
            );
        }
        assert!(!process_alive(0));
        assert!(!process_alive(u32::MAX));
    }

    #[test]
    fn test_process_alive_self_is_true() {
        assert!(process_alive(std::process::id()));
    }

    #[test]
    fn daemon_ownership_is_exclusive_and_recovers_after_close() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("daemon.lock");
        let first = DaemonOwnership::acquire(&path).unwrap();
        // dup and fork both reference the original open file description.
        let inherited = first.lock.try_clone().unwrap();
        assert!(DaemonOwnership::acquire(&path).is_err());
        drop(first);
        let second = DaemonOwnership::acquire(&path).unwrap();
        drop(inherited);
        assert!(DaemonOwnership::acquire(&path).is_err());
        drop(second);
        assert!(path.exists(), "the ownership inode must never be unlinked");
    }

    fn inventory_fixture(entries: &[&str]) -> crate::routing::AppliedRouteInventory {
        crate::routing::AppliedRouteInventory {
            sources: vec![crate::routing::RouteSourceInventory {
                source: "dns:inventory-fixture.invalid".into(),
                kind: crate::routing::RouteSourceKind::Dns,
                entries: entries.iter().map(|entry| (*entry).to_string()).collect(),
                last_success_at: Some(Utc::now()),
                stale: false,
            }],
        }
    }

    // Model an already-applied generation with a real process/listener identity.
    // These tests exercise publication and observation, not kernel interception.
    fn snapshot_with_inventory(
        mut snapshot: LiveRuntimeSnapshot,
        entries: &[&str],
    ) -> LiveRuntimeSnapshot {
        let inventory = inventory_fixture(entries);
        snapshot.applied.sources = inventory
            .sources
            .iter()
            .map(|source| RoutingSourceSnapshot {
                source: source.source.clone(),
                entry_count: source.entries.len(),
                last_success_at: source.last_success_at,
                last_success_boot_nanos: None,
                stale: source.stale,
            })
            .collect();
        snapshot.applied.ipset_entry_count = entries.len();
        snapshot.applied.route_inventory_available = true;
        snapshot.routing_inventory = Some(Arc::new(inventory));
        snapshot.test_mode = false;
        snapshot
    }

    async fn restart_inventory_fixture(
        work: &Path,
    ) -> Result<(PathBuf, PathBuf, LiveRuntimeSnapshot)> {
        let config = work.join("config.toml");
        let path = work.join("runtime.json");
        fs::write(&config, "targets = []\n")?;
        let mut snapshot = snapshot_with_inventory(live_fixture(&config, 0).await?, &["192.0.2.7"]);
        let succeeded_at = Utc::now() - chrono::Duration::seconds(45);
        Arc::make_mut(snapshot.routing_inventory.as_mut().unwrap()).sources[0].last_success_at =
            Some(succeeded_at);
        snapshot.applied.sources[0].last_success_at = Some(succeeded_at);
        snapshot.applied.sources[0].last_success_boot_nanos = Some(boot_time_nanos()?);
        snapshot.captured_at = Utc::now();
        snapshot.captured_boot_nanos = boot_time_nanos()?;
        snapshot.ready = false;
        publish_runtime_snapshot(&path, &snapshot)?;
        Ok((config, path, snapshot))
    }

    #[tokio::test]
    async fn restart_inventory_reads_stopped_history_without_reviving_live_status() -> Result<()> {
        let work = tempfile::tempdir()?.keep();
        let (config, path, snapshot) = restart_inventory_fixture(&work).await?;
        let history = load_restart_routing_inventory_at(&config, &path)?
            .context("stopped daemon lost its restart history")?;
        assert_eq!(history.routes.sources[0].entries, vec!["192.0.2.7"]);
        assert_eq!(
            history.prior_config.active_proxy,
            snapshot.applied.config.active_proxy
        );
        let succeeded_at = history.routes.sources[0].last_success_at.unwrap();
        assert!(history.source_age(succeeded_at).unwrap() >= Duration::from_secs(45));
        let observation = observe_runtime_at(&config, &path);
        assert!(!observation.ready());
        assert!(
            observe_routing_inventory_at(&observation, &routing_inventory_path(&path))
                .snapshot
                .is_none()
        );
        let absent = work.join("absent").join("runtime.json");
        assert!(load_restart_routing_inventory_at(&config, &absent)?.is_none());
        assert!(!absent.parent().unwrap().exists());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn restart_reader_cancellation_releases_lock_before_native_completion() -> Result<()> {
        use std::io::Write;
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::MetadataExt;
        use std::process::Stdio;

        const CHILD: &str = "RUST_PROXY_TEST_CANCELLED_RESTART_HISTORY";
        if let Some(work) = std::env::var_os(CHILD) {
            let work = PathBuf::from(work);
            let config = work.join("config.toml");
            let path = work.join("runtime.json");
            let before = fs::metadata(&path)?;
            let read_config = config.clone();
            let reader =
                tokio::spawn(async move { load_restart_routing_inventory(&read_config).await });
            tokio::time::timeout(Duration::from_secs(3), async {
                while fs::read(work.join("entered")).ok().as_deref() != Some(b"1") {
                    anyhow::ensure!(
                        !reader.is_finished(),
                        "history reader finished before fault"
                    );
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Ok::<_, anyhow::Error>(())
            })
            .await
            .context("native history read never entered the injected stall")??;
            let directory = fs::File::open(&work)?;
            // SAFETY: this separate live descriptor only probes the existing
            // transaction; a failed nonblocking flock acquires no lock.
            assert_eq!(
                unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
                -1
            );
            assert_eq!(
                std::io::Error::last_os_error().kind(),
                std::io::ErrorKind::WouldBlock
            );
            // Future publications must read normally; the already-entered
            // native call still waits for an independent release marker.
            fs::rename(work.join("armed"), work.join("armed-used"))?;
            reader.abort();
            assert!(reader.await.unwrap_err().is_cancelled());
            assert!(!work.join("release").exists());
            let mut replacement =
                snapshot_with_inventory(live_fixture(&config, 0).await?, &["198.51.100.19"]);
            replacement.applied.config_generation += 1;
            replacement.applied.routing_generation += 1;
            publish_runtime_snapshot(&path, &replacement)
                .context("cancelled history retained the publication lock")?;
            let committed = fs::read(&path)?;
            let routes = fs::read(routing_inventory_path(&path))?;
            fs::write(work.join("release"), b"released")?;
            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    let retained =
                        fs::read_dir("/proc/self/fd")?
                            .filter_map(Result::ok)
                            .any(|fd| {
                                fs::metadata(fd.path()).is_ok_and(|metadata| {
                                    (metadata.dev(), metadata.ino()) == (before.dev(), before.ino())
                                })
                            });
                    if !retained {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Ok::<_, anyhow::Error>(())
            })
            .await
            .context("abandoned native history read did not finish after release")??;
            assert_eq!(fs::read(&path)?, committed);
            assert_eq!(fs::read(routing_inventory_path(&path))?, routes);
            return Ok(());
        }

        let work = tempfile::tempdir()?.keep();
        restart_inventory_fixture(&work).await?;
        fs::write(work.join("armed"), b"armed")?;
        let library = work.join("stalled-history-read.so");
        let mut compiler = std::process::Command::new("cc")
            .args([
                "-std=c11", "-shared", "-fPIC", "-O2", "-Wall", "-Wextra", "-Werror", "-x", "c",
                "-", "-o",
            ])
            .arg(&library)
            .arg("-ldl")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("native history-read fixture requires a working C compiler")?;
        compiler
            .stdin
            .take()
            .context("C compiler has no input pipe")?
            .write_all(include_str!("../tests/e2e/stalled_regular_read.c").as_bytes())?;
        let compiled = compiler.wait_with_output()?;
        anyhow::ensure!(
            compiled.status.success(),
            "history-read fixture compilation failed: {}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let output = tokio::time::timeout(
            Duration::from_secs(12),
            tokio::process::Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "state::tests::restart_reader_cancellation_releases_lock_before_native_completion",
                    "--nocapture",
                ])
                .env(CHILD, &work)
                .env("LD_PRELOAD", &library)
                .env("RUST_PROXY_STATE_DIR", &work)
                .env("RUST_PROXY_STALLED_READ_TARGET", work.join("runtime.json"))
                .env("RUST_PROXY_STALLED_READ_ARMED", work.join("armed"))
                .env("RUST_PROXY_STALLED_READ_ENTERED", work.join("entered"))
                .env("RUST_PROXY_STALLED_READ_RELEASE", work.join("release"))
                .env_remove("RUST_PROXY_STALLED_READ_LOCKED_DIRECTORY")
                .kill_on_drop(true)
                .output(),
        )
        .await
        .context("cancelled native history-reader child did not exit")??;
        anyhow::ensure!(
            output.status.success(),
            "cancelled native history-reader child failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    #[tokio::test]
    async fn restart_inventory_reads_a_real_dead_process_publication() -> Result<()> {
        const CHILD_HISTORY: &str = "RUST_PROXY_TEST_DEAD_RESTART_HISTORY";
        if let Some(work) = std::env::var_os(CHILD_HISTORY) {
            let work = PathBuf::from(work);
            let history = load_restart_routing_inventory_at(
                &work.join("config.toml"),
                &work.join("runtime.json"),
            )?
            .context("dead owner's history was refused")?;
            assert_eq!(history.routes.sources[0].entries, vec!["192.0.2.7"]);
            return Ok(());
        }
        let work = tempfile::tempdir()?.keep();
        let (config, path, mut snapshot) = restart_inventory_fixture(&work).await?;
        let mut owner = tokio::process::Command::new("sleep")
            .arg("30")
            .kill_on_drop(true)
            .spawn()?;
        let pid = owner.id().context("historical owner has no PID")?;
        snapshot.identity.pid = pid;
        snapshot.identity.start_ticks = process_start_ticks(pid)?;
        snapshot.sequence += 1;
        snapshot.ready = true;
        snapshot.captured_at = Utc::now();
        snapshot.captured_boot_nanos = boot_time_nanos()?;
        publish_runtime_snapshot(&path, &snapshot)?;
        owner.start_kill()?;
        owner.wait().await?;
        assert!(!snapshot.identity.matches_live_process()?);
        assert!(!observe_runtime_at(&config, &path).ready());
        // A new process starts after the historical owner, just like the real
        // daemon restart. It reads the same actual files and process birth data.
        let output = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::process::Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "state::tests::restart_inventory_reads_a_real_dead_process_publication",
                    "--nocapture",
                ])
                .env(CHILD_HISTORY, &work)
                .kill_on_drop(true)
                .output(),
        )
        .await??;
        assert!(
            output.status.success(),
            "restart reader failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    #[tokio::test]
    async fn restart_inventory_rejects_foreign_malformed_and_unmatched_publications() -> Result<()>
    {
        for case in [
            "runtime_schema",
            "inventory_schema",
            "runtime_config",
            "inventory_config",
            "identity",
            "generation",
            "test_mode",
            "previous_boot",
            "future_capture",
            "future_boot",
            "future_publication",
            "future_source",
            "source_timestamp",
            "source_count",
            "source_clock",
            "duplicate_source",
            "missing_fingerprint",
            "changed_inventory",
            "malformed_runtime",
            "malformed_inventory",
        ] {
            let work = tempfile::tempdir()?.keep();
            let (config, path, _) = restart_inventory_fixture(&work).await?;
            let routes = routing_inventory_path(&path);
            let mut runtime: serde_json::Value = serde_json::from_slice(&fs::read(&path)?)?;
            let mut inventory: serde_json::Value = serde_json::from_slice(&fs::read(&routes)?)?;
            let future = serde_json::to_value(Utc::now() + chrono::Duration::days(1))?;
            match case {
                "runtime_schema" => runtime["schema_version"] = 2.into(),
                "inventory_schema" => inventory["schema_version"] = 2.into(),
                "runtime_config" => runtime["config_path"] = "/foreign/config.toml".into(),
                "inventory_config" => inventory["config_path"] = "/foreign/config.toml".into(),
                "identity" => inventory["identity"]["pid"] = 0.into(),
                "generation" => inventory["routing_generation"] = 0.into(),
                "test_mode" => runtime["test_mode"] = true.into(),
                "previous_boot" => {
                    runtime["identity"]["boot_id"] = "another-boot".into();
                    inventory["identity"]["boot_id"] = "another-boot".into();
                }
                "future_capture" => runtime["captured_at"] = future,
                "future_boot" => runtime["captured_boot_nanos"] = u64::MAX.into(),
                "future_publication" => inventory["published_at"] = future,
                "future_source" => inventory["routes"]["sources"][0]["last_success_at"] = future,
                "source_timestamp" => runtime["applied"]["sources"][0]["last_success_at"] = future,
                "source_count" => runtime["applied"]["sources"][0]["entry_count"] = 99.into(),
                "source_clock" => {
                    runtime["applied"]["sources"][0]["last_success_boot_nanos"] = u64::MAX.into();
                }
                "duplicate_source" => {
                    let repeated = runtime["applied"]["sources"][0].clone();
                    runtime["applied"]["sources"]
                        .as_array_mut()
                        .unwrap()
                        .push(repeated);
                }
                _ => {}
            }
            let inventory_bytes = if case == "malformed_inventory" {
                b"{".to_vec()
            } else {
                serde_json::to_vec(&inventory)?
            };
            fs::write(&routes, inventory_bytes)?;
            // Keep the fingerprint valid for semantic controls so the reader
            // must reach their own checks, rather than fail an earlier gate.
            runtime["routing_inventory_file"] =
                serde_json::to_value(InventoryFile::from(&fs::metadata(&routes)?))?;
            if case == "missing_fingerprint" {
                runtime["routing_inventory_file"] = serde_json::Value::Null;
            } else if case == "changed_inventory" {
                runtime["routing_inventory_file"]["bytes"] = 0.into();
            }
            fs::write(
                &path,
                if case == "malformed_runtime" {
                    b"{".to_vec()
                } else {
                    serde_json::to_vec(&runtime)?
                },
            )?;
            assert!(
                load_restart_routing_inventory_at(&config, &path).is_err(),
                "accepted invalid restart history: {case}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn restart_inventory_age_preserves_elapsed_time_through_wall_clock_rollback() -> Result<()>
    {
        let work = tempfile::tempdir()?.keep();
        let (config, path, _) = restart_inventory_fixture(&work).await?;
        let history = load_restart_routing_inventory_at(&config, &path)?.unwrap();
        let succeeded_at = history.routes.sources[0].last_success_at.unwrap();
        let later_boot = history.validated_boot_nanos + 300_000_000_000;
        // The wall clock advanced just one second while boot time advanced
        // five minutes. It must not buy five more minutes of source reuse.
        let age = history
            .source_age_at(
                succeeded_at,
                history.validated_at + chrono::Duration::seconds(1),
                later_boot,
            )
            .unwrap();
        assert!(age >= Duration::from_secs(300));
        assert!(history
            .source_age_at(
                succeeded_at,
                history.validated_at - chrono::Duration::nanoseconds(1),
                later_boot,
            )
            .is_none());
        assert!(history
            .source_age_at(
                succeeded_at,
                history.validated_at,
                history.validated_boot_nanos - 1,
            )
            .is_none());
        assert!(history
            .source_age_at(
                history.published_at + chrono::Duration::nanoseconds(1),
                history.validated_at,
                history.validated_boot_nanos,
            )
            .is_none());
        Ok(())
    }

    #[tokio::test]
    async fn restart_inventory_rejects_unsafe_files_directories_and_unbounded_input() -> Result<()>
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        for case in ["runtime", "inventory", "directory", "oversized"] {
            let work = tempfile::tempdir()?.keep();
            let (config, path, _) = restart_inventory_fixture(&work).await?;
            let selected = match case {
                "inventory" => routing_inventory_path(&path),
                "directory" => work.clone(),
                _ => path.clone(),
            };
            if case == "oversized" {
                fs::OpenOptions::new()
                    .write(true)
                    .open(&selected)?
                    .set_len(MAX_STATE_FILE_BYTES + 1)?;
            } else {
                fs::set_permissions(&selected, fs::Permissions::from_mode(0o770))?;
            }
            assert!(
                load_restart_routing_inventory_at(&config, &path).is_err(),
                "accepted unsafe restart history: {case}"
            );
        }
        let work = tempfile::tempdir()?.keep();
        let (_, path, _) = restart_inventory_fixture(&work).await?;
        let metadata = fs::metadata(path)?;
        let unrelated_owner = metadata.uid().wrapping_add(1);
        assert!(validate_restart_metadata(&metadata, &[unrelated_owner], false).is_err());
        assert!(validate_restart_metadata(&metadata, &[metadata.uid()], false).is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn restart_inventory_refuses_fifos_without_waiting_for_a_writer() -> Result<()> {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::FileTypeExt;

        for replace_inventory in [false, true] {
            let work = tempfile::tempdir()?.keep();
            let (config, path, _) = restart_inventory_fixture(&work).await?;
            let selected = if replace_inventory {
                routing_inventory_path(&path)
            } else {
                path.clone()
            };
            fs::rename(&selected, selected.with_extension("previous"))?;
            let name = std::ffi::CString::new(selected.as_os_str().as_bytes())?;
            // SAFETY: name is a terminated path; the fixture owns its directory.
            anyhow::ensure!(
                unsafe { libc::mkfifo(name.as_ptr(), 0o600) } == 0,
                "Cannot create restart-history FIFO: {}",
                std::io::Error::last_os_error()
            );
            let (finished_tx, finished_rx) = std::sync::mpsc::channel();
            let reader = std::thread::spawn(move || {
                let _ = finished_tx.send(load_restart_routing_inventory_at(&config, &path));
            });
            assert!(finished_rx
                .recv_timeout(Duration::from_secs(3))
                .context("restart reader waited for a FIFO writer")?
                .is_err());
            reader.join().expect("restart reader panicked");
            assert!(fs::metadata(&selected)?.file_type().is_fifo());
        }
        Ok(())
    }

    #[tokio::test]
    async fn restart_inventory_keeps_managed_aliases_inside_the_locked_directory() -> Result<()> {
        use std::os::unix::fs::symlink;

        let work = tempfile::tempdir()?.keep();
        let actual = work.join("actual");
        fs::create_dir(&actual)?;
        let (config, path, _) = restart_inventory_fixture(&actual).await?;
        let alias = work.join("runtime-alias.json");
        symlink(&path, &alias)?;
        assert!(load_restart_routing_inventory_at(&config, &alias)?.is_some());
        let routes = routing_inventory_path(&path);
        fs::rename(&routes, actual.join("routing.previous"))?;
        let foreign = work.join("foreign-routing.json");
        fs::write(&foreign, b"{}")?;
        symlink(&foreign, &routes)?;
        assert!(load_restart_routing_inventory_at(&config, &alias).is_err());
        assert_eq!(fs::read(&foreign)?, b"{}");
        Ok(())
    }

    #[tokio::test]
    async fn restart_inventory_original_clock_defeats_rollback_before_heartbeat() -> Result<()> {
        let work = tempfile::tempdir()?.keep();
        let (config, path, _) = restart_inventory_fixture(&work).await?;
        let mut history = load_restart_routing_inventory_at(&config, &path)?.unwrap();
        // Nine real minutes passed, but a wall-clock rollback before the
        // heartbeat made the source appear only eighty seconds old. An age
        // reconstructed from that heartbeat alone would incorrectly admit it.
        let succeeded_at = Utc::now() - chrono::Duration::seconds(80);
        history.published_at = Utc::now();
        history.validated_at = history.published_at;
        history.validated_boot_nanos = 541_000_000_000;
        history.success_boot_nanos = HashMap::from([(succeeded_at, Some(1_000_000_000))]);
        assert_eq!(
            history.source_age_at(
                succeeded_at,
                history.validated_at,
                history.validated_boot_nanos,
            ),
            Some(Duration::from_secs(540))
        );
        // An older publication with no original source clock must not borrow
        // the new heartbeat's time and acquire a fresh restart lifetime.
        let mut runtime: serde_json::Value = serde_json::from_slice(&fs::read(&path)?)?;
        runtime["applied"]["sources"][0]
            .as_object_mut()
            .unwrap()
            .remove("last_success_boot_nanos");
        fs::write(&path, serde_json::to_vec(&runtime)?)?;
        let legacy = load_restart_routing_inventory_at(&config, &path)?.unwrap();
        let success = legacy.routes.sources[0].last_success_at.unwrap();
        assert!(legacy.source_boot_nanos(success).is_none());
        assert!(legacy.source_age(success).is_none());
        Ok(())
    }

    #[tokio::test]
    async fn restart_inventory_equal_wall_times_keep_the_oldest_original_clock() -> Result<()> {
        for missing_clock in [false, true] {
            for reverse_order in [false, true] {
                let work = tempfile::tempdir()?.keep();
                let (config, path, mut snapshot) = restart_inventory_fixture(&work).await?;
                let newer = boot_time_nanos()?;
                let older = newer.saturating_sub(1).max(1);
                snapshot.applied.sources[0].last_success_boot_nanos = Some(newer);
                let mut second_observation = snapshot.applied.sources[0].clone();
                second_observation.source = "dns:second-restart.invalid".into();
                second_observation.last_success_boot_nanos = (!missing_clock).then_some(older);
                snapshot.applied.sources.push(second_observation);
                let routes = Arc::make_mut(snapshot.routing_inventory.as_mut().unwrap());
                let mut second_source = routes.sources[0].clone();
                second_source.source = "dns:second-restart.invalid".into();
                second_source.entries = vec!["192.0.2.8".into()];
                routes.sources.push(second_source);
                if reverse_order {
                    routes.sources.reverse();
                    snapshot.applied.sources.reverse();
                }
                let success = routes.sources[0].last_success_at.unwrap();
                snapshot.applied.ipset_entry_count = 2;
                snapshot.applied.routing_generation += 1;
                snapshot.sequence += 1;
                snapshot.captured_at = Utc::now();
                snapshot.captured_boot_nanos = boot_time_nanos()?;
                publish_runtime_snapshot(&path, &snapshot)?;
                let history = load_restart_routing_inventory_at(&config, &path)?.unwrap();
                assert_eq!(
                    history.source_boot_nanos(success),
                    (!missing_clock).then_some(older)
                );
                assert_eq!(history.source_age(success).is_none(), missing_clock);
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn runtime_symlink_keeps_inventory_beside_its_locked_publication() -> Result<()> {
        let work = tempfile::tempdir()?.keep();
        let actual_dir = work.join("actual");
        fs::create_dir_all(&actual_dir)?;
        let actual = actual_dir.join("runtime.json");
        let alias = work.join("runtime.json");
        let config = work.join("config.toml");
        fs::write(&actual, b"{}")?;
        std::os::unix::fs::symlink(&actual, &alias)?;
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let snapshot = snapshot_with_inventory(
            live_fixture(&config, listener.local_addr()?.port()).await?,
            &["192.0.2.7"],
        );

        publish_runtime_snapshot(&alias, &snapshot)?;
        assert!(!work.join("routing.json").exists());
        assert!(actual_dir.join("routing.json").is_file());
        assert!(fs::symlink_metadata(&alias)?.file_type().is_symlink());
        let observed = observe_runtime_at(&config, &alias);
        assert!(observed.ready());
        let resolved = crate::util::publication_path(&alias)?;
        let inventory = observe_routing_inventory_at(&observed, &routing_inventory_path(&resolved));
        assert_eq!(inventory.status, "available");
        assert_eq!(
            inventory
                .snapshot
                .context("missing inventory")?
                .routes
                .sources[0]
                .entries,
            vec!["192.0.2.7"]
        );
        Ok(())
    }

    #[tokio::test]
    async fn routing_inventory_preserves_compatible_aliases_and_rejects_unlocked_targets(
    ) -> Result<()> {
        for target_kind in ["same_directory", "other_directory", "heartbeat"] {
            let work = tempfile::tempdir()?.keep();
            let other = work.join("other");
            fs::create_dir_all(&other)?;
            let runtime_path = work.join("runtime.json");
            let routes_path = work.join("routing.json");
            let target = match target_kind {
                "same_directory" => work.join("inventory.json"),
                "other_directory" => other.join("inventory.json"),
                _ => runtime_path.clone(),
            };
            fs::write(&target, b"previous inventory")?;
            fs::write(&runtime_path, b"previous runtime")?;
            let before_target = fs::read(&target)?;
            std::os::unix::fs::symlink(&target, &routes_path)?;
            let config = work.join("config.toml");
            let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
            let snapshot = snapshot_with_inventory(
                live_fixture(&config, listener.local_addr()?.port()).await?,
                &["192.0.2.7"],
            );

            let result = publish_runtime_snapshot(&runtime_path, &snapshot);
            if target_kind == "same_directory" {
                result?;
                let inventory: PublishedRoutingInventory =
                    serde_json::from_slice(&fs::read(&target)?)?;
                assert_eq!(inventory.routes.sources[0].entries, vec!["192.0.2.7"]);
                let published: LiveRuntimeSnapshot =
                    serde_json::from_slice(&fs::read(&runtime_path)?)?;
                assert_eq!(published.sequence, snapshot.sequence);
            } else {
                assert!(result
                    .unwrap_err()
                    .to_string()
                    .contains("same persistence directory"));
                assert_eq!(fs::read(&target)?, before_target);
                assert_eq!(fs::read(&runtime_path)?, b"previous runtime");
            }
            assert!(fs::symlink_metadata(&routes_path)?.file_type().is_symlink());
            assert_eq!(fs::read_link(&routes_path)?, target);
        }
        Ok(())
    }

    #[tokio::test]
    async fn heartbeat_repairs_a_changed_inventory_and_refuses_foreign_aliases() -> Result<()> {
        use std::os::unix::fs::{symlink, MetadataExt};

        let dir = tempfile::tempdir()?;
        let other = tempfile::tempdir()?;
        let path = dir.path().join("runtime.json");
        let routes = routing_inventory_path(&path);
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let mut snapshot = snapshot_with_inventory(
            live_fixture(
                &dir.path().join("config.toml"),
                listener.local_addr()?.port(),
            )
            .await?,
            &["192.0.2.7"],
        );
        publish_runtime_snapshot(&path, &snapshot)?;
        for fault in ["replacement", "truncated", "old_heartbeat"] {
            match fault {
                "replacement" => {
                    let replacement = dir.path().join("replacement");
                    fs::write(&replacement, b"unrelated old inventory")?;
                    fs::rename(replacement, &routes)?;
                }
                "truncated" => fs::write(&routes, b"")?,
                _ => {
                    // A pre-upgrade heartbeat carries no cached file identity.
                    let prior: LiveRuntimeSnapshot = serde_json::from_slice(&fs::read(&path)?)?;
                    fs::write(&path, serde_json::to_vec(&prior)?)?;
                }
            }
            let damaged = fs::metadata(&routes)?.ino();
            snapshot.sequence += 1;
            publish_runtime_snapshot(&path, &snapshot)?;
            let inventory: PublishedRoutingInventory = serde_json::from_slice(&fs::read(&routes)?)?;
            assert_eq!(inventory.routes.sources[0].entries, vec!["192.0.2.7"]);
            let repaired = fs::metadata(&routes)?.ino();
            assert_ne!(damaged, repaired, "{fault}");

            snapshot.sequence += 1;
            publish_runtime_snapshot(&path, &snapshot)?;
            assert_eq!(fs::metadata(&routes)?.ino(), repaired);
        }
        let heartbeat = fs::read(&path)?;
        let foreign = other.path().join("routes");
        fs::write(&foreign, b"unrelated old inventory")?;
        for collision in ["outside", "heartbeat", "hardlink"] {
            fs::rename(&routes, dir.path().join(format!("preserved-{collision}")))?;
            match collision {
                "outside" => symlink(&foreign, &routes)?,
                "heartbeat" => symlink(&path, &routes)?,
                _ => fs::hard_link(&path, &routes)?,
            }
            snapshot.sequence += 1;
            let error = publish_runtime_snapshot(&path, &snapshot).unwrap_err();
            assert!(
                format!("{error:#}").contains("separate file in the same persistence directory")
            );
            assert_eq!(fs::read(&foreign)?, b"unrelated old inventory");
            assert_eq!(fs::read(&path)?, heartbeat);
        }
        Ok(())
    }

    #[tokio::test]
    async fn routing_inventory_publication_changes_only_with_its_generation() -> Result<()> {
        let work = tempfile::tempdir()?.keep();
        let config = work.join("config.toml");
        let path = work.join("runtime.json");
        let routes_path = routing_inventory_path(&path);
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let initial = snapshot_with_inventory(
            live_fixture(&config, listener.local_addr()?.port()).await?,
            &["192.0.2.7"],
        );
        publish_runtime_snapshot(&path, &initial)?;
        let original = fs::read(&routes_path)?;
        let modified = fs::metadata(&routes_path)?.modified()?;
        let observed = observe_runtime_at(&config, &path);
        assert!(observed.ready());
        let inventory = observe_routing_inventory_at(&observed, &routes_path);
        assert_eq!(inventory.status, "available");
        assert_eq!(
            inventory
                .snapshot
                .context("missing inventory")?
                .routes
                .sources[0]
                .entries,
            vec!["192.0.2.7"]
        );

        let mut heartbeat = initial.clone();
        heartbeat.sequence += 1;
        heartbeat.captured_at += chrono::Duration::seconds(1);
        heartbeat.captured_boot_nanos = boot_time_nanos()?;
        publish_runtime_snapshot(&path, &heartbeat)?;
        assert_eq!(fs::read(&routes_path)?, original);
        assert_eq!(fs::metadata(&routes_path)?.modified()?, modified);
        let published: serde_json::Value = serde_json::from_slice(&fs::read(&path)?)?;
        assert_eq!(published["sequence"], heartbeat.sequence);
        assert!(published.get("routing_inventory").is_none());
        assert_eq!(published["applied"]["route_inventory_available"], true);

        // The set size stays equal; publication must follow the generation,
        // not entry count, and replace the old address rather than append it.
        let mut next = snapshot_with_inventory(heartbeat, &["198.51.100.19"]);
        next.sequence += 1;
        next.applied.config_generation += 1;
        next.applied.routing_generation += 1;
        next.captured_at += chrono::Duration::seconds(1);
        next.captured_boot_nanos = boot_time_nanos()?;
        publish_runtime_snapshot(&path, &next)?;
        assert_ne!(fs::read(&routes_path)?, original);
        let observed = observe_runtime_at(&config, &path);
        assert!(observed.ready());
        let inventory = observe_routing_inventory_at(&observed, &routes_path);
        assert_eq!(inventory.status, "available");
        let inventory = inventory
            .snapshot
            .context("missing replacement inventory")?;
        assert_eq!(inventory.config_generation, next.applied.config_generation);
        assert_eq!(
            inventory.routing_generation,
            next.applied.routing_generation
        );
        assert_eq!(inventory.routes.sources[0].entries, vec!["198.51.100.19"]);
        Ok(())
    }

    #[tokio::test]
    async fn routing_inventory_refuses_foreign_paths_and_mismatched_generations() -> Result<()> {
        let work = tempfile::tempdir()?.keep();
        let config = work.join("config.toml");
        let path = work.join("runtime.json");
        let routes_path = routing_inventory_path(&path);
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let snapshot = snapshot_with_inventory(
            live_fixture(&config, listener.local_addr()?.port()).await?,
            &["192.0.2.7"],
        );
        publish_runtime_snapshot(&path, &snapshot)?;
        let observed = observe_runtime_at(&config, &path);
        assert!(observed.ready());
        let original: PublishedRoutingInventory = serde_json::from_slice(&fs::read(&routes_path)?)?;
        let mut foreign_process = original.clone();
        foreign_process.identity.boot_id = "another-boot".into();
        let mut foreign_config = original.clone();
        foreign_config.config_path = work.join("different.toml");
        let mut wrong_config_generation = original.clone();
        wrong_config_generation.config_generation += 1;
        let mut wrong_routing_generation = original.clone();
        wrong_routing_generation.routing_generation += 1;
        for (label, changed, expected) in [
            ("identity", foreign_process, "foreign"),
            ("config", foreign_config, "foreign"),
            (
                "config generation",
                wrong_config_generation,
                "generation_mismatch",
            ),
            (
                "routing generation",
                wrong_routing_generation,
                "generation_mismatch",
            ),
        ] {
            fs::write(&routes_path, serde_json::to_vec(&changed)?)?;
            let rejected = observe_routing_inventory_at(&observed, &routes_path);
            assert_eq!(rejected.status, expected, "accepted mismatched {label}");
            assert!(rejected.snapshot.is_none(), "exposed mismatched {label}");
        }
        fs::write(&routes_path, serde_json::to_vec(&original)?)?;
        assert_eq!(
            observe_routing_inventory_at(&observed, &routes_path).status,
            "available"
        );
        Ok(())
    }

    #[tokio::test]
    async fn routing_inventory_rechecks_cached_observation_age_and_process_birth() -> Result<()> {
        let work = tempfile::tempdir()?.keep();
        let config = work.join("config.toml");
        let path = work.join("runtime.json");
        let routes_path = routing_inventory_path(&path);
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let snapshot = snapshot_with_inventory(
            live_fixture(&config, listener.local_addr()?.port()).await?,
            &["192.0.2.7"],
        );
        publish_runtime_snapshot(&path, &snapshot)?;
        let observed = observe_runtime_at(&config, &path);
        assert!(observed.ready());
        let mut stale = observed.clone();
        stale
            .snapshot
            .as_mut()
            .context("missing live snapshot")?
            .captured_boot_nanos = boot_time_nanos()?
            .checked_sub(6_000_000_000)
            .unwrap_or(u64::MAX);
        assert!(
            stale.ready(),
            "the cached status must still claim readiness"
        );
        let rejected = observe_routing_inventory_at(&stale, &routes_path);
        assert_eq!(rejected.status, "runtime_unavailable");
        assert!(rejected.snapshot.is_none());

        // Make both artifacts agree on a reused birth identity. Rejecting
        // this requires rechecking the real process, not comparing the files.
        let mut reused = observed;
        let live = reused.snapshot.as_mut().context("missing live snapshot")?;
        live.identity.start_ticks += 1;
        live.captured_boot_nanos = boot_time_nanos()?;
        let mut inventory: PublishedRoutingInventory =
            serde_json::from_slice(&fs::read(&routes_path)?)?;
        inventory.identity = live.identity.clone();
        fs::write(&routes_path, serde_json::to_vec(&inventory)?)?;
        let rejected = observe_routing_inventory_at(&reused, &routes_path);
        assert_eq!(rejected.status, "runtime_unavailable");
        assert!(rejected.snapshot.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_publisher_cannot_replace_a_newer_routing_inventory() -> Result<()> {
        let work = tempfile::tempdir()?.keep();
        let config = work.join("config.toml");
        let path = work.join("runtime.json");
        let routes_path = routing_inventory_path(&path);
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let initial = snapshot_with_inventory(
            live_fixture(&config, listener.local_addr()?.port()).await?,
            &["192.0.2.7"],
        );
        publish_runtime_snapshot(&path, &initial)?;
        let old = initial.clone();
        let old_path = path.clone();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = std::sync::mpsc::channel();
        let (finished_tx, finished_rx) = tokio::sync::oneshot::channel();
        let caller = tokio::spawn(async move {
            tokio::task::spawn_blocking(move || {
                let _ = started_tx.send(());
                let result = resume_rx
                    .recv()
                    .map_err(anyhow::Error::from)
                    .and_then(|()| publish_runtime_snapshot(&old_path, &old));
                let _ = finished_tx.send(result);
            })
            .await
        });
        tokio::time::timeout(Duration::from_secs(5), started_rx).await??;
        // A running blocking worker survives cancellation of its async caller.
        // Release it only after a later generation has reached both files.
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        let mut latest = snapshot_with_inventory(initial, &["198.51.100.19"]);
        latest.sequence += 1;
        latest.applied.config_generation += 1;
        latest.applied.routing_generation += 1;
        latest.captured_boot_nanos = boot_time_nanos()?;
        publish_runtime_snapshot(&path, &latest)?;
        let expected_routes = fs::read(&routes_path)?;
        let expected_runtime = fs::read(&path)?;
        resume_tx.send(())?;
        tokio::time::timeout(Duration::from_secs(5), finished_rx).await???;
        assert_eq!(fs::read(&routes_path)?, expected_routes);
        assert_eq!(fs::read(&path)?, expected_runtime);
        let inventory: PublishedRoutingInventory = serde_json::from_slice(&expected_routes)?;
        assert_eq!(
            inventory.routing_generation,
            latest.applied.routing_generation
        );
        assert_eq!(inventory.routes.sources[0].entries, vec!["198.51.100.19"]);
        Ok(())
    }

    #[tokio::test]
    async fn admitted_connections_and_heartbeats_share_immutable_route_entries() -> Result<()> {
        let runtime = RuntimeState::new(None);
        let config = crate::config::AppConfig::default();
        runtime
            .record_applied_config(
                &config,
                Vec::new(),
                Vec::new(),
                1,
                false,
                Some(inventory_fixture(&["192.0.2.7"])),
            )
            .await;
        let owner = runtime
            .inner
            .read()
            .await
            .routing_inventory
            .clone()
            .context("missing owner inventory")?;
        let connection = runtime.routing_snapshot().await;
        let admitted = connection
            .inner
            .read()
            .await
            .routing_inventory
            .clone()
            .context("missing admitted inventory")?;
        let heartbeat = runtime
            .capture_live_snapshot(
                ProcessIdentity::current()?,
                configuration_identity(Path::new("/tmp/inventory-sharing-config"))?,
                &StateStore::new_for_testing(),
                crate::load_balancer::LoadBalancer::new().get_stats(),
                false,
            )
            .await?;
        assert!(Arc::ptr_eq(&owner, &admitted));
        assert!(Arc::ptr_eq(
            &owner,
            heartbeat
                .routing_inventory
                .as_ref()
                .context("missing heartbeat inventory")?
        ));
        assert!(heartbeat.applied.route_inventory_available);
        assert!(serde_json::to_value(&heartbeat)?
            .get("routing_inventory")
            .is_none());

        runtime
            .record_applied_config(
                &config,
                Vec::new(),
                Vec::new(),
                1,
                true,
                Some(inventory_fixture(&["198.51.100.19"])),
            )
            .await;
        let replacement = runtime
            .inner
            .read()
            .await
            .routing_inventory
            .clone()
            .context("missing replacement inventory")?;
        assert!(!Arc::ptr_eq(&owner, &replacement));
        assert_eq!(admitted.sources[0].entries, vec!["192.0.2.7"]);
        assert_eq!(replacement.sources[0].entries, vec!["198.51.100.19"]);
        Ok(())
    }
}
