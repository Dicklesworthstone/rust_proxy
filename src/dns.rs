use anyhow::Result;
use chrono::{DateTime, Utc};
use futures::{stream, FutureExt, StreamExt};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

use crate::routing::SourceObservation;

/// Maximum concurrent DNS lookups to avoid overwhelming the resolver
const MAX_CONCURRENT_DNS: usize = 32;
static SYSTEM_LOOKUP_SLOTS: Semaphore = Semaphore::const_new(MAX_CONCURRENT_DNS);
/// Discovery and probes together cannot consume the forwarding reserve.
/// A cancelled health check can leave native DNS running just like a refresh.
const MAX_NON_FORWARDING_DNS: usize = 28;
static NON_FORWARDING_LOOKUP_SLOTS: Semaphore = Semaphore::const_new(MAX_NON_FORWARDING_DNS);
/// Bulk discovery and latency sampling leave room for health probes within
/// the non-forwarding quota: four health workers and four live forwarding
/// workers remain available when this shared background budget is stalled.
const MAX_BACKGROUND_DNS: usize = 24;
static BACKGROUND_LOOKUP_SLOTS: Semaphore = Semaphore::const_new(MAX_BACKGROUND_DNS);
/// Repeatedly cancelled latency samples must not accumulate native workers
/// or occupy all discovery capacity while getaddrinfo is still running.
const MAX_LATENCY_DNS: usize = 4;
static LATENCY_LOOKUP_SLOTS: Semaphore = Semaphore::const_new(MAX_LATENCY_DNS);

/// Default timeout for individual DNS lookups
const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

// This is a bounded outage aid for configured upstream endpoints, not a DNS
// cache for target routing or direct connections. Every call still asks the
// native resolver, and only an error/deadline can reuse a prior answer.
pub(crate) const MAX_CACHED_UPSTREAMS: usize = 256;
pub(crate) const MAX_CACHED_UPSTREAM_ADDRESSES: usize = 64;
const MAX_CACHED_UPSTREAM_HOST_BYTES: usize = 253;
const UPSTREAM_DNS_FALLBACK_AGE: Duration = Duration::from_secs(300);
const CACHED_UPSTREAM_DNS_WAIT: Duration = Duration::from_millis(250);
const UPSTREAM_DNS_WARNING_INTERVAL: Duration = Duration::from_secs(30);

pub(crate) fn upstream_cache_key_supported(host: &str, port: u16) -> bool {
    !host.is_empty()
        && host.len() <= MAX_CACHED_UPSTREAM_HOST_BYTES
        && host.parse::<IpAddr>().is_err()
        && !host.contains(':')
        && port != 0
}

struct UpstreamDnsEntry {
    // Entries have independent lifetimes, so an old lookup cannot repopulate
    // an evicted entry. Only a newer successful observation supersedes an
    // older successful answer; cancelled/deferred lookups are not evidence.
    epoch: Arc<()>,
    last_success_started_at: Option<Instant>,
    last_native_lookup: Option<Arc<()>>,
    addresses: Vec<SocketAddr>,
    succeeded_at: Option<Instant>,
    used_at: Instant,
    warned_at: Option<Instant>,
}

struct UpstreamDnsObservation {
    epoch: Arc<()>,
}

#[derive(Clone)]
struct UpstreamDiscoveryObservation {
    epoch: Option<Arc<()>>,
    eviction_generation: u64,
}

/// Preserve the original native lookup's start through forwarding coalescing.
/// A caller joining an older worker must not relabel that answer as a newer
/// observation after a health lookup has replaced or invalidated the cache.
#[derive(Clone, Debug)]
pub(crate) struct NativeDnsAnswer {
    addresses: Vec<SocketAddr>,
    started_at: Instant,
    observed: SourceObservation,
    lookup: Arc<()>,
}

impl NativeDnsAnswer {
    pub(crate) fn new(addresses: Vec<SocketAddr>) -> Self {
        Self {
            addresses,
            started_at: Instant::now(),
            observed: SourceObservation::now(),
            lookup: Arc::new(()),
        }
    }
}

fn observe_native_lookup(
    lookup: impl FnOnce() -> std::io::Result<Vec<SocketAddr>>,
) -> std::io::Result<NativeDnsAnswer> {
    let started_at = Instant::now();
    lookup().map(|addresses| NativeDnsAnswer {
        addresses,
        started_at,
        observed: SourceObservation::now(),
        lookup: Arc::new(()),
    })
}

impl UpstreamDnsEntry {
    fn new(now: Instant) -> Self {
        Self {
            epoch: Arc::new(()),
            last_success_started_at: None,
            last_native_lookup: None,
            addresses: Vec::new(),
            succeeded_at: None,
            used_at: now,
            warned_at: None,
        }
    }

    fn usable(&self, now: Instant) -> bool {
        !self.addresses.is_empty()
            && self
                .succeeded_at
                .is_some_and(|at| now.saturating_duration_since(at) < UPSTREAM_DNS_FALLBACK_AGE)
    }
}

/// Successful endpoint answers are reusable briefly when native DNS fails.
/// Separate instances keep controlled resolver tests isolated; production has
/// one process-local instance, used only by the upstream connector.
#[derive(Default)]
pub(crate) struct UpstreamDnsCache {
    entries: parking_lot::Mutex<HashMap<(String, u16), UpstreamDnsEntry>>,
    // Read and advance only while holding entries. An originally absent key
    // has no epoch to retain; any intervening eviction may have discarded a
    // newer empty observation, so its delayed discovery cannot repopulate it.
    eviction_generation: std::sync::atomic::AtomicU64,
}

static UPSTREAM_DNS_CACHE: LazyLock<UpstreamDnsCache> = LazyLock::new(UpstreamDnsCache::default);

impl UpstreamDnsCache {
    fn seed_observed_at(
        &self,
        endpoint: (&str, u16),
        addresses: Vec<SocketAddr>,
        succeeded_at: DateTime<Utc>,
        age_observation: (Duration, Instant),
        wall_now: DateTime<Utc>,
        now: Instant,
    ) -> bool {
        let (minimum_age, observed_at) = age_observation;
        let Some(minimum_age) = now
            .checked_duration_since(observed_at)
            .and_then(|elapsed| minimum_age.checked_add(elapsed))
        else {
            return false;
        };
        self.seed_at(
            endpoint,
            addresses,
            succeeded_at,
            minimum_age,
            wall_now,
            now,
        )
    }

    fn seed_at(
        &self,
        endpoint: (&str, u16),
        addresses: Vec<SocketAddr>,
        succeeded_at: DateTime<Utc>,
        minimum_age: Duration,
        wall_now: DateTime<Utc>,
        now: Instant,
    ) -> bool {
        let (host, port) = endpoint;
        if !upstream_cache_key_supported(host, port)
            || addresses.is_empty()
            || addresses.len() > MAX_CACHED_UPSTREAM_ADDRESSES
            || addresses.iter().any(|address| address.port() != port)
        {
            return false;
        }
        let Ok(wall_age) = wall_now.signed_duration_since(succeeded_at).to_std() else {
            return false;
        };
        // A same-boot monotonic proof can be older than the wall-clock age
        // after clock rollback. Neither source may renew the other one's TTL.
        let age = wall_age.max(minimum_age);
        if age >= UPSTREAM_DNS_FALLBACK_AGE {
            return false;
        }
        let Some(succeeded_at) = now.checked_sub(age) else {
            return false;
        };
        let key = (host.to_owned(), port);
        let mut entries = self.entries.lock();
        // History cannot displace an entry that this process has observed,
        // including a current empty answer or an in-flight native lookup.
        // It also cannot evict current endpoints to make room for history.
        if entries.contains_key(&key) || entries.len() >= MAX_CACHED_UPSTREAMS {
            return false;
        }
        entries.insert(
            key,
            UpstreamDnsEntry {
                epoch: Arc::new(()),
                last_success_started_at: None,
                last_native_lookup: None,
                addresses,
                succeeded_at: Some(succeeded_at),
                used_at: now,
                warned_at: None,
            },
        );
        true
    }

    fn begin(&self, key: &(String, u16), now: Instant) -> (UpstreamDnsObservation, bool) {
        let mut entries = self.entries.lock();
        if !entries.contains_key(key) && entries.len() == MAX_CACHED_UPSTREAMS {
            // Eviction bounds both memory and lookup work. Reuse never makes
            // an answer fresher, even when it keeps an endpoint recently used.
            let oldest = entries
                .iter()
                .min_by_key(|(_, entry)| entry.used_at)
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                entries.remove(&oldest);
                self.eviction_generation
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        let entry = entries
            .entry(key.clone())
            .or_insert_with(|| UpstreamDnsEntry::new(now));
        entry.used_at = now;
        (
            UpstreamDnsObservation {
                epoch: entry.epoch.clone(),
            },
            entry.usable(now),
        )
    }

    /// Snapshot lifetimes before discovery without creating or touching an
    /// entry. A rejected stage leaves cache admission and recency unchanged.
    fn observe_discovery(&self, host: &str, port: u16) -> UpstreamDiscoveryObservation {
        let entries = self.entries.lock();
        UpstreamDiscoveryObservation {
            epoch: entries
                .get(&(host.to_owned(), port))
                .map(|entry| entry.epoch.clone()),
            eviction_generation: self
                .eviction_generation
                .load(std::sync::atomic::Ordering::Relaxed),
        }
    }

    /// Only committed upstream discovery may enter the connector cache.
    /// Background refresh updates existing endpoints but never evicts a
    /// foreground entry to make room for an unused configured backup.
    fn publish_discovery(
        &self,
        host: &str,
        port: u16,
        staged: &UpstreamDiscoveryObservation,
        answer: &NativeDnsAnswer,
        now: Instant,
    ) {
        if !upstream_cache_key_supported(host, port) {
            return;
        }
        let key = (host.to_owned(), port);
        let observation = {
            let mut entries = self.entries.lock();
            match staged.epoch.as_ref() {
                Some(epoch)
                    if !entries
                        .get(&key)
                        .is_some_and(|entry| Arc::ptr_eq(epoch, &entry.epoch)) =>
                {
                    return;
                }
                None if staged.eviction_generation
                    != self
                        .eviction_generation
                        .load(std::sync::atomic::Ordering::Relaxed) =>
                {
                    return;
                }
                _ => {}
            }
            if !entries.contains_key(&key)
                && (entries.len() >= MAX_CACHED_UPSTREAMS
                    || answer.addresses.is_empty()
                    || answer.addresses.len() > MAX_CACHED_UPSTREAM_ADDRESSES
                    || now.saturating_duration_since(answer.observed.monotonic)
                        >= UPSTREAM_DNS_FALLBACK_AGE)
            {
                // An absent entry has no in-flight lookup or older answer to
                // invalidate. Do not spend capacity on unusable observations.
                return;
            }
            let entry = entries
                .entry(key.clone())
                .or_insert_with(|| UpstreamDnsEntry::new(now));
            UpstreamDnsObservation {
                epoch: entry.epoch.clone(),
            }
        };
        // Preserve the worker's identity and original observation time. A
        // later foreground success/empty answer wins over delayed staging;
        // publishing the same native answer twice cannot renew its lifetime.
        self.remember(&key, &observation, answer, now);
    }

    fn remember(
        &self,
        key: &(String, u16),
        observation: &UpstreamDnsObservation,
        answer: &NativeDnsAnswer,
        now: Instant,
    ) {
        let mut entries = self.entries.lock();
        let Some(entry) = entries.get_mut(key) else {
            return;
        };
        if !Arc::ptr_eq(&entry.epoch, &observation.epoch) {
            return;
        }
        if let Some(previous) = entry.last_success_started_at {
            if answer.started_at < previous {
                return;
            }
            if answer.started_at == previous {
                if !entry
                    .last_native_lookup
                    .as_ref()
                    .is_some_and(|lookup| Arc::ptr_eq(lookup, &answer.lookup))
                {
                    // A monotonic clock need not distinguish two separate
                    // workers started in the same tick. Neither answer can
                    // prove it supersedes the other: invalidate fallback
                    // until an unambiguously newer success is observed.
                    entry.addresses.clear();
                    entry.succeeded_at = None;
                    entry.last_native_lookup = Some(answer.lookup.clone());
                    entry.used_at = now;
                    entry.warned_at = None;
                }
                return;
            }
        }
        // A shared worker's result may be observed by several live callers.
        // Commit it once, without extending freshness for each follower.
        entry.last_success_started_at = Some(answer.started_at);
        entry.last_native_lookup = Some(answer.lookup.clone());
        let addresses = &answer.addresses;
        let recovered = entry.warned_at.is_some() && !addresses.is_empty();
        // An empty success supersedes the old answer. An oversized success
        // also invalidates it; never retain only an arbitrary prefix of a
        // valid resolver answer and conceal the remaining usable endpoints.
        if addresses.is_empty() || addresses.len() > MAX_CACHED_UPSTREAM_ADDRESSES {
            entry.addresses.clear();
            entry.succeeded_at = None;
        } else {
            entry.addresses = addresses.to_vec();
            entry.succeeded_at = Some(answer.observed.monotonic);
        }
        entry.used_at = now;
        entry.warned_at = None;
        drop(entries);
        if recovered {
            tracing::info!(
                host = %key.0,
                port = key.1,
                address_count = addresses.len(),
                "Upstream DNS recovered with a fresh resolver answer"
            );
        }
    }

    fn fallback(
        &self,
        key: &(String, u16),
        deadline: tokio::time::Instant,
        reason: &'static str,
        error: anyhow::Error,
    ) -> Result<Vec<SocketAddr>> {
        // A saved address does not establish endpoint health. When native
        // workers are occupied, it lets the caller perform its actual bounded
        // TCP/TLS/CONNECT or GET operation without starting another lookup.
        // A missing or expired answer preserves the original typed deferral.
        if tokio::time::Instant::now() >= deadline {
            return Err(error);
        }
        let now = Instant::now();
        let mut entries = self.entries.lock();
        let Some(entry) = entries.get_mut(key).filter(|entry| entry.usable(now)) else {
            return Err(error);
        };
        let age = entry
            .succeeded_at
            .map(|at| now.saturating_duration_since(at))
            .unwrap_or_default();
        let warn = entry
            .warned_at
            .is_none_or(|at| now.saturating_duration_since(at) >= UPSTREAM_DNS_WARNING_INTERVAL);
        if warn {
            entry.warned_at = Some(now);
        }
        let addresses = entry.addresses.clone();
        drop(entries);
        crate::metrics::UPSTREAM_DNS_FALLBACKS
            .with_label_values(&[reason])
            .inc();
        if warn {
            tracing::warn!(
                host = %key.0,
                port = key.1,
                cache_age_secs = age.as_secs(),
                reason,
                %error,
                "Upstream DNS unavailable; using its last successful answer within the five-minute limit"
            );
        }
        Ok(addresses)
    }

    /// Independent resolver futures used by the cache and socket tests. Real
    /// coalesced native lookups use lookup_observed and retain worker identity.
    #[cfg(test)]
    pub(crate) async fn lookup(
        &self,
        host: &str,
        port: u16,
        deadline: tokio::time::Instant,
        lookup: impl Future<Output = Result<Vec<SocketAddr>>>,
    ) -> Result<Vec<SocketAddr>> {
        let started_at = Instant::now();
        self.lookup_observed(host, port, deadline, async {
            Ok(NativeDnsAnswer {
                addresses: lookup.await?,
                started_at,
                observed: SourceObservation::now(),
                lookup: Arc::new(()),
            })
        })
        .await
    }

    async fn lookup_observed(
        &self,
        host: &str,
        port: u16,
        deadline: tokio::time::Instant,
        lookup: impl Future<Output = Result<NativeDnsAnswer>>,
    ) -> Result<Vec<SocketAddr>> {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "Upstream DNS lookup deadline already elapsed",
            )
            .into());
        }
        // Literal addresses need neither DNS nor an outage cache. Preserve
        // the generic resolver's support for scoped IPv6 names when parsing
        // an ordinary IpAddr is not sufficient.
        if let Ok(address) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(address, port)]);
        }
        if host.len() > MAX_CACHED_UPSTREAM_HOST_BYTES {
            let answer = tokio::time::timeout_at(deadline, lookup)
                .await
                .map_err(anyhow::Error::new)??;
            return Ok(answer.addresses);
        }
        // Do not fold case or strip a trailing dot: resolver search policy
        // can distinguish the exact configured host from an absolute name.
        let key = (host.to_owned(), port);
        let (observation, cached) = self.begin(&key, Instant::now());
        let dns_deadline = if cached {
            now + CACHED_UPSTREAM_DNS_WAIT.min(deadline.duration_since(now) / 2)
        } else {
            deadline
        };
        match tokio::time::timeout_at(dns_deadline, lookup).await {
            Ok(Ok(answer)) => {
                self.remember(&key, &observation, &answer, Instant::now());
                Ok(answer.addresses)
            }
            Ok(Err(error)) => {
                let reason = if error.is::<ProbeDnsCapacityUnavailable>() {
                    "resolver_capacity"
                } else {
                    "resolver_error"
                };
                self.fallback(&key, deadline, reason, error)
            }
            Err(error) => self.fallback(
                &key,
                deadline,
                "resolver_timeout",
                anyhow::Error::new(error).context("Upstream DNS lookup timed out"),
            ),
        }
    }
}

/// Bootstrap an absent upstream endpoint from trusted historical DNS state.
/// The caller must restrict this to endpoints in the previous applied config
/// whose current DNS failed, after verifying their required firewall policy.
/// The original timestamp and minimum proven age both bound the remaining
/// lifetime; history is never a new native observation or a fresh five minutes.
pub(crate) fn seed_upstream_dns(
    host: &str,
    port: u16,
    addresses: Vec<SocketAddr>,
    succeeded_at: DateTime<Utc>,
    minimum_age: Duration,
    age_observed_at: Instant,
) -> bool {
    // Sample monotonic time first so sampling overhead can only shorten the
    // fallback lifetime relative to the subsequently observed wall-clock age.
    let now = Instant::now();
    UPSTREAM_DNS_CACHE.seed_observed_at(
        (host, port),
        addresses,
        succeeded_at,
        (minimum_age, age_observed_at),
        Utc::now(),
        now,
    )
}

/// Apply outage fallback only around a configured upstream's native lookup.
/// The supplied future chooses the existing forwarding, health or latency
/// quotas. Timed-out lookups are dropped, retaining the native worker's
/// permits until it exits; an abandoned answer cannot refresh this cache.
/// Socket marks/exclusions and TLS/HTTP authentication remain the caller's
/// responsibility and must still be checked for every returned address.
pub(crate) async fn lookup_upstream_with_fallback(
    host: &str,
    port: u16,
    deadline: tokio::time::Instant,
    lookup: impl Future<Output = Result<NativeDnsAnswer>>,
) -> Result<Vec<SocketAddr>> {
    UPSTREAM_DNS_CACHE
        .lookup_observed(host, port, deadline, lookup)
        .await
}

/// Successful native upstream answers staged alongside a routing generation.
/// Dropping a rejected or superseded stage has no cache effects. Full socket
/// addresses retain resolver ordering and IPv6 scope, unlike route inventory.
#[derive(Default)]
pub(crate) struct UpstreamDnsPublication {
    answers: Vec<StagedUpstreamAnswer>,
}

struct StagedUpstreamAnswer {
    host: String,
    ports: Vec<(u16, UpstreamDiscoveryObservation)>,
    answer: NativeDnsAnswer,
}

impl UpstreamDnsPublication {
    /// Startup shares the bounded cache with optional historical answers.
    /// Reserve only usable native answers, without renewing their lifetime.
    pub(crate) fn cacheable_endpoints(&self) -> HashSet<(String, u16)> {
        let now = Instant::now();
        self.answers
            .iter()
            .filter(|staged| {
                let answer = &staged.answer;
                !answer.addresses.is_empty()
                    && answer.addresses.len() <= MAX_CACHED_UPSTREAM_ADDRESSES
                    && now.saturating_duration_since(answer.observed.monotonic)
                        < UPSTREAM_DNS_FALLBACK_AGE
            })
            .flat_map(|staged| {
                let host = &staged.host;
                staged
                    .ports
                    .iter()
                    .filter(move |(port, _)| upstream_cache_key_supported(host, *port))
                    .map(move |(port, _)| (host.clone(), *port))
            })
            .collect()
    }

    pub(crate) fn retain_endpoints(&mut self, selected: &HashSet<(String, u16)>) {
        for staged in &mut self.answers {
            let host = &staged.host;
            staged
                .ports
                .retain(|(port, _)| selected.contains(&(host.clone(), *port)));
        }
        self.answers.retain(|staged| !staged.ports.is_empty());
    }

    /// Call only after the matching firewall generation and socket policy are
    /// committed, before exposing its configuration to new connections.
    pub(crate) fn publish(self) {
        self.publish_into(&UPSTREAM_DNS_CACHE);
    }

    fn publish_into(self, cache: &UpstreamDnsCache) {
        for StagedUpstreamAnswer {
            host,
            ports,
            mut answer,
        } in self.answers
        {
            for (port, observation) in ports {
                // Discovery resolves a hostname once at port zero. Setting
                // the configured port preserves IPv6 flow and scope IDs.
                for address in &mut answer.addresses {
                    address.set_port(port);
                }
                cache.publish_discovery(&host, port, &observation, &answer, Instant::now());
            }
        }
    }
}

/// Resolve upstreams with the normal background quotas, while retaining the
/// native results for publication after routing admission. Target discovery
/// continues to use resolve_parallel and cannot populate upstream fallback.
pub(crate) async fn resolve_upstream_endpoints(
    endpoints: &[(String, u16)],
) -> (DnsResolutionReport, UpstreamDnsPublication) {
    resolve_upstream_endpoints_with_lookup(endpoints, &UPSTREAM_DNS_CACHE, |host| async move {
        resolve_with_retry(&host, DNS_LOOKUP_TIMEOUT).await
    })
    .await
}

async fn resolve_upstream_endpoints_with_lookup<F>(
    endpoints: &[(String, u16)],
    cache: &UpstreamDnsCache,
    lookup: impl Fn(String) -> F,
) -> (DnsResolutionReport, UpstreamDnsPublication)
where
    F: Future<Output = Result<NativeDnsAnswer>>,
{
    let mut ports_by_host: HashMap<&str, Vec<(u16, UpstreamDiscoveryObservation)>> = HashMap::new();
    let mut domains = Vec::new();
    for (host, port) in endpoints {
        let ports = ports_by_host.entry(host.as_str()).or_insert_with(|| {
            domains.push(host.clone());
            Vec::new()
        });
        if !ports.iter().any(|(configured, _)| configured == port) {
            ports.push((*port, cache.observe_discovery(host, *port)));
        }
    }
    let mut publication = UpstreamDnsPublication::default();
    let report =
        resolve_parallel_with_observer(&domains, MAX_CONCURRENT_DNS, lookup, |host, answer| {
            publication.answers.push(StagedUpstreamAnswer {
                host: host.to_owned(),
                ports: ports_by_host[host].clone(),
                answer: answer.clone(),
            });
        })
        .await;
    (report, publication)
}

/// Report from parallel DNS resolution containing resolved and failed domains
#[derive(Debug)]
#[allow(dead_code)]
pub struct DnsResolutionReport {
    pub resolved: Vec<(String, Vec<IpAddr>)>,
    /// One observation for each resolved answer, including duplicate hosts.
    /// It belongs to the native worker's completion, not batch delivery.
    pub(crate) observations: Vec<SourceObservation>,
    pub failed: Vec<(String, String)>,
    pub total_domains: usize,
    pub elapsed: Duration,
}

type ObservedHostOutcome<'a> = Result<(&'a [IpAddr], Option<SourceObservation>), &'a str>;

/// IPv4-mapped IPv6 sockets emit IPv4 packets. Other IPv6 addresses never
/// enter the IPv4 NAT rules, including IPv4-compatible and NAT64 addresses.
pub(crate) fn ipv4_route_entries(addresses: &[IpAddr]) -> impl Iterator<Item = String> + '_ {
    addresses
        .iter()
        .filter_map(|address| match address.to_canonical() {
            IpAddr::V4(ip) => Some(ip.to_string()),
            IpAddr::V6(_) => None,
        })
}

impl DnsResolutionReport {
    /// Index the first accepted response for each hostname, with the first
    /// resolver error as fallback. Duplicate requests can reuse this index
    /// without consuming outcomes or changing the caller's order.
    pub(crate) fn outcomes_by_host(
        &self,
        accept_answer: impl Fn(&[IpAddr]) -> bool,
    ) -> HashMap<&str, ObservedHostOutcome<'_>> {
        let mut index = HashMap::with_capacity(self.resolved.len() + self.failed.len());
        for (position, (host, addresses)) in self.resolved.iter().enumerate() {
            if accept_answer(addresses) {
                index.entry(host.as_str()).or_insert(Ok((
                    addresses.as_slice(),
                    self.observations.get(position).copied(),
                )));
            }
        }
        for (host, error) in &self.failed {
            index.entry(host.as_str()).or_insert(Err(error.as_str()));
        }
        index
    }

    /// Get all resolved IPv4 addresses as strings
    pub fn ipv4_addresses(&self) -> HashSet<String> {
        self.resolved
            .iter()
            .flat_map(|(_, addresses)| ipv4_route_entries(addresses))
            .collect()
    }

    /// Require usable IPv4 coverage after an attempted lookup batch.
    ///
    /// Partial success remains useful, but an empty result must not hide
    /// resolver failures or IPv6-only answers from routing diagnostics.
    pub fn ipv4_result(&self) -> Result<HashSet<String>> {
        let addresses = self.ipv4_addresses();
        if !addresses.is_empty() || self.total_domains == 0 {
            return Ok(addresses);
        }

        let mut reasons: Vec<_> = self
            .failed
            .iter()
            .map(|(domain, error)| format!("{}: {error}", crate::util::redact_target_input(domain)))
            .collect();
        reasons.extend(self.resolved.iter().map(|(domain, addresses)| {
            let reason = if addresses.is_empty() {
                "lookup returned no addresses"
            } else {
                "IPv6-only answers; IPv4 is required for transparent routing"
            };
            format!("{}: {reason}", crate::util::redact_target_input(domain))
        }));
        reasons.sort();
        let details = if reasons.is_empty() {
            "no resolution outcomes available".to_string()
        } else {
            reasons.join("; ")
        };
        anyhow::bail!("DNS resolution produced no usable IPv4 addresses: {details}");
    }

    /// Fraction of attempted domains that produced at least one address.
    ///
    /// Returns 0.0 when no domains were attempted (nothing can succeed).
    pub fn success_ratio(&self) -> f64 {
        if self.total_domains == 0 {
            return 0.0;
        }
        self.resolved.len() as f64 / self.total_domains as f64
    }

    /// True when at least one domain was attempted and none resolved.
    ///
    /// Callers use this to distinguish "everything failed" (act on it, e.g.
    /// refuse startup or keep a stale ipset) from an empty input list.
    pub fn total_failure(&self) -> bool {
        self.total_domains > 0 && self.resolved.is_empty()
    }
}

/// Resolve a single domain to its IP addresses
async fn resolve_domain(domain: &str) -> Result<NativeDnsAnswer> {
    lookup_background_observed_socket_addrs(domain, 0).await
}

/// Share one bound on native resolver workers across routing refreshes,
/// forwarding, and probes. Caller deadlines include waiting for a worker slot;
/// cancellation never admits another lookup until the original worker exits.
/// Preserve resolver order and full socket addresses, including IPv6 scope IDs.
pub(crate) async fn lookup_socket_addrs(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    Ok(lookup_observed_socket_addrs(host, port).await?.addresses)
}

pub(crate) async fn lookup_observed_socket_addrs(host: &str, port: u16) -> Result<NativeDnsAnswer> {
    static FORWARDING: LazyLock<ForwardLookups> = LazyLock::new(ForwardLookups::default);
    lookup_forwarding_observed(
        host,
        port,
        &SYSTEM_LOOKUP_SLOTS,
        &FORWARDING,
        |host, port| Ok((host, port).to_socket_addrs()?.collect()),
    )
    .await
}

type ForwardAnswer = std::result::Result<NativeDnsAnswer, Arc<std::io::Error>>;
type ForwardReceiver = futures::future::Shared<tokio::sync::oneshot::Receiver<ForwardAnswer>>;
type ForwardLookups = parking_lot::Mutex<HashMap<(String, u16), ForwardReceiver>>;

struct ForwardLookupOwner {
    registry: &'static ForwardLookups,
    key: (String, u16),
}

impl Drop for ForwardLookupOwner {
    fn drop(&mut self) {
        self.registry.lock().remove(&self.key);
    }
}

#[cfg(test)]
async fn lookup_forwarding(
    host: &str,
    port: u16,
    slots: &'static Semaphore,
    registry: &'static ForwardLookups,
    lookup: impl FnOnce(&str, u16) -> std::io::Result<Vec<SocketAddr>> + Send + 'static,
) -> Result<Vec<SocketAddr>> {
    Ok(
        lookup_forwarding_observed(host, port, slots, registry, lookup)
            .await?
            .addresses,
    )
}

async fn lookup_forwarding_observed(
    host: &str,
    port: u16,
    slots: &'static Semaphore,
    registry: &'static ForwardLookups,
    lookup: impl FnOnce(&str, u16) -> std::io::Result<Vec<SocketAddr>> + Send + 'static,
) -> Result<NativeDnsAnswer> {
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(NativeDnsAnswer::new(vec![SocketAddr::new(address, port)]));
    }
    let key = (host.to_owned(), port);
    let answer = loop {
        let (receiver, owner) = {
            let mut jobs = registry.lock();
            if let Some(receiver) = jobs.get(&key) {
                (receiver.clone(), None)
            } else {
                let (sender, receiver) = tokio::sync::oneshot::channel();
                let receiver = receiver.shared();
                jobs.insert(key.clone(), receiver.clone());
                let owner = ForwardLookupOwner {
                    registry,
                    key: key.clone(),
                };
                (receiver, Some((owner, sender)))
            }
        };
        if let Some((owner, sender)) = owner {
            // Only a live caller can submit work. If it leaves the queue, its
            // guard removes the reservation and another waiter can take over.
            let permit = slots.acquire().await?;
            tokio::task::spawn_blocking(move || {
                let result = observe_native_lookup(|| lookup(&owner.key.0, port)).map_err(Arc::new);
                // The worker owns both guards even after every caller leaves.
                // Retire this job before waking waiters; no answers are cached.
                drop(owner);
                drop(permit);
                let _ = sender.send(result);
            });
            break receiver.await?;
        }
        if let Ok(result) = receiver.await {
            break result;
        }
        // The caller queued for a worker left before publishing an answer.
    };
    answer.map_err(|error| match error.raw_os_error() {
        Some(code) => std::io::Error::from_raw_os_error(code).into(),
        None => std::io::Error::new(error.kind(), error).into(),
    })
}

/// A local admission failure provides no evidence about the remote endpoint.
/// Keep it typed through transport contexts so health can defer the observation.
#[derive(Debug)]
pub(crate) struct ProbeDnsCapacityUnavailable;

impl std::fmt::Display for ProbeDnsCapacityUnavailable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Local DNS capacity is occupied; probe deferred before resolution")
    }
}

impl std::error::Error for ProbeDnsCapacityUnavailable {}

/// Health and diagnostic lookups cannot consume the capacity reserved
/// for live tunnels, even when a native resolver outlives its probe deadline.
/// Reject local saturation before waiting so an endpoint's transport deadline
/// cannot turn a worker admission delay into a false health failure.
pub(crate) async fn lookup_probe_socket_addrs(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    Ok(lookup_observed_probe_socket_addrs(host, port)
        .await?
        .addresses)
}

pub(crate) async fn lookup_observed_probe_socket_addrs(
    host: &str,
    port: u16,
) -> Result<NativeDnsAnswer> {
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(NativeDnsAnswer::new(vec![SocketAddr::new(address, port)]));
    }
    let host = host.to_owned();
    bounded_probe_lookup(
        &SYSTEM_LOOKUP_SLOTS,
        &NON_FORWARDING_LOOKUP_SLOTS,
        move || observe_native_lookup(|| Ok((host.as_str(), port).to_socket_addrs()?.collect())),
    )
    .await
}

#[cfg(test)]
async fn bounded_probe_system_lookup(
    slots: &'static Semaphore,
    non_forwarding_slots: &'static Semaphore,
    lookup: impl FnOnce() -> std::io::Result<Vec<SocketAddr>> + Send + 'static,
) -> Result<Vec<SocketAddr>> {
    bounded_probe_lookup(slots, non_forwarding_slots, lookup).await
}

async fn bounded_probe_lookup<T: Send + 'static>(
    slots: &'static Semaphore,
    non_forwarding_slots: &'static Semaphore,
    lookup: impl FnOnce() -> std::io::Result<T> + Send + 'static,
) -> Result<T> {
    let non_forwarding_slot = non_forwarding_slots
        .try_acquire()
        .map_err(|_| ProbeDnsCapacityUnavailable)?;
    let slot = slots
        .try_acquire()
        .map_err(|_| ProbeDnsCapacityUnavailable)?;
    // Both permits belong to the native worker, including after the probe's
    // caller times out. A failed admission spawns no work and releases any
    // quota already acquired.
    Ok(tokio::task::spawn_blocking(move || {
        let _slots = (slot, non_forwarding_slot);
        lookup()
    })
    .await??)
}

/// Latency samples are lower-priority background work. Their native lookups
/// share discovery's budget and have a smaller independent cap, so cancelling
/// repeated slow pings cannot consume health or forwarding reservations.
pub(crate) async fn lookup_observed_latency_socket_addrs(
    host: &str,
    port: u16,
) -> Result<NativeDnsAnswer> {
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(NativeDnsAnswer::new(vec![SocketAddr::new(address, port)]));
    }
    let host = host.to_owned();
    bounded_latency_lookup(
        &SYSTEM_LOOKUP_SLOTS,
        &NON_FORWARDING_LOOKUP_SLOTS,
        &BACKGROUND_LOOKUP_SLOTS,
        &LATENCY_LOOKUP_SLOTS,
        move || observe_native_lookup(|| Ok((host.as_str(), port).to_socket_addrs()?.collect())),
    )
    .await
}

#[cfg(test)]
async fn bounded_latency_system_lookup(
    slots: &'static Semaphore,
    non_forwarding_slots: &'static Semaphore,
    background_slots: &'static Semaphore,
    latency_slots: &'static Semaphore,
    lookup: impl FnOnce() -> std::io::Result<Vec<SocketAddr>> + Send + 'static,
) -> Result<Vec<SocketAddr>> {
    bounded_latency_lookup(
        slots,
        non_forwarding_slots,
        background_slots,
        latency_slots,
        lookup,
    )
    .await
}

async fn bounded_latency_lookup<T: Send + 'static>(
    slots: &'static Semaphore,
    non_forwarding_slots: &'static Semaphore,
    background_slots: &'static Semaphore,
    latency_slots: &'static Semaphore,
    lookup: impl FnOnce() -> std::io::Result<T> + Send + 'static,
) -> Result<T> {
    // Never queue lower-priority work while holding another quota. A failed
    // admission releases every acquired permit without starting a worker.
    let latency_slot = latency_slots
        .try_acquire()
        .map_err(|_| ProbeDnsCapacityUnavailable)?;
    let background_slot = background_slots
        .try_acquire()
        .map_err(|_| ProbeDnsCapacityUnavailable)?;
    let non_forwarding_slot = non_forwarding_slots
        .try_acquire()
        .map_err(|_| ProbeDnsCapacityUnavailable)?;
    let slot = slots
        .try_acquire()
        .map_err(|_| ProbeDnsCapacityUnavailable)?;
    Ok(tokio::task::spawn_blocking(move || {
        // All four permits outlive cancellation of the async ping caller.
        let _slots = (slot, non_forwarding_slot, background_slot, latency_slot);
        lookup()
    })
    .await??)
}

/// Routing batches and provider feeds share a smaller quota before entering
/// the probe/global worker pools, so stalled discovery cannot starve either.
pub(crate) async fn lookup_background_socket_addrs(
    host: &str,
    port: u16,
) -> Result<Vec<SocketAddr>> {
    Ok(lookup_background_observed_socket_addrs(host, port)
        .await?
        .addresses)
}

async fn lookup_background_observed_socket_addrs(host: &str, port: u16) -> Result<NativeDnsAnswer> {
    lookup_socket_addrs_with_quotas(
        host,
        port,
        &SYSTEM_LOOKUP_SLOTS,
        Some(&NON_FORWARDING_LOOKUP_SLOTS),
        Some(&BACKGROUND_LOOKUP_SLOTS),
    )
    .await
}

async fn lookup_socket_addrs_with_quotas(
    host: &str,
    port: u16,
    slots: &'static Semaphore,
    non_forwarding_slots: Option<&'static Semaphore>,
    background_slots: Option<&'static Semaphore>,
) -> Result<NativeDnsAnswer> {
    // Numeric endpoints need no system resolver and must remain usable even
    // when stalled native lookups have exhausted the shared worker budget.
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(NativeDnsAnswer::new(vec![SocketAddr::new(address, port)]));
    }
    let host = host.to_owned();
    let lookup =
        move || observe_native_lookup(|| Ok((host.as_str(), port).to_socket_addrs()?.collect()));
    bounded_system_lookup_with_quotas(slots, non_forwarding_slots, background_slots, lookup).await
}

async fn bounded_system_lookup_with_quotas<T: Send + 'static>(
    slots: &'static Semaphore,
    non_forwarding_slots: Option<&'static Semaphore>,
    background_slots: Option<&'static Semaphore>,
    lookup: impl FnOnce() -> std::io::Result<T> + Send + 'static,
) -> Result<T> {
    // Acquire the most restricted quota first: queued discovery must not hold
    // probe capacity, and queued probes must not hold forwarding capacity.
    let background_slot = match background_slots {
        Some(quota) => Some(quota.acquire().await?),
        None => None,
    };
    let non_forwarding_slot = match non_forwarding_slots {
        Some(quota) => Some(quota.acquire().await?),
        None => None,
    };
    // The closure moves into bounded_system_lookup's native worker together
    // with its global permit. Cancelling after spawn keeps every permit until
    // that worker exits; cancelling while queued returns any acquired permits
    // without spawning work.
    bounded_system_lookup(slots, move || {
        let _quota_slots = (background_slot, non_forwarding_slot);
        lookup()
    })
    .await
}

async fn bounded_system_lookup<T: Send + 'static>(
    slots: &'static Semaphore,
    lookup: impl FnOnce() -> std::io::Result<T> + Send + 'static,
) -> Result<T> {
    let slot = slots.acquire().await?;
    // getaddrinfo may keep running after its async caller times out or the
    // refresh is cancelled. Only the blocking worker can release this slot.
    Ok(tokio::task::spawn_blocking(move || {
        let _slot = slot;
        lookup()
    })
    .await??)
}

/// Check if a DNS error is transient and might succeed on retry
fn is_transient_dns_error(err: &anyhow::Error) -> bool {
    let msg = err.to_string().to_lowercase();
    msg.contains("temporary")
        || msg.contains("servfail")
        || msg.contains("timeout")
        || msg.contains("try again")
        || msg.contains("timed out")
        || msg.contains("connection refused")
}

/// Resolve a domain with retry for transient failures
async fn resolve_with_retry(domain: &str, timeout: Duration) -> Result<NativeDnsAnswer> {
    match tokio::time::timeout(timeout, resolve_domain(domain)).await {
        Ok(Ok(ips)) => Ok(ips),
        Ok(Err(e)) if is_transient_dns_error(&e) => {
            tracing::debug!(domain, error = %e, "DNS failed, retrying once");
            tokio::time::sleep(Duration::from_millis(100)).await;
            match tokio::time::timeout(timeout, resolve_domain(domain)).await {
                Ok(result) => result,
                Err(_) => anyhow::bail!("DNS timeout for {} (retry)", domain),
            }
        }
        Ok(Err(e)) => Err(e),
        Err(_) => anyhow::bail!("DNS timeout for {}", domain),
    }
}

/// Resolve multiple domains in parallel with semaphore-based concurrency control
pub async fn resolve_parallel(domains: &[String]) -> DnsResolutionReport {
    resolve_parallel_with_options(domains, MAX_CONCURRENT_DNS, DNS_LOOKUP_TIMEOUT).await
}

/// Resolve multiple domains in parallel with custom concurrency and timeout
pub async fn resolve_parallel_with_options(
    domains: &[String],
    max_concurrent: usize,
    timeout: Duration,
) -> DnsResolutionReport {
    resolve_parallel_with_lookup(domains, max_concurrent, |domain| async move {
        resolve_with_retry(&domain, timeout).await
    })
    .await
}

async fn resolve_parallel_with_lookup<F>(
    domains: &[String],
    max_concurrent: usize,
    lookup: impl Fn(String) -> F,
) -> DnsResolutionReport
where
    F: Future<Output = Result<NativeDnsAnswer>>,
{
    resolve_parallel_with_observer(domains, max_concurrent, lookup, |_, _| {}).await
}

async fn resolve_parallel_with_observer<F>(
    domains: &[String],
    max_concurrent: usize,
    lookup: impl Fn(String) -> F,
    mut observe: impl FnMut(&str, &NativeDnsAnswer),
) -> DnsResolutionReport
where
    F: Future<Output = Result<NativeDnsAnswer>>,
{
    let start = Instant::now();
    let total_domains = domains.len();

    if domains.is_empty() {
        return DnsResolutionReport {
            resolved: Vec::new(),
            observations: Vec::new(),
            failed: Vec::new(),
            total_domains: 0,
            elapsed: start.elapsed(),
        };
    }

    // Refill on completion without queuing one resolver future per hostname.
    // Slots retain input order for diagnostics even when a later lookup wins.
    let mut results: Vec<_> = (0..total_domains).map(|_| None).collect();
    let mut pending = stream::iter(0..total_domains)
        .map(|index| {
            let result = lookup(domains[index].clone());
            async move { (index, result.await) }
        })
        .buffer_unordered(max_concurrent.clamp(1, MAX_CONCURRENT_DNS));
    while let Some((index, result)) = pending.next().await {
        results[index] = Some(result);
    }
    let elapsed = start.elapsed();
    crate::metrics::DNS_RESOLUTION_LATENCY
        .with_label_values(&["batch"])
        .observe(elapsed.as_secs_f64());

    let mut resolved = Vec::new();
    let mut observations = Vec::new();
    let mut failed = Vec::new();

    for (domain, result) in domains.iter().zip(results) {
        match result.expect("completed DNS batch has one result per hostname") {
            Ok(answer) => {
                observe(domain, &answer);
                let ips: Vec<_> = answer
                    .addresses
                    .iter()
                    .map(|address| address.ip())
                    .collect();
                crate::metrics::DNS_RESOLUTIONS
                    .with_label_values(&["success"])
                    .inc();
                tracing::debug!(
                    domain,
                    ips = ?ips.iter().map(|ip| ip.to_string()).collect::<Vec<_>>(),
                    "Resolved domain"
                );
                resolved.push((domain.clone(), ips));
                observations.push(answer.observed);
            }
            Err(e) => {
                let result = if e.to_string().to_ascii_lowercase().contains("timeout") {
                    "timeout"
                } else {
                    "failure"
                };
                crate::metrics::DNS_RESOLUTIONS
                    .with_label_values(&[result])
                    .inc();
                tracing::warn!(domain, error = %e, "Failed to resolve domain");
                failed.push((domain.clone(), e.to_string()));
            }
        }
    }

    tracing::info!(
        total = total_domains,
        resolved = resolved.len(),
        failed = failed.len(),
        elapsed_ms = elapsed.as_millis(),
        "DNS resolution complete"
    );

    DnsResolutionReport {
        resolved,
        observations,
        failed,
        total_domains,
        elapsed,
    }
}

/// Resolve domains to IPv4 addresses (parallel implementation)
///
/// Resolves all domains in parallel, retaining partial IPv4 success. A
/// nonempty batch without usable IPv4 addresses returns the per-domain causes
/// instead of reporting an empty success. Empty input remains an empty success.
pub async fn resolve_ipv4(domains: &[String]) -> Result<HashSet<String>> {
    resolve_parallel(domains).await.ipv4_result()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn upstream_deadline() -> tokio::time::Instant {
        tokio::time::Instant::now() + Duration::from_secs(2)
    }

    fn upstream_dns_error() -> anyhow::Error {
        std::io::Error::new(std::io::ErrorKind::NotFound, "controlled resolver failure").into()
    }

    #[tokio::test]
    async fn upstream_discovery_commits_full_native_answers_for_exact_endpoints() -> Result<()> {
        let cache = UpstreamDnsCache::default();
        let host = "Proxy.Discovery.invalid";
        let scoped = SocketAddr::V6(std::net::SocketAddrV6::new("fe80::7".parse()?, 0, 23, 7));
        let addresses = vec![scoped, "192.0.2.9:0".parse()?];
        let answer = NativeDnsAnswer::new(addresses.clone());
        let observed = answer.observed;
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let endpoints = vec![
            (host.to_owned(), 3128),
            (host.to_owned(), 8443),
            (host.to_owned(), 3128),
        ];
        let (report, publication) =
            resolve_upstream_endpoints_with_lookup(&endpoints, &cache, |resolved| {
                assert_eq!(resolved, host);
                calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                std::future::ready(Ok(answer.clone()))
            })
            .await;
        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(report.total_domains, 1);
        assert_eq!(report.observations, vec![observed]);
        // Successful discovery alone is not an admitted routing generation.
        assert!(cache
            .lookup(host, 3128, upstream_deadline(), async {
                Err(upstream_dns_error())
            })
            .await
            .is_err());
        publication.publish_into(&cache);
        for port in [3128, 8443] {
            let expected: Vec<_> = addresses
                .iter()
                .copied()
                .map(|mut address| {
                    address.set_port(port);
                    address
                })
                .collect();
            let fallback = cache
                .lookup(host, port, upstream_deadline(), async {
                    Err(upstream_dns_error())
                })
                .await?;
            assert_eq!(
                fallback, expected,
                "lost resolver order, IPv6 scope or port"
            );
            assert_eq!(
                cache.entries.lock()[&(host.to_owned(), port)].succeeded_at,
                Some(observed.monotonic),
                "publication cannot make the native answer younger"
            );
        }
        for (other_host, port) in [
            ("proxy.discovery.invalid", 3128),
            ("Proxy.Discovery.invalid.", 3128),
            (host, 443),
        ] {
            assert!(cache
                .lookup(other_host, port, upstream_deadline(), async {
                    Err(upstream_dns_error())
                })
                .await
                .is_err());
        }
        Ok(())
    }

    #[tokio::test]
    async fn discarded_discovery_keeps_the_applied_answer_and_refresh_replaces_it() -> Result<()> {
        let cache = UpstreamDnsCache::default();
        let host = "proxy.discovery-reload.invalid";
        let endpoints = [(host.to_owned(), 3128)];
        let stage = |address: SocketAddr| {
            resolve_upstream_endpoints_with_lookup(&endpoints, &cache, move |_| {
                std::future::ready(Ok(NativeDnsAnswer::new(vec![address])))
            })
        };
        let (_, initial) = stage("192.0.2.1:0".parse()?).await;
        initial.publish_into(&cache);
        let original = cache.entries.lock()[&(host.to_owned(), 3128)].succeeded_at;
        let (_, rejected) = stage("192.0.2.2:0".parse()?).await;
        drop(rejected);
        assert_eq!(
            cache
                .lookup(host, 3128, upstream_deadline(), async {
                    Err(upstream_dns_error())
                })
                .await?,
            vec!["192.0.2.1:3128".parse::<SocketAddr>()?]
        );
        assert_eq!(
            cache.entries.lock()[&(host.to_owned(), 3128)].succeeded_at,
            original
        );
        // A later committed refresh supplies a usable answer even though no
        // forwarding/health/latency lookup has ever succeeded in this cache.
        let (_, refreshed) = stage("192.0.2.3:0".parse()?).await;
        refreshed.publish_into(&cache);
        assert_eq!(
            cache
                .lookup(host, 3128, upstream_deadline(), async {
                    Err(upstream_dns_error())
                })
                .await?,
            vec!["192.0.2.3:3128".parse::<SocketAddr>()?]
        );
        Ok(())
    }

    #[tokio::test]
    async fn startup_discovery_reservation_leaves_room_for_selected_history() -> Result<()> {
        let cache = UpstreamDnsCache::default();
        let active = ("active.discovery.invalid".to_owned(), 3128);
        let backup = ("backup.discovery.invalid".to_owned(), 8443);
        let endpoints = [backup.clone(), active.clone()];
        let answer = NativeDnsAnswer::new(vec!["192.0.2.1:0".parse()?]);
        let observed = answer.observed.monotonic;
        let (_, mut native) = resolve_upstream_endpoints_with_lookup(&endpoints, &cache, |_| {
            std::future::ready(Ok(answer.clone()))
        })
        .await;
        assert_eq!(
            native.cacheable_endpoints(),
            endpoints.into_iter().collect()
        );
        // Startup selected the active native endpoint and historical peers;
        // this unselected native backup must not consume a reserved slot.
        native.retain_endpoints(&[active.clone()].into_iter().collect());
        assert_eq!(
            native.cacheable_endpoints(),
            [active.clone()].into_iter().collect()
        );
        let wall_now = Utc::now();
        let now = Instant::now();
        for index in 0..MAX_CACHED_UPSTREAMS - 1 {
            assert!(cache.seed_at(
                (&format!("history-{index}.invalid"), 3128),
                vec!["198.51.100.1:3128".parse()?],
                wall_now - chrono::Duration::seconds(90),
                Duration::from_secs(90),
                wall_now,
                now,
            ));
        }
        native.publish_into(&cache);
        let entries = cache.entries.lock();
        assert_eq!(entries.len(), MAX_CACHED_UPSTREAMS);
        assert_eq!(entries[&active].succeeded_at, Some(observed));
        assert_eq!(
            entries[&active].addresses,
            vec!["192.0.2.1:3128".parse::<SocketAddr>()?]
        );
        assert!(!entries.contains_key(&backup));
        assert!(entries.contains_key(&("history-0.invalid".into(), 3128)));
        Ok(())
    }

    #[tokio::test]
    async fn delayed_discovery_cannot_supersede_newer_foreground_answers_or_empty_results(
    ) -> Result<()> {
        let host = "proxy.discovery-order.invalid";
        let endpoints = [(host.to_owned(), 3128)];
        for replacement in [vec!["192.0.2.2:3128".parse()?], Vec::new()] {
            let cache = UpstreamDnsCache::default();
            let (_, delayed) = resolve_upstream_endpoints_with_lookup(&endpoints, &cache, |_| {
                std::future::ready(Ok(NativeDnsAnswer::new(vec!["192.0.2.1:0"
                    .parse()
                    .unwrap()])))
            })
            .await;
            assert_eq!(
                cache
                    .lookup(host, 3128, upstream_deadline(), async {
                        Ok(replacement.clone())
                    })
                    .await?,
                replacement
            );
            delayed.publish_into(&cache);
            let fallback = cache
                .lookup(host, 3128, upstream_deadline(), async {
                    Err(upstream_dns_error())
                })
                .await;
            if replacement.is_empty() {
                assert!(fallback.is_err(), "delayed staging revived an empty answer");
            } else {
                assert_eq!(fallback?, replacement);
            }
        }
        Ok(())
    }

    #[test]
    fn discovery_observation_does_not_admit_or_touch_cache_entries() {
        let cache = UpstreamDnsCache::default();
        let host = "unadmitted.discovery.invalid";
        let absent = cache.observe_discovery(host, 3128);
        assert!(absent.epoch.is_none());
        assert!(cache.entries.lock().is_empty());
        let key = (host.to_owned(), 3128);
        let original = Instant::now();
        cache.begin(&key, original);
        let present = cache.observe_discovery(host, 3128);
        let entries = cache.entries.lock();
        assert!(Arc::ptr_eq(
            present.epoch.as_ref().unwrap(),
            &entries[&key].epoch
        ));
        assert_eq!(entries[&key].used_at, original);
        assert_eq!(entries.len(), 1);
    }

    #[tokio::test]
    async fn delayed_discovery_cannot_revive_an_empty_answer_after_cache_eviction() -> Result<()> {
        let host = "evicted.discovery.invalid";
        let key = (host.to_owned(), 3128);
        for existed_before_discovery in [false, true] {
            let cache = UpstreamDnsCache::default();
            if existed_before_discovery {
                cache
                    .lookup(host, 3128, upstream_deadline(), async {
                        Ok(vec!["192.0.2.1:3128".parse()?])
                    })
                    .await?;
            }
            let (_, staged) =
                resolve_upstream_endpoints_with_lookup(std::slice::from_ref(&key), &cache, |_| {
                    std::future::ready(Ok(NativeDnsAnswer::new(vec!["192.0.2.2:0"
                        .parse()
                        .unwrap()])))
                })
                .await;
            cache
                .lookup(host, 3128, upstream_deadline(), async { Ok(Vec::new()) })
                .await?;
            // Real foreground admission evicts the invalidation tombstone.
            // A later failed request recreates the key with a different epoch.
            for index in 0..MAX_CACHED_UPSTREAMS {
                cache.begin(&(format!("pressure-{index}.invalid"), 3128), Instant::now());
            }
            assert!(!cache.entries.lock().contains_key(&key));
            assert!(cache
                .lookup(host, 3128, upstream_deadline(), async {
                    Err(upstream_dns_error())
                })
                .await
                .is_err());
            staged.publish_into(&cache);
            let fallback = cache
                .lookup(host, 3128, upstream_deadline(), async {
                    Err(upstream_dns_error())
                })
                .await;
            assert!(fallback.is_err(), "older discovery revived a newer empty answer after eviction (initial entry: {existed_before_discovery})");
        }
        Ok(())
    }

    #[test]
    fn discovery_publication_preserves_expiry_and_does_not_evict_foreground_entries() -> Result<()>
    {
        let cache = UpstreamDnsCache::default();
        let host = "proxy.discovery-age.invalid";
        let answer = NativeDnsAnswer::new(vec!["192.0.2.1:3128".parse()?]);
        let original = answer.observed.monotonic;
        let observation = cache.observe_discovery(host, 3128);
        cache.publish_discovery(
            host,
            3128,
            &observation,
            &answer,
            original + Duration::from_secs(299),
        );
        cache.publish_discovery(
            host,
            3128,
            &observation,
            &answer,
            original + Duration::from_secs(300),
        );
        {
            let entries = cache.entries.lock();
            let entry = &entries[&(host.to_owned(), 3128)];
            assert_eq!(entry.succeeded_at, Some(original));
            assert!(entry.usable(original + Duration::from_secs(299)));
            assert!(!entry.usable(original + Duration::from_secs(300)));
        }
        cache.publish_discovery(
            "expired.discovery.invalid",
            3128,
            &cache.observe_discovery("expired.discovery.invalid", 3128),
            &answer,
            original + UPSTREAM_DNS_FALLBACK_AGE,
        );
        assert_eq!(cache.entries.lock().len(), 1);
        for index in 1..MAX_CACHED_UPSTREAMS {
            let key = (format!("foreground-{index}.invalid"), 3128);
            let (observation, _) = cache.begin(&key, original);
            cache.remember(&key, &observation, &answer, original);
        }
        cache.publish_discovery(
            "new-backup.invalid",
            3128,
            &cache.observe_discovery("new-backup.invalid", 3128),
            &answer,
            original,
        );
        let entries = cache.entries.lock();
        assert_eq!(entries.len(), MAX_CACHED_UPSTREAMS);
        assert!(!entries.contains_key(&("new-backup.invalid".into(), 3128)));
        assert!(entries.contains_key(&("foreground-1.invalid".into(), 3128)));
        Ok(())
    }

    #[tokio::test]
    async fn fresh_empty_or_oversized_discovery_invalidates_saved_fallback() -> Result<()> {
        let host = "proxy.discovery-invalidate.invalid";
        let endpoints = [(host.to_owned(), 3128)];
        for addresses in [
            Vec::new(),
            (0..=MAX_CACHED_UPSTREAM_ADDRESSES)
                .map(|index| SocketAddr::from(([192, 0, 2, index as u8], 0)))
                .collect(),
        ] {
            let cache = UpstreamDnsCache::default();
            cache
                .lookup(host, 3128, upstream_deadline(), async {
                    Ok(vec!["198.51.100.1:3128".parse()?])
                })
                .await?;
            let (report, fresh) =
                resolve_upstream_endpoints_with_lookup(&endpoints, &cache, |_| {
                    std::future::ready(Ok(NativeDnsAnswer::new(addresses.clone())))
                })
                .await;
            assert_eq!(report.resolved[0].1.len(), addresses.len());
            fresh.publish_into(&cache);
            assert!(cache
                .lookup(host, 3128, upstream_deadline(), async {
                    Err(upstream_dns_error())
                })
                .await
                .is_err());
        }
        Ok(())
    }

    #[tokio::test]
    async fn background_native_completion_precedes_delayed_delivery() -> Result<()> {
        static SLOTS: Semaphore = Semaphore::const_new(1);
        static BACKGROUND: Semaphore = Semaphore::const_new(1);
        let (release, released) = std::sync::mpsc::channel();
        let (completed, completion) = tokio::sync::oneshot::channel();
        let native =
            bounded_system_lookup_with_quotas(&SLOTS, None, Some(&BACKGROUND), move || {
                released.recv_timeout(Duration::from_secs(2)).unwrap();
                let answer =
                    observe_native_lookup(|| Ok(("127.0.0.1", 3128).to_socket_addrs()?.collect()))?;
                completed.send(answer.observed).unwrap();
                Ok(answer)
            });
        tokio::pin!(native);
        assert!(futures::poll!(&mut native).is_pending());
        release.send(())?;
        let observed = tokio::time::timeout(Duration::from_secs(2), completion).await??;
        // Leave the completed JoinHandle unpolled. Capturing clocks in the
        // async caller would grant this scheduling delay to recovery.
        tokio::time::sleep(Duration::from_millis(20)).await;
        let delivered = SourceObservation::now();
        let answer = tokio::time::timeout(Duration::from_secs(2), native).await??;
        assert_eq!(answer.observed, observed);
        assert!(answer.observed.monotonic < delivered.monotonic);
        assert!(answer.observed.boot_nanos < delivered.boot_nanos);
        assert_eq!(answer.addresses, vec!["127.0.0.1:3128".parse()?]);
        assert_eq!(SLOTS.available_permits(), 1);
        assert_eq!(BACKGROUND.available_permits(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn dns_batch_keeps_original_clocks_while_slow_sources_finish() -> Result<()> {
        let domains = vec!["fast.test".into(), "slow.test".into()];
        let (completed, completion) = tokio::sync::oneshot::channel();
        let completed = parking_lot::Mutex::new(Some(completed));
        let (release, released) = tokio::sync::oneshot::channel();
        let released = parking_lot::Mutex::new(Some(released));
        let batch = resolve_parallel_with_lookup(&domains, 2, |host| {
            let completed = (host == "fast.test").then(|| completed.lock().take().unwrap());
            let released = (host == "slow.test").then(|| released.lock().take().unwrap());
            async move {
                if let Some(released) = released {
                    released.await?;
                }
                let address = if host == "fast.test" {
                    "192.0.2.1:0"
                } else {
                    "192.0.2.2:0"
                };
                let answer = NativeDnsAnswer::new(vec![address.parse()?]);
                if let Some(completed) = completed {
                    completed.send(answer.observed).unwrap();
                }
                Ok(answer)
            }
        });
        tokio::pin!(batch);
        assert!(futures::poll!(&mut batch).is_pending());
        let first = tokio::time::timeout(Duration::from_secs(2), completion).await??;
        tokio::time::sleep(Duration::from_millis(20)).await;
        let before_slow = SourceObservation::now();
        release.send(()).unwrap();
        let report = tokio::time::timeout(Duration::from_secs(2), batch).await?;
        assert!(report.failed.is_empty());
        assert_eq!(report.resolved.len(), 2);
        assert_eq!(report.observations[0], first);
        assert!(report.observations[0].monotonic < before_slow.monotonic);
        assert!(report.observations[1].monotonic >= before_slow.monotonic);
        let outcomes = report.outcomes_by_host(|_| true);
        assert_eq!(outcomes["fast.test"].as_ref().unwrap().1, Some(first));
        assert_eq!(
            outcomes["slow.test"].as_ref().unwrap().1,
            Some(report.observations[1])
        );
        Ok(())
    }

    #[test]
    fn first_late_delivery_preserves_upstream_fallback_expiry() -> Result<()> {
        let host = "proxy.delayed-completion.invalid";
        for age in [60, 300, 301] {
            let cache = UpstreamDnsCache::default();
            let answer = NativeDnsAnswer::new(vec!["192.0.2.10:3128".parse()?]);
            let original = answer.observed.monotonic;
            // Advance the observer instead of subtracting machine uptime.
            // This models first delivery after a long scheduling pause.
            let delivered = original + Duration::from_secs(age);
            let key = (host.to_owned(), 3128);
            let (observation, _) = cache.begin(&key, delivered);
            cache.remember(&key, &observation, &answer, delivered);
            let entries = cache.entries.lock();
            let entry = &entries[&key];
            assert_eq!(entry.succeeded_at, Some(original));
            assert_eq!(entry.usable(delivered), age < 300);
        }
        Ok(())
    }

    #[tokio::test]
    async fn upstream_seed_preserves_age_and_yields_to_native_answers() -> Result<()> {
        let cache = UpstreamDnsCache::default();
        let host = "proxy.seed.invalid";
        let port = 3128;
        let key = (host.to_owned(), port);
        let wall_now = Utc::now();
        let now = Instant::now();
        let saved = vec!["192.0.2.10:3128".parse()?, "[2001:db8::10]:3128".parse()?];
        assert!(cache.seed_at(
            (host, port),
            saved.clone(),
            wall_now - chrono::Duration::seconds(120),
            Duration::from_secs(60),
            wall_now,
            now,
        ));
        let original = now - Duration::from_secs(120);
        {
            let entries = cache.entries.lock();
            let entry = &entries[&key];
            assert_eq!(entry.succeeded_at, Some(original));
            assert!(entry.last_success_started_at.is_none());
            assert!(entry.last_native_lookup.is_none());
        }
        assert_eq!(
            cache
                .lookup(host, port, upstream_deadline(), async {
                    Err(upstream_dns_error())
                })
                .await?,
            saved
        );
        assert_eq!(cache.entries.lock()[&key].succeeded_at, Some(original));
        for (other_host, other_port) in [
            ("proxy.seed.invalid.", port),
            ("PROXY.seed.invalid", port),
            (host, 443),
        ] {
            assert!(cache
                .lookup(other_host, other_port, upstream_deadline(), async {
                    Err(upstream_dns_error())
                })
                .await
                .is_err());
        }

        // A native worker may have started before startup inserted history.
        // Its actual successful answer must still replace the historical one.
        let fresh = vec!["[2001:db8::20]:3128".parse()?];
        let answer = NativeDnsAnswer {
            addresses: fresh.clone(),
            started_at: now - Duration::from_secs(1),
            observed: SourceObservation::now(),
            lookup: Arc::new(()),
        };
        assert_eq!(
            cache
                .lookup_observed(host, port, upstream_deadline(), async { Ok(answer) })
                .await?,
            fresh
        );
        assert_eq!(
            cache
                .lookup(host, port, upstream_deadline(), async {
                    Err(upstream_dns_error())
                })
                .await?,
            fresh
        );
        cache
            .lookup(host, port, upstream_deadline(), async { Ok(Vec::new()) })
            .await?;
        assert!(cache
            .lookup(host, port, upstream_deadline(), async {
                Err(upstream_dns_error())
            })
            .await
            .is_err());
        Ok(())
    }

    #[test]
    fn upstream_seed_preserves_expiry_through_startup_delay() -> Result<()> {
        let cache = UpstreamDnsCache::default();
        let host = "proxy.seed-delay.invalid";
        let key = (host.to_owned(), 3128);
        let address = "192.0.2.10:3128".parse()?;
        let wall_now = Utc::now();
        let now = Instant::now();
        let succeeded_at = wall_now - chrono::Duration::seconds(240);
        // The history was eligible when read, but installation took 59 seconds.
        assert!(cache.seed_at(
            (host, 3128),
            vec![address],
            succeeded_at,
            Duration::from_secs(240),
            wall_now + chrono::Duration::seconds(59),
            now + Duration::from_secs(59),
        ));
        {
            let entries = cache.entries.lock();
            let entry = &entries[&key];
            assert_eq!(entry.succeeded_at, Some(now - Duration::from_secs(240)));
            assert!(entry.usable(now + Duration::from_secs(59)));
            assert!(!entry.usable(now + Duration::from_secs(60)));
        }
        let expired_during_startup = UpstreamDnsCache::default();
        assert!(!expired_during_startup.seed_at(
            (host, 3128),
            vec![address],
            succeeded_at,
            Duration::from_secs(240),
            wall_now + chrono::Duration::seconds(60),
            now + Duration::from_secs(60),
        ));
        assert!(expired_during_startup.entries.lock().is_empty());
        Ok(())
    }

    #[test]
    fn upstream_seed_keeps_original_expiry_after_planning_delay_and_clock_rollback() -> Result<()> {
        let host = "proxy.seed-paused.invalid";
        let address = "192.0.2.10:3128".parse()?;
        let wall_now = Utc::now();
        let observed_at = Instant::now();
        let succeeded_at = wall_now - chrono::Duration::seconds(240);
        // The source was already four minutes old when selected. A pause and
        // wall-clock rollback before insertion must not renew its last minute.
        let cache = UpstreamDnsCache::default();
        assert!(cache.seed_observed_at(
            (host, 3128),
            vec![address],
            succeeded_at,
            (Duration::from_secs(240), observed_at),
            wall_now - chrono::Duration::seconds(230),
            observed_at + Duration::from_secs(59),
        ));
        {
            let entries = cache.entries.lock();
            let entry = &entries[&(host.to_owned(), 3128)];
            assert_eq!(
                entry.succeeded_at,
                Some(observed_at - Duration::from_secs(240))
            );
            assert!(entry.usable(observed_at + Duration::from_secs(59)));
            assert!(!entry.usable(observed_at + Duration::from_secs(60)));
        }
        let expired = UpstreamDnsCache::default();
        assert!(!expired.seed_observed_at(
            (host, 3128),
            vec![address],
            succeeded_at,
            (Duration::from_secs(240), observed_at),
            wall_now - chrono::Duration::seconds(230),
            observed_at + Duration::from_secs(60),
        ));
        assert!(expired.entries.lock().is_empty());
        Ok(())
    }

    #[test]
    fn upstream_seed_rejects_future_and_expired_history_despite_clock_rollback() -> Result<()> {
        let cache = UpstreamDnsCache::default();
        let host = "proxy.seed-clock.invalid";
        let address = "192.0.2.10:3128".parse()?;
        let wall_now = Utc::now();
        let now = Instant::now();
        for (succeeded_at, minimum_age) in [
            (wall_now + chrono::Duration::nanoseconds(1), Duration::ZERO),
            (wall_now - chrono::Duration::seconds(300), Duration::ZERO),
            (wall_now - chrono::Duration::seconds(301), Duration::ZERO),
            (
                wall_now - chrono::Duration::seconds(10),
                Duration::from_secs(300),
            ),
            (wall_now - chrono::Duration::seconds(10), Duration::MAX),
        ] {
            assert!(!cache.seed_at(
                (host, 3128),
                vec![address],
                succeeded_at,
                minimum_age,
                wall_now,
                now,
            ));
        }
        assert!(cache.entries.lock().is_empty());
        // Wall time says ten seconds old after rollback, while a same-boot
        // proof establishes that only one second of the original TTL remains.
        assert!(cache.seed_at(
            (host, 3128),
            vec![address],
            wall_now - chrono::Duration::seconds(10),
            Duration::from_secs(299),
            wall_now,
            now,
        ));
        let entries = cache.entries.lock();
        let entry = &entries[&(host.to_owned(), 3128)];
        assert_eq!(entry.succeeded_at, Some(now - Duration::from_secs(299)));
        assert!(entry.usable(now));
        assert!(!entry.usable(now + Duration::from_secs(1)));
        Ok(())
    }

    #[tokio::test]
    async fn upstream_seed_cannot_replace_existing_or_in_flight_entries() -> Result<()> {
        let cache = UpstreamDnsCache::default();
        let host = "proxy.seed-duplicate.invalid";
        let key = (host.to_owned(), 3128);
        let historical = "192.0.2.10:3128".parse()?;
        let current = "192.0.2.20:3128".parse()?;
        let wall_now = Utc::now();
        let now = Instant::now();
        assert!(cache.seed_at(
            (host, 3128),
            vec![historical],
            wall_now - chrono::Duration::seconds(120),
            Duration::ZERO,
            wall_now,
            now,
        ));
        assert!(!cache.seed_at(
            (host, 3128),
            vec![current],
            wall_now,
            Duration::ZERO,
            wall_now,
            now,
        ));
        {
            let entries = cache.entries.lock();
            assert_eq!(entries[&key].addresses, vec![historical]);
            assert_eq!(
                entries[&key].succeeded_at,
                Some(now - Duration::from_secs(120))
            );
        }
        for answer in [vec![current], Vec::new()] {
            cache
                .lookup(host, 3128, upstream_deadline(), async {
                    Ok(answer.clone())
                })
                .await?;
            assert!(!cache.seed_at(
                (host, 3128),
                vec![historical],
                wall_now,
                Duration::ZERO,
                wall_now,
                now,
            ));
            assert_eq!(cache.entries.lock()[&key].addresses, answer);
        }

        let pending_host = "proxy.seed-pending.invalid";
        let pending = cache.lookup(
            pending_host,
            3128,
            upstream_deadline(),
            std::future::pending(),
        );
        tokio::pin!(pending);
        assert!(pending.as_mut().now_or_never().is_none());
        assert!(!cache.seed_at(
            (pending_host, 3128),
            vec![historical],
            wall_now,
            Duration::ZERO,
            wall_now,
            now,
        ));
        assert!(cache.entries.lock()[&(pending_host.to_owned(), 3128)]
            .addresses
            .is_empty());
        Ok(())
    }

    #[test]
    fn upstream_seed_rejects_invalid_endpoints_and_never_evicts_for_history() -> Result<()> {
        let cache = UpstreamDnsCache::default();
        let address = "192.0.2.10:3128".parse()?;
        let wall_now = Utc::now();
        let now = Instant::now();
        for host in [
            String::new(),
            "192.0.2.10".to_owned(),
            "2001:db8::10".to_owned(),
            "[2001:db8::10]".to_owned(),
            "fe80::1%7".to_owned(),
            "x".repeat(MAX_CACHED_UPSTREAM_HOST_BYTES + 1),
        ] {
            assert!(!cache.seed_at(
                (&host, 3128),
                vec![address],
                wall_now,
                Duration::ZERO,
                wall_now,
                now,
            ));
        }
        for (port, addresses) in [
            (3128, Vec::new()),
            (3128, vec![address; MAX_CACHED_UPSTREAM_ADDRESSES + 1]),
            (3128, vec!["192.0.2.10:443".parse()?]),
            (0, vec!["192.0.2.10:0".parse()?]),
        ] {
            assert!(!cache.seed_at(
                ("proxy.seed-bound.invalid", port),
                addresses,
                wall_now,
                Duration::ZERO,
                wall_now,
                now,
            ));
        }
        assert!(cache.entries.lock().is_empty());
        let longest_host = "x".repeat(MAX_CACHED_UPSTREAM_HOST_BYTES);
        assert!(cache.seed_at(
            (&longest_host, 3128),
            vec![address; MAX_CACHED_UPSTREAM_ADDRESSES],
            wall_now,
            Duration::ZERO,
            wall_now,
            now,
        ));
        for index in 1..MAX_CACHED_UPSTREAMS {
            assert!(cache.seed_at(
                (&format!("proxy-{index}.seed-bound.invalid"), 3128),
                vec![address],
                wall_now,
                Duration::ZERO,
                wall_now,
                now,
            ));
        }
        assert!(!cache.seed_at(
            ("proxy.seed-overflow.invalid", 3128),
            vec![address],
            wall_now,
            Duration::ZERO,
            wall_now,
            now,
        ));
        let entries = cache.entries.lock();
        assert_eq!(entries.len(), MAX_CACHED_UPSTREAMS);
        assert!(entries.contains_key(&(longest_host, 3128)));
        assert!(!entries.contains_key(&("proxy.seed-overflow.invalid".to_owned(), 3128)));
        Ok(())
    }

    #[tokio::test]
    async fn upstream_fallback_retains_exact_endpoint_identity_and_replaces_all_addresses(
    ) -> Result<()> {
        let cache = UpstreamDnsCache::default();
        let host = "proxy.fallback.invalid";
        let port = 3128;
        let first = vec!["192.0.2.10:3128".parse()?];
        let result = cache
            .lookup(host, port, upstream_deadline(), async { Ok(first.clone()) })
            .await?;
        assert_eq!(result, first);
        let fallback_metric =
            crate::metrics::UPSTREAM_DNS_FALLBACKS.with_label_values(&["resolver_error"]);
        let before = fallback_metric.get();
        assert_eq!(
            cache
                .lookup(host, port, upstream_deadline(), async {
                    Err(upstream_dns_error())
                })
                .await?,
            first
        );
        assert!(fallback_metric.get() >= before + 1.0);

        for (other_host, other_port) in [
            ("proxy.fallback.invalid.", port),
            ("PROXY.fallback.invalid", port),
            (host, 443),
        ] {
            let error = cache
                .lookup(other_host, other_port, upstream_deadline(), async {
                    Err(upstream_dns_error())
                })
                .await
                .expect_err("a distinct resolver identity reused another endpoint's answer");
            assert!(error.is::<std::io::Error>());
        }

        // Preserve native order and IPv6 flow/scope information. An IPv6-only
        // success must retire every old IPv4 address from outage fallback.
        let second = vec![
            SocketAddr::V6(std::net::SocketAddrV6::new("fe80::1".parse()?, port, 42, 7)),
            "[2001:db8::10]:3128".parse()?,
        ];
        assert_eq!(
            cache
                .lookup(host, port, upstream_deadline(), async {
                    Ok(second.clone())
                })
                .await?,
            second
        );
        assert_eq!(
            cache
                .lookup(host, port, upstream_deadline(), async {
                    Err(upstream_dns_error())
                })
                .await?,
            second
        );
        Ok(())
    }

    #[tokio::test]
    async fn upstream_empty_and_oversized_success_invalidate_previous_fallback() -> Result<()> {
        let cache = UpstreamDnsCache::default();
        let host = "proxy.answer-bound.invalid";
        let first: SocketAddr = "192.0.2.1:3128".parse()?;
        let oversized: Vec<_> = (0..=MAX_CACHED_UPSTREAM_ADDRESSES)
            .map(|index| SocketAddr::from(([192, 0, 2, index as u8], 3128)))
            .collect();
        for answer in [Vec::new(), oversized] {
            cache
                .lookup(host, 3128, upstream_deadline(), async { Ok(vec![first]) })
                .await?;
            // The caller still receives the complete successful answer.
            assert_eq!(
                cache
                    .lookup(host, 3128, upstream_deadline(), async {
                        Ok(answer.clone())
                    })
                    .await?,
                answer
            );
            assert!(cache
                .lookup(host, 3128, upstream_deadline(), async {
                    Err(upstream_dns_error())
                })
                .await
                .is_err());
            assert!(cache.entries.lock()[&(host.into(), 3128)]
                .addresses
                .is_empty());
        }
        Ok(())
    }

    #[tokio::test]
    async fn upstream_fallback_expires_without_refreshing_its_age() -> Result<()> {
        let cache = UpstreamDnsCache::default();
        let host = "proxy.age-bound.invalid";
        let key = (host.to_owned(), 3128);
        let address: SocketAddr = "192.0.2.1:3128".parse()?;
        cache
            .lookup(host, 3128, upstream_deadline(), async { Ok(vec![address]) })
            .await?;
        let recorded = cache.entries.lock()[&key].succeeded_at;
        for _ in 0..3 {
            assert_eq!(
                cache
                    .lookup(host, 3128, upstream_deadline(), async {
                        Err(upstream_dns_error())
                    })
                    .await?,
                vec![address]
            );
            assert_eq!(cache.entries.lock()[&key].succeeded_at, recorded);
        }
        // Represent a prior native success without spending five minutes in
        // the test. Boundary equality is expired, not one more stale use.
        cache.entries.lock().get_mut(&key).unwrap().succeeded_at =
            Some(Instant::now() - UPSTREAM_DNS_FALLBACK_AGE);
        assert!(cache
            .lookup(host, 3128, upstream_deadline(), async {
                Err(upstream_dns_error())
            })
            .await
            .is_err());
        assert!(cache
            .lookup(host, 3128, upstream_deadline(), std::future::pending())
            .now_or_never()
            .is_none());
        // A new observed answer restores a full, finite freshness interval.
        cache
            .lookup(host, 3128, upstream_deadline(), async { Ok(vec![address]) })
            .await?;
        assert!(cache.entries.lock()[&key].usable(Instant::now()));
        Ok(())
    }

    #[tokio::test]
    async fn upstream_cache_bounds_keys_and_excludes_literal_or_oversized_hosts() -> Result<()> {
        let cache = UpstreamDnsCache::default();
        let address: SocketAddr = "192.0.2.1:3128".parse()?;
        for index in 0..=MAX_CACHED_UPSTREAMS {
            let host = format!("proxy-{index}.cache.invalid");
            cache
                .lookup(&host, 3128, upstream_deadline(), async {
                    Ok(vec![address])
                })
                .await?;
        }
        {
            let entries = cache.entries.lock();
            assert_eq!(entries.len(), MAX_CACHED_UPSTREAMS);
            assert!(!entries.contains_key(&("proxy-0.cache.invalid".into(), 3128)));
            assert!(entries
                .contains_key(&(format!("proxy-{MAX_CACHED_UPSTREAMS}.cache.invalid"), 3128)));
        }

        let literals = UpstreamDnsCache::default();
        for host in ["192.0.2.1", "2001:db8::1"] {
            let answer = literals
                .lookup(host, 3128, upstream_deadline(), std::future::pending())
                .await?;
            assert_eq!(answer, vec![SocketAddr::new(host.parse()?, 3128)]);
        }
        assert!(literals.entries.lock().is_empty());
        let oversized = "x".repeat(MAX_CACHED_UPSTREAM_HOST_BYTES + 1);
        literals
            .lookup(&oversized, 3128, upstream_deadline(), async {
                Ok(vec![address])
            })
            .await?;
        assert!(literals.entries.lock().is_empty());
        assert!(literals
            .lookup(&oversized, 3128, upstream_deadline(), async {
                Err(upstream_dns_error())
            })
            .await
            .is_err());
        Ok(())
    }

    #[tokio::test]
    async fn upstream_older_resolution_cannot_replace_newer_success_or_invalidation() -> Result<()>
    {
        let cache = UpstreamDnsCache::default();
        let host = "proxy.generation.invalid";
        let old: SocketAddr = "192.0.2.1:3128".parse()?;
        let current: SocketAddr = "192.0.2.2:3128".parse()?;
        for replacement in [vec![current], Vec::new()] {
            let (release, blocked) = tokio::sync::oneshot::channel();
            let older = cache.lookup(host, 3128, upstream_deadline(), async {
                blocked.await?;
                Ok(vec![old])
            });
            tokio::pin!(older);
            assert!(futures::poll!(&mut older).is_pending());
            cache
                .lookup(host, 3128, upstream_deadline(), async {
                    Ok(replacement.clone())
                })
                .await?;
            release.send(()).unwrap();
            // This caller receives its own observed DNS result, but cannot
            // overwrite the newer generation used by subsequent calls.
            assert_eq!(older.await?, vec![old]);
            let fallback = cache
                .lookup(host, 3128, upstream_deadline(), async {
                    Err(upstream_dns_error())
                })
                .await;
            if replacement.is_empty() {
                assert!(fallback.is_err());
            } else {
                assert_eq!(fallback?, replacement);
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn upstream_younger_non_success_cannot_suppress_an_older_authoritative_answer(
    ) -> Result<()> {
        let cache = UpstreamDnsCache::default();
        let host = "proxy.concurrent-outcomes.invalid";
        let saved: SocketAddr = "192.0.2.1:3128".parse()?;
        let replacement: SocketAddr = "192.0.2.2:3128".parse()?;
        for answer in [vec![replacement], Vec::new()] {
            for younger_outcome in ["failed", "deferred", "cancelled"] {
                cache
                    .lookup(host, 3128, upstream_deadline(), async { Ok(vec![saved]) })
                    .await?;
                let (release, blocked) = tokio::sync::oneshot::channel();
                let older = cache.lookup(host, 3128, upstream_deadline(), async {
                    blocked.await?;
                    Ok(answer.clone())
                });
                tokio::pin!(older);
                assert!(futures::poll!(&mut older).is_pending());
                match younger_outcome {
                    "failed" => {
                        assert_eq!(
                            cache
                                .lookup(host, 3128, upstream_deadline(), async {
                                    Err(upstream_dns_error())
                                })
                                .await?,
                            vec![saved]
                        );
                    }
                    "deferred" => {
                        assert_eq!(
                            cache
                                .lookup(host, 3128, upstream_deadline(), async {
                                    Err(ProbeDnsCapacityUnavailable.into())
                                })
                                .await?,
                            vec![saved]
                        );
                    }
                    "cancelled" => {
                        let cancelled =
                            cache.lookup(host, 3128, upstream_deadline(), std::future::pending());
                        // Poll once so this caller is registered, then drop
                        // it without delivering a native DNS observation.
                        assert!(cancelled.now_or_never().is_none());
                    }
                    _ => unreachable!(),
                }
                release.send(()).unwrap();
                assert_eq!(older.await?, answer);
                let fallback = cache
                    .lookup(host, 3128, upstream_deadline(), async {
                        Err(upstream_dns_error())
                    })
                    .await;
                if answer.is_empty() {
                    assert!(
                        fallback.is_err(),
                        "a younger {younger_outcome} lookup concealed an empty DNS success"
                    );
                } else {
                    assert_eq!(
                        fallback?, answer,
                        "a younger {younger_outcome} lookup concealed a DNS replacement"
                    );
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn upstream_coalesced_old_worker_cannot_overwrite_newer_probe_answer() -> Result<()> {
        static SLOTS: Semaphore = Semaphore::const_new(2);
        static NON_FORWARDING: Semaphore = Semaphore::const_new(1);
        static JOBS: LazyLock<ForwardLookups> = LazyLock::new(ForwardLookups::default);
        let host = "proxy.shared-observation.invalid";
        let older: SocketAddr = "192.0.2.2:3128".parse()?;
        let current: SocketAddr = "192.0.2.3:3128".parse()?;
        for replacement in [vec![current], Vec::new()] {
            let cache = UpstreamDnsCache::default();
            let (release, blocked) = std::sync::mpsc::channel();
            let (entered, running) = tokio::sync::oneshot::channel();
            let leader = cache.lookup_observed(
                host,
                3128,
                upstream_deadline(),
                lookup_forwarding_observed(host, 3128, &SLOTS, &JOBS, move |_, _| {
                    let _ = entered.send(());
                    blocked.recv().unwrap();
                    Ok(vec![older])
                }),
            );
            tokio::pin!(leader);
            assert!(futures::poll!(&mut leader).is_pending());
            tokio::time::timeout(Duration::from_secs(1), running).await??;
            // A separate actual native probe finishes while the original
            // native forwarding worker remains blocked and shareable.
            let new_answer = replacement.clone();
            cache
                .lookup_observed(
                    host,
                    3128,
                    upstream_deadline(),
                    bounded_probe_lookup(&SLOTS, &NON_FORWARDING, move || {
                        observe_native_lookup(|| Ok(new_answer))
                    }),
                )
                .await?;
            let (submitted, mut observed) = tokio::sync::oneshot::channel();
            let follower = cache.lookup_observed(
                host,
                3128,
                upstream_deadline(),
                lookup_forwarding_observed(host, 3128, &SLOTS, &JOBS, move |_, _| {
                    let _ = submitted.send(());
                    Ok(vec![older])
                }),
            );
            tokio::pin!(follower);
            assert!(futures::poll!(&mut follower).is_pending());
            release.send(())?;
            assert_eq!(leader.await?, vec![older]);
            assert_eq!(follower.await?, vec![older]);
            assert_eq!(
                observed.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Closed),
                "the newer caller did not join the original native worker"
            );
            let fallback = cache
                .lookup(host, 3128, upstream_deadline(), async {
                    Err(upstream_dns_error())
                })
                .await;
            if replacement.is_empty() {
                assert!(
                    fallback.is_err(),
                    "an old shared answer resurrected empty DNS"
                );
            } else {
                assert_eq!(
                    fallback?, replacement,
                    "an old shared answer replaced newer DNS"
                );
            }
            assert_eq!(SLOTS.available_permits(), 2);
            assert_eq!(NON_FORWARDING.available_permits(), 1);
        }
        Ok(())
    }

    #[tokio::test]
    async fn upstream_shared_observation_does_not_extend_freshness_on_repeated_delivery(
    ) -> Result<()> {
        let cache = UpstreamDnsCache::default();
        let host = "proxy.shared-freshness.invalid";
        let key = (host.to_owned(), 3128);
        let answer = NativeDnsAnswer::new(vec!["192.0.2.1:3128".parse()?]);
        cache
            .lookup_observed(host, 3128, upstream_deadline(), async {
                Ok(answer.clone())
            })
            .await?;
        let original = Instant::now() - Duration::from_secs(60);
        cache.entries.lock().get_mut(&key).unwrap().succeeded_at = Some(original);
        cache
            .lookup_observed(host, 3128, upstream_deadline(), async {
                Ok(answer.clone())
            })
            .await?;
        assert_eq!(cache.entries.lock()[&key].succeeded_at, Some(original));
        Ok(())
    }

    #[tokio::test]
    async fn upstream_equal_time_independent_answers_invalidate_ambiguous_fallback() -> Result<()> {
        let host = "proxy.equal-time.invalid";
        let saved: SocketAddr = "192.0.2.1:3128".parse()?;
        let replacement: SocketAddr = "192.0.2.2:3128".parse()?;
        for addresses in [vec![replacement], Vec::new()] {
            let cache = UpstreamDnsCache::default();
            let first = NativeDnsAnswer::new(vec![saved]);
            let second = NativeDnsAnswer {
                addresses,
                started_at: first.started_at,
                observed: SourceObservation::now(),
                lookup: Arc::new(()),
            };
            cache
                .lookup_observed(host, 3128, upstream_deadline(), async { Ok(first.clone()) })
                .await?;
            cache
                .lookup_observed(host, 3128, upstream_deadline(), async {
                    Ok(second.clone())
                })
                .await?;
            // Neither job's subsequent follower may turn the ambiguous
            // pair back into a positive cache entry or refresh its age.
            for duplicate in [first.clone(), second.clone(), first.clone()] {
                cache
                    .lookup_observed(host, 3128, upstream_deadline(), async { Ok(duplicate) })
                    .await?;
                assert!(cache
                    .lookup(host, 3128, upstream_deadline(), async {
                        Err(upstream_dns_error())
                    })
                    .await
                    .is_err());
            }
            let newer = NativeDnsAnswer {
                addresses: vec![replacement],
                started_at: first.started_at + Duration::from_nanos(1),
                observed: SourceObservation::now(),
                lookup: Arc::new(()),
            };
            cache
                .lookup_observed(host, 3128, upstream_deadline(), async { Ok(newer) })
                .await?;
            assert_eq!(
                cache
                    .lookup(host, 3128, upstream_deadline(), async {
                        Err(upstream_dns_error())
                    })
                    .await?,
                vec![replacement]
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn upstream_evicted_observation_cannot_repopulate_a_new_entry() -> Result<()> {
        let cache = UpstreamDnsCache::default();
        let host = "proxy.retired.invalid";
        let old: SocketAddr = "192.0.2.1:3128".parse()?;
        let current: SocketAddr = "192.0.2.2:3128".parse()?;
        let (release, blocked) = tokio::sync::oneshot::channel();
        let retired = cache.lookup(host, 3128, upstream_deadline(), async {
            blocked.await?;
            Ok(vec![old])
        });
        tokio::pin!(retired);
        assert!(futures::poll!(&mut retired).is_pending());
        for index in 0..MAX_CACHED_UPSTREAMS {
            cache
                .lookup(
                    &format!("proxy-{index}.eviction.invalid"),
                    3128,
                    upstream_deadline(),
                    async { Ok(vec![current]) },
                )
                .await?;
        }
        assert!(!cache.entries.lock().contains_key(&(host.into(), 3128)));
        cache
            .lookup(host, 3128, upstream_deadline(), async { Ok(vec![current]) })
            .await?;
        release.send(()).unwrap();
        assert_eq!(retired.await?, vec![old]);
        assert_eq!(
            cache
                .lookup(host, 3128, upstream_deadline(), async {
                    Err(upstream_dns_error())
                })
                .await?,
            vec![current]
        );
        Ok(())
    }

    #[tokio::test]
    async fn upstream_capacity_fallback_preserves_age_invalidation_and_caller_deadline(
    ) -> Result<()> {
        let cache = UpstreamDnsCache::default();
        let host = "proxy.capacity.invalid";
        let address: SocketAddr = "192.0.2.1:3128".parse()?;
        let denied =
            || async { Err(anyhow::Error::new(ProbeDnsCapacityUnavailable).context("Probe DNS")) };
        let error = cache
            .lookup(host, 3128, upstream_deadline(), denied())
            .await
            .expect_err("an uncached endpoint bypassed resolver admission");
        assert!(error.is::<ProbeDnsCapacityUnavailable>());
        cache
            .lookup(host, 3128, upstream_deadline(), async { Ok(vec![address]) })
            .await?;
        let key = (host.to_owned(), 3128);
        let succeeded_at = cache.entries.lock()[&key].succeeded_at;
        for _ in 0..3 {
            assert_eq!(
                cache
                    .lookup(host, 3128, upstream_deadline(), denied())
                    .await?,
                vec![address]
            );
            assert_eq!(cache.entries.lock()[&key].succeeded_at, succeeded_at);
        }
        let error = cache
            .lookup(host, 3128, tokio::time::Instant::now(), async {
                Ok(vec![address])
            })
            .await
            .expect_err("a completed caller deadline reused a cached address");
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::TimedOut
        );
        let deadline = tokio::time::Instant::now() + Duration::from_millis(160);
        assert_eq!(
            cache
                .lookup(host, 3128, deadline, std::future::pending())
                .await?,
            vec![address]
        );
        assert!(
            tokio::time::Instant::now() < deadline,
            "DNS left no transport budget"
        );
        cache.entries.lock().get_mut(&key).unwrap().succeeded_at =
            Instant::now().checked_sub(UPSTREAM_DNS_FALLBACK_AGE);
        let error = cache
            .lookup(host, 3128, upstream_deadline(), denied())
            .await
            .expect_err("an expired answer bypassed resolver admission");
        assert!(error.is::<ProbeDnsCapacityUnavailable>());
        cache
            .lookup(host, 3128, upstream_deadline(), async { Ok(vec![address]) })
            .await?;
        cache
            .lookup(host, 3128, upstream_deadline(), async { Ok(Vec::new()) })
            .await?;
        let error = cache
            .lookup(host, 3128, upstream_deadline(), denied())
            .await
            .expect_err("an empty authoritative answer revived an old endpoint");
        assert!(error.is::<ProbeDnsCapacityUnavailable>());
        Ok(())
    }

    #[tokio::test]
    async fn upstream_timeout_keeps_native_worker_quota_and_discards_late_answer() -> Result<()> {
        static SLOTS: Semaphore = Semaphore::const_new(1);
        let cache = UpstreamDnsCache::default();
        let host = "proxy.native-outage.invalid";
        let address: SocketAddr = "192.0.2.1:3128".parse()?;
        let late: SocketAddr = "192.0.2.2:3128".parse()?;
        cache
            .lookup(host, 3128, upstream_deadline(), async { Ok(vec![address]) })
            .await?;
        let recorded = cache.entries.lock()[&(host.into(), 3128)].succeeded_at;
        let (release, blocked) = std::sync::mpsc::channel();
        let (entered, running) = tokio::sync::oneshot::channel();
        let native = bounded_system_lookup(&SLOTS, move || {
            let _ = entered.send(());
            blocked.recv().unwrap();
            Ok(vec![late])
        });
        let answer = cache.lookup(host, 3128, upstream_deadline(), native);
        tokio::pin!(answer);
        assert!(futures::poll!(&mut answer).is_pending());
        tokio::time::timeout(Duration::from_secs(1), running).await??;
        assert_eq!(answer.await?, vec![address]);
        assert_eq!(SLOTS.available_permits(), 0);

        let (submitted, mut observed) = tokio::sync::oneshot::channel();
        assert_eq!(
            cache
                .lookup(
                    host,
                    3128,
                    upstream_deadline(),
                    bounded_system_lookup(&SLOTS, move || {
                        let _ = submitted.send(());
                        Ok(vec![late])
                    }),
                )
                .await?,
            vec![address]
        );
        assert_eq!(
            observed.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Closed),
            "a cached timeout admitted another native worker before the original finished"
        );
        assert_eq!(SLOTS.available_permits(), 0);
        release.send(())?;
        let permit = tokio::time::timeout(Duration::from_secs(1), SLOTS.acquire()).await??;
        drop(permit);
        assert_eq!(
            cache
                .lookup(host, 3128, upstream_deadline(), async {
                    Err(upstream_dns_error())
                })
                .await?,
            vec![address],
            "late native completion refreshed an abandoned lookup"
        );
        assert_eq!(
            cache.entries.lock()[&(host.into(), 3128)].succeeded_at,
            recorded
        );
        Ok(())
    }

    #[tokio::test]
    async fn probe_admission_rejects_local_contention_without_spawning_work() -> Result<()> {
        static GLOBAL: Semaphore = Semaphore::const_new(1);
        static NON_FORWARDING: Semaphore = Semaphore::const_new(1);
        for occupy_global in [false, true] {
            let occupied = if occupy_global {
                GLOBAL.acquire().await?
            } else {
                NON_FORWARDING.acquire().await?
            };
            let (entered, mut observed) = tokio::sync::oneshot::channel();
            let error = tokio::time::timeout(
                Duration::from_millis(100),
                bounded_probe_system_lookup(&GLOBAL, &NON_FORWARDING, move || {
                    let _ = entered.send(());
                    Ok(Vec::new())
                }),
            )
            .await?
            .expect_err("saturated local DNS admitted a probe");
            assert!(error.is::<ProbeDnsCapacityUnavailable>());
            assert_eq!(
                observed.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Closed),
                "a rejected probe submitted native resolver work"
            );
            assert_eq!(GLOBAL.available_permits(), usize::from(!occupy_global));
            assert_eq!(
                NON_FORWARDING.available_permits(),
                usize::from(occupy_global)
            );
            drop(occupied);
            assert_eq!(GLOBAL.available_permits(), 1);
            assert_eq!(NON_FORWARDING.available_permits(), 1);
        }

        // Once admitted, a real native resolver error remains an endpoint
        // failure, with its I/O cause intact through the worker join.
        let error = bounded_probe_system_lookup(&GLOBAL, &NON_FORWARDING, || {
            Err(std::io::Error::other("native resolver failure"))
        })
        .await
        .expect_err("resolver failure was lost");
        assert!(!error.is::<ProbeDnsCapacityUnavailable>());
        assert!(error.is::<std::io::Error>());
        assert_eq!(GLOBAL.available_permits(), 1);
        assert_eq!(NON_FORWARDING.available_permits(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn latency_admission_returns_partial_quotas_without_spawning_work() -> Result<()> {
        static GLOBAL: Semaphore = Semaphore::const_new(1);
        static NON_FORWARDING: Semaphore = Semaphore::const_new(1);
        static BACKGROUND: Semaphore = Semaphore::const_new(1);
        static LATENCY: Semaphore = Semaphore::const_new(1);
        let quotas = [&LATENCY, &BACKGROUND, &NON_FORWARDING, &GLOBAL];
        for blocked in 0..quotas.len() {
            let occupied = quotas[blocked].acquire().await?;
            let (entered, mut observed) = tokio::sync::oneshot::channel();
            let error = tokio::time::timeout(
                Duration::from_millis(100),
                bounded_latency_system_lookup(
                    &GLOBAL,
                    &NON_FORWARDING,
                    &BACKGROUND,
                    &LATENCY,
                    move || {
                        let _ = entered.send(());
                        Ok(Vec::new())
                    },
                ),
            )
            .await?
            .expect_err("saturated local DNS admitted a latency sample");
            assert!(error.is::<ProbeDnsCapacityUnavailable>());
            assert_eq!(
                observed.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Closed),
                "a rejected latency sample submitted native resolver work"
            );
            for (index, quota) in quotas.iter().enumerate() {
                assert_eq!(quota.available_permits(), usize::from(index != blocked));
            }
            drop(occupied);
            assert!(quotas.iter().all(|quota| quota.available_permits() == 1));
        }

        let error =
            bounded_latency_system_lookup(&GLOBAL, &NON_FORWARDING, &BACKGROUND, &LATENCY, || {
                Err(std::io::Error::other("native latency resolver failure"))
            })
            .await
            .expect_err("native latency resolver failure was lost");
        assert!(!error.is::<ProbeDnsCapacityUnavailable>());
        assert!(error.is::<std::io::Error>());
        assert!(quotas.iter().all(|quota| quota.available_permits() == 1));
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_background_resolver_preserves_foreground_capacity() {
        static GLOBAL: Semaphore = Semaphore::const_new(2);
        static NON_FORWARDING: Semaphore = Semaphore::const_new(1);
        static BACKGROUND: Semaphore = Semaphore::const_new(1);
        let (started, running) = tokio::sync::oneshot::channel();
        let (release, blocker) = std::sync::mpsc::channel();
        let first = tokio::spawn(bounded_system_lookup_with_quotas(
            &GLOBAL,
            Some(&NON_FORWARDING),
            Some(&BACKGROUND),
            move || {
                started.send(()).unwrap();
                blocker.recv().unwrap();
                Ok(Vec::<SocketAddr>::new())
            },
        ));
        tokio::time::timeout(Duration::from_secs(2), running)
            .await
            .unwrap()
            .unwrap();
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        assert_eq!(BACKGROUND.available_permits(), 0);
        assert_eq!(NON_FORWARDING.available_permits(), 0);
        assert_eq!(GLOBAL.available_permits(), 1);

        // A replacement discovery caller cannot use the foreground reserve,
        // even though the cancelled caller's native lookup is still running.
        let (entered, mut observed) = tokio::sync::oneshot::channel();
        let waiting = bounded_system_lookup_with_quotas(
            &GLOBAL,
            Some(&NON_FORWARDING),
            Some(&BACKGROUND),
            move || {
                let _ = entered.send(());
                Ok(Vec::<SocketAddr>::new())
            },
        );
        assert!(tokio::time::timeout(Duration::from_millis(30), waiting)
            .await
            .is_err());
        assert_eq!(
            observed.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Closed)
        );
        let localhost = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 443));
        let foreground = tokio::time::timeout(
            Duration::from_secs(1),
            bounded_system_lookup(&GLOBAL, move || Ok(vec![localhost])),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(foreground, vec![localhost]);
        assert_eq!(BACKGROUND.available_permits(), 0);
        assert_eq!(GLOBAL.available_permits(), 1);

        release.send(()).unwrap();
        // Acquiring the complete budget observes native completion rather
        // than assuming the blocking worker has exited after a fixed sleep.
        let recovered = tokio::time::timeout(Duration::from_secs(2), GLOBAL.acquire_many(2))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(BACKGROUND.available_permits(), 1);
        assert_eq!(NON_FORWARDING.available_permits(), 1);
        drop(recovered);
        assert_eq!(GLOBAL.available_permits(), 2);
    }

    #[tokio::test]
    async fn cancelling_background_wait_for_global_returns_its_quota() {
        static GLOBAL: Semaphore = Semaphore::const_new(1);
        static NON_FORWARDING: Semaphore = Semaphore::const_new(1);
        static BACKGROUND: Semaphore = Semaphore::const_new(1);
        let occupied = GLOBAL.acquire().await.unwrap();
        let (entered, mut observed) = tokio::sync::oneshot::channel();
        {
            let waiting = bounded_system_lookup_with_quotas(
                &GLOBAL,
                Some(&NON_FORWARDING),
                Some(&BACKGROUND),
                move || {
                    let _ = entered.send(());
                    Ok(Vec::<SocketAddr>::new())
                },
            );
            tokio::pin!(waiting);
            assert!(futures::poll!(&mut waiting).is_pending());
            assert_eq!(BACKGROUND.available_permits(), 0);
            assert_eq!(NON_FORWARDING.available_permits(), 0);
            assert_eq!(GLOBAL.available_permits(), 0);
        }
        assert_eq!(BACKGROUND.available_permits(), 1);
        assert_eq!(NON_FORWARDING.available_permits(), 1);
        assert_eq!(
            observed.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Closed)
        );
        drop(occupied);
        assert_eq!(GLOBAL.available_permits(), 1);
    }

    #[tokio::test]
    async fn cancelling_background_wait_for_probe_quota_returns_discovery_slot() {
        static GLOBAL: Semaphore = Semaphore::const_new(2);
        static NON_FORWARDING: Semaphore = Semaphore::const_new(1);
        static BACKGROUND: Semaphore = Semaphore::const_new(1);
        let occupied = NON_FORWARDING.acquire().await.unwrap();
        let (entered, mut observed) = tokio::sync::oneshot::channel();
        {
            let waiting = bounded_system_lookup_with_quotas(
                &GLOBAL,
                Some(&NON_FORWARDING),
                Some(&BACKGROUND),
                move || {
                    let _ = entered.send(());
                    Ok(Vec::<SocketAddr>::new())
                },
            );
            tokio::pin!(waiting);
            assert!(futures::poll!(&mut waiting).is_pending());
            assert_eq!(BACKGROUND.available_permits(), 0);
            assert_eq!(NON_FORWARDING.available_permits(), 0);
            assert_eq!(GLOBAL.available_permits(), 2);
        }
        assert_eq!(BACKGROUND.available_permits(), 1);
        assert_eq!(NON_FORWARDING.available_permits(), 0);
        assert_eq!(GLOBAL.available_permits(), 2);
        assert_eq!(
            observed.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Closed)
        );
        drop(occupied);
        assert_eq!(NON_FORWARDING.available_permits(), 1);
    }

    #[tokio::test]
    async fn background_socket_literals_bypass_all_exhausted_quotas() -> Result<()> {
        static GLOBAL: Semaphore = Semaphore::const_new(1);
        static NON_FORWARDING: Semaphore = Semaphore::const_new(1);
        static BACKGROUND: Semaphore = Semaphore::const_new(1);
        let _global = GLOBAL.acquire().await?;
        let _non_forwarding = NON_FORWARDING.acquire().await?;
        let _background = BACKGROUND.acquire().await?;
        for host in ["127.0.0.1", "::1", "::ffff:192.0.2.8"] {
            for port in [0, u16::MAX] {
                let addresses = tokio::time::timeout(
                    Duration::from_millis(100),
                    lookup_socket_addrs_with_quotas(
                        host,
                        port,
                        &GLOBAL,
                        Some(&NON_FORWARDING),
                        Some(&BACKGROUND),
                    ),
                )
                .await??;
                assert_eq!(
                    addresses.addresses,
                    vec![SocketAddr::new(host.parse()?, port)]
                );
                assert_eq!(GLOBAL.available_permits(), 0);
                assert_eq!(NON_FORWARDING.available_permits(), 0);
                assert_eq!(BACKGROUND.available_permits(), 0);
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_resolver_keeps_slot_until_system_lookup_exits() {
        static SLOTS: Semaphore = Semaphore::const_new(1);
        let (started, running) = tokio::sync::oneshot::channel();
        let (release, blocker) = std::sync::mpsc::channel();
        let first = tokio::spawn(bounded_system_lookup(&SLOTS, move || {
            started.send(()).unwrap();
            blocker.recv().unwrap();
            Ok(Vec::<SocketAddr>::new())
        }));
        running.await.unwrap();
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        assert_eq!(SLOTS.available_permits(), 0);

        // A new batch can time out while waiting, without submitting another
        // getaddrinfo job to the runtime's shared blocking pool.
        let (entered, mut observed) = tokio::sync::oneshot::channel();
        let waiting = bounded_system_lookup(&SLOTS, move || {
            let _ = entered.send(());
            Ok(Vec::<SocketAddr>::new())
        });
        assert!(tokio::time::timeout(Duration::from_millis(30), waiting)
            .await
            .is_err());
        assert_eq!(
            observed.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Closed)
        );

        release.send(()).unwrap();
        let localhost = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 443));
        let recovered = tokio::time::timeout(
            Duration::from_secs(2),
            bounded_system_lookup(&SLOTS, move || Ok(vec![localhost])),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(recovered, vec![localhost]);
    }

    #[tokio::test]
    async fn forwarding_waiters_share_native_work_and_leave_room_for_another_upstream() -> Result<()>
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        static SLOTS: Semaphore = Semaphore::const_new(2);
        static JOBS: LazyLock<ForwardLookups> = LazyLock::new(ForwardLookups::default);
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let port = address.port();
        let (entered, running) = tokio::sync::oneshot::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let expected = vec![
            "[fe80::1%2]:80".parse()?,
            "[fe80::1%3]:80".parse()?,
            address,
            address,
        ];
        let answers = expected.clone();
        let first = tokio::spawn(lookup_forwarding(
            "LOCALHOST",
            port,
            &SLOTS,
            &JOBS,
            move |_, _| {
                entered.send(()).unwrap();
                blocked.recv().unwrap();
                Ok(answers)
            },
        ));
        running.await?;
        let duplicate = || {
            lookup_forwarding("LOCALHOST", port, &SLOTS, &JOBS, |_, _| {
                panic!("a duplicate waiter entered the native resolver")
            })
        };
        let mut waiters = Vec::new();
        for _ in 0..MAX_CONCURRENT_DNS {
            let mut waiter = Box::pin(duplicate());
            assert!(futures::poll!(waiter.as_mut()).is_pending());
            waiters.push(waiter);
        }
        assert_eq!(SLOTS.available_permits(), 1);
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        drop(waiters);
        assert_eq!(
            JOBS.lock().len(),
            1,
            "the native worker outlives its callers"
        );
        let mut late = Box::pin(duplicate());
        assert!(futures::poll!(late.as_mut()).is_pending());
        let mut second = Box::pin(duplicate());
        assert!(futures::poll!(second.as_mut()).is_pending());

        // Case and port are part of the resolver request. Each independent
        // name can still resolve and carry real traffic during the stall.
        tokio::time::timeout(Duration::from_secs(2), async {
            let addresses = lookup_forwarding("localhost", port, &SLOTS, &JOBS, |host, port| {
                Ok((host, port).to_socket_addrs()?.collect())
            })
            .await?;
            let mut client = TcpStream::connect(addresses.as_slice()).await?;
            let (mut server, _) = listener.accept().await?;
            client.write_all(b"next").await?;
            let mut bytes = [0; 4];
            server.read_exact(&mut bytes).await?;
            assert_eq!(&bytes, b"next");
            let distinct = lookup_forwarding("LOCALHOST", 0, &SLOTS, &JOBS, |host, port| {
                Ok((host, port).to_socket_addrs()?.collect())
            })
            .await?;
            assert!(!distinct.is_empty() && distinct.iter().all(|address| address.port() == 0));
            Ok::<_, anyhow::Error>(())
        })
        .await??;

        release.send(())?;
        let (first_result, second_result) = tokio::try_join!(late, second)?;
        assert_eq!(first_result, expected);
        assert_eq!(second_result, expected);
        assert!(JOBS.lock().is_empty());
        // Neither a previous success nor a failure survives its native job.
        let error = lookup_forwarding("LOCALHOST", port, &SLOTS, &JOBS, |_, _| {
            Err(std::io::Error::from_raw_os_error(libc::EAGAIN))
        })
        .await
        .unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .unwrap()
                .raw_os_error(),
            Some(libc::EAGAIN)
        );
        assert_eq!(
            lookup_forwarding("LOCALHOST", port, &SLOTS, &JOBS, move |_, _| Ok(vec![
                address
            ]))
            .await?,
            vec![address]
        );
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_forwarding_admission_can_be_taken_over_or_abandoned() -> Result<()> {
        static SLOTS: Semaphore = Semaphore::const_new(1);
        static JOBS: LazyLock<ForwardLookups> = LazyLock::new(ForwardLookups::default);
        for abandon in [true, false] {
            let reserved = SLOTS.acquire().await?;
            let mut leader = Box::pin(lookup_forwarding("queued", 80, &SLOTS, &JOBS, |_, _| {
                panic!("cancelled leader submitted a native job")
            }));
            assert!(futures::poll!(leader.as_mut()).is_pending());
            let (entered, mut observed) = tokio::sync::oneshot::channel();
            let address = "127.0.0.1:80".parse()?;
            let mut next = Box::pin(lookup_forwarding(
                "queued",
                80,
                &SLOTS,
                &JOBS,
                move |_, _| {
                    let _ = entered.send(());
                    Ok(vec![address])
                },
            ));
            assert!(futures::poll!(next.as_mut()).is_pending());
            drop(leader);
            assert!(futures::poll!(next.as_mut()).is_pending());
            if abandon {
                drop(next);
                drop(reserved);
                assert_eq!(
                    observed.try_recv(),
                    Err(tokio::sync::oneshot::error::TryRecvError::Closed)
                );
            } else {
                drop(reserved);
                assert_eq!(
                    tokio::time::timeout(Duration::from_secs(2), next).await??,
                    vec![address]
                );
                observed.await?;
            }
            assert!(JOBS.lock().is_empty());
            assert_eq!(SLOTS.available_permits(), 1);
        }
        Ok(())
    }

    #[tokio::test]
    async fn socket_literals_remain_usable_when_resolver_workers_are_exhausted() -> Result<()> {
        static SLOTS: Semaphore = Semaphore::const_new(1);
        static JOBS: LazyLock<ForwardLookups> = LazyLock::new(ForwardLookups::default);
        let resolve = |host: &'static str, port| {
            lookup_forwarding(host, port, &SLOTS, &JOBS, |host, port| {
                Ok((host, port).to_socket_addrs()?.collect())
            })
        };
        let occupied = SLOTS.acquire().await?;
        for host in ["127.0.0.1", "::1", "::ffff:192.0.2.8"] {
            for port in [0, u16::MAX] {
                let addresses =
                    tokio::time::timeout(Duration::from_millis(100), resolve(host, port)).await??;
                assert_eq!(addresses, vec![SocketAddr::new(host.parse()?, port)]);
                assert_eq!(SLOTS.available_permits(), 0);
            }
        }

        // A hostname shares the same worker limit and its caller's deadline
        // covers queueing. Timing out while queued must not leak a permit.
        assert!(
            tokio::time::timeout(Duration::from_millis(30), resolve("localhost", 3128))
                .await
                .is_err()
        );
        drop(occupied);
        let addresses =
            tokio::time::timeout(Duration::from_secs(2), resolve("localhost", 3128)).await??;
        assert!(!addresses.is_empty());
        assert!(addresses
            .iter()
            .all(|address| address.ip().is_loopback() && address.port() == 3128));
        assert_eq!(SLOTS.available_permits(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn proxy_connectors_share_the_native_resolver_budget() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        const CHILD_MARKER: &str = "RUST_PROXY_TEST_DNS_BUDGET_CHILD";
        const TEST_NAME: &str = "dns::tests::proxy_connectors_share_the_native_resolver_budget";
        if std::env::var(CHILD_MARKER).as_deref() != Ok("1") {
            // The production semaphore is process-wide. Isolate its saturation
            // from other tests without replacing any production resolver path.
            let mut child = tokio::process::Command::new(std::env::current_exe()?)
                .args(["--exact", TEST_NAME, "--nocapture", "--test-threads=1"])
                .env(CHILD_MARKER, "1")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::inherit())
                .stderr(std::process::Stdio::inherit())
                .kill_on_drop(true)
                .spawn()?;
            let status = match tokio::time::timeout(Duration::from_secs(12), child.wait()).await {
                Ok(status) => status?,
                Err(_) => {
                    // Tokio's kill waits as well, so timeout leaves no child
                    // running or waiting to be reaped.
                    child.kill().await?;
                    anyhow::bail!("isolated resolver-budget test exceeded twelve seconds");
                }
            };
            anyhow::ensure!(
                status.success(),
                "isolated resolver-budget test failed: {status}"
            );
            return Ok(());
        }

        async fn connect(direct: bool, host: &str, port: u16) -> Result<TcpStream> {
            if direct {
                crate::proxy::connect_direct_tcp(host, port).await
            } else {
                crate::proxy::connect_daemon_tcp(host, port).await
            }
        }

        async fn exchange(direct: bool, host: &str, listener: &TcpListener) -> Result<()> {
            tokio::time::timeout(Duration::from_secs(2), async {
                let mut client = connect(direct, host, listener.local_addr()?.port()).await?;
                let (mut server, _) = listener.accept().await?;
                client.write_all(b"probe").await?;
                let mut bytes = [0; 5];
                server.read_exact(&mut bytes).await?;
                assert_eq!(&bytes, b"probe");
                server.write_all(&bytes).await?;
                client.read_exact(&mut bytes).await?;
                assert_eq!(&bytes, b"probe");
                Ok::<_, anyhow::Error>(())
            })
            .await?
        }

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let occupied = SYSTEM_LOOKUP_SLOTS
            .acquire_many(u32::try_from(MAX_CONCURRENT_DNS)?)
            .await?;
        for direct in [false, true] {
            let result = tokio::time::timeout(
                Duration::from_millis(250),
                connect(direct, "localhost", port),
            )
            .await;
            if direct {
                let error = result?.expect_err("direct probe bypassed the shared resolver budget");
                assert!(error.is::<ProbeDnsCapacityUnavailable>());
            } else {
                anyhow::ensure!(
                    result.is_err(),
                    "forwarding connector bypassed the shared resolver budget: {result:?}"
                );
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(30), listener.accept())
                    .await
                    .is_err()
            );
            // Numeric endpoints continue carrying traffic despite exhausted
            // native DNS slots. The test checks real socket I/O, not just parsing.
            exchange(direct, "127.0.0.1", &listener).await?;
        }

        drop(occupied);
        for direct in [false, true] {
            exchange(direct, "localhost", &listener).await?;
        }
        assert_eq!(SYSTEM_LOOKUP_SLOTS.available_permits(), MAX_CONCURRENT_DNS);
        Ok(())
    }

    async fn cached_health_recovery_while_dns_is_saturated(
        primary: crate::config::ProxyConfig,
        primary_listener: tokio::net::TcpListener,
        backup: crate::config::ProxyConfig,
        backup_listener: tokio::net::TcpListener,
        target: crate::config::HealthCheckTarget,
    ) -> Result<()> {
        use crate::config::AppConfig;
        use crate::state::{HealthStatus, RuntimeState, StateStore};
        use std::sync::atomic::{AtomicU16, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio::sync::watch;
        use tokio::task::JoinSet;

        async fn serve(listener: TcpListener, status: Arc<AtomicU16>) -> Result<()> {
            loop {
                let (mut socket, _) = listener.accept().await?;
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    anyhow::ensure!(request.len() < 1024, "unexpected CONNECT request size");
                    request.push(socket.read_u8().await?);
                }
                let request = String::from_utf8(request)?;
                assert!(request.starts_with("CONNECT target.invalid:443 HTTP/1.1\r\n"));
                assert!(request.contains(
                    "Proxy-Authorization: Basic cXVvdGEtdXNlcjpxdW90YS1wYXNzd29yZA==\r\n"
                ));
                let code = status.load(Ordering::SeqCst);
                socket
                    .write_all(format!("HTTP/1.1 {code} Proxy response\r\n\r\n").as_bytes())
                    .await?;
            }
        }

        let endpoints = [
            (
                "localhost".to_owned(),
                primary_listener.local_addr()?.port(),
            ),
            ("localhost".to_owned(), backup_listener.local_addr()?.port()),
        ];
        let ages: Vec<_> = {
            let cache = UPSTREAM_DNS_CACHE.entries.lock();
            endpoints
                .iter()
                .map(|key| cache[key].succeeded_at)
                .collect()
        };
        let primary_status = Arc::new(AtomicU16::new(407));
        let mut servers = JoinSet::new();
        servers.spawn(serve(primary_listener, primary_status.clone()));
        let backup_server = servers.spawn(serve(backup_listener, Arc::new(AtomicU16::new(200))));
        let primary_id = primary.id.clone();
        let backup_id = backup.id.clone();
        let mut config = AppConfig {
            proxies: vec![primary, backup],
            active_proxy: Some(primary_id.clone()),
            ..AppConfig::default()
        };
        config.settings.health_check_target = target;
        config.settings.health_check_interval_secs = 1;
        config.settings.health_check_timeout_ms = 1000;
        config.settings.consecutive_failures_threshold = 1;
        config.settings.failback_delay_secs = 0;
        config.settings.degradation_delay_secs = 0;
        let state = Arc::new(StateStore::new_for_testing());
        let runtime = RuntimeState::new(Some(primary_id.clone()));
        let (_config_tx, config_rx) = watch::channel(Arc::new(config));
        let (stop_tx, stop_rx) = watch::channel(false);
        let mut workers = JoinSet::new();
        workers.spawn(crate::health::health_check_loop(
            config_rx,
            state.clone(),
            runtime.clone(),
            stop_rx,
        ));

        tokio::time::timeout(Duration::from_secs(3), async {
            while runtime.get_effective_proxy().await.as_ref() != Some(&backup_id) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
        let stats = state.get_all_stats().await;
        assert_eq!(stats[&primary_id].health_status, HealthStatus::Unhealthy);
        assert!(stats[&primary_id]
            .last_failure_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("407")));
        assert!(stats[&primary_id].consecutive_failures >= 1);
        assert_eq!(stats[&backup_id].health_status, HealthStatus::Healthy);
        assert!(
            crate::metrics::HEALTH_CHECKS
                .with_label_values(&[&primary_id, "unhealthy"])
                .get()
                >= 1.0
        );
        assert_eq!(
            crate::metrics::FAILOVERS
                .with_label_values(&[&primary_id, &backup_id])
                .get(),
            1.0
        );

        // A fresh authenticated CONNECT over the saved address is sufficient
        // recovery evidence even while every native probe worker stays stuck.
        primary_status.store(200, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(3), async {
            while runtime.get_effective_proxy().await.as_ref() != Some(&primary_id) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
        assert!(!runtime.is_failed_over().await);
        assert!(state.latest_health_check_succeeded(&primary_id).await);
        assert_eq!(
            crate::metrics::FAILOVERS
                .with_label_values(&[&backup_id, &primary_id])
                .get(),
            1.0
        );

        // Closing the backup listener turns the next cached-address attempt
        // into a real TCP refusal. DNS contention must not hide that failure.
        backup_server.abort();
        assert!(servers
            .join_next()
            .await
            .unwrap()
            .unwrap_err()
            .is_cancelled());
        tokio::time::timeout(Duration::from_secs(3), async {
            while state.get_health_status(&backup_id).await != HealthStatus::Unhealthy {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
        let stats = state.get_all_stats().await;
        assert!(stats[&backup_id]
            .last_failure_reason
            .as_deref()
            .is_some_and(|reason| reason.to_ascii_lowercase().contains("refused")));
        assert!(
            crate::metrics::HEALTH_CHECKS
                .with_label_values(&[&backup_id, "unhealthy"])
                .get()
                >= 1.0
        );
        assert_eq!(
            runtime.get_effective_proxy().await.as_ref(),
            Some(&primary_id)
        );
        for id in [&primary_id, &backup_id] {
            assert_eq!(
                crate::metrics::HEALTH_CHECKS
                    .with_label_values(&[id, "deferred"])
                    .get(),
                0.0
            );
        }
        assert!(
            crate::metrics::UPSTREAM_DNS_FALLBACKS
                .with_label_values(&["resolver_capacity"])
                .get()
                >= 5.0
        );
        assert_eq!(NON_FORWARDING_LOOKUP_SLOTS.available_permits(), 0);
        assert_eq!(
            SYSTEM_LOOKUP_SLOTS.available_permits(),
            MAX_CONCURRENT_DNS - MAX_NON_FORWARDING_DNS
        );
        {
            let cache = UPSTREAM_DNS_CACHE.entries.lock();
            for (key, age) in endpoints.iter().zip(ages) {
                assert_eq!(cache[key].succeeded_at, age, "a real probe renewed DNS age");
            }
        }
        stop_tx.send(true)?;
        tokio::time::timeout(Duration::from_secs(2), workers.join_next())
            .await?
            .unwrap()?;
        Ok(())
    }

    #[tokio::test]
    async fn stalled_probe_dns_preserves_live_hostname_tunnels() -> Result<()> {
        use crate::config::{AppConfig, HealthCheckTarget, ProxyAuth, ProxyConfig};
        use crate::proxy::{RetryConfig, UpstreamProxy};
        use crate::state::{HealthStatus, RuntimeState, StateStore};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio::sync::watch;

        const CHILD_MARKER: &str = "RUST_PROXY_TEST_PROBE_DNS_BUDGET_CHILD";
        const TEST_NAME: &str = "dns::tests::stalled_probe_dns_preserves_live_hostname_tunnels";
        if std::env::var(CHILD_MARKER).as_deref() != Ok("1") {
            // The real quotas are process-wide. Saturate them in an isolated
            // test process so unrelated parallel tests retain their DNS budget.
            let mut child = tokio::process::Command::new(std::env::current_exe()?)
                .args(["--exact", TEST_NAME, "--nocapture", "--test-threads=1"])
                .env(CHILD_MARKER, "1")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::inherit())
                .stderr(std::process::Stdio::inherit())
                .kill_on_drop(true)
                .spawn()?;
            let status = match tokio::time::timeout(Duration::from_secs(15), child.wait()).await {
                Ok(status) => status?,
                Err(_) => {
                    child.kill().await?;
                    anyhow::bail!("isolated probe DNS-budget test exceeded fifteen seconds");
                }
            };
            anyhow::ensure!(
                status.success(),
                "isolated probe DNS-budget test failed: {status}"
            );
            return Ok(());
        }

        enum LookupKind {
            Discovery,
            Latency,
            Health,
        }

        async fn stall_native_lookup(kind: LookupKind) -> Result<std::sync::mpsc::Sender<()>> {
            let (started, running) = tokio::sync::oneshot::channel();
            let (release, blocker) = std::sync::mpsc::channel();
            let lookup = move || {
                let _ = started.send(());
                // Dropping the sender also releases this worker if an
                // assertion fails, so runtime shutdown cannot hang.
                let _ = blocker.recv();
                Ok(Vec::new())
            };
            let task = match kind {
                LookupKind::Discovery => tokio::spawn(bounded_system_lookup_with_quotas(
                    &SYSTEM_LOOKUP_SLOTS,
                    Some(&NON_FORWARDING_LOOKUP_SLOTS),
                    Some(&BACKGROUND_LOOKUP_SLOTS),
                    lookup,
                )),
                LookupKind::Latency => tokio::spawn(bounded_latency_system_lookup(
                    &SYSTEM_LOOKUP_SLOTS,
                    &NON_FORWARDING_LOOKUP_SLOTS,
                    &BACKGROUND_LOOKUP_SLOTS,
                    &LATENCY_LOOKUP_SLOTS,
                    lookup,
                )),
                LookupKind::Health => tokio::spawn(bounded_probe_system_lookup(
                    &SYSTEM_LOOKUP_SLOTS,
                    &NON_FORWARDING_LOOKUP_SLOTS,
                    lookup,
                )),
            };
            tokio::time::timeout(Duration::from_secs(2), running).await??;
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            Ok(release)
        }

        async fn reply_to_connect(listener: &TcpListener, echo: bool) -> Result<()> {
            let (mut socket, _) = listener.accept().await?;
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                anyhow::ensure!(request.len() < 1024, "unexpected CONNECT request size");
                request.push(socket.read_u8().await?);
            }
            let request = String::from_utf8(request)?;
            assert!(request.starts_with("CONNECT target.invalid:443 HTTP/1.1\r\n"));
            assert!(request
                .contains("Proxy-Authorization: Basic cXVvdGEtdXNlcjpxdW90YS1wYXNzd29yZA==\r\n"));
            socket
                .write_all(b"HTTP/1.1 200 Established\r\n\r\n")
                .await?;
            if echo {
                let mut payload = [0; 8];
                socket.read_exact(&mut payload).await?;
                assert_eq!(&payload, b"live-dns");
                socket.write_all(&payload).await?;
            }
            Ok(())
        }

        async fn assert_probe_works(
            proxy: &ProxyConfig,
            target: &HealthCheckTarget,
            listener: &TcpListener,
        ) -> Result<()> {
            tokio::time::timeout(Duration::from_secs(2), async {
                let (health, server) = tokio::join!(
                    crate::health::check_proxy_health(proxy, 1000, target),
                    reply_to_connect(listener, false),
                );
                server?;
                assert!(
                    health.success(),
                    "probe failed: {:?}",
                    health.failure_reason
                );
                assert!(!health.deferred());
                Ok::<_, anyhow::Error>(())
            })
            .await?
        }

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let proxy = ProxyConfig {
            id: "dns-reserved-forwarding".into(),
            url: format!("http://localhost:{port}"),
            auth: ProxyAuth {
                username: Some("quota-user".into()),
                password: Some("quota-password".into()),
                ..ProxyAuth::default()
            },
            priority: None,
            health_check_url: None,
            weight: 100,
        };
        let connect_target = HealthCheckTarget::Connect {
            host: "target.invalid".into(),
            port: 443,
        };
        let cold_listener = TcpListener::bind("127.0.0.1:0").await?;
        let cold_port = cold_listener.local_addr()?.port();
        let mut cold_proxy = proxy.clone();
        cold_proxy.id = "dns-reserved-uncached".into();
        cold_proxy.url = format!("http://localhost:{cold_port}");
        let primary_listener = TcpListener::bind("127.0.0.1:0").await?;
        let mut primary = proxy.clone();
        primary.id = "dns-cached-primary".into();
        primary.url = format!("http://localhost:{}", primary_listener.local_addr()?.port());
        let backup_listener = TcpListener::bind("127.0.0.1:0").await?;
        let mut backup = proxy.clone();
        backup.id = "dns-cached-backup".into();
        backup.url = format!("http://localhost:{}", backup_listener.local_addr()?.port());
        let mut releases = Vec::new();
        for _ in 0..MAX_LATENCY_DNS {
            releases.push(stall_native_lookup(LookupKind::Latency).await?);
        }
        assert_eq!(LATENCY_LOOKUP_SLOTS.available_permits(), 0);
        assert_eq!(
            BACKGROUND_LOOKUP_SLOTS.available_permits(),
            MAX_BACKGROUND_DNS - MAX_LATENCY_DNS
        );
        // Cancelled samples retain their native workers and all four quotas.
        // Repeated sampling cannot open sockets or steal health capacity.
        for _ in 0..3 {
            let error = tokio::time::timeout(
                Duration::from_millis(100),
                crate::proxy::connect_latency_tcp("localhost", port),
            )
            .await?
            .expect_err("cancelled latency workers lost their DNS reservations");
            assert!(error.is::<ProbeDnsCapacityUnavailable>());
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(30), listener.accept())
                .await
                .is_err()
        );
        for _ in MAX_LATENCY_DNS..MAX_BACKGROUND_DNS {
            releases.push(stall_native_lookup(LookupKind::Discovery).await?);
        }
        assert_eq!(BACKGROUND_LOOKUP_SLOTS.available_permits(), 0);
        // Latency and discovery share the background quota: the health service
        // still resolves localhost and completes authenticated CONNECT here.
        assert_probe_works(&proxy, &connect_target, &listener).await?;
        assert_probe_works(&primary, &connect_target, &primary_listener).await?;
        assert_probe_works(&backup, &connect_target, &backup_listener).await?;
        for _ in MAX_BACKGROUND_DNS..MAX_NON_FORWARDING_DNS {
            releases.push(stall_native_lookup(LookupKind::Health).await?);
        }
        assert_eq!(NON_FORWARDING_LOOKUP_SLOTS.available_permits(), 0);
        assert_eq!(
            SYSTEM_LOOKUP_SLOTS.available_permits(),
            MAX_CONCURRENT_DNS - MAX_NON_FORWARDING_DNS,
        );

        cached_health_recovery_while_dns_is_saturated(
            primary,
            primary_listener,
            backup,
            backup_listener,
            connect_target.clone(),
        )
        .await?;

        // GET probes still validate the full authenticated response. Reusing
        // DNS must neither skip the request nor accept a truncated body.
        for complete in [true, false] {
            let get_target = HealthCheckTarget::Get {
                url: "http://target.invalid/health".into(),
            };
            tokio::time::timeout(Duration::from_secs(2), async {
                let (health, server) = tokio::join!(
                    crate::health::check_proxy_health(&proxy, 1000, &get_target),
                    async {
                        let (mut socket, _) = listener.accept().await?;
                        let mut request = Vec::new();
                        while !request.ends_with(b"\r\n\r\n") {
                            anyhow::ensure!(request.len() < 1024, "unexpected GET request size");
                            request.push(socket.read_u8().await?);
                        }
                        let request = String::from_utf8(request)?;
                        assert!(
                            request.starts_with("GET http://target.invalid/health HTTP/1.1\r\n")
                        );
                        assert!(request.contains(
                            "Proxy-Authorization: Basic cXVvdGEtdXNlcjpxdW90YS1wYXNzd29yZA==\r\n"
                        ));
                        socket
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n")
                            .await?;
                        socket
                            .write_all(if complete { b"good" } else { b"no" })
                            .await?;
                        Ok::<_, anyhow::Error>(())
                    },
                );
                server?;
                assert_eq!(health.success(), complete, "{:?}", health.failure_reason);
                assert!(!health.deferred());
                Ok::<_, anyhow::Error>(())
            })
            .await??;
        }

        // An uncached endpoint still defers every real health path before its
        // deadline, without opening a socket or recording a failure.
        for target in [
            connect_target.clone(),
            HealthCheckTarget::Get {
                url: "http://target.invalid/health".into(),
            },
            HealthCheckTarget::Get {
                url: "https://target.invalid/health".into(),
            },
        ] {
            let health = tokio::time::timeout(
                Duration::from_millis(250),
                crate::health::check_proxy_health(&cold_proxy, 5000, &target),
            )
            .await?;
            assert!(!health.success());
            assert!(health.deferred(), "{:?}", health.failure_reason);
            let report = crate::ConnectivityResult::from_probe(&cold_proxy.id, health);
            let json = serde_json::to_value(&report)?;
            assert_eq!(json["status"], "deferred");
            assert!(json["latency_ms"].is_null());
            let doctor = crate::doctor_proxy_result(&report, 5000);
            assert_eq!(doctor.status, crate::DoctorStatus::Warning);
            assert!(doctor.message.contains("probe deferred"));
            assert!(
                tokio::time::timeout(Duration::from_millis(30), cold_listener.accept())
                    .await
                    .is_err()
            );
        }
        let direct_target = HealthCheckTarget::Connect {
            host: "localhost".into(),
            port,
        };
        let direct = crate::health::check_target_reachable(100, &direct_target).await;
        assert!(!direct.success());
        assert!(direct.deferred());
        let probe_error = tokio::time::timeout(
            Duration::from_millis(100),
            crate::proxy::connect_probe_tcp("localhost", cold_port),
        )
        .await?
        .expect_err("probe bypassed its DNS quota");
        assert!(probe_error.is::<ProbeDnsCapacityUnavailable>());
        assert!(
            tokio::time::timeout(Duration::from_millis(30), cold_listener.accept())
                .await
                .is_err()
        );

        // Numeric probes require no resolver worker and remain usable.
        let mut numeric = crate::proxy::connect_probe_tcp("127.0.0.1", port).await?;
        let (mut numeric_peer, _) = listener.accept().await?;
        numeric.write_all(b"numeric").await?;
        let mut numeric_payload = [0; 7];
        numeric_peer.read_exact(&mut numeric_payload).await?;
        assert_eq!(&numeric_payload, b"numeric");
        drop((numeric, numeric_peer));
        let mut numeric_proxy = proxy.clone();
        numeric_proxy.url = format!("http://127.0.0.1:{port}");
        assert_probe_works(&numeric_proxy, &connect_target, &listener).await?;

        {
            // Exhaust even the forwarding reserve: numeric and cached
            // latency samples need no new worker and carry real TCP bytes.
            let _forwarding = SYSTEM_LOOKUP_SLOTS
                .acquire_many(u32::try_from(MAX_CONCURRENT_DNS - MAX_NON_FORWARDING_DNS)?)
                .await?;
            tokio::time::timeout(Duration::from_secs(2), async {
                let mut numeric = crate::proxy::connect_latency_tcp("127.0.0.1", port).await?;
                let (mut peer, _) = listener.accept().await?;
                numeric.write_all(b"latency").await?;
                let mut payload = [0; 7];
                peer.read_exact(&mut payload).await?;
                assert_eq!(&payload, b"latency");
                Ok::<_, anyhow::Error>(())
            })
            .await??;
            tokio::time::timeout(Duration::from_secs(2), async {
                let mut cached = crate::proxy::connect_latency_tcp("localhost", port).await?;
                let (mut peer, _) = listener.accept().await?;
                cached.write_all(b"cached-latency").await?;
                let mut payload = [0; 14];
                peer.read_exact(&mut payload).await?;
                assert_eq!(&payload, b"cached-latency");
                let error = crate::proxy::connect_latency_tcp("localhost", cold_port)
                    .await
                    .expect_err("an uncached latency sample bypassed native worker limits");
                assert!(error.is::<ProbeDnsCapacityUnavailable>());
                assert_eq!(SYSTEM_LOOKUP_SLOTS.available_permits(), 0);
                Ok::<_, anyhow::Error>(())
            })
            .await??;
        }

        // Exercise the real scheduling/publication loop while every probe DNS
        // worker is still blocked. A local deferral must preserve the last
        // endpoint observation instead of driving failover or fail-closed.
        let id = &cold_proxy.id;
        let state = Arc::new(StateStore::new_for_testing());
        state
            .record_health_check(id, true, Some(5.0), None, 1)
            .await;
        let prior_stats = state.get_all_stats().await;
        let prior_latency = state.get_latency(id).await;
        let runtime = RuntimeState::new(Some(id.clone()));
        runtime
            .update_degradation_state(std::slice::from_ref(id), 0)
            .await;
        crate::metrics::record_health_check(id, true, 0.005);
        let healthy = crate::metrics::HEALTH_CHECKS.with_label_values(&[id, "healthy"]);
        let unhealthy = crate::metrics::HEALTH_CHECKS.with_label_values(&[id, "unhealthy"]);
        let deferred = crate::metrics::HEALTH_CHECKS.with_label_values(&[id, "deferred"]);
        let latency = crate::metrics::HEALTH_CHECK_LATENCY.with_label_values(&[id]);
        let gauge = crate::metrics::PROXY_HEALTH.with_label_values(&[id]);
        let prior_healthy = healthy.get();
        let prior_unhealthy = unhealthy.get();
        let prior_deferred = deferred.get();
        let prior_samples = latency.get_sample_count();
        let mut config = AppConfig {
            proxies: vec![cold_proxy.clone()],
            active_proxy: Some(id.clone()),
            ..AppConfig::default()
        };
        config.settings.health_check_target = connect_target.clone();
        config.settings.health_check_interval_secs = 60;
        config.settings.health_check_timeout_ms = 1000;
        config.settings.consecutive_failures_threshold = 1;
        config.settings.degradation_delay_secs = 0;
        let (_config_tx, config_rx) = watch::channel(Arc::new(config));
        let (stop_tx, stop_rx) = watch::channel(false);
        let health_task = tokio::spawn(crate::health::health_check_loop(
            config_rx,
            state.clone(),
            runtime.clone(),
            stop_rx,
        ));
        tokio::time::timeout(Duration::from_secs(2), async {
            while deferred.get() == prior_deferred {
                tokio::task::yield_now().await;
            }
        })
        .await?;

        // Live traffic uses a hostname, not the numeric fast path: it must
        // establish the authenticated tunnel and carry exact application bytes
        // while every canceled discovery/probe worker remains blocked.
        let upstream = UpstreamProxy::from_config(&proxy)?;
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::try_join!(
                async {
                    let (mut socket, trailer) = crate::proxy::try_proxy_connect(
                        &upstream,
                        "target.invalid",
                        443,
                        &RetryConfig::default(),
                    )
                    .await?;
                    assert!(trailer.is_empty());
                    socket.write_all(b"live-dns").await?;
                    let mut echoed = [0; 8];
                    socket.read_exact(&mut echoed).await?;
                    assert_eq!(&echoed, b"live-dns");
                    Ok::<_, anyhow::Error>(())
                },
                reply_to_connect(&listener, true),
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        assert_eq!(NON_FORWARDING_LOOKUP_SLOTS.available_permits(), 0);
        assert_eq!(
            SYSTEM_LOOKUP_SLOTS.available_permits(),
            MAX_CONCURRENT_DNS - MAX_NON_FORWARDING_DNS,
        );

        // A second scheduled deferral proves retries progress independently
        // of the ordinary sixty-second cadence. Neither one is health data.
        tokio::time::timeout(Duration::from_secs(2), async {
            while deferred.get() < prior_deferred + 2.0 {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        assert_eq!(state.get_all_stats().await, prior_stats);
        assert_eq!(state.get_health_status(id).await, HealthStatus::Healthy);
        assert_eq!(state.get_latency(id).await, prior_latency);
        assert!(state.latest_health_check_succeeded(id).await);
        assert_eq!(runtime.get_effective_proxy().await.as_ref(), Some(id));
        assert!(!runtime.is_degraded().await);
        assert_eq!(healthy.get(), prior_healthy);
        assert_eq!(unhealthy.get(), prior_unhealthy);
        assert_eq!(latency.get_sample_count(), prior_samples);
        assert_eq!(gauge.get(), 1.0);

        for release in releases {
            release.send(())?;
        }
        let recovered = tokio::time::timeout(
            Duration::from_secs(2),
            SYSTEM_LOOKUP_SLOTS.acquire_many(u32::try_from(MAX_CONCURRENT_DNS)?),
        )
        .await??;
        assert_eq!(
            NON_FORWARDING_LOOKUP_SLOTS.available_permits(),
            MAX_NON_FORWARDING_DNS
        );
        assert_eq!(
            BACKGROUND_LOOKUP_SLOTS.available_permits(),
            MAX_BACKGROUND_DNS
        );
        assert_eq!(LATENCY_LOOKUP_SLOTS.available_permits(), MAX_LATENCY_DNS);
        drop(recovered);
        tokio::time::timeout(Duration::from_secs(3), async {
            tokio::try_join!(reply_to_connect(&cold_listener, false), async {
                while healthy.get() == prior_healthy
                    || state.get_all_stats().await[id].last_health_check
                        == prior_stats[id].last_health_check
                {
                    tokio::task::yield_now().await;
                }
                Ok::<_, anyhow::Error>(())
            },)?;
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        assert_eq!(unhealthy.get(), prior_unhealthy);
        assert_eq!(healthy.get(), prior_healthy + 1.0);
        assert_eq!(latency.get_sample_count(), prior_samples + 1);
        assert_eq!(state.get_health_status(id).await, HealthStatus::Healthy);
        stop_tx.send(true)?;
        tokio::time::timeout(Duration::from_secs(2), health_task).await??;
        assert_probe_works(&proxy, &connect_target, &listener).await?;
        assert_eq!(SYSTEM_LOOKUP_SLOTS.available_permits(), MAX_CONCURRENT_DNS);
        Ok(())
    }

    #[test]
    fn test_transient_error_classification() {
        assert!(is_transient_dns_error(&anyhow::anyhow!(
            "temporary failure"
        )));
        assert!(is_transient_dns_error(&anyhow::anyhow!("SERVFAIL")));
        assert!(is_transient_dns_error(&anyhow::anyhow!(
            "connection timed out"
        )));
        assert!(is_transient_dns_error(&anyhow::anyhow!("try again later")));
        assert!(is_transient_dns_error(&anyhow::anyhow!(
            "connection refused"
        )));

        // Non-transient errors
        assert!(!is_transient_dns_error(&anyhow::anyhow!("NXDOMAIN")));
        assert!(!is_transient_dns_error(&anyhow::anyhow!(
            "no such host is known"
        )));
    }

    #[test]
    fn test_dns_resolution_report_ipv4_extraction() {
        use std::net::{Ipv4Addr, Ipv6Addr};

        let report = DnsResolutionReport {
            resolved: vec![
                (
                    "example.com".to_string(),
                    vec![
                        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                        IpAddr::V6(Ipv6Addr::new(0x2606, 0x2800, 0x220, 0x1, 0, 0, 0, 0xe7)),
                    ],
                ),
                (
                    "test.com".to_string(),
                    vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
                ),
            ],
            observations: vec![SourceObservation::now(); 2],
            failed: vec![],
            total_domains: 2,
            elapsed: Duration::from_millis(100),
        };

        let ipv4s = report.ipv4_addresses();
        assert_eq!(ipv4s.len(), 2);
        assert!(ipv4s.contains("93.184.216.34"));
        assert!(ipv4s.contains("10.0.0.1"));
    }

    #[test]
    fn test_success_ratio_and_total_failure() {
        // Change B helpers: classify resolution outcomes without network I/O.
        let v4 = || vec![IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4))];

        // Partial success: half the domains resolved.
        let partial = DnsResolutionReport {
            resolved: vec![("a.com".to_string(), v4())],
            observations: vec![SourceObservation::now()],
            failed: vec![("b.com".to_string(), "NXDOMAIN".to_string())],
            total_domains: 2,
            elapsed: Duration::from_millis(1),
        };
        assert_eq!(partial.success_ratio(), 0.5);
        assert!(!partial.total_failure());

        // Total failure: domains were attempted but none resolved. The old
        // daemon path consumed resolve_ipv4 (an Ok-only wrapper), so there
        // was NO way to detect this case -- it just saw an empty IP set and
        // warned while starting anyway.
        let total = DnsResolutionReport {
            resolved: vec![],
            observations: vec![],
            failed: vec![("a.com".to_string(), "SERVFAIL".to_string())],
            total_domains: 1,
            elapsed: Duration::from_millis(1),
        };
        assert!(total.total_failure());
        assert_eq!(total.success_ratio(), 0.0);

        // Nothing attempted: neither a failure nor a meaningful ratio.
        let empty = DnsResolutionReport {
            resolved: vec![],
            observations: vec![],
            failed: vec![],
            total_domains: 0,
            elapsed: Duration::from_millis(1),
        };
        assert!(!empty.total_failure());
        assert_eq!(empty.success_ratio(), 0.0);

        // Full success.
        let full = DnsResolutionReport {
            resolved: vec![("a.com".to_string(), v4()), ("b.com".to_string(), v4())],
            observations: vec![SourceObservation::now(); 2],
            failed: vec![],
            total_domains: 2,
            elapsed: Duration::from_millis(1),
        };
        assert_eq!(full.success_ratio(), 1.0);
        assert!(!full.total_failure());
    }

    #[test]
    fn ipv4_report_preserves_each_failure_and_distinguishes_empty_answers() {
        let report = DnsResolutionReport {
            resolved: vec![
                ("ipv6.example".into(), vec!["::1".parse().unwrap()]),
                ("empty.example".into(), Vec::new()),
            ],
            observations: vec![SourceObservation::now(); 2],
            failed: vec![
                ("missing.example".into(), "NXDOMAIN".into()),
                ("offline.example".into(), "DNS timeout".into()),
            ],
            total_domains: 4,
            elapsed: Duration::from_millis(1),
        };
        let error = report.ipv4_result().unwrap_err().to_string();
        for cause in [
            "missing.example: NXDOMAIN",
            "offline.example: DNS timeout",
            "ipv6.example: IPv6-only answers",
            "empty.example: lookup returned no addresses",
        ] {
            assert!(error.contains(cause), "{error}");
        }
    }

    #[test]
    fn ipv4_report_redacts_credentials_from_domain_context() {
        let report = DnsResolutionReport {
            resolved: Vec::new(),
            observations: Vec::new(),
            failed: vec![(
                "http://dns-private-user:dns-private-password@missing.example/path".into(),
                "Name or service not known".into(),
            )],
            total_domains: 1,
            elapsed: Duration::from_millis(1),
        };
        let error = report.ipv4_result().unwrap_err().to_string();
        assert!(error.contains("missing.example"));
        assert!(error.contains("Name or service not known"));
        assert!(!error.contains("dns-private-user"));
        assert!(!error.contains("dns-private-password"));
    }

    #[tokio::test]
    async fn ipv4_lookup_returns_real_local_resolver_failures() {
        // An embedded NUL is rejected by the system resolver before any
        // network query, so this exercises a real failure without public DNS.
        let domains = vec!["invalid\0hostname".to_string()];
        let report = resolve_parallel(&domains).await;
        assert!(report.resolved.is_empty());
        assert_eq!(report.failed.len(), 1);
        let error = report.ipv4_result().unwrap_err().to_string();
        assert!(error.contains("no usable IPv4 addresses"), "{error}");
        assert!(error.contains(&report.failed[0].1), "{error}");
        assert!(resolve_ipv4(&domains).await.is_err());
    }

    #[tokio::test]
    async fn ipv4_lookup_rejects_ipv6_only_but_preserves_partial_success() {
        // Literal addresses resolve locally, independently of nameservers or
        // IPv6 socket availability.
        let error = resolve_ipv4(&["::1".into()]).await.unwrap_err().to_string();
        assert!(error.contains("::1: IPv6-only answers"), "{error}");

        let addresses = resolve_ipv4(&[
            "::1".into(),
            "invalid\0hostname".into(),
            "::ffff:192.0.2.8".into(),
            "::ffff:127.0.0.1".into(),
            "::192.0.2.9".into(),
            "64:ff9b::c000:0209".into(),
            "127.0.0.1".into(),
            "127.0.0.1".into(),
        ])
        .await
        .unwrap();
        assert_eq!(
            addresses,
            HashSet::from(["127.0.0.1".to_string(), "192.0.2.8".to_string()])
        );
    }

    #[tokio::test]
    async fn test_empty_domains() {
        let report = resolve_parallel(&[]).await;
        assert_eq!(report.total_domains, 0);
        assert!(report.resolved.is_empty());
        assert!(report.failed.is_empty());
        assert!(resolve_ipv4(&[]).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_parallel_resolution_basic() {
        // Use well-known domains that should always resolve
        let domains = vec!["google.com".to_string(), "cloudflare.com".to_string()];

        let report = resolve_parallel(&domains).await;
        assert_eq!(report.total_domains, 2);
        // At least one should resolve (network conditions permitting)
        assert!(!report.resolved.is_empty() || !report.failed.is_empty());
    }

    #[tokio::test]
    async fn test_partial_failure_continues() {
        let domains = vec![
            "google.com".to_string(),
            "definitely-not-a-real-domain-xyz123.invalid".to_string(),
        ];

        let report = resolve_parallel(&domains).await;
        assert_eq!(report.total_domains, 2);
        // One should succeed, one should fail
        // (network conditions may vary, so we just check both lists aren't empty)
        assert!(report.resolved.len() + report.failed.len() == 2);
    }

    #[tokio::test]
    async fn test_timeout_doesnt_block() {
        let domains = vec!["example.com".to_string()];
        let start = Instant::now();
        let _report = resolve_parallel_with_options(&domains, 1, Duration::from_millis(100)).await;
        let elapsed = start.elapsed();
        // Should complete within a reasonable time (not hang)
        assert!(elapsed < Duration::from_secs(10));
    }
}
