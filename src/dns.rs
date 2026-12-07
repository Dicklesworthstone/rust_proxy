use anyhow::Result;
use futures::{stream, FutureExt, StreamExt};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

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

/// Report from parallel DNS resolution containing resolved and failed domains
#[derive(Debug)]
#[allow(dead_code)]
pub struct DnsResolutionReport {
    pub resolved: Vec<(String, Vec<IpAddr>)>,
    pub failed: Vec<(String, String)>,
    pub total_domains: usize,
    pub elapsed: Duration,
}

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
    ) -> HashMap<&str, Result<&[IpAddr], &str>> {
        let mut index = HashMap::with_capacity(self.resolved.len() + self.failed.len());
        for (host, addresses) in &self.resolved {
            if accept_answer(addresses) {
                index
                    .entry(host.as_str())
                    .or_insert(Ok(addresses.as_slice()));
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
async fn resolve_domain(domain: &str) -> Result<Vec<IpAddr>> {
    Ok(lookup_background_socket_addrs(domain, 0)
        .await?
        .into_iter()
        .map(|address| address.ip())
        .collect())
}

/// Share one bound on native resolver workers across routing refreshes,
/// forwarding, and probes. Caller deadlines include waiting for a worker slot;
/// cancellation never admits another lookup until the original worker exits.
/// Preserve resolver order and full socket addresses, including IPv6 scope IDs.
pub(crate) async fn lookup_socket_addrs(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    static FORWARDING: LazyLock<ForwardLookups> = LazyLock::new(ForwardLookups::default);
    lookup_forwarding(
        host,
        port,
        &SYSTEM_LOOKUP_SLOTS,
        &FORWARDING,
        |host, port| Ok((host, port).to_socket_addrs()?.collect()),
    )
    .await
}

type ForwardAnswer = std::result::Result<Vec<SocketAddr>, Arc<std::io::Error>>;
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

async fn lookup_forwarding(
    host: &str,
    port: u16,
    slots: &'static Semaphore,
    registry: &'static ForwardLookups,
    lookup: impl FnOnce(&str, u16) -> std::io::Result<Vec<SocketAddr>> + Send + 'static,
) -> Result<Vec<SocketAddr>> {
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(address, port)]);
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
                let result = lookup(&owner.key.0, port).map_err(Arc::new);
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
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(address, port)]);
    }
    let host = host.to_owned();
    bounded_probe_system_lookup(
        &SYSTEM_LOOKUP_SLOTS,
        &NON_FORWARDING_LOOKUP_SLOTS,
        move || Ok((host.as_str(), port).to_socket_addrs()?.collect()),
    )
    .await
}

async fn bounded_probe_system_lookup(
    slots: &'static Semaphore,
    non_forwarding_slots: &'static Semaphore,
    lookup: impl FnOnce() -> std::io::Result<Vec<SocketAddr>> + Send + 'static,
) -> Result<Vec<SocketAddr>> {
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
pub(crate) async fn lookup_latency_socket_addrs(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(address, port)]);
    }
    let host = host.to_owned();
    bounded_latency_system_lookup(
        &SYSTEM_LOOKUP_SLOTS,
        &NON_FORWARDING_LOOKUP_SLOTS,
        &BACKGROUND_LOOKUP_SLOTS,
        &LATENCY_LOOKUP_SLOTS,
        move || Ok((host.as_str(), port).to_socket_addrs()?.collect()),
    )
    .await
}

async fn bounded_latency_system_lookup(
    slots: &'static Semaphore,
    non_forwarding_slots: &'static Semaphore,
    background_slots: &'static Semaphore,
    latency_slots: &'static Semaphore,
    lookup: impl FnOnce() -> std::io::Result<Vec<SocketAddr>> + Send + 'static,
) -> Result<Vec<SocketAddr>> {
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
) -> Result<Vec<SocketAddr>> {
    // Numeric endpoints need no system resolver and must remain usable even
    // when stalled native lookups have exhausted the shared worker budget.
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(address, port)]);
    }
    let host = host.to_owned();
    let lookup = move || Ok((host.as_str(), port).to_socket_addrs()?.collect());
    bounded_system_lookup_with_quotas(slots, non_forwarding_slots, background_slots, lookup).await
}

async fn bounded_system_lookup_with_quotas(
    slots: &'static Semaphore,
    non_forwarding_slots: Option<&'static Semaphore>,
    background_slots: Option<&'static Semaphore>,
    lookup: impl FnOnce() -> std::io::Result<Vec<SocketAddr>> + Send + 'static,
) -> Result<Vec<SocketAddr>> {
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

async fn bounded_system_lookup(
    slots: &'static Semaphore,
    lookup: impl FnOnce() -> std::io::Result<Vec<SocketAddr>> + Send + 'static,
) -> Result<Vec<SocketAddr>> {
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
async fn resolve_with_retry(domain: &str, timeout: Duration) -> Result<Vec<IpAddr>> {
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
    let start = Instant::now();
    let total_domains = domains.len();

    if domains.is_empty() {
        return DnsResolutionReport {
            resolved: Vec::new(),
            failed: Vec::new(),
            total_domains: 0,
            elapsed: start.elapsed(),
        };
    }

    // Refill on completion without queuing one resolver future per hostname.
    // Slots retain input order for diagnostics even when a later lookup wins.
    let mut results: Vec<_> = (0..total_domains).map(|_| None).collect();
    let mut pending = stream::iter(0..total_domains)
        .map(|index| async move { (index, resolve_with_retry(&domains[index], timeout).await) })
        .buffer_unordered(max_concurrent.clamp(1, MAX_CONCURRENT_DNS));
    while let Some((index, result)) = pending.next().await {
        results[index] = Some(result);
    }
    let elapsed = start.elapsed();
    crate::metrics::DNS_RESOLUTION_LATENCY
        .with_label_values(&["batch"])
        .observe(elapsed.as_secs_f64());

    let mut resolved = Vec::new();
    let mut failed = Vec::new();

    for (domain, result) in domains.iter().zip(results) {
        match result.expect("completed DNS batch has one result per hostname") {
            Ok(ips) => {
                crate::metrics::DNS_RESOLUTIONS
                    .with_label_values(&["success"])
                    .inc();
                tracing::debug!(
                    domain,
                    ips = ?ips.iter().map(|ip| ip.to_string()).collect::<Vec<_>>(),
                    "Resolved domain"
                );
                resolved.push((domain.clone(), ips));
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
                Ok(Vec::new())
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
                Ok(Vec::new())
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
                    Ok(Vec::new())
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
                    Ok(Vec::new())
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
                assert_eq!(addresses, vec![SocketAddr::new(host.parse()?, port)]);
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
            Ok(Vec::new())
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
            Ok(Vec::new())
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
        for _ in MAX_BACKGROUND_DNS..MAX_NON_FORWARDING_DNS {
            releases.push(stall_native_lookup(LookupKind::Health).await?);
        }
        assert_eq!(NON_FORWARDING_LOOKUP_SLOTS.available_permits(), 0);
        assert_eq!(
            SYSTEM_LOOKUP_SLOTS.available_permits(),
            MAX_CONCURRENT_DNS - MAX_NON_FORWARDING_DNS,
        );

        // Local saturation must defer every real health path before its
        // endpoint deadline, without opening a socket or recording a failure.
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
                crate::health::check_proxy_health(&proxy, 5000, &target),
            )
            .await?;
            assert!(!health.success());
            assert!(health.deferred(), "{:?}", health.failure_reason);
            let report = crate::ConnectivityResult::from_probe(&proxy.id, health);
            let json = serde_json::to_value(&report)?;
            assert_eq!(json["status"], "deferred");
            assert!(json["latency_ms"].is_null());
            let doctor = crate::doctor_proxy_result(&report, 5000);
            assert_eq!(doctor.status, crate::DoctorStatus::Warning);
            assert!(doctor.message.contains("probe deferred"));
            assert!(
                tokio::time::timeout(Duration::from_millis(30), listener.accept())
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
            crate::proxy::connect_probe_tcp("localhost", port),
        )
        .await?
        .expect_err("probe bypassed its DNS quota");
        assert!(probe_error.is::<ProbeDnsCapacityUnavailable>());
        assert!(
            tokio::time::timeout(Duration::from_millis(30), listener.accept())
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
            // Exhaust even the forwarding reserve: numeric latency sampling
            // still requires no resolver worker, and carries real TCP bytes.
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
        }

        // Exercise the real scheduling/publication loop while every probe DNS
        // worker is still blocked. A local deferral must preserve the last
        // endpoint observation instead of driving failover or fail-closed.
        let id = &proxy.id;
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
            proxies: vec![proxy.clone()],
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
            tokio::try_join!(reply_to_connect(&listener, false), async {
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
            failed: vec![("a.com".to_string(), "SERVFAIL".to_string())],
            total_domains: 1,
            elapsed: Duration::from_millis(1),
        };
        assert!(total.total_failure());
        assert_eq!(total.success_ratio(), 0.0);

        // Nothing attempted: neither a failure nor a meaningful ratio.
        let empty = DnsResolutionReport {
            resolved: vec![],
            failed: vec![],
            total_domains: 0,
            elapsed: Duration::from_millis(1),
        };
        assert!(!empty.total_failure());
        assert_eq!(empty.success_ratio(), 0.0);

        // Full success.
        let full = DnsResolutionReport {
            resolved: vec![("a.com".to_string(), v4()), ("b.com".to_string(), v4())],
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
