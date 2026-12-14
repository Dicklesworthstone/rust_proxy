// Allow dead_code warnings - these are public APIs integrated in bd-51u.
#![allow(dead_code)]

//! Load balancer for distributing requests across proxies.
//!
//! This module implements the core proxy selection logic for all load balancing
//! strategies defined in [`LoadBalanceStrategy`].
//!
//! # Strategies
//!
//! - **Single**: Use highest-priority healthy proxy (traditional failover model)
//! - **RoundRobin**: Cycle through healthy proxies sequentially
//! - **LeastLatency**: Prefer proxy with lowest recent latency estimate
//! - **Weighted**: Distribute based on configured proxy weights

use crate::config::{LoadBalanceStrategy, ProxyConfig};
use crate::state::{HealthStatus, StateStore};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, RwLock};

/// A zero weight disables normal weighted routing when the configuration has
/// any positive weight. Decide this before health filtering: an outage must
/// not turn a mixed configuration into the all-zero fallback configuration.
/// Explicit degradation policies have their own candidate contract.
pub(crate) fn excludes_zero_weight(strategy: LoadBalanceStrategy, proxies: &[ProxyConfig]) -> bool {
    strategy == LoadBalanceStrategy::Weighted && proxies.iter().any(|proxy| proxy.weight > 0)
}

/// Primary credits follow the configured pool. A peer earns no credit while
/// unavailable, but an unrelated outage must not erase everyone else's turn.
#[derive(Default)]
struct WeightedSchedule {
    entries: Vec<WeightedEntry>,
}

struct WeightedEntry {
    id: String,
    weight: u32,
    share: u32,
    credit: i128,
}

struct SelectionScheduler {
    schedules: Mutex<VecDeque<WeightedSchedule>>,
    max_cached_subsets: usize,
}

/// Statistics about proxy selections (ephemeral, resets on daemon restart).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SelectionStats {
    /// Number of times each proxy was selected
    pub selections: HashMap<String, u64>,
    /// Total number of selections across all proxies
    pub total: u64,
}

impl SelectionStats {
    /// Calculate selection percentage for a proxy
    pub fn percentage(&self, proxy_id: &str) -> f64 {
        if self.total == 0 {
            return 0.0;
        }
        let count = self.selections.get(proxy_id).copied().unwrap_or(0);
        (count as f64 / self.total as f64) * 100.0
    }
}

/// Load balancer for selecting proxies based on configured strategy.
///
/// Thread-safe and designed for concurrent access from the proxy handler.
pub struct LoadBalancer {
    /// Next configured position for a newly admitted round-robin connection.
    round_robin_cursor: AtomicUsize,
    /// Independent schedules keep retries fair without changing admission order.
    primary_scheduler: Mutex<WeightedSchedule>,
    fallback_scheduler: SelectionScheduler,
    /// Selection counts per proxy (ephemeral stats)
    selection_counts: RwLock<HashMap<String, AtomicU64>>,
    /// Total selection count
    total_selections: AtomicU64,
}

impl LoadBalancer {
    /// Create a new load balancer.
    pub fn new() -> Self {
        Self {
            round_robin_cursor: AtomicUsize::new(0),
            primary_scheduler: Mutex::new(WeightedSchedule::default()),
            // A failing connection can traverse several recurring candidate
            // sets. Preserve their independent credits with bounded storage.
            fallback_scheduler: SelectionScheduler::new(32),
            selection_counts: RwLock::new(HashMap::new()),
            total_selections: AtomicU64::new(0),
        }
    }

    /// Record that a proxy was selected.
    fn record_selection(&self, proxy_id: &str) {
        crate::metrics::record_proxy_selection(proxy_id);
        self.total_selections.fetch_add(1, Ordering::Relaxed);

        // Try to increment existing counter first (read lock)
        {
            let counts = self.selection_counts.read().unwrap();
            if let Some(counter) = counts.get(proxy_id) {
                counter.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }

        // Need to insert new entry (write lock)
        let mut counts = self.selection_counts.write().unwrap();
        // Double-check after acquiring write lock
        if let Some(counter) = counts.get(proxy_id) {
            counter.fetch_add(1, Ordering::Relaxed);
        } else {
            counts.insert(proxy_id.to_string(), AtomicU64::new(1));
        }
    }

    /// Get current selection statistics.
    pub fn get_stats(&self) -> SelectionStats {
        let counts = self.selection_counts.read().unwrap();
        let selections: HashMap<String, u64> = counts
            .iter()
            .map(|(id, counter)| (id.clone(), counter.load(Ordering::Relaxed)))
            .collect();
        SelectionStats {
            selections,
            total: self.total_selections.load(Ordering::Relaxed),
        }
    }

    /// Select a proxy based on the configured strategy.
    ///
    /// Returns the ID of the selected proxy, or None if no healthy proxies
    /// are available (which should trigger the degradation policy).
    ///
    /// # Arguments
    ///
    /// * `strategy` - The load balancing strategy to use
    /// * `proxies` - List of configured proxies
    /// * `state` - State store for health status and latency data
    /// * `preferred` - Preferred proxy ID hint (from RuntimeState.effective_proxy);
    ///   only honored by the Single strategy
    ///
    /// # Example
    ///
    /// ```ignore
    /// let balancer = LoadBalancer::new();
    /// let proxy_id = balancer.select_proxy(
    ///     LoadBalanceStrategy::RoundRobin,
    ///     &config.proxies,
    ///     &state,
    ///     None,
    /// ).await;
    /// ```
    pub async fn select_proxy(
        &self,
        strategy: LoadBalanceStrategy,
        proxies: &[ProxyConfig],
        state: &StateStore,
        preferred: Option<&str>,
    ) -> Option<String> {
        let id = match strategy {
            LoadBalanceStrategy::RoundRobin => self.select_round_robin(proxies, state).await?,
            LoadBalanceStrategy::Weighted => {
                let exclude_zero = excludes_zero_weight(strategy, proxies);
                let mut eligible = Vec::with_capacity(proxies.len());
                for (index, proxy) in proxies.iter().enumerate() {
                    if (!exclude_zero || proxy.weight > 0)
                        && matches!(
                            state.get_health_status(&proxy.id).await,
                            HealthStatus::Healthy | HealthStatus::Unknown
                        )
                    {
                        eligible.push(index);
                    }
                }
                self.primary_scheduler
                    .lock()
                    .unwrap()
                    .admit(proxies, &eligible)?
            }
            _ => {
                return self
                    .select_filtered_proxy(strategy, proxies, state, preferred)
                    .await
            }
        };
        self.record_selection(&id);
        Some(id)
    }

    /// Select an untried alternative without advancing or resetting the
    /// scheduler used by newly accepted connections. Retry candidate lists
    /// shrink independently for each connection, but their selections still
    /// belong in the shared statistics and Prometheus counters.
    pub async fn select_fallback_proxy(
        &self,
        strategy: LoadBalanceStrategy,
        proxies: &[ProxyConfig],
        state: &StateStore,
    ) -> Option<String> {
        self.select_filtered_proxy(strategy, proxies, state, None)
            .await
    }

    async fn select_filtered_proxy(
        &self,
        strategy: LoadBalanceStrategy,
        proxies: &[ProxyConfig],
        state: &StateStore,
        preferred: Option<&str>,
    ) -> Option<String> {
        // Preserve configured weight eligibility through health filtering.
        let exclude_zero_weight = excludes_zero_weight(strategy, proxies);
        let mut healthy = Vec::with_capacity(proxies.len());
        for proxy in proxies {
            if exclude_zero_weight && proxy.weight == 0 {
                continue;
            }
            let status = state.get_health_status(&proxy.id).await;
            if status == HealthStatus::Healthy || status == HealthStatus::Unknown {
                healthy.push(proxy);
            }
        }

        if healthy.is_empty() {
            tracing::debug!("No healthy proxies available for load balancing");
            return None;
        }

        let selected = match strategy {
            LoadBalanceStrategy::Single => self.select_single(preferred, &healthy),
            // Only retries reach this arm. Each recurring subset gets its
            // own equal-weight rotation, independent of the admission cursor.
            LoadBalanceStrategy::RoundRobin => {
                self.fallback_scheduler.select_balanced(&healthy, false)
            }
            LoadBalanceStrategy::LeastLatency => self.select_least_latency(&healthy, state).await,
            LoadBalanceStrategy::Weighted => {
                self.fallback_scheduler.select_balanced(&healthy, true)
            }
        };

        // Record the selection for statistics
        if let Some(ref proxy_id) = selected {
            self.record_selection(proxy_id);
        }

        selected
    }

    /// Select the preferred healthy proxy if present (Single strategy).
    ///
    /// `preferred` comes from RuntimeState.effective_proxy so manual activate
    /// and health-loop failover/failback steer routing; non-Single strategies
    /// deliberately ignore it.
    ///
    /// When no preference is given (or the preferred proxy is not among the
    /// healthy set), falls back to the legacy rule: lowest priority number
    /// wins; proxies without explicit priority default to 100.
    fn select_single(&self, preferred: Option<&str>, healthy: &[&ProxyConfig]) -> Option<String> {
        if let Some(id) = preferred {
            if healthy.iter().any(|p| p.id == id) {
                return Some(id.to_string());
            }
        }
        healthy
            .iter()
            .min_by_key(|p| p.priority.unwrap_or(100))
            .map(|p| p.id.clone())
    }

    /// Advance through configured positions, skipping unavailable peers.
    /// Indexing a compacted healthy list can skip the next healthy proxy
    /// whenever a preceding peer goes down, even starving it indefinitely.
    async fn select_round_robin(
        &self,
        proxies: &[ProxyConfig],
        state: &StateStore,
    ) -> Option<String> {
        // Admissions have an immutable health snapshot. Normally one lookup
        // suffices; no allocation or scan of the remaining pool is needed.
        let mut cursor = self.round_robin_cursor.load(Ordering::Relaxed);
        loop {
            let start = if cursor < proxies.len() { cursor } else { 0 };
            let mut selected = None;
            for index in (start..proxies.len()).chain(0..start) {
                if matches!(
                    state.get_health_status(&proxies[index].id).await,
                    HealthStatus::Healthy | HealthStatus::Unknown
                ) {
                    selected = Some(index);
                    break;
                }
            }
            let index = selected?;
            // Another admission may have taken this turn during the lookup.
            // The cursor never exceeds the length of the selecting config.
            match self.round_robin_cursor.compare_exchange(
                cursor,
                index + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(proxies[index].id.clone()),
                Err(current) => cursor = current,
            }
        }
    }

    /// Select proxy with lowest latency (LeastLatency strategy).
    ///
    /// Compare recent live estimates rather than cumulative reporting averages.
    /// Prefer finite nonnegative samples; ties follow configuration order.
    /// Before samples exist, use the first eligible proxy in that same order.
    async fn select_least_latency(
        &self,
        healthy: &[&ProxyConfig],
        state: &StateStore,
    ) -> Option<String> {
        if healthy.is_empty() {
            return None;
        }

        let mut best_proxy: Option<&ProxyConfig> = None;
        let mut best_latency = f64::MAX;

        for proxy in healthy {
            if let Some(latency) = state
                .get_latency(&proxy.id)
                .await
                .filter(|ms| ms.is_finite() && *ms >= 0.0)
            {
                if best_proxy.is_none() || latency < best_latency {
                    best_latency = latency;
                    best_proxy = Some(proxy);
                }
            }
        }

        best_proxy
            .or_else(|| healthy.first().copied())
            .map(|p| p.id.clone())
    }

    #[cfg(test)]
    fn select_weighted(&self, proxies: &[ProxyConfig]) -> Option<String> {
        let skip_zero = excludes_zero_weight(LoadBalanceStrategy::Weighted, proxies);
        let eligible: Vec<_> = (0..proxies.len())
            .filter(|&index| !skip_zero || proxies[index].weight > 0)
            .collect();
        self.primary_scheduler
            .lock()
            .unwrap()
            .admit(proxies, &eligible)
    }

    /// Restart primary rotation from the first configured proxy.
    #[allow(dead_code)]
    pub fn reset_round_robin(&self) {
        self.round_robin_cursor.store(0, Ordering::Relaxed);
    }
}

impl WeightedSchedule {
    fn new<'a>(pool: impl Iterator<Item = (&'a str, u32)> + Clone) -> Self {
        // Reduce the ratio once per configured pool. Equivalent weight scales
        // must resolve ties identically even as the eligible subset changes.
        let divisor = pool
            .clone()
            .fold(0, |mut a, (_, mut b)| {
                while b != 0 {
                    (a, b) = (b, a % b);
                }
                a
            })
            .max(1);
        let entries = pool
            .map(|(id, weight)| WeightedEntry {
                id: id.to_owned(),
                weight,
                share: weight / divisor,
                credit: 0,
            })
            .collect();
        Self { entries }
    }

    fn matches<'a>(&self, mut pool: impl Iterator<Item = (&'a str, u32)>) -> bool {
        self.entries.iter().all(|entry| {
            pool.next()
                .is_some_and(|(id, weight)| entry.id == id && entry.weight == weight)
        }) && pool.next().is_none()
    }

    fn admit(&mut self, proxies: &[ProxyConfig], eligible: &[usize]) -> Option<String> {
        let pool = proxies
            .iter()
            .map(|proxy| (proxy.id.as_str(), proxy.weight));
        if !self.matches(pool.clone()) {
            *self = Self::new(pool);
        }
        self.advance(eligible.iter().copied())
    }

    fn advance(&mut self, mut eligible: impl Iterator<Item = usize> + Clone) -> Option<String> {
        let total: i128 = eligible
            .clone()
            .map(|i| i128::from(self.entries[i].share))
            .sum();
        if total == 0 {
            // No candidates, or the first eligible peer in an all-zero pool.
            return eligible.next().map(|i| self.entries[i].id.clone());
        }
        // Keep one turn comparable across different healthy weight totals.
        // A common integer multiplier preserves exact smooth weighted order
        // within a fixed pool. Debit exactly the amount credited, so rounding
        // cannot introduce accumulated debt. Even a 32 MiB configuration
        // with maximum u32 weights leaves ample precision and signed headroom.
        let unit = (1_i128 << 96) / total;
        let mut selected = None;
        let mut best_credit = i128::MIN;
        for index in eligible {
            let entry = &mut self.entries[index];
            entry.credit += i128::from(entry.share) * unit;
            if entry.credit > best_credit {
                best_credit = entry.credit;
                selected = Some(index);
            }
        }
        let entry = &mut self.entries[selected?];
        entry.credit -= total * unit;
        Some(entry.id.clone())
    }
}

impl SelectionScheduler {
    fn new(max_cached_subsets: usize) -> Self {
        Self {
            schedules: Mutex::new(VecDeque::new()),
            max_cached_subsets,
        }
    }

    fn select_balanced(&self, healthy: &[&ProxyConfig], weighted: bool) -> Option<String> {
        let eligible = healthy
            .iter()
            .filter(|proxy| !weighted || proxy.weight > 0)
            .map(|proxy| (proxy.id.as_str(), if weighted { proxy.weight } else { 1 }));
        let mut schedules = self.schedules.lock().unwrap();
        let eligible_count = eligible.clone().count();
        if eligible_count == 0 {
            // Preserve the all-zero contract; a mixed set excludes zero weights.
            return healthy.first().map(|proxy| proxy.id.clone());
        }
        let existing = schedules.iter().position(|schedule| {
            schedule.entries.len() == eligible_count && schedule.matches(eligible.clone())
        });
        let mut schedule = existing
            .and_then(|index| schedules.remove(index))
            .unwrap_or_else(|| WeightedSchedule::new(eligible));

        let selected = schedule.advance(0..eligible_count);
        schedules.push_front(schedule);
        schedules.truncate(self.max_cached_subsets);
        selected
    }
}

impl Default for LoadBalancer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProxyAuth;

    fn make_proxy(id: &str, priority: Option<u32>, weight: u32) -> ProxyConfig {
        ProxyConfig {
            id: id.to_string(),
            url: format!("http://{}:8080", id),
            auth: ProxyAuth::default(),
            priority,
            health_check_url: None,
            weight,
        }
    }

    #[test]
    fn test_select_single_by_priority() {
        let balancer = LoadBalancer::new();

        let proxies = [
            make_proxy("low-priority", Some(100), 100),
            make_proxy("high-priority", Some(1), 100),
            make_proxy("medium-priority", Some(50), 100),
        ];
        let refs: Vec<_> = proxies.iter().collect();

        let selected = balancer.select_single(None, &refs);
        assert_eq!(selected, Some("high-priority".to_string()));
    }

    #[test]
    fn test_select_single_default_priority() {
        let balancer = LoadBalancer::new();

        let proxies = [
            make_proxy("no-priority", None, 100),
            make_proxy("explicit-priority", Some(50), 100),
        ];
        let refs: Vec<_> = proxies.iter().collect();

        let selected = balancer.select_single(None, &refs);
        assert_eq!(selected, Some("explicit-priority".to_string()));
    }

    #[tokio::test]
    async fn test_round_robin_cycles() {
        let balancer = LoadBalancer::new();
        let state = StateStore::new_for_testing();

        let proxies = [
            make_proxy("a", None, 100),
            make_proxy("b", None, 100),
            make_proxy("c", None, 100),
        ];
        for id in ["a", "b", "c", "a", "b", "c"] {
            assert_eq!(
                balancer
                    .select_round_robin(&proxies, &state)
                    .await
                    .as_deref(),
                Some(id)
            );
        }
        // A shorter pool on reload must wrap an out-of-range cursor.
        assert_eq!(
            balancer
                .select_round_robin(&proxies[..2], &state)
                .await
                .as_deref(),
            Some("a")
        );
        balancer
            .round_robin_cursor
            .store(usize::MAX, Ordering::Relaxed);
        assert_eq!(
            balancer
                .select_round_robin(&proxies, &state)
                .await
                .as_deref(),
            Some("a")
        );
        assert_eq!(balancer.round_robin_cursor.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn round_robin_does_not_starve_healthy_peers_during_recurring_outages() {
        let balancer = LoadBalancer::new();
        let state = StateStore::new_for_testing();
        let proxies =
            ["edge-a", "steady-b", "steady-c", "edge-d"].map(|id| make_proxy(id, None, 100));
        // On even turns all peers qualify. On odd turns only B and C do.
        // A global counter modulo the filtered length routes A,C,C,C forever.
        for turn in 0..40 {
            for id in ["edge-a", "edge-d"] {
                state
                    .record_health_check(id, turn % 2 == 0, None, None, 1)
                    .await;
            }
            let selected = balancer
                .select_proxy(LoadBalanceStrategy::RoundRobin, &proxies, &state, None)
                .await;
            let expected = match turn {
                0 => "edge-a",
                n if n % 2 == 1 => "steady-b",
                _ => "steady-c",
            };
            assert_eq!(selected.as_deref(), Some(expected), "turn {turn}");
        }
        let stats = balancer.get_stats();
        assert_eq!(stats.selections["steady-b"], 20);
        assert_eq!(stats.selections["steady-c"], 19);
        assert_eq!(stats.total, 40);
    }

    #[test]
    fn test_weighted_distribution() {
        let balancer = LoadBalancer::new();

        // Proxy A has weight 3, proxy B has weight 1
        // Total weight = 4
        // Over 4 selections, A should be selected ~3 times, B ~1 time
        let proxies = [make_proxy("a", None, 3), make_proxy("b", None, 1)];

        let mut a_count = 0;
        let mut b_count = 0;
        for _ in 0..4 {
            let selected = balancer.select_weighted(&proxies);
            match selected.as_deref() {
                Some("a") => a_count += 1,
                Some("b") => b_count += 1,
                // ubs:ignore[rust.ownership.panic-macro] — test assertion rejects a selection outside the configured proxy set.
                _ => panic!("Unexpected selection"),
            }
        }

        assert_eq!(a_count, 3);
        assert_eq!(b_count, 1);
    }

    #[test]
    fn weighted_large_equal_weights_serve_both_proxies_immediately() {
        let balancer = LoadBalancer::new();
        let proxies = [
            make_proxy("a", None, u32::MAX),
            make_proxy("b", None, u32::MAX),
        ];
        for _ in 0..6 {
            assert_eq!(balancer.select_weighted(&proxies).as_deref(), Some("a"));
            assert_eq!(balancer.select_weighted(&proxies).as_deref(), Some("b"));
        }
    }

    #[test]
    fn weighted_distribution_is_independent_of_weight_scale() {
        let small = [make_proxy("a", None, 3), make_proxy("b", None, 1)];
        let large = [
            make_proxy("a", None, 3_000_000_000),
            make_proxy("b", None, 1_000_000_000),
        ];
        let small_balancer = LoadBalancer::new();
        let large_balancer = LoadBalancer::new();
        let mut counts = HashMap::new();

        for _ in 0..40 {
            let selected = large_balancer.select_weighted(&large).unwrap();
            assert_eq!(
                Some(&selected),
                small_balancer.select_weighted(&small).as_ref(),
                "multiplying every weight must not change the routing sequence"
            );
            *counts.entry(selected).or_insert(0) += 1;
        }
        assert_eq!(counts.get("a"), Some(&30));
        assert_eq!(counts.get("b"), Some(&10));
    }

    #[test]
    fn near_maximum_weights_do_not_overflow_or_starve() {
        let balancer = LoadBalancer::new();
        let proxies = [
            make_proxy("a", None, u32::MAX),
            make_proxy("b", None, u32::MAX - 1),
            make_proxy("c", None, u32::MAX - 2),
        ];
        let mut counts = HashMap::new();
        for _ in 0..300 {
            *counts
                .entry(balancer.select_weighted(&proxies).unwrap())
                .or_insert(0) += 1;
        }
        assert_eq!(counts.get("a"), Some(&100));
        assert_eq!(counts.get("b"), Some(&100));
        assert_eq!(counts.get("c"), Some(&100));
    }

    #[test]
    fn weighted_schedule_reconciles_membership_weights_and_recovery() {
        let balancer = LoadBalancer::new();
        let mut proxies = [make_proxy("a", None, 3), make_proxy("b", None, 1)];
        assert_eq!(balancer.select_weighted(&proxies).as_deref(), Some("a"));
        // Removing a peer must also remove its scheduling credit. Rejoining
        // starts a new cycle, rather than compensating for unavailable time.
        for _ in 0..8 {
            assert_eq!(
                balancer.select_weighted(&proxies[1..]).as_deref(),
                Some("b")
            );
        }
        assert_eq!(balancer.select_weighted(&proxies).as_deref(), Some("a"));

        proxies[0].weight = 1;
        proxies[1].weight = 3;
        let mut counts = HashMap::new();
        for _ in 0..8 {
            *counts
                .entry(balancer.select_weighted(&proxies).unwrap())
                .or_insert(0) += 1;
        }
        assert_eq!(counts.get("a"), Some(&2));
        assert_eq!(counts.get("b"), Some(&6));

        assert_eq!(balancer.select_weighted(&[]), None);
        assert!(balancer
            .primary_scheduler
            .lock()
            .unwrap()
            .entries
            .is_empty());
    }

    #[test]
    fn weighted_credits_freeze_during_outages_and_reset_on_reconfiguration() {
        let mut schedule = WeightedSchedule::default();
        let mut proxies = [make_proxy("a", None, 1), make_proxy("b", None, 1)];
        assert_eq!(schedule.admit(&proxies, &[0, 1]).as_deref(), Some("a"));
        // B was owed half a turn before losing connectivity. It must not
        // lose that credit or accumulate any additional credit while down.
        let owed = schedule.entries[1].credit;
        for _ in 0..50 {
            assert_eq!(schedule.admit(&proxies, &[]), None);
            assert_eq!(schedule.admit(&proxies, &[0]).as_deref(), Some("a"));
            assert_eq!(schedule.entries[1].credit, owed);
        }
        assert_eq!(schedule.admit(&proxies, &[0, 1]).as_deref(), Some("b"));
        assert_eq!(schedule.admit(&proxies, &[0, 1]).as_deref(), Some("a"));
        proxies[0].weight = 2;
        assert_eq!(schedule.admit(&proxies, &[0, 1]).as_deref(), Some("a"));
        proxies[1].id = "replacement".into();
        assert_eq!(schedule.admit(&proxies, &[0, 1]).as_deref(), Some("a"));
    }

    #[tokio::test]
    async fn weighted_admissions_track_eligible_shares_across_sixty_four_health_subsets() {
        let state = StateStore::new_for_testing();
        let small = LoadBalancer::new();
        let large = LoadBalancer::new();
        let proxies: Vec<_> = (0..8)
            .map(|i| make_proxy(&format!("varying-{i}"), None, if i == 0 { 3 } else { 1 }))
            .collect();
        let mut scaled = proxies.clone();
        for proxy in &mut scaled {
            proxy.weight *= 1_000_000_000;
        }
        // The two steady peers have a 3:1 ratio. The other six cycle
        // through more subsets than fit in the retry cache. 2520 is
        // divisible by every possible healthy weight total (4..=10).
        const TURN: u64 = 2520;
        let mut ideal = [0_u64; 8];
        for mask in (0_u32..64).cycle().take(768) {
            let eligible = |i: usize| i < 2 || mask & (1 << (i - 2)) != 0;
            let total = u64::from(4 + mask.count_ones());
            for (i, proxy) in proxies.iter().enumerate() {
                if eligible(i) {
                    ideal[i] += TURN * u64::from(proxy.weight) / total;
                }
                if i >= 2 {
                    state
                        .record_health_check(&proxy.id, eligible(i), None, None, 1)
                        .await;
                }
            }
            let chosen = small
                .select_proxy(LoadBalanceStrategy::Weighted, &proxies, &state, None)
                .await
                .unwrap();
            let index = proxies.iter().position(|p| p.id == chosen).unwrap();
            assert!(
                eligible(index),
                "selected unavailable {chosen} in {mask:06b}"
            );
            assert_eq!(
                large
                    .select_proxy(LoadBalanceStrategy::Weighted, &scaled, &state, None)
                    .await,
                Some(chosen),
                "weight scaling changed a decision in {mask:06b}"
            );
        }
        let stats = small.get_stats();
        assert_eq!(stats.total, 768);
        for (i, proxy) in proxies.iter().enumerate() {
            let actual = stats.selections[&proxy.id] * TURN;
            assert!(
                actual.abs_diff(ideal[i]) < TURN,
                "unexpected share for {}",
                proxy.id
            );
        }
        let schedule = small.primary_scheduler.lock().unwrap();
        assert_eq!(schedule.entries.len(), proxies.len());
        assert_eq!(
            schedule
                .entries
                .iter()
                .map(|entry| entry.credit)
                .sum::<i128>(),
            0
        );
    }

    #[test]
    fn concurrent_weighted_selections_preserve_proportions() {
        let balancer = LoadBalancer::new();
        let proxies = [
            make_proxy("a", None, 3_000_000_000),
            make_proxy("b", None, 1_000_000_000),
        ];
        let counts = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        let mut counts = [0; 2];
                        for _ in 0..200 {
                            let selected = balancer.select_weighted(&proxies).unwrap();
                            counts[usize::from(selected == "b")] += 1;
                        }
                        counts
                    })
                })
                .collect();
            handles.into_iter().fold([0; 2], |mut counts, handle| {
                let actual = handle.join().expect("weighted selection worker");
                counts[0] += actual[0];
                counts[1] += actual[1];
                counts
            })
        });
        assert_eq!(counts, [1200, 400]);
    }

    #[tokio::test]
    async fn fallback_selection_preserves_primary_schedule_and_shared_statistics() {
        let balancer = LoadBalancer::new();
        let state = StateStore::new_for_testing();
        let proxies = [
            make_proxy("primary-scheduler-a", None, 100),
            make_proxy("primary-scheduler-b", None, 100),
        ];
        assert_eq!(
            balancer
                .select_proxy(LoadBalanceStrategy::Weighted, &proxies, &state, None)
                .await
                .as_deref(),
            Some("primary-scheduler-a")
        );
        assert_eq!(
            balancer
                .select_fallback_proxy(LoadBalanceStrategy::Weighted, &proxies[1..], &state)
                .await
                .as_deref(),
            Some("primary-scheduler-b")
        );
        assert_eq!(
            balancer
                .select_proxy(LoadBalanceStrategy::Weighted, &proxies, &state, None)
                .await
                .as_deref(),
            Some("primary-scheduler-b"),
            "a fallback subset must not restart the primary scheduling cycle"
        );
        let stats = balancer.get_stats();
        assert_eq!(stats.total, 3);
        assert_eq!(stats.selections.get("primary-scheduler-a"), Some(&1));
        assert_eq!(stats.selections.get("primary-scheduler-b"), Some(&2));
    }

    #[tokio::test]
    async fn recurring_fallbacks_distribute_across_backups() {
        let state = StateStore::new_for_testing();
        let proxies = [
            make_proxy("failed-primary", None, 90),
            make_proxy("backup-heavy", None, 9),
            make_proxy("backup-light", None, 1),
        ];
        for (strategy, expected) in [
            (LoadBalanceStrategy::Weighted, [18, 2]),
            (LoadBalanceStrategy::RoundRobin, [10, 10]),
        ] {
            let balancer = LoadBalancer::new();
            let mut counts = [0; 2];
            for _ in 0..20 {
                let selected = balancer
                    .select_fallback_proxy(strategy, &proxies[1..], &state)
                    .await
                    .unwrap();
                counts[usize::from(selected == "backup-light")] += 1;
                assert_eq!(
                    balancer.select_fallback_proxy(strategy, &[], &state).await,
                    None,
                    "an exhausted connection must not invalidate other fallback schedules"
                );
            }
            assert_eq!(counts, expected, "fallback strategy {strategy:?}");
            assert_eq!(balancer.get_stats().total, 20);
            assert_eq!(
                balancer
                    .select_proxy(strategy, &proxies, &state, None)
                    .await
                    .as_deref(),
                Some("failed-primary"),
                "fallback traffic must not advance the primary schedule"
            );
        }
    }

    #[tokio::test]
    async fn cascading_failures_preserve_each_fallback_subset_schedule() {
        let state = StateStore::new_for_testing();
        let proxies = [
            make_proxy("failed-backup", None, 9),
            make_proxy("usable-a", None, 1),
            make_proxy("usable-b", None, 1),
        ];
        for strategy in [
            LoadBalanceStrategy::Weighted,
            LoadBalanceStrategy::RoundRobin,
        ] {
            let balancer = LoadBalancer::new();
            let mut surviving_counts = [0; 2];
            for _ in 0..20 {
                // A prior failed primary leaves this candidate set. If its
                // selection also fails, the same connection sees a smaller
                // set; the next connection restores the larger one again.
                balancer
                    .select_fallback_proxy(strategy, &proxies, &state)
                    .await;
                let selected = balancer
                    .select_fallback_proxy(strategy, &proxies[1..], &state)
                    .await
                    .unwrap();
                surviving_counts[usize::from(selected == "usable-b")] += 1;
            }
            assert_eq!(surviving_counts, [10, 10], "strategy {strategy:?}");
        }
    }

    #[tokio::test]
    async fn fallback_subset_cache_has_a_fixed_bound() {
        let state = StateStore::new_for_testing();
        let balancer = LoadBalancer::new();
        for index in 0..100 {
            let proxies = [make_proxy(&format!("replacement-{index}"), None, 1)];
            assert!(balancer
                .select_fallback_proxy(LoadBalanceStrategy::Weighted, &proxies, &state)
                .await
                .is_some());
        }
        assert_eq!(
            balancer.fallback_scheduler.schedules.lock().unwrap().len(),
            32
        );
    }

    #[tokio::test]
    async fn least_latency_starts_without_samples_and_excludes_invalid_samples() {
        let balancer = LoadBalancer::new();
        let proxies = [make_proxy("a", None, 100), make_proxy("b", None, 100)];
        let state = StateStore::new_for_testing();
        assert_eq!(
            balancer
                .select_proxy(LoadBalanceStrategy::LeastLatency, &proxies, &state, None)
                .await
                .as_deref(),
            Some("a")
        );
        state
            .record_health_check("b", true, Some(f64::MAX), None, 1)
            .await;
        assert_eq!(
            balancer
                .select_proxy(LoadBalanceStrategy::LeastLatency, &proxies, &state, None)
                .await
                .as_deref(),
            Some("b")
        );
        for invalid in [f64::NAN, f64::INFINITY, -1.0] {
            let state = StateStore::new_for_testing();
            state
                .record_health_check("a", true, Some(invalid), None, 1)
                .await;
            state
                .record_health_check("b", true, Some(10.0), None, 1)
                .await;
            assert_eq!(
                balancer
                    .select_proxy(LoadBalanceStrategy::LeastLatency, &proxies, &state, None)
                    .await
                    .as_deref(),
                Some("b")
            );
        }
        let state = StateStore::new_for_testing();
        state
            .record_health_check("a", true, Some(10.0), None, 1)
            .await;
        state
            .record_health_check("b", true, Some(10.0), None, 1)
            .await;
        assert_eq!(
            balancer
                .select_proxy(LoadBalanceStrategy::LeastLatency, &proxies, &state, None)
                .await
                .as_deref(),
            Some("a")
        );
        state
            .record_health_check("a", false, None, Some("unavailable".into()), 1)
            .await;
        assert_eq!(
            balancer
                .select_proxy(LoadBalanceStrategy::LeastLatency, &proxies, &state, None)
                .await
                .as_deref(),
            Some("b")
        );
    }

    #[tokio::test]
    async fn least_latency_tracks_slowdown_and_recovery_after_long_fast_history() {
        let balancer = LoadBalancer::new();
        let proxies = [
            make_proxy("latency-changing", None, 100),
            make_proxy("latency-steady", None, 100),
        ];
        let state = StateStore::new_for_testing();
        for _ in 0..1000 {
            state.record_ping("latency-changing", 10.0).await;
        }
        state
            .record_health_check("latency-steady", true, Some(100.0), None, 1)
            .await;
        let admitted = state.routing_snapshot().await;
        assert_eq!(
            balancer
                .select_proxy(LoadBalanceStrategy::LeastLatency, &proxies, &state, None)
                .await
                .as_deref(),
            Some("latency-changing")
        );

        for _ in 0..8 {
            state
                .record_health_check("latency-changing", true, Some(1000.0), None, 1)
                .await;
        }
        let history = state.get_all_stats().await;
        assert!(history["latency-changing"].ping_avg_ms < history["latency-steady"].ping_avg_ms);
        assert_eq!(
            balancer
                .select_proxy(LoadBalanceStrategy::LeastLatency, &proxies, &state, None)
                .await
                .as_deref(),
            Some("latency-steady"),
            "old fast samples must not keep new connections on a now-slow proxy"
        );
        assert_eq!(
            balancer
                .select_proxy(LoadBalanceStrategy::LeastLatency, &proxies, &admitted, None)
                .await
                .as_deref(),
            Some("latency-changing"),
            "an admitted connection retains its observation generation"
        );

        for _ in 0..8 {
            state.record_ping("latency-changing", 10.0).await;
        }
        assert_eq!(
            balancer
                .select_fallback_proxy(LoadBalanceStrategy::LeastLatency, &proxies, &state)
                .await
                .as_deref(),
            Some("latency-changing"),
            "recovery updates fallback selection as well as primary selection"
        );
        state
            .invalidate_observations(&["latency-changing".into()])
            .await;
        assert_eq!(
            balancer
                .select_proxy(LoadBalanceStrategy::LeastLatency, &proxies, &state, None)
                .await
                .as_deref(),
            Some("latency-steady"),
            "a replacement endpoint cannot inherit its predecessor's latency"
        );
    }

    #[test]
    fn test_weighted_zero_weight_skipped() {
        let balancer = LoadBalancer::new();

        let proxies = [
            make_proxy("zero", None, 0),
            make_proxy("nonzero", None, 100),
        ];
        // Zero-weight proxy should never be selected
        for _ in 0..10 {
            let selected = balancer.select_weighted(&proxies);
            assert_eq!(selected, Some("nonzero".to_string()));
        }
    }

    #[test]
    fn test_weighted_all_zero_fallback() {
        let balancer = LoadBalancer::new();

        let proxies = [make_proxy("zero1", None, 0), make_proxy("zero2", None, 0)];
        // Should fall back to first proxy when all weights are zero
        let selected = balancer.select_weighted(&proxies);
        assert_eq!(selected, Some("zero1".to_string()));
    }

    #[tokio::test]
    async fn weighted_health_filtering_cannot_revive_disabled_proxies() {
        let balancer = LoadBalancer::new();
        let state = StateStore::new_for_testing();
        let mut proxies = [
            make_proxy("weighted-outage-primary", None, 100),
            make_proxy("weighted-outage-backup", None, 1),
            make_proxy("weighted-outage-disabled", None, 0),
        ];
        for proxy in &proxies[..2] {
            state
                .record_health_check(&proxy.id, false, None, Some("outage".into()), 1)
                .await;
        }
        // Neither an unknown nor a freshly healthy disabled peer can turn an
        // outage of the positive-weight set into the all-zero fallback.
        for healthy_disabled in [false, true] {
            if healthy_disabled {
                state
                    .record_health_check(&proxies[2].id, true, Some(1.0), None, 1)
                    .await;
            }
            assert_eq!(
                balancer
                    .select_proxy(LoadBalanceStrategy::Weighted, &proxies, &state, None)
                    .await,
                None
            );
            assert_eq!(
                balancer
                    .select_fallback_proxy(LoadBalanceStrategy::Weighted, &proxies, &state)
                    .await,
                None
            );
        }
        assert_eq!(balancer.get_stats().total, 0);

        state
            .record_health_check(&proxies[1].id, true, Some(10.0), None, 1)
            .await;
        assert_eq!(
            balancer
                .select_proxy(LoadBalanceStrategy::Weighted, &proxies, &state, None)
                .await
                .as_deref(),
            Some("weighted-outage-backup")
        );

        // Zero weights do not disable other strategies. Preserve the explicit
        // all-zero configuration contract as well: first healthy/unknown wins.
        state
            .record_health_check(&proxies[1].id, false, None, Some("outage".into()), 1)
            .await;
        assert_eq!(
            balancer
                .select_proxy(LoadBalanceStrategy::RoundRobin, &proxies, &state, None)
                .await
                .as_deref(),
            Some("weighted-outage-disabled")
        );
        proxies[0].weight = 0;
        proxies[1].weight = 0;
        assert_eq!(
            balancer
                .select_proxy(LoadBalanceStrategy::Weighted, &proxies, &state, None)
                .await
                .as_deref(),
            Some("weighted-outage-disabled")
        );
    }

    #[tokio::test]
    async fn test_empty_proxies() {
        let balancer = LoadBalancer::new();
        let state = StateStore::new_for_testing();
        let refs: Vec<&ProxyConfig> = vec![];

        assert_eq!(balancer.select_single(None, &refs), None);
        assert_eq!(balancer.select_round_robin(&[], &state).await, None);
        assert_eq!(balancer.select_weighted(&[]), None);
    }

    #[test]
    fn test_selection_stats_tracking() {
        let balancer = LoadBalancer::new();

        // Initial stats should be empty
        let stats = balancer.get_stats();
        assert_eq!(stats.total, 0);
        assert!(stats.selections.is_empty());

        // Record some selections
        balancer.record_selection("proxy-a");
        balancer.record_selection("proxy-a");
        balancer.record_selection("proxy-b");

        let stats = balancer.get_stats();
        assert_eq!(stats.total, 3);
        assert_eq!(stats.selections.get("proxy-a"), Some(&2));
        assert_eq!(stats.selections.get("proxy-b"), Some(&1));

        // Check percentages
        assert!((stats.percentage("proxy-a") - 66.67).abs() < 0.1);
        assert!((stats.percentage("proxy-b") - 33.33).abs() < 0.1);
        assert_eq!(stats.percentage("proxy-c"), 0.0); // Non-existent
    }

    #[test]
    fn test_selection_stats_percentage_zero_total() {
        let stats = SelectionStats {
            selections: HashMap::new(),
            total: 0,
        };

        // Should return 0.0 when total is 0, not panic
        assert_eq!(stats.percentage("any"), 0.0);
    }

    #[tokio::test]
    async fn actual_round_robin_decisions_are_visible_in_exported_metrics() {
        crate::metrics::init_metrics().expect("register metrics");
        let balancer = LoadBalancer::new();
        let state = StateStore::new_for_testing();
        let proxies = [
            make_proxy("lb-export-a", None, 100),
            make_proxy("lb-export-b", None, 100),
        ];
        for expected in ["lb-export-a", "lb-export-b", "lb-export-a"] {
            assert_eq!(
                balancer
                    .select_proxy(LoadBalanceStrategy::RoundRobin, &proxies, &state, None)
                    .await
                    .as_deref(),
                Some(expected)
            );
        }
        let stats = balancer.get_stats();
        assert_eq!(stats.total, 3);
        assert_eq!(stats.selections.get("lb-export-a"), Some(&2));
        assert_eq!(stats.selections.get("lb-export-b"), Some(&1));
        let exported = crate::metrics::encode_metrics();
        assert!(exported.contains("rust_proxy_proxy_selections_total{proxy=\"lb-export-a\"} 2"));
        assert!(exported.contains("rust_proxy_proxy_selections_total{proxy=\"lb-export-b\"} 1"));
    }

    #[tokio::test]
    async fn test_least_latency_selects_fastest() {
        use crate::state::StateStore;

        let balancer = LoadBalancer::new();
        let state = StateStore::new_for_testing();

        // Set up latencies: proxy-b has lowest latency
        state
            .record_health_check("proxy-a", true, Some(100.0), None, 3)
            .await;
        state
            .record_health_check("proxy-b", true, Some(50.0), None, 3)
            .await;
        state
            .record_health_check("proxy-c", true, Some(150.0), None, 3)
            .await;

        let proxies = [
            make_proxy("proxy-a", None, 100),
            make_proxy("proxy-b", None, 100),
            make_proxy("proxy-c", None, 100),
        ];
        let refs: Vec<_> = proxies.iter().collect();

        let selected = balancer.select_least_latency(&refs, &state).await;
        assert_eq!(selected, Some("proxy-b".to_string()));
    }

    #[tokio::test]
    async fn test_least_latency_unknown_latency_treated_as_max() {
        use crate::state::StateStore;

        let balancer = LoadBalancer::new();
        let state = StateStore::new_for_testing();

        // Only proxy-a has known latency
        state
            .record_health_check("proxy-a", true, Some(100.0), None, 3)
            .await;
        // proxy-b has no latency recorded

        let proxies = [
            make_proxy("proxy-a", None, 100),
            make_proxy("proxy-b", None, 100),
        ];
        let refs: Vec<_> = proxies.iter().collect();

        // proxy-a should be selected since proxy-b has no latency data (treated as MAX)
        let selected = balancer.select_least_latency(&refs, &state).await;
        assert_eq!(selected, Some("proxy-a".to_string()));
    }

    #[tokio::test]
    async fn test_select_proxy_filters_unhealthy() {
        use crate::state::StateStore;

        let balancer = LoadBalancer::new();
        let state = StateStore::new_for_testing();

        // proxy-a is healthy, proxy-b is unhealthy (3 failures)
        state
            .record_health_check("proxy-a", true, Some(100.0), None, 3)
            .await;
        for _ in 0..3 {
            state
                .record_health_check(
                    "proxy-b",
                    false,
                    None,
                    Some("connection refused".to_string()),
                    3,
                )
                .await;
        }

        let proxies = [
            make_proxy("proxy-a", None, 100),
            make_proxy("proxy-b", Some(1), 100), // Higher priority but unhealthy
        ];

        // With Single strategy, should select proxy-a since proxy-b is unhealthy
        let selected = balancer
            .select_proxy(LoadBalanceStrategy::Single, &proxies, &state, None)
            .await;
        assert_eq!(selected, Some("proxy-a".to_string()));
    }

    #[tokio::test]
    async fn test_select_proxy_returns_none_when_all_unhealthy() {
        use crate::state::StateStore;

        let balancer = LoadBalancer::new();
        let state = StateStore::new_for_testing();

        // Both proxies unhealthy
        for _ in 0..3 {
            state
                .record_health_check(
                    "proxy-a",
                    false,
                    None,
                    Some("connection refused".to_string()),
                    3,
                )
                .await;
            state
                .record_health_check("proxy-b", false, None, Some("timeout".to_string()), 3)
                .await;
        }

        let proxies = [
            make_proxy("proxy-a", None, 100),
            make_proxy("proxy-b", None, 100),
        ];

        let selected = balancer
            .select_proxy(LoadBalanceStrategy::RoundRobin, &proxies, &state, None)
            .await;
        assert_eq!(selected, None);
    }

    #[tokio::test]
    async fn test_select_proxy_includes_unknown_status() {
        use crate::state::StateStore;

        let balancer = LoadBalancer::new();
        let state = StateStore::new_for_testing();

        // No health checks recorded - status is Unknown
        let proxies = [make_proxy("proxy-a", None, 100)];

        // Unknown status should be treated as eligible (select_proxy includes it)
        let selected = balancer
            .select_proxy(LoadBalanceStrategy::Single, &proxies, &state, None)
            .await;
        assert_eq!(selected, Some("proxy-a".to_string()));
    }

    #[tokio::test]
    async fn test_round_robin_skips_unhealthy() {
        use crate::state::StateStore;

        let balancer = LoadBalancer::new();
        let state = StateStore::new_for_testing();

        // proxy-a and proxy-c healthy, proxy-b unhealthy
        state
            .record_health_check("proxy-a", true, Some(50.0), None, 3)
            .await;
        for _ in 0..3 {
            state
                .record_health_check("proxy-b", false, None, Some("refused".to_string()), 3)
                .await;
        }
        state
            .record_health_check("proxy-c", true, Some(50.0), None, 3)
            .await;

        let proxies = [
            make_proxy("proxy-a", None, 100),
            make_proxy("proxy-b", None, 100),
            make_proxy("proxy-c", None, 100),
        ];

        // Round robin should only cycle through proxy-a and proxy-c
        let s1 = balancer
            .select_proxy(LoadBalanceStrategy::RoundRobin, &proxies, &state, None)
            .await;
        let s2 = balancer
            .select_proxy(LoadBalanceStrategy::RoundRobin, &proxies, &state, None)
            .await;
        let s3 = balancer
            .select_proxy(LoadBalanceStrategy::RoundRobin, &proxies, &state, None)
            .await;

        assert_eq!(s1, Some("proxy-a".to_string()));
        assert_eq!(s2, Some("proxy-c".to_string()));
        assert_eq!(s3, Some("proxy-a".to_string())); // cycles back
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_concurrent_round_robin() {
        use crate::state::StateStore;
        use std::sync::Arc;

        let balancer = Arc::new(LoadBalancer::new());
        let state = Arc::new(StateStore::new_for_testing());

        // Set up 3 healthy proxies
        for id in ["proxy-a", "proxy-b", "proxy-c"] {
            state
                .record_health_check(id, true, Some(50.0), None, 3)
                .await;
        }

        let proxies = Arc::new([
            make_proxy("proxy-a", None, 100),
            make_proxy("proxy-b", None, 100),
            make_proxy("proxy-c", None, 100),
        ]);

        // Spawn 99 concurrent selections (divisible by 3 for even distribution check)
        let handles: Vec<_> = (0..99)
            .map(|_| {
                let balancer = balancer.clone();
                let state = state.clone();
                let proxies = proxies.clone();
                tokio::spawn(async move {
                    balancer
                        .select_proxy(LoadBalanceStrategy::RoundRobin, &proxies[..], &state, None)
                        .await
                })
            })
            .collect();

        let results: Vec<String> = futures::future::join_all(handles)
            .await
            .into_iter()
            .filter_map(|r| r.ok().flatten())
            .collect();

        // All results should be valid proxy IDs
        assert_eq!(results.len(), 99);
        for r in &results {
            assert!(
                r == "proxy-a" || r == "proxy-b" || r == "proxy-c",
                "Unexpected proxy: {}",
                r
            );
        }

        // Each proxy should be selected approximately equally (33 times each)
        let mut counts: HashMap<&str, usize> = HashMap::new();
        for r in &results {
            *counts.entry(r.as_str()).or_insert(0) += 1;
        }

        // With 99 selections across 3 proxies, each should get exactly 33
        // (deterministic round-robin)
        assert_eq!(counts.get("proxy-a"), Some(&33));
        assert_eq!(counts.get("proxy-b"), Some(&33));
        assert_eq!(counts.get("proxy-c"), Some(&33));
    }

    #[tokio::test]
    async fn test_single_proxy_always_selected() {
        let balancer = LoadBalancer::new();
        let state = StateStore::new_for_testing();
        let proxies = [make_proxy("only-one", None, 100)];
        let refs: Vec<_> = proxies.iter().collect();

        // Single proxy should always be selected regardless of strategy
        for _ in 0..5 {
            assert_eq!(
                balancer.select_single(None, &refs),
                Some("only-one".to_string())
            );
            assert_eq!(
                balancer.select_round_robin(&proxies, &state).await,
                Some("only-one".to_string())
            );
            assert_eq!(
                balancer.select_weighted(&proxies),
                Some("only-one".to_string())
            );
        }
    }

    #[test]
    fn test_select_single_preferred_healthy_wins_over_priority() {
        // Change A(a): the effective-proxy preference must beat static
        // priority when the preferred proxy is healthy. Old code had no
        // preferred parameter at all, so priority 1 always won and manual
        // activate / health-loop failover could never steer routing.
        let balancer = LoadBalancer::new();

        let proxies = [
            make_proxy("high-priority", Some(1), 100),
            make_proxy("preferred", Some(200), 100),
        ];
        let refs: Vec<_> = proxies.iter().collect();

        assert_eq!(
            balancer.select_single(Some("preferred"), &refs),
            Some("preferred".to_string())
        );
    }

    #[test]
    fn test_select_single_ignores_unhealthy_preferred() {
        // Change A(b): a preferred ID absent from the healthy set must be
        // ignored. Planted negative: an implementation that returned
        // `preferred` regardless of health would yield "dead" here and fail.
        let balancer = LoadBalancer::new();

        let proxies = [
            make_proxy("high-priority", Some(1), 100),
            make_proxy("backup", Some(50), 100),
        ];
        let refs: Vec<_> = proxies.iter().collect();

        assert_eq!(
            balancer.select_single(Some("dead"), &refs),
            Some("high-priority".to_string())
        );
    }

    #[tokio::test]
    async fn test_select_proxy_preferred_unhealthy_falls_back_to_priority() {
        use crate::state::StateStore;

        // End-to-end through select_proxy: the preferred proxy is marked
        // unhealthy by health checks, so it is filtered out before Single
        // selection and the next-priority healthy peer is used. Planted
        // negative: selecting the unhealthy-but-preferred proxy fails this.
        let balancer = LoadBalancer::new();
        let state = StateStore::new_for_testing();

        state
            .record_health_check("healthy", true, Some(50.0), None, 3)
            .await;
        for _ in 0..3 {
            state
                .record_health_check(
                    "preferred",
                    false,
                    None,
                    Some("connection refused".to_string()),
                    3,
                )
                .await;
        }

        let proxies = [
            make_proxy("healthy", Some(10), 100),
            make_proxy("preferred", Some(1), 100), // best priority but unhealthy
        ];

        let selected = balancer
            .select_proxy(
                LoadBalanceStrategy::Single,
                &proxies,
                &state,
                Some("preferred"),
            )
            .await;
        assert_eq!(selected, Some("healthy".to_string()));
    }

    #[tokio::test]
    async fn test_select_proxy_preferred_healthy_wins_end_to_end() {
        use crate::state::StateStore;

        // Failover scenario: the health loop failed traffic over to a proxy
        // with worse static priority; while it is healthy it must keep
        // winning. Old code always reverted to priority 1 immediately.
        let balancer = LoadBalancer::new();
        let state = StateStore::new_for_testing();

        state
            .record_health_check("primary", true, Some(50.0), None, 3)
            .await;
        state
            .record_health_check("failover", true, Some(50.0), None, 3)
            .await;

        let proxies = [
            make_proxy("primary", Some(1), 100),
            make_proxy("failover", Some(2), 100),
        ];

        let selected = balancer
            .select_proxy(
                LoadBalanceStrategy::Single,
                &proxies,
                &state,
                Some("failover"),
            )
            .await;
        assert_eq!(selected, Some("failover".to_string()));
    }

    #[test]
    fn test_select_single_none_preserves_priority_tiebreak() {
        // Change A(c): passing None must reproduce the legacy behavior
        // exactly, including first-encountered-wins on equal priority.
        let balancer = LoadBalancer::new();

        let proxies = [
            make_proxy("first", Some(100), 100),
            make_proxy("second", Some(100), 100),
            make_proxy("third", None, 100),
        ];
        let refs: Vec<_> = proxies.iter().collect();

        assert_eq!(
            balancer.select_single(None, &refs),
            Some("first".to_string())
        );
    }

    #[tokio::test]
    async fn test_round_robin_ignores_preferred() {
        use crate::state::StateStore;

        // Change A(d): non-Single strategies deliberately ignore the
        // preference hint, so RoundRobin distribution stays even even when a
        // preference exists. A naive shared-path implementation of the hint
        // would pin every selection onto "proxy-b" and fail this cycle.
        let balancer = LoadBalancer::new();
        let state = StateStore::new_for_testing();

        for id in ["proxy-a", "proxy-b"] {
            state
                .record_health_check(id, true, Some(50.0), None, 3)
                .await;
        }

        let proxies = [
            make_proxy("proxy-a", None, 100),
            make_proxy("proxy-b", None, 100),
        ];

        let s1 = balancer
            .select_proxy(
                LoadBalanceStrategy::RoundRobin,
                &proxies,
                &state,
                Some("proxy-b"),
            )
            .await;
        let s2 = balancer
            .select_proxy(
                LoadBalanceStrategy::RoundRobin,
                &proxies,
                &state,
                Some("proxy-b"),
            )
            .await;
        let s3 = balancer
            .select_proxy(
                LoadBalanceStrategy::RoundRobin,
                &proxies,
                &state,
                Some("proxy-b"),
            )
            .await;

        assert_eq!(s1, Some("proxy-a".to_string()));
        assert_eq!(s2, Some("proxy-b".to_string()));
        assert_eq!(s3, Some("proxy-a".to_string()));
    }
}
