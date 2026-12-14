//! Immutable address provenance for a successfully applied routing generation.
//!
//! This inventory records the daemon's published intent after the kernel
//! transaction succeeds. A caller must still distinguish it from a fresh
//! inspection of the current kernel rules.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::Ipv4Addr;

/// The clocks at which a source actually produced its successful answer.
/// Carry these through discovery and publication: waiting for other sources
/// or a writer lock must not make an older answer eligible for longer recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SourceObservation {
    pub at: DateTime<Utc>,
    pub boot_nanos: Option<u64>,
    pub monotonic: std::time::Instant,
}

impl SourceObservation {
    pub(crate) fn now() -> Self {
        // Sample monotonic clocks first; sampling delays can only make their
        // proven ages older than the subsequently captured wall-clock time.
        let monotonic = std::time::Instant::now();
        let boot_nanos = crate::state::boot_time_nanos().ok();
        Self {
            at: Utc::now(),
            boot_nanos,
            monotonic,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteSourceKind {
    Dns,
    Provider,
    Upstream,
    System,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteSourceInventory {
    pub source: String,
    pub kind: RouteSourceKind,
    /// Sorted IPv4 addresses or CIDRs from this source's last good refresh.
    pub entries: Vec<String>,
    pub last_success_at: Option<DateTime<Utc>>,
    pub stale: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppliedRouteInventory {
    pub sources: Vec<RouteSourceInventory>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteInventorySummary {
    pub dns_entries: usize,
    pub provider_entries: usize,
    pub upstream_exclusion_entries: usize,
    pub system_exclusion_entries: usize,
    /// Distinct address/CIDR entries, not the number of addresses they cover.
    pub distinct_target_entries: usize,
    pub stale_sources: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteMatch {
    pub source: String,
    pub kind: RouteSourceKind,
    pub entry: String,
    pub last_success_at: Option<DateTime<Utc>>,
    pub stale: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressRoute {
    pub address: Ipv4Addr,
    pub would_proxy: bool,
    pub matches: Vec<RouteMatch>,
    pub exclusions: Vec<RouteMatch>,
}

impl AppliedRouteInventory {
    pub fn summary(&self) -> RouteInventorySummary {
        let mut summary = RouteInventorySummary {
            dns_entries: 0,
            provider_entries: 0,
            upstream_exclusion_entries: 0,
            system_exclusion_entries: 0,
            distinct_target_entries: 0,
            stale_sources: 0,
        };
        let mut target_entries = HashSet::new();
        for source in &self.sources {
            match source.kind {
                RouteSourceKind::Dns => summary.dns_entries += source.entries.len(),
                RouteSourceKind::Provider => summary.provider_entries += source.entries.len(),
                RouteSourceKind::Upstream => {
                    summary.upstream_exclusion_entries += source.entries.len();
                }
                RouteSourceKind::System => {
                    summary.system_exclusion_entries += source.entries.len();
                }
            }
            if matches!(
                source.kind,
                RouteSourceKind::Dns | RouteSourceKind::Provider
            ) {
                target_entries.extend(source.entries.iter().map(|entry| canonical_member(entry)));
            }
            summary.stale_sources += usize::from(source.stale);
        }
        summary.distinct_target_entries = target_entries.len();
        summary
    }

    pub fn inspect(&self, addresses: &[Ipv4Addr]) -> Vec<AddressRoute> {
        let mut addresses = addresses.to_vec();
        addresses.sort_unstable();
        addresses.dedup();
        addresses
            .into_iter()
            .map(|address| {
                let mut matches = Vec::new();
                let mut exclusions = Vec::new();
                for source in &self.sources {
                    for entry in &source.entries {
                        if !matches_entry(address, entry) {
                            continue;
                        }
                        let matched = RouteMatch {
                            source: source.source.clone(),
                            kind: source.kind,
                            entry: entry.clone(),
                            last_success_at: source.last_success_at,
                            stale: source.stale,
                        };
                        if matches!(
                            source.kind,
                            RouteSourceKind::Upstream | RouteSourceKind::System
                        ) {
                            exclusions.push(matched);
                        } else {
                            matches.push(matched);
                        }
                    }
                }
                let order = |left: &RouteMatch, right: &RouteMatch| {
                    left.source
                        .cmp(&right.source)
                        .then_with(|| left.entry.cmp(&right.entry))
                };
                matches.sort_by(order);
                exclusions.sort_by(order);
                AddressRoute {
                    address,
                    would_proxy: !matches.is_empty() && exclusions.is_empty(),
                    matches,
                    exclusions,
                }
            })
            .collect()
    }
}

/// The kernel represents a host and its /32 network as one set member.
pub(crate) fn canonical_member(entry: &str) -> &str {
    entry.strip_suffix("/32").unwrap_or(entry)
}

pub(crate) fn equivalent_route_entries(left: &HashSet<String>, right: &HashSet<String>) -> bool {
    fn canonical_set(entries: &HashSet<String>) -> HashSet<&str> {
        entries
            .iter()
            .map(|entry| canonical_member(entry))
            .collect()
    }
    left == right || canonical_set(left) == canonical_set(right)
}

/// Match the same IPv4 address/network forms accepted by the routing set.
/// Invalid entries never broaden a prediction.
pub fn matches_entry(address: Ipv4Addr, entry: &str) -> bool {
    if let Some((network, prefix)) = entry.split_once('/') {
        let (Ok(network), Ok(prefix)) = (network.parse::<Ipv4Addr>(), prefix.parse::<u8>()) else {
            return false;
        };
        if !(1..=32).contains(&prefix) {
            return false;
        }
        let mask = u32::MAX << (32 - prefix);
        u32::from(address) & mask == u32::from(network) & mask
    } else {
        entry
            .parse::<Ipv4Addr>()
            .is_ok_and(|candidate| address == candidate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(
        name: &str,
        kind: RouteSourceKind,
        entries: &[&str],
        stale: bool,
    ) -> RouteSourceInventory {
        RouteSourceInventory {
            source: name.into(),
            kind,
            entries: entries.iter().map(|entry| (*entry).into()).collect(),
            last_success_at: Some(Utc::now()),
            stale,
        }
    }

    #[test]
    fn shared_addresses_provider_ranges_and_upstream_exclusions_keep_their_provenance() {
        let inventory = AppliedRouteInventory {
            sources: vec![
                source(
                    "dns:listed.invalid",
                    RouteSourceKind::Dns,
                    &["192.0.2.7"],
                    false,
                ),
                source(
                    "provider:aws",
                    RouteSourceKind::Provider,
                    &["203.0.113.0/24"],
                    true,
                ),
                source(
                    "upstream:proxy.invalid",
                    RouteSourceKind::Upstream,
                    &["203.0.113.9"],
                    false,
                ),
            ],
        };
        let reports = inventory.inspect(&[
            "203.0.113.9".parse().unwrap(),
            "192.0.2.7".parse().unwrap(),
            "203.0.113.8".parse().unwrap(),
            "198.51.100.1".parse().unwrap(),
            "192.0.2.7".parse().unwrap(),
        ]);
        assert_eq!(reports.len(), 4);
        let shared = reports
            .iter()
            .find(|report| report.address.to_string() == "192.0.2.7")
            .unwrap();
        assert!(
            shared.would_proxy,
            "matching is by address, independent of the queried hostname"
        );
        assert_eq!(shared.matches[0].source, "dns:listed.invalid");
        let provider = reports
            .iter()
            .find(|report| report.address.to_string() == "203.0.113.8")
            .unwrap();
        assert!(provider.would_proxy);
        assert!(
            provider.matches[0].stale,
            "retained last-good coverage must remain visible"
        );
        let excluded = reports
            .iter()
            .find(|report| report.address.to_string() == "203.0.113.9")
            .unwrap();
        assert!(!excluded.would_proxy);
        assert_eq!(excluded.matches[0].source, "provider:aws");
        assert_eq!(excluded.exclusions[0].source, "upstream:proxy.invalid");
        let direct = reports
            .iter()
            .find(|report| report.address.to_string() == "198.51.100.1")
            .unwrap();
        assert!(!direct.would_proxy);
        assert!(direct.matches.is_empty());
    }

    #[test]
    fn summary_separates_dns_provider_and_exclusion_entries_without_counting_cidr_hosts() {
        let inventory = AppliedRouteInventory {
            sources: vec![
                source(
                    "dns:first.invalid",
                    RouteSourceKind::Dns,
                    &["192.0.2.7"],
                    false,
                ),
                source(
                    "dns:second.invalid",
                    RouteSourceKind::Dns,
                    &["192.0.2.7/32"],
                    true,
                ),
                source(
                    "provider:aws",
                    RouteSourceKind::Provider,
                    &["203.0.113.0/24"],
                    false,
                ),
                source(
                    "upstream:proxy.invalid",
                    RouteSourceKind::Upstream,
                    &["203.0.113.9"],
                    false,
                ),
            ],
        };
        assert_eq!(
            inventory.summary(),
            RouteInventorySummary {
                dns_entries: 2,
                provider_entries: 1,
                upstream_exclusion_entries: 1,
                system_exclusion_entries: 0,
                distinct_target_entries: 2,
                stale_sources: 1,
            }
        );
    }

    #[test]
    fn fixed_loopback_exclusion_wins_even_when_a_target_or_provider_matches() {
        let inventory = AppliedRouteInventory {
            sources: vec![
                source(
                    "dns:local.invalid",
                    RouteSourceKind::Dns,
                    &["127.0.0.1"],
                    false,
                ),
                source(
                    "system:loopback",
                    RouteSourceKind::System,
                    &[crate::iptables::LOOPBACK_EXCLUSION],
                    false,
                ),
            ],
        };
        let reports = inventory.inspect(&["127.0.0.1".parse().unwrap()]);
        assert!(!reports[0].would_proxy);
        assert_eq!(reports[0].matches.len(), 1);
        assert_eq!(reports[0].exclusions[0].source, "system:loopback");
        assert_eq!(inventory.summary().system_exclusion_entries, 1);
        assert_eq!(inventory.summary().upstream_exclusion_entries, 0);
    }

    #[test]
    fn address_matching_handles_prefix_boundaries_and_rejects_invalid_entries() {
        let address = "192.0.2.7".parse().unwrap();
        assert!(matches_entry(address, "192.0.2.7"));
        assert!(matches_entry(address, "192.0.2.7/32"));
        assert!(matches_entry(address, "192.0.2.0/24"));
        for entry in [
            "0.0.0.0/0",
            "192.0.2.8",
            "198.51.100.0/24",
            "192.0.2.7/33",
            "::/0",
            "bad",
            "192.0.2.7/24/1",
        ] {
            assert!(
                !matches_entry(address, entry),
                "invalid or nonmatching entry: {entry}"
            );
        }
    }
}
