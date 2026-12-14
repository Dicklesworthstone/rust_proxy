use crate::config::{
    AppConfig, DegradationPolicy, LoadBalanceStrategy, ProxyConfig, Settings, TargetSpec,
};
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Severity level for validation results
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum ValidationSeverity {
    Error,
    Warning,
    Info,
}

/// A single validation result
#[derive(Debug, Clone)]
pub struct ValidationResult {
    pub severity: ValidationSeverity,
    pub category: &'static str,
    pub id: Option<String>,
    pub message: String,
    pub suggestion: Option<String>,
}

impl ValidationResult {
    pub fn error(category: &'static str, message: impl Into<String>) -> Self {
        Self {
            severity: ValidationSeverity::Error,
            category,
            id: None,
            message: message.into(),
            suggestion: None,
        }
    }

    pub fn warning(category: &'static str, message: impl Into<String>) -> Self {
        Self {
            severity: ValidationSeverity::Warning,
            category,
            id: None,
            message: message.into(),
            suggestion: None,
        }
    }

    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    pub fn with_suggestion(mut self, suggestion: impl Into<String>) -> Self {
        self.suggestion = Some(suggestion.into());
        self
    }
}

/// Complete validation report
#[derive(Debug, Clone)]
pub struct ValidationReport {
    #[allow(dead_code)]
    pub config_path: PathBuf,
    pub results: Vec<ValidationResult>,
}

impl ValidationReport {
    pub fn has_errors(&self) -> bool {
        self.results
            .iter()
            .any(|r| r.severity == ValidationSeverity::Error)
    }

    pub fn has_warnings(&self) -> bool {
        self.results
            .iter()
            .any(|r| r.severity == ValidationSeverity::Warning)
    }

    pub fn error_count(&self) -> usize {
        self.results
            .iter()
            .filter(|r| r.severity == ValidationSeverity::Error)
            .count()
    }

    pub fn warning_count(&self) -> usize {
        self.results
            .iter()
            .filter(|r| r.severity == ValidationSeverity::Warning)
            .count()
    }
}

/// Main entry point for configuration validation
pub fn validate_config(config: &AppConfig, config_path: &Path) -> ValidationReport {
    let mut results = Vec::new();

    // Validate proxies
    results.extend(validate_proxies(&config.proxies));

    // Validate targets
    results.extend(validate_targets(&config.targets));
    if config.targets.is_empty()
        && !config.settings.include_aws_ip_ranges
        && !config.settings.include_cloudflare_ip_ranges
        && !config.settings.include_google_ip_ranges
    {
        results.push(
            ValidationResult::warning(
                "target",
                "No domains or provider feeds configured; daemon will start idle with no intercepted traffic",
            )
            .with_suggestion(
                "Add domains with `rust_proxy targets add <domain>` or enable feeds with `rust_proxy targets ranges --enable <provider>`",
            ),
        );
    }

    // Validate settings
    results.extend(validate_settings(&config.settings));

    // Validate active proxy reference
    results.extend(validate_active_proxy(
        config.active_proxy.as_deref(),
        &config.proxies,
    ));

    // Validate load balance configuration
    results.extend(validate_load_balance_config(
        config.settings.load_balance_strategy,
        &config.proxies,
    ));

    ValidationReport {
        config_path: config_path.to_path_buf(),
        results,
    }
}

/// Validate proxy configurations
pub fn validate_proxies(proxies: &[ProxyConfig]) -> Vec<ValidationResult> {
    let mut results = Vec::new();
    let mut seen_ids = HashSet::new();

    for proxy in proxies {
        // Check for duplicate IDs
        if !seen_ids.insert(&proxy.id) {
            results.push(
                ValidationResult::error("proxy", format!("Duplicate proxy ID: {}", proxy.id))
                    .with_id(&proxy.id),
            );
        }

        // Validate URL format
        if let Err(e) = crate::util::parse_proxy_url(&proxy.url) {
            results.push(
                ValidationResult::error("proxy", format!("Invalid proxy URL: {}", e))
                    .with_id(&proxy.id)
                    .with_suggestion("Use http://host:port or https://host:port"),
            );
        } else {
            // Check for http/https scheme
            if !proxy.url.starts_with("http://") && !proxy.url.starts_with("https://") {
                results.push(
                    ValidationResult::warning(
                        "proxy",
                        "URL missing scheme, will default to http://",
                    )
                    .with_id(&proxy.id)
                    .with_suggestion("Consider specifying http:// explicitly"),
                );
            }
        }

        // Validate auth configuration
        if let Ok(endpoint) = crate::util::parse_proxy_url(&proxy.url) {
            if let Err(error) = proxy.auth.resolve(endpoint.username, endpoint.password) {
                results
                    .push(ValidationResult::error("proxy", error.to_string()).with_id(&proxy.id));
            }
        }
        if proxy.auth.username.is_some() || proxy.auth.password.is_some() {
            results.push(
                ValidationResult::warning("proxy", "Using plaintext credentials in config file")
                    .with_id(&proxy.id)
                    .with_suggestion("Consider using --username-env/--password-env for security"),
            );
        }
        if let Err(error) = proxy.health_target(&crate::config::HealthCheckTarget::default()) {
            results.push(
                ValidationResult::error("proxy", format!("Invalid health override: {error}"))
                    .with_id(&proxy.id),
            );
        }
    }

    // Warn if no proxies defined
    if proxies.is_empty() {
        results.push(
            ValidationResult::warning("proxy", "No proxies configured")
                .with_suggestion("Add a proxy with: rust_proxy proxy add <id> <url>"),
        );
    }

    results
}

/// Validate proxy authentication configuration
#[cfg(test)]
fn validate_proxy_auth(auth: &crate::config::ProxyAuth, proxy_id: &str) -> Vec<ValidationResult> {
    // Existing auth controls exercise the production validator, not a parallel implementation.
    validate_proxies(&[ProxyConfig {
        id: proxy_id.to_string(),
        url: "http://127.0.0.1:8080".to_string(),
        auth: auth.clone(),
        priority: None,
        health_check_url: None,
        weight: 100,
    }])
}

/// Validate target domain configurations
pub fn validate_targets(targets: &[TargetSpec]) -> Vec<ValidationResult> {
    let mut results = Vec::new();
    let mut seen_domains = HashSet::new();

    for target in targets {
        let domain = target.domain();

        // Check for duplicate domains
        let canonical = crate::config::canonical_target_domain(domain);
        if !seen_domains.insert(
            canonical
                .as_ref()
                .map_or_else(|_| domain.to_lowercase(), Clone::clone),
        ) {
            results.push(
                ValidationResult::warning("target", format!("Duplicate target domain: {}", domain))
                    .with_id(domain),
            );
        }

        // Check for protocol prefix
        if domain.starts_with("http://") || domain.starts_with("https://") {
            results.push(
                ValidationResult::error(
                    "target",
                    format!("Domain has protocol prefix: {}", domain),
                )
                .with_id(domain)
                .with_suggestion("Remove the protocol prefix (use just the domain name)"),
            );
        }

        // Check for path component
        if domain.contains('/') {
            results.push(
                ValidationResult::error("target", format!("Domain contains path: {}", domain))
                    .with_id(domain)
                    .with_suggestion("Domains should not include paths"),
            );
        }

        // Check for port in domain (not typically valid for target matching)
        if domain.contains(':') && !domain.starts_with("http") {
            results.push(
                ValidationResult::warning(
                    "target",
                    format!("Domain contains port number: {}", domain),
                )
                .with_id(domain)
                .with_suggestion("Target matching is typically done by domain name only"),
            );
        }

        // Validate hostname characters (basic check)
        if canonical.is_err() {
            results.push(
                ValidationResult::error("target", format!("Invalid hostname format: {}", domain))
                    .with_id(domain)
                    .with_suggestion(
                        "Hostnames should contain only alphanumeric characters, dots, and hyphens",
                    ),
            );
        }

        // Validate provider hint for Detailed targets
        if let TargetSpec::Detailed { provider, .. } = target {
            // Provider is already validated by serde deserialization
            // Just check if it's the expected one based on domain
            if let Some(inferred) = crate::config::infer_provider(domain) {
                if inferred != *provider {
                    results.push(
                        ValidationResult::warning(
                            "target",
                            format!(
                                "Provider hint '{}' differs from inferred '{}'",
                                provider.as_str(),
                                inferred.as_str()
                            ),
                        )
                        .with_id(domain),
                    );
                }
            }
        }
    }

    results
}

/// Basic hostname validation
fn is_valid_hostname(hostname: &str) -> bool {
    if hostname.is_empty() || hostname.len() > 253 {
        return false;
    }

    // Check each label
    for label in hostname.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        // Labels should start and end with alphanumeric
        if !label.chars().next().is_some_and(|c| c.is_alphanumeric()) {
            return false;
        }
        if label.len() > 1 && !label.chars().last().is_some_and(|c| c.is_alphanumeric()) {
            return false;
        }
        // All characters should be alphanumeric or hyphen
        if !label.chars().all(|c| c.is_alphanumeric() || c == '-') {
            return false;
        }
    }

    true
}

/// Validate a bind address as either an IP address or hostname.
fn is_valid_bind_addr(addr: &str) -> bool {
    if addr.parse::<IpAddr>().is_ok() {
        return true;
    }
    is_valid_hostname(addr)
}

/// Validate settings
pub fn validate_settings(settings: &Settings) -> Vec<ValidationResult> {
    let mut results = Vec::new();

    if !(1..=crate::config::MAX_CONNECTIONS_LIMIT).contains(&settings.max_connections) {
        results.push(
            ValidationResult::error(
                "settings",
                format!(
                    "max_connections must be between 1 and {}",
                    crate::config::MAX_CONNECTIONS_LIMIT
                ),
            )
            .with_id("max_connections"),
        );
    }
    if settings.connection_idle_timeout_secs > crate::config::MAX_CONNECTION_IDLE_TIMEOUT_SECS {
        results.push(
            ValidationResult::error(
                "settings",
                format!(
                    "connection_idle_timeout_secs must be between 0 and {} (0 disables idle expiry)",
                    crate::config::MAX_CONNECTION_IDLE_TIMEOUT_SECS
                ),
            )
            .with_id("connection_idle_timeout_secs"),
        );
    }
    if settings.shutdown_drain_timeout_secs > crate::config::MAX_SHUTDOWN_DRAIN_TIMEOUT_SECS {
        results.push(
            ValidationResult::error(
                "settings",
                format!(
                    "shutdown_drain_timeout_secs must be between 0 and {} (0 closes admitted connections immediately)",
                    crate::config::MAX_SHUTDOWN_DRAIN_TIMEOUT_SECS
                ),
            )
            .with_id("shutdown_drain_timeout_secs"),
        );
    }

    for (name, value) in [
        ("listen_port", u64::from(settings.listen_port)),
        ("ping_timeout_ms", settings.ping_timeout_ms),
        (
            "health_check_interval_secs",
            settings.health_check_interval_secs,
        ),
        ("health_check_timeout_ms", settings.health_check_timeout_ms),
        (
            "consecutive_failures_threshold",
            u64::from(settings.consecutive_failures_threshold),
        ),
    ] {
        if value == 0 {
            results.push(
                ValidationResult::error("settings", format!("{name} cannot be 0")).with_id(name),
            );
        }
    }

    // listen_port
    if settings.listen_port < 1024 {
        results.push(
            ValidationResult::warning(
                "settings",
                format!(
                    "listen_port ({}) is below 1024, requires root privileges",
                    settings.listen_port
                ),
            )
            .with_id("listen_port"),
        );
    }

    // metrics_port
    if settings.metrics_enabled && settings.metrics_port == settings.listen_port {
        results.push(
            ValidationResult::error(
                "settings",
                "metrics_port must be different from listen_port to avoid conflicts",
            )
            .with_id("metrics_port")
            .with_suggestion("Choose a different metrics_port or change listen_port"),
        );
    }
    if settings.metrics_port == 0 {
        results.push(
            ValidationResult::error("settings", "metrics_port cannot be 0")
                .with_id("metrics_port")
                .with_suggestion("Set metrics_port to a valid TCP port (e.g., 9090)"),
        );
    } else if settings.metrics_enabled && settings.metrics_port < 1024 {
        results.push(
            ValidationResult::warning(
                "settings",
                format!(
                    "metrics_port ({}) is below 1024, requires root privileges",
                    settings.metrics_port
                ),
            )
            .with_id("metrics_port"),
        );
    }

    // Share the actual HTTP endpoint contract so check and hot reload reject
    // paths that would panic the router or could never be scraped literally.
    if let Err(error) = crate::metrics_server::validate_metrics_path(&settings.metrics_path) {
        results.push(
            ValidationResult::error("settings", error.to_string())
                .with_id("metrics_path")
                .with_suggestion("Use a static HTTP path such as /metrics; /health is reserved"),
        );
    }

    // metrics_bind
    if settings.metrics_bind.trim().is_empty() {
        results.push(
            ValidationResult::error("settings", "metrics_bind cannot be empty")
                .with_id("metrics_bind")
                .with_suggestion("Use an IP address like 0.0.0.0 or 127.0.0.1"),
        );
    } else if !is_valid_bind_addr(&settings.metrics_bind) {
        results.push(
            ValidationResult::error(
                "settings",
                format!(
                    "metrics_bind is not a valid address: {}",
                    settings.metrics_bind
                ),
            )
            .with_id("metrics_bind")
            .with_suggestion("Use an IP address like 0.0.0.0 or 127.0.0.1"),
        );
    }

    // Warn when metrics would be exposed beyond loopback while enabled
    if settings.metrics_enabled && !settings.metrics_bind.trim().is_empty() {
        if let Ok(ip) = settings.metrics_bind.trim().parse::<std::net::IpAddr>() {
            if !ip.is_loopback() {
                results.push(
                    ValidationResult::warning(
                        "settings",
                        format!(
                            "metrics_bind ({}) exposes the metrics endpoint beyond localhost",
                            settings.metrics_bind
                        ),
                    )
                    .with_id("metrics_bind")
                    .with_suggestion(
                        "Metrics may contain sensitive operational data; expose them only on trusted networks, or bind to 127.0.0.1",
                    ),
                );
            }
        }
    }

    // dns_refresh_secs
    if settings.dns_refresh_secs == 0 {
        results.push(
            ValidationResult::error("settings", "dns_refresh_secs cannot be 0")
                .with_id("dns_refresh_secs")
                .with_suggestion("Set to at least 1 second"),
        );
    } else if settings.dns_refresh_secs < 60 {
        results.push(
            ValidationResult::warning(
                "settings",
                format!(
                    "dns_refresh_secs ({}) is very frequent, consider >= 60",
                    settings.dns_refresh_secs
                ),
            )
            .with_id("dns_refresh_secs"),
        );
    } else if settings.dns_refresh_secs > 86400 {
        results.push(
            ValidationResult::warning(
                "settings",
                format!(
                    "dns_refresh_secs ({}) exceeds 24 hours, may miss IP changes",
                    settings.dns_refresh_secs
                ),
            )
            .with_id("dns_refresh_secs"),
        );
    }

    // ping_interval_secs
    if settings.ping_interval_secs == 0 {
        results.push(
            ValidationResult::error("settings", "ping_interval_secs cannot be 0")
                .with_id("ping_interval_secs")
                .with_suggestion("Set to at least 1 second"),
        );
    } else if settings.ping_interval_secs < 10 {
        results.push(
            ValidationResult::warning(
                "settings",
                format!(
                    "ping_interval_secs ({}) is very frequent, consider >= 10",
                    settings.ping_interval_secs
                ),
            )
            .with_id("ping_interval_secs"),
        );
    } else if settings.ping_interval_secs > 3600 {
        results.push(
            ValidationResult::warning(
                "settings",
                format!(
                    "ping_interval_secs ({}) exceeds 1 hour, proxy failures may go undetected",
                    settings.ping_interval_secs
                ),
            )
            .with_id("ping_interval_secs"),
        );
    }

    // ipset_name validation
    if settings.ipset_name.is_empty() {
        results.push(
            ValidationResult::error("settings", "ipset_name cannot be empty").with_id("ipset_name"),
        );
    } else if settings.ipset_name.len() > 27 {
        results.push(
            ValidationResult::error(
                "settings",
                format!(
                    "ipset_name ({}) exceeds 27 characters (atomic swap reserves four bytes)",
                    settings.ipset_name.len()
                ),
            )
            .with_id("ipset_name"),
        );
    } else if !is_valid_identifier(&settings.ipset_name) {
        results.push(
            ValidationResult::error(
                "settings",
                format!(
                    "ipset_name '{}' contains invalid characters",
                    settings.ipset_name
                ),
            )
            .with_id("ipset_name")
            .with_suggestion("Use only alphanumeric characters and underscores"),
        );
    }

    // chain_name validation
    if settings.chain_name.is_empty() {
        results.push(
            ValidationResult::error("settings", "chain_name cannot be empty").with_id("chain_name"),
        );
    } else if settings.chain_name.len() > 28 {
        results.push(
            ValidationResult::error(
                "settings",
                format!(
                    "chain_name ({}) exceeds 28 characters",
                    settings.chain_name.len()
                ),
            )
            .with_id("chain_name"),
        );
    } else if !is_valid_identifier(&settings.chain_name) {
        results.push(
            ValidationResult::error(
                "settings",
                format!(
                    "chain_name '{}' contains invalid characters",
                    settings.chain_name
                ),
            )
            .with_id("chain_name")
            .with_suggestion("Use only alphanumeric characters and underscores"),
        );
    }

    // connect_max_retries
    if matches!(
        settings.chain_name.as_str(),
        "INPUT" | "OUTPUT" | "FORWARD" | "PREROUTING" | "POSTROUTING"
    ) {
        results.push(
            ValidationResult::error("settings", "chain_name cannot name a built-in system chain")
                .with_id("chain_name"),
        );
    }

    // connect_max_retries
    if settings.connect_max_retries > 100 {
        results.push(
            ValidationResult::warning(
                "settings",
                format!(
                    "connect_max_retries ({}) is very high, may cause long delays",
                    settings.connect_max_retries
                ),
            )
            .with_id("connect_max_retries"),
        );
    }

    // connect_backoff validation
    if settings.connect_initial_backoff_ms == 0 {
        results.push(
            ValidationResult::error("settings", "connect_initial_backoff_ms cannot be 0")
                .with_id("connect_initial_backoff_ms")
                .with_suggestion("Set to at least 1 millisecond"),
        );
    }

    if settings.connect_max_backoff_ms < settings.connect_initial_backoff_ms {
        results.push(
            ValidationResult::error(
                "settings",
                format!(
                    "connect_max_backoff_ms ({}) must be >= connect_initial_backoff_ms ({})",
                    settings.connect_max_backoff_ms, settings.connect_initial_backoff_ms
                ),
            )
            .with_id("connect_max_backoff_ms"),
        );
    }

    // Degradation policy validation
    if settings.degradation_policy == DegradationPolicy::Direct && !settings.allow_direct_fallback {
        results.push(
            ValidationResult::error(
                "settings",
                "degradation_policy 'direct' requires allow_direct_fallback = true",
            )
            .with_id("degradation_policy")
            .with_suggestion(
                "Set allow_direct_fallback = true in settings to enable direct connections",
            ),
        );
    }

    // Warn about the firewall-level requirement of the Direct policy: the
    // daemon's own direct connections must escape our REDIRECT via SO_MARK,
    // or they would loop back into the listener. Runtime refuses Direct at
    // use time when the exemption could not be installed.
    if settings.degradation_policy == DegradationPolicy::Direct {
        results.push(
            ValidationResult::warning(
                "settings",
                "degradation_policy 'direct' requires the daemon to run with \
                 CAP_NET_ADMIN so direct-connect sockets can be exempted from \
                 the REDIRECT rule (SO_MARK); without it, direct fallback is \
                 refused at use time",
            )
            .with_id("degradation_policy_direct_so_mark"),
        );
    }

    // Warn about degradation_delay_secs == 0
    if settings.degradation_delay_secs == 0 {
        results.push(
            ValidationResult::warning(
                "settings",
                "degradation_delay_secs = 0 means no debounce before degradation",
            )
            .with_id("degradation_delay_secs")
            .with_suggestion("Consider setting to at least 5 seconds to avoid flapping"),
        );
    }

    results
}

/// Validate load balance strategy configuration against proxy weights.
///
/// This function checks for strategy-specific issues:
/// - In mixed weighted configurations, zero weights exclude normal routing
/// - All-zero weighted configurations retain the first-eligible fallback
/// - Strategy is already validated by serde deserialization (only valid enum variants allowed)
pub fn validate_load_balance_config(
    strategy: LoadBalanceStrategy,
    proxies: &[ProxyConfig],
) -> Vec<ValidationResult> {
    let mut results = Vec::new();

    // For weighted strategy, check proxy weights
    if strategy == LoadBalanceStrategy::Weighted {
        if proxies.is_empty() {
            results.push(
                ValidationResult::warning(
                    "settings",
                    "load_balance_strategy is 'weighted' but no proxies are configured",
                )
                .with_id("load_balance_strategy")
                .with_suggestion("Add proxies or change strategy to 'single'"),
            );
        } else {
            // Check for zero weights
            let zero_weight_proxies: Vec<_> = proxies
                .iter()
                .filter(|p| p.weight == 0)
                .map(|p| p.id.as_str())
                .collect();

            if zero_weight_proxies.len() == proxies.len() {
                results.push(
                    ValidationResult::warning(
                        "proxy",
                        "All proxy weights are zero; weighted routing falls back to the first eligible proxy",
                    )
                    .with_suggestion("Set positive weights to distribute traffic across proxies"),
                );
            } else if !zero_weight_proxies.is_empty() {
                results.push(
                    ValidationResult::warning(
                        "proxy",
                        format!(
                            "Zero-weight proxies are excluded from normal weighted routing: {}",
                            zero_weight_proxies.join(", ")
                        ),
                    )
                    .with_suggestion(
                        "Set weight > 0 to include these proxies. Explicit try_all/use_last degradation can still retry them",
                    ),
                );
            }

            // Check if all proxies have the same weight (effectively round-robin)
            if proxies.len() > 1 {
                let first_weight = proxies[0].weight;
                let all_same = proxies.iter().all(|p| p.weight == first_weight);
                if all_same && first_weight > 0 {
                    results.push(
                        ValidationResult::warning(
                            "settings",
                            format!(
                                "All proxies have the same weight ({}), equivalent to round_robin",
                                first_weight
                            ),
                        )
                        .with_id("load_balance_strategy")
                        .with_suggestion("Consider using 'round_robin' strategy for clarity, or set different weights"),
                    );
                }
            }
        }
    }

    // For least_latency strategy, note that it requires health check data
    if strategy == LoadBalanceStrategy::LeastLatency {
        results.push(
            ValidationResult::warning(
                "settings",
                "load_balance_strategy 'least_latency' requires health checks to be enabled",
            )
            .with_id("load_balance_strategy")
            .with_suggestion("Ensure health_check_enabled = true for accurate latency tracking"),
        );
    }

    results
}

/// Check if a string is a valid identifier (alphanumeric + underscore)
fn is_valid_identifier(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

/// Validate active proxy reference
pub fn validate_active_proxy(
    active: Option<&str>,
    proxies: &[ProxyConfig],
) -> Vec<ValidationResult> {
    let mut results = Vec::new();

    match active {
        Some(proxy_id) => {
            // Check if referenced proxy exists
            if !proxies.iter().any(|p| p.id == proxy_id) {
                results.push(
                    ValidationResult::error(
                        "active",
                        format!("Active proxy '{}' not found in proxy list", proxy_id),
                    )
                    .with_id(proxy_id)
                    .with_suggestion("Use 'rust_proxy proxy add' to add this proxy first"),
                );
            }
        }
        None => {
            results.push(
                ValidationResult::warning("active", "No active proxy configured")
                    .with_suggestion("Use 'rust_proxy activate <id>' to set an active proxy"),
            );
        }
    }

    results
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProxyAuth;

    #[test]
    fn weighted_zero_warnings_distinguish_exclusion_from_all_zero_fallback() {
        let mut proxies = [
            ProxyConfig {
                id: "enabled".into(),
                url: "http://127.0.0.1:8080".into(),
                auth: ProxyAuth::default(),
                priority: None,
                health_check_url: None,
                weight: 100,
            },
            ProxyConfig {
                id: "disabled".into(),
                url: "http://127.0.0.1:8081".into(),
                auth: ProxyAuth::default(),
                priority: None,
                health_check_url: None,
                weight: 0,
            },
        ];
        let mixed = validate_load_balance_config(LoadBalanceStrategy::Weighted, &proxies);
        assert_eq!(mixed.len(), 1);
        assert_eq!(mixed[0].severity, ValidationSeverity::Warning);
        assert!(mixed[0]
            .message
            .contains("normal weighted routing: disabled"));
        assert!(mixed[0]
            .suggestion
            .as_deref()
            .is_some_and(|suggestion| suggestion.contains("try_all/use_last")));

        proxies[0].weight = 0;
        let all_zero = validate_load_balance_config(LoadBalanceStrategy::Weighted, &proxies);
        assert_eq!(all_zero.len(), 1);
        assert_eq!(all_zero[0].severity, ValidationSeverity::Warning);
        assert!(all_zero[0].message.contains("first eligible proxy"));
        assert!(!all_zero[0].message.contains("excluded"));
        assert!(validate_load_balance_config(LoadBalanceStrategy::RoundRobin, &proxies).is_empty());
    }

    #[test]
    fn test_valid_hostname() {
        assert!(is_valid_hostname("example.com"));
        assert!(is_valid_hostname("api.example.com"));
        assert!(is_valid_hostname("my-api.example.com"));
        assert!(is_valid_hostname("a.b.c.d.e"));
    }

    #[test]
    fn test_invalid_hostname() {
        assert!(!is_valid_hostname(""));
        assert!(!is_valid_hostname(".example.com"));
        assert!(!is_valid_hostname("example..com"));
        assert!(!is_valid_hostname("-example.com"));
        assert!(!is_valid_hostname("example-.com"));
        assert!(!is_valid_hostname("exam_ple.com")); // underscore not valid in hostname
    }

    #[test]
    fn test_valid_identifier() {
        assert!(is_valid_identifier("rust_proxy"));
        assert!(is_valid_identifier("CHAIN_NAME"));
        assert!(is_valid_identifier("test123"));
    }

    #[test]
    fn test_invalid_identifier() {
        assert!(!is_valid_identifier(""));
        assert!(!is_valid_identifier("test-name"));
        assert!(!is_valid_identifier("test.name"));
        assert!(!is_valid_identifier("test name"));
    }

    #[test]
    fn test_validate_proxies_empty() {
        let results = validate_proxies(&[]);
        assert!(results
            .iter()
            .any(|r| r.message.contains("No proxies configured")));
    }

    #[test]
    fn test_validate_proxies_duplicate_id() {
        let proxies = vec![
            ProxyConfig {
                id: "test".to_string(),
                url: "http://proxy1:8080".to_string(),
                auth: ProxyAuth::default(),
                priority: None,
                health_check_url: None,
                weight: 100,
            },
            ProxyConfig {
                id: "test".to_string(),
                url: "http://proxy2:8080".to_string(),
                auth: ProxyAuth::default(),
                priority: None,
                health_check_url: None,
                weight: 100,
            },
        ];
        let results = validate_proxies(&proxies);
        assert!(results
            .iter()
            .any(|r| r.message.contains("Duplicate proxy ID")));
    }

    #[test]
    fn test_partial_auth_inline_username_only_is_error() {
        let auth = ProxyAuth {
            username: Some("user".into()),
            ..ProxyAuth::default()
        };
        let results = validate_proxy_auth(&auth, "p1");
        assert!(
            results
                .iter()
                .any(|r| r.message.contains("incomplete credentials")
                    && r.message.contains("password is missing")),
            "expected incomplete-credentials error naming password, got: {results:?}"
        );
    }

    #[test]
    fn test_partial_auth_env_password_only_is_error() {
        let auth = ProxyAuth {
            password_env: Some("RUST_PROXY_TEST_PW".into()),
            ..ProxyAuth::default()
        };
        let results = validate_proxy_auth(&auth, "p2");
        assert!(
            results
                .iter()
                .any(|r| r.message.contains("incomplete credentials")
                    && r.message.contains("username is missing")),
            "expected incomplete-credentials error naming username, got: {results:?}"
        );
    }

    #[test]
    fn test_complete_inline_and_mixed_pairs_are_accepted() {
        // Both inline: complete (plaintext warning is separate and expected).
        let both = ProxyAuth {
            username: Some("u".into()),
            password: Some("p".into()),
            ..ProxyAuth::default()
        };
        let results = validate_proxy_auth(&both, "both");
        assert!(!results
            .iter()
            .any(|r| r.message.contains("incomplete credentials")));

        // Mixed env + inline: complete.
        let mixed = ProxyAuth {
            username_env: Some("RUST_PROXY_TEST_USER".into()),
            password: Some("p".into()),
            ..ProxyAuth::default()
        };
        let results = validate_proxy_auth(&mixed, "mixed");
        assert!(!results
            .iter()
            .any(|r| r.message.contains("incomplete credentials")));

        // Neither side: complete-by-absence, no auth sent by design.
        let none = ProxyAuth::default();
        let results = validate_proxy_auth(&none, "none");
        assert!(!results
            .iter()
            .any(|r| r.message.contains("incomplete credentials")));
    }

    #[test]
    fn test_validate_targets_protocol_prefix() {
        let targets = vec![TargetSpec::Simple("https://api.example.com".to_string())];
        let results = validate_targets(&targets);
        assert!(results
            .iter()
            .any(|r| r.message.contains("protocol prefix")));
    }

    #[test]
    fn test_validate_targets_with_path() {
        let targets = vec![TargetSpec::Simple("api.example.com/v1".to_string())];
        let results = validate_targets(&targets);
        assert!(results.iter().any(|r| r.message.contains("path")));
    }

    #[test]
    fn source_validation_distinguishes_provider_only_routing_from_idle() {
        let mut config = AppConfig {
            targets: Vec::new(),
            active_proxy: Some("provider-upstream".into()),
            proxies: vec![ProxyConfig {
                id: "provider-upstream".into(),
                url: "http://127.0.0.1:3128".into(),
                auth: ProxyAuth::default(),
                priority: None,
                health_check_url: None,
                weight: 100,
            }],
            ..AppConfig::default()
        };
        for settings in [
            Settings {
                include_aws_ip_ranges: true,
                ..Settings::default()
            },
            Settings {
                include_cloudflare_ip_ranges: true,
                ..Settings::default()
            },
            Settings {
                include_google_ip_ranges: true,
                ..Settings::default()
            },
        ] {
            config.settings = settings;
            let report = validate_config(&config, Path::new("provider-only.toml"));
            assert!(!report.has_errors(), "{report:?}");
            assert!(!report.has_warnings(), "{report:?}");
        }

        config.settings = Settings::default();
        let report = validate_config(&config, Path::new("idle.toml"));
        assert!(!report.has_errors(), "{report:?}");
        let target_warnings: Vec<_> = report
            .results
            .iter()
            .filter(|result| result.category == "target")
            .collect();
        assert_eq!(target_warnings.len(), 1);
        assert_eq!(target_warnings[0].severity, ValidationSeverity::Warning);
        assert!(target_warnings[0].message.contains("start idle"));
        assert!(target_warnings[0]
            .message
            .contains("no intercepted traffic"));
    }

    #[test]
    fn test_validate_settings_invalid_backoff() {
        let settings = Settings {
            connect_max_backoff_ms: 50,
            connect_initial_backoff_ms: 100,
            ..Settings::default()
        };
        let results = validate_settings(&settings);
        assert!(results
            .iter()
            .any(|r| r.message.contains("connect_max_backoff_ms")));
    }

    #[test]
    fn connection_limits_validate_disabled_idle_and_exact_boundaries() {
        for max_connections in [1, 256, crate::config::MAX_CONNECTIONS_LIMIT] {
            for idle_timeout in [0, 1, crate::config::MAX_CONNECTION_IDLE_TIMEOUT_SECS] {
                let settings = Settings {
                    max_connections,
                    connection_idle_timeout_secs: idle_timeout,
                    ..Settings::default()
                };
                assert!(!validate_settings(&settings)
                    .iter()
                    .any(|result| result.severity == ValidationSeverity::Error));
            }
        }
        for max_connections in [0, crate::config::MAX_CONNECTIONS_LIMIT + 1, usize::MAX] {
            let settings = Settings {
                max_connections,
                ..Settings::default()
            };
            assert!(validate_settings(&settings).iter().any(|result| {
                result.severity == ValidationSeverity::Error
                    && result.id.as_deref() == Some("max_connections")
            }));
        }
        for idle_timeout in [
            crate::config::MAX_CONNECTION_IDLE_TIMEOUT_SECS + 1,
            u64::MAX,
        ] {
            let settings = Settings {
                connection_idle_timeout_secs: idle_timeout,
                ..Settings::default()
            };
            assert!(validate_settings(&settings).iter().any(|result| {
                result.severity == ValidationSeverity::Error
                    && result.id.as_deref() == Some("connection_idle_timeout_secs")
            }));
        }
    }

    #[test]
    fn shutdown_drain_accepts_immediate_stop_and_rejects_unbounded_budgets() {
        for budget in [0, 2, crate::config::MAX_SHUTDOWN_DRAIN_TIMEOUT_SECS] {
            let settings = Settings {
                shutdown_drain_timeout_secs: budget,
                ..Settings::default()
            };
            assert!(!validate_settings(&settings)
                .iter()
                .any(|result| result.severity == ValidationSeverity::Error));
        }
        for budget in [crate::config::MAX_SHUTDOWN_DRAIN_TIMEOUT_SECS + 1, u64::MAX] {
            let settings = Settings {
                shutdown_drain_timeout_secs: budget,
                ..Settings::default()
            };
            assert!(validate_settings(&settings).iter().any(|result| {
                result.severity == ValidationSeverity::Error
                    && result.id.as_deref() == Some("shutdown_drain_timeout_secs")
            }));
        }
    }

    #[test]
    fn latency_timeout_may_exceed_completion_based_interval() {
        // Each endpoint waits its interval after completion, so a long timeout
        // neither overlaps that endpoint's probes nor blocks faster peers.
        for timeout in [1_000, 10_000] {
            let settings = Settings {
                ping_interval_secs: 1,
                ping_timeout_ms: timeout,
                ..Settings::default()
            };
            assert!(!validate_settings(&settings)
                .iter()
                .any(|r| r.severity == ValidationSeverity::Error));
        }
        for (interval, timeout, invalid) in
            [(0, 1_000, "ping_interval_secs"), (1, 0, "ping_timeout_ms")]
        {
            let settings = Settings {
                ping_interval_secs: interval,
                ping_timeout_ms: timeout,
                ..Settings::default()
            };
            assert!(validate_settings(&settings).iter().any(|r| {
                r.severity == ValidationSeverity::Error && r.message.contains(invalid)
            }));
        }
    }

    #[test]
    fn zero_health_timing_and_threshold_are_errors() {
        let settings = Settings {
            health_check_interval_secs: 0,
            health_check_timeout_ms: 0,
            consecutive_failures_threshold: 0,
            ..Settings::default()
        };
        let results = validate_settings(&settings);
        for name in [
            "health_check_interval_secs",
            "health_check_timeout_ms",
            "consecutive_failures_threshold",
        ] {
            assert!(results
                .iter()
                .any(|r| r.id.as_deref() == Some(name) && r.severity == ValidationSeverity::Error));
        }
        assert!(!validate_settings(&Settings::default())
            .iter()
            .any(|r| r.severity == ValidationSeverity::Error));
    }

    #[test]
    fn test_validate_metrics_port_conflict() {
        let settings = Settings {
            metrics_enabled: true,
            metrics_port: 12345,
            listen_port: 12345,
            ..Settings::default()
        };
        let results = validate_settings(&settings);
        assert!(results.iter().any(|r| {
            r.severity == ValidationSeverity::Error && r.message.contains("metrics_port")
        }));
    }

    #[test]
    fn test_validate_metrics_path_requires_slash() {
        let settings = Settings {
            metrics_path: "metrics".to_string(),
            ..Settings::default()
        };
        let results = validate_settings(&settings);
        assert!(results.iter().any(|r| {
            r.severity == ValidationSeverity::Error && r.message.contains("metrics_path")
        }));
    }

    #[test]
    fn test_validate_metrics_path_rejects_reserved_and_nonliteral_paths() {
        for path in [
            "/health",
            "/{endpoint}",
            "/metrics/{*tail}",
            "/*legacy",
            "/:legacy",
            "/metrics/:name",
            "/metrics?token=never-print-this-token",
            "/metrics#fragment",
            "/metrics\\nested",
            "/metrics with spaces",
            "/metrics\t",
            "/metrics\n",
            "/metrics\u{007f}",
            "/metrics\0",
        ] {
            let settings = Settings {
                metrics_path: path.into(),
                ..Default::default()
            };
            let results = validate_settings(&settings);
            let errors: Vec<_> = results
                .iter()
                .filter(|result| {
                    result.severity == ValidationSeverity::Error
                        && result.id.as_deref() == Some("metrics_path")
                })
                .collect();
            assert_eq!(errors.len(), 1, "path {path:?}: {results:?}");
            assert!(
                !errors[0].message.contains("never-print-this-token"),
                "a rejected endpoint must not echo query secrets"
            );
        }
    }

    #[test]
    fn test_validate_metrics_path_accepts_static_custom_endpoints() {
        for path in [
            "/",
            "/metrics",
            "/metrics/",
            "/health/metrics",
            "/v1.2/prometheus-metrics",
            "/literal%20path",
            "/metrics:node",
        ] {
            let settings = Settings {
                metrics_path: path.into(),
                ..Default::default()
            };
            assert!(
                !validate_settings(&settings)
                    .iter()
                    .any(|result| result.id.as_deref() == Some("metrics_path")),
                "valid literal path rejected: {path}"
            );
        }
    }

    #[test]
    fn test_validate_metrics_bind_invalid() {
        let settings = Settings {
            metrics_bind: "bad addr".to_string(),
            ..Settings::default()
        };
        let results = validate_settings(&settings);
        assert!(results.iter().any(|r| {
            r.severity == ValidationSeverity::Error && r.message.contains("metrics_bind")
        }));
    }

    #[test]
    fn test_validate_metrics_bind_default_loopback_no_warning() {
        let settings = Settings::default();
        assert_eq!(settings.metrics_bind, "127.0.0.1");
        let results = validate_settings(&settings);
        assert!(!results.iter().any(|r| {
            r.severity == ValidationSeverity::Warning && r.message.contains("metrics_bind")
        }));
    }

    #[test]
    fn test_validate_metrics_bind_non_loopback_warns() {
        let settings = Settings {
            metrics_bind: "0.0.0.0".to_string(),
            ..Settings::default()
        };
        let results = validate_settings(&settings);
        assert!(results.iter().any(|r| {
            r.severity == ValidationSeverity::Warning
                && r.category == "settings"
                && r.message.contains("metrics_bind")
                && r.message.contains("beyond localhost")
        }));
    }

    #[test]
    fn test_validate_metrics_disabled_no_bind_warning() {
        let settings = Settings {
            metrics_enabled: false,
            metrics_bind: "0.0.0.0".to_string(),
            ..Settings::default()
        };
        let results = validate_settings(&settings);
        assert!(!results.iter().any(|r| {
            r.severity == ValidationSeverity::Warning && r.message.contains("metrics_bind")
        }));
    }

    #[test]
    fn test_validate_active_proxy_not_found() {
        let proxies = vec![ProxyConfig {
            id: "existing".to_string(),
            url: "http://proxy:8080".to_string(),
            auth: ProxyAuth::default(),
            priority: None,
            health_check_url: None,
            weight: 100,
        }];
        let results = validate_active_proxy(Some("nonexistent"), &proxies);
        assert!(results.iter().any(|r| r.message.contains("not found")));
    }

    #[test]
    fn test_validate_active_proxy_none() {
        let results = validate_active_proxy(None, &[]);
        assert!(results
            .iter()
            .any(|r| r.message.contains("No active proxy")));
    }

    #[test]
    fn test_validation_report_counts() {
        let report = ValidationReport {
            config_path: PathBuf::from("/test"),
            results: vec![
                ValidationResult::error("test", "error1"),
                ValidationResult::error("test", "error2"),
                ValidationResult::warning("test", "warning1"),
            ],
        };
        assert_eq!(report.error_count(), 2);
        assert_eq!(report.warning_count(), 1);
        assert!(report.has_errors());
        assert!(report.has_warnings());
    }

    #[test]
    fn test_validate_degradation_policy_direct_requires_fallback() {
        let settings = Settings {
            degradation_policy: DegradationPolicy::Direct,
            allow_direct_fallback: false,
            ..Settings::default()
        };
        let results = validate_settings(&settings);
        assert!(results.iter().any(|r| {
            r.severity == ValidationSeverity::Error && r.message.contains("allow_direct_fallback")
        }));
    }

    #[test]
    fn test_validate_degradation_policy_direct_with_fallback_enabled() {
        let settings = Settings {
            degradation_policy: DegradationPolicy::Direct,
            allow_direct_fallback: true,
            ..Settings::default()
        };
        let results = validate_settings(&settings);
        assert!(!results.iter().any(|r| {
            r.severity == ValidationSeverity::Error && r.message.contains("allow_direct_fallback")
        }));
    }

    #[test]
    fn test_validate_degradation_delay_zero_warning() {
        let settings = Settings {
            degradation_delay_secs: 0,
            ..Settings::default()
        };
        let results = validate_settings(&settings);
        assert!(results.iter().any(|r| {
            r.severity == ValidationSeverity::Warning
                && r.message.contains("degradation_delay_secs")
        }));
    }

    #[test]
    fn test_validate_degradation_policy_fail_closed_default() {
        let settings = Settings::default();
        let results = validate_settings(&settings);
        // Default fail_closed should not generate degradation-related errors
        assert!(!results.iter().any(|r| {
            r.severity == ValidationSeverity::Error && r.message.contains("degradation_policy")
        }));
    }
}
