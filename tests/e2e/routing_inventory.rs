//! CLI observation of an explicitly published applied routing inventory.
//!
//! These fixtures use the test process's real PID/start/boot identity and a
//! listener it owns. They do not run a routing daemon, install NAT rules, or
//! qualify kernel routing. An empty PATH prevents host firewall-tool execution;
//! complete-kernel-inspection tests install explicit read-only command stubs
//! into that private directory.

use anyhow::{Context, Result};
use chrono::Utc;
use serde_json::{json, Value};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tempfile::TempDir;
use tokio::process::Command;

const PUBLISHED_AT: &str = "2026-11-30T00:00:00Z";

struct InventoryFixture {
    _home: TempDir,
    _listener: TcpListener,
    config_path: PathBuf,
    state_dir: PathBuf,
    empty_path: PathBuf,
    runtime: Value,
    inventory: Value,
}

fn boot_time_nanos() -> Result<u64> {
    let mut clock = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock is a valid writable timespec for this scalar clock ID.
    #[cfg(target_os = "linux")]
    let clock_id = libc::CLOCK_BOOTTIME;
    #[cfg(not(target_os = "linux"))]
    let clock_id = libc::CLOCK_MONOTONIC;
    if unsafe { libc::clock_gettime(clock_id, &mut clock) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    u64::try_from(clock.tv_sec)?
        .checked_mul(1_000_000_000)
        .and_then(|seconds| seconds.checked_add(u64::try_from(clock.tv_nsec).ok()?))
        .context("boot clock overflow")
}

fn real_identity() -> Result<Value> {
    let pid = std::process::id();
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let start_ticks: u64 = stat
        .rsplit_once(')')
        .context("process command delimiter")?
        .1
        .split_whitespace()
        .nth(19)
        .context("process start ticks")?
        .parse()?;
    let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    Ok(json!({
        "pid": pid,
        "start_ticks": start_ticks,
        "boot_id": boot_id.trim(),
    }))
}

fn optional_bytes(path: &Path) -> Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

impl InventoryFixture {
    fn new() -> Result<Self> {
        let home = TempDir::new()?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let state_dir = home.path().join("state");
        let empty_path = home.path().join("empty-path");
        std::fs::create_dir(&state_dir)?;
        std::fs::create_dir(&empty_path)?;
        let config = json!({
            "active_proxy": "inventory-proxy",
            "proxies": [{
                "id": "inventory-proxy",
                "url": "http://203.0.113.9:3128",
            }],
            "targets": ["listed.invalid"],
            "settings": {
                "listen_port": port,
                "dns_refresh_secs": 60,
                "ping_interval_secs": 30,
                "ping_timeout_ms": 1000,
                "ipset_name": "inventory_targets",
                "chain_name": "INVENTORY_CHAIN",
                "include_aws_ip_ranges": true,
                "include_cloudflare_ip_ranges": false,
                "include_google_ip_ranges": false,
                "metrics_enabled": false,
                "health_check_enabled": false,
            },
        });
        let config_path = home.path().join("config.toml");
        std::fs::write(&config_path, toml::to_string(&config)?)?;
        let config_path = config_path.canonicalize()?;
        let identity = real_identity()?;
        let sources = json!([
            {
                "source": "dns:listed.invalid",
                "kind": "dns",
                "entries": ["192.0.2.7"],
                "last_success_at": PUBLISHED_AT,
                "stale": false,
            },
            {
                "source": "provider:aws",
                "kind": "provider",
                "entries": ["203.0.113.0/24"],
                "last_success_at": PUBLISHED_AT,
                "stale": true,
            },
            {
                "source": "upstream:203.0.113.9",
                "kind": "upstream",
                "entries": ["203.0.113.9"],
                "last_success_at": PUBLISHED_AT,
                "stale": false,
            },
            {
                "source": "system:loopback",
                "kind": "system",
                "entries": ["127.0.0.0/8"],
                "last_success_at": PUBLISHED_AT,
                "stale": false,
            },
        ]);
        let runtime = json!({
            "schema_version": 1,
            "identity": identity,
            "config_path": config_path,
            "sequence": 17,
            "captured_at": Utc::now(),
            "captured_boot_nanos": boot_time_nanos()?,
            "ready": true,
            "test_mode": false,
            "applied": {
                "config": config,
                "config_generation": 7,
                "routing_generation": 9,
                "pending_restart_fields": [],
                "last_reload_result": "applied",
                "last_reload_at": PUBLISHED_AT,
                "ipset_entry_count": 2,
                "sources": [
                    {"source": "dns:listed.invalid", "entry_count": 1, "last_success_at": PUBLISHED_AT, "stale": false},
                    {"source": "provider:aws", "entry_count": 1, "last_success_at": PUBLISHED_AT, "stale": true},
                    {"source": "upstream:203.0.113.9", "entry_count": 1, "last_success_at": PUBLISHED_AT, "stale": false},
                    {"source": "system:loopback", "entry_count": 1, "last_success_at": PUBLISHED_AT, "stale": false},
                ],
                "route_inventory_available": true,
            },
            "runtime": {
                "effective_proxy": "inventory-proxy",
                "original_proxy": "inventory-proxy",
                "is_failed_over": false,
                "failover_at": null,
                "last_switch_at": null,
                "degradation_active": false,
                "all_unhealthy_since": null,
            },
            "proxy_health": {},
            "selections": {"selections": {}, "total": 0},
        });
        let inventory = json!({
            "schema_version": 1,
            "identity": identity,
            "config_path": config_path,
            "config_generation": 7,
            "routing_generation": 9,
            "published_at": PUBLISHED_AT,
            "routes": {"sources": sources},
        });
        Ok(Self {
            _home: home,
            _listener: listener,
            config_path,
            state_dir,
            empty_path,
            runtime,
            inventory,
        })
    }

    fn refresh_heartbeat(&mut self) -> Result<()> {
        self.runtime["captured_at"] = json!(Utc::now());
        self.runtime["captured_boot_nanos"] = boot_time_nanos()?.into();
        Ok(())
    }

    fn publish(&self, include_inventory: bool) -> Result<()> {
        if include_inventory {
            std::fs::write(
                self.state_dir.join("routing.json"),
                serde_json::to_vec_pretty(&self.inventory)?,
            )?;
        }
        std::fs::write(
            self.state_dir.join("runtime.json"),
            serde_json::to_vec_pretty(&self.runtime)?,
        )?;
        Ok(())
    }

    /// Exercise the real CLI's firewall inspection without modifying a host
    /// rule. The old presence-only check would accept the malformed chains
    /// because the expected REDIRECT still exists in every one of them.
    fn install_firewall_inspection(&self, fault: &str) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let port = self.runtime["applied"]["config"]["settings"]["listen_port"]
            .as_u64()
            .context("fixture listener port")?;
        let mut rules = format!(
            "-N INVENTORY_CHAIN\n\
             -A INVENTORY_CHAIN -d 127.0.0.0/8 -m comment --comment \"rust_proxy:v1:inventory_targets\" -j RETURN\n\
             -A INVENTORY_CHAIN -m mark --mark 0x52500001 -j RETURN\n\
             -A INVENTORY_CHAIN -d 203.0.113.9/32 -p tcp -j RETURN\n\
             -A INVENTORY_CHAIN -p tcp -m set --match-set inventory_targets dst -j REDIRECT --to-ports {port}\n"
        );
        let upstream = "-A INVENTORY_CHAIN -d 203.0.113.9/32 -p tcp -j RETURN\n";
        let mut header =
            "family inet hashsize 1024 maxelem 65536 bucketsize 12 initval 0x0410ad3f".to_string();
        let mut temporary_header = header.clone();
        let mut members = "192.0.2.7\n203.0.113.0/24\n127.0.0.0/8\n".to_string();
        match fault {
            "marked" | "nft-active" | "nft-dormant" | "nft-missing" | "nft-unreadable" => {}
            "unmarked" => {
                rules = rules.replace(
                    "-A INVENTORY_CHAIN -m mark --mark 0x52500001 -j RETURN\n",
                    "",
                );
            }
            "unconditional-return" => {
                rules = rules.replace(
                    upstream,
                    &format!("-A INVENTORY_CHAIN -j RETURN\n{upstream}"),
                );
            }
            "unconditional-drop" => {
                rules = rules.replace(upstream, &format!("-A INVENTORY_CHAIN -j DROP\n{upstream}"));
            }
            "udp-exclusion" => {
                rules = rules.replace(upstream, &upstream.replace("-p tcp", "-p udp"));
            }
            "port-exclusion" => {
                rules = rules.replace(upstream, &upstream.replace("-p tcp", "-p tcp --dport 443"));
            }
            "marked-exclusion" => {
                rules = rules.replace(
                    upstream,
                    &upstream.replace("-p tcp", "-p tcp -m mark --mark 0x1234"),
                );
            }
            "foreign-owner" => {
                rules = rules.replace("rust_proxy:v1:inventory_targets", "foreign");
            }
            "foreign-mark" => rules = rules.replace("0x52500001", "0x1234"),
            "set-counters" => {
                header.push_str(" counters");
                members = "192.0.2.7 packets 1 bytes 1\n".into();
            }
            "set-timeout" => {
                header.push_str(" timeout 30");
                members = "192.0.2.7 timeout 30\n".into();
            }
            "set-forceadd" => header.push_str(" forceadd"),
            "temporary-counters" => temporary_header.push_str(" counters"),
            "temporary-timeout" => temporary_header.push_str(" timeout 30"),
            "member-counters" => members = "192.0.2.7 packets 1 bytes 1\n".into(),
            "member-comment" => members = "192.0.2.7 comment \"foreign\"\n".into(),
            "member-timeout" => members = "192.0.2.7 timeout 30\n".into(),
            "member-nomatch" => members.push_str("203.0.113.8 nomatch\n"),
            "member-invalid" => members.push_str("203.0.113.0/99\n"),
            _ => anyhow::bail!("unknown inspection fixture: {fault}"),
        }
        std::fs::write(self.empty_path.join("chain.rules"), rules)?;
        for (name, options, entries) in [
            ("inventory_targets", header.as_str(), members.as_str()),
            ("inventory_targets_tmp", temporary_header.as_str(), ""),
        ] {
            std::fs::write(
                self.empty_path.join(format!("{name}.list")),
                format!("Name: {name}\nType: hash:net\nHeader: {options}\nMembers:\n{entries}"),
            )?;
        }
        let backend = if fault.starts_with("nft-") {
            "nf_tables"
        } else {
            "legacy"
        };
        let iptables = format!(
            r#"#!/bin/sh
case "$*" in
    '--version') printf '%s\n' 'iptables v1.8.11 ({backend})' ;;
    '--wait 2 -t nat -S INVENTORY_CHAIN') exec /bin/cat "${{0%/*}}/chain.rules" ;;
    '--wait 2 -t nat -S OUTPUT') printf '%s\n' '-P OUTPUT ACCEPT' '-A OUTPUT -j INVENTORY_CHAIN' ;;
    '-t nat -C INVENTORY_CHAIN -p tcp -m set --match-set inventory_targets dst -j REDIRECT --to-ports {port}') exit 0 ;;
    *) printf 'unexpected iptables inspection: %s\n' "$*" >&2; exit 64 ;;
esac
"#
        );
        let ipset = r#"#!/bin/sh
case "$*" in
    'list inventory_targets'|'list inventory_targets_tmp')
        exec /bin/cat "${0%/*}/$2.list" ;;
    *) printf 'unexpected ipset inspection: %s\n' "$*" >&2; exit 64 ;;
esac
"#;
        let inventory = match fault {
            "nft-active" => r#"{"nftables":[{"table":{"family":"ip","name":"nat"}}]}"#,
            "nft-dormant" => {
                r#"{"nftables":[{"table":{"family":"ip","name":"nat","flags":"dormant"}}]}"#
            }
            "nft-missing" => r#"{"nftables":[]}"#,
            _ => "",
        };
        let nft = format!(
            r#"#!/bin/sh
[ "$*" = "-j list tables" ] || exit 64
[ -n '{inventory}' ] || exit 1
printf '%s\n' '{inventory}'
"#
        );
        for (name, script) in [
            ("iptables", iptables.as_str()),
            ("ipset", ipset),
            ("nft", nft.as_str()),
        ] {
            let path = self.empty_path.join(name);
            std::fs::write(&path, script)?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }

    fn state_files(&self) -> Result<Vec<std::ffi::OsString>> {
        let mut names = std::fs::read_dir(&self.state_dir)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        names.sort();
        Ok(names)
    }

    async fn machine(&self, args: &[&str], format: &str) -> Result<Value> {
        let paths = [
            self.config_path.clone(),
            self.state_dir.join("runtime.json"),
            self.state_dir.join("routing.json"),
        ];
        let before = paths
            .iter()
            .map(|path| optional_bytes(path))
            .collect::<Result<Vec<_>>>()?;
        let files_before = self.state_files()?;
        let mut command = Command::new(env!("CARGO_BIN_EXE_rust_proxy"));
        command
            .args(args)
            .env("RUST_PROXY_CONFIG", &self.config_path)
            .env("RUST_PROXY_STATE_DIR", &self.state_dir)
            .env("PATH", &self.empty_path)
            .env("RUST_LOG", "")
            .env_remove("RUST_PROXY_OUTPUT_FORMAT")
            .env_remove("TOON_DEFAULT_FORMAT")
            .env_remove("RUST_PROXY_TEST_MODE")
            .env_remove("RUST_PROXY_TEST_METRICS")
            .env_remove("RUST_PROXY_TEST_ORIGINAL_DST")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if format == "toon" {
            command.args(["--format", "toon"]);
        } else {
            command.arg("--json");
        }
        let output = tokio::time::timeout(Duration::from_secs(3), command.output())
            .await
            .context("routing observation CLI exceeded its three-second watchdog")??;
        eprintln!(
            "inventory CLI {args:?} ({format}): status {}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let after = paths
            .iter()
            .map(|path| optional_bytes(path))
            .collect::<Result<Vec<_>>>()?;
        assert_eq!(
            after, before,
            "read-only CLI changed config/runtime/inventory bytes"
        );
        assert_eq!(
            self.state_files()?,
            files_before,
            "read-only CLI created state/lock files"
        );
        anyhow::ensure!(output.status.success(), "routing observation CLI failed");
        for bytes in [&output.stdout, &output.stderr] {
            anyhow::ensure!(!bytes.contains(&0x1b), "machine output contains ANSI");
        }
        if format == "toon" {
            Ok(toon_rust::try_decode(std::str::from_utf8(&output.stdout)?, None)?.into())
        } else {
            serde_json::from_slice(&output.stdout).context("complete stdout is not JSON")
        }
    }
}

fn address<'a>(report: &'a Value, expected: &str) -> Result<&'a Value> {
    report["addresses"]
        .as_array()
        .context("address reports array")?
        .iter()
        .find(|row| row["address"] == expected)
        .with_context(|| format!("missing address report for {expected}: {report}"))
}

fn assert_available(report: &Value) {
    assert_eq!(report["status"], "available");
    assert_eq!(report["daemon_status"], "ready");
    assert_eq!(report["inventory_available"], true);
    assert_eq!(report["basis"], "published_applied_inventory");
    assert_eq!(report["kernel_verified"], false);
    assert_eq!(report["routing_scope"], "destination_ipv4_tcp");
    assert_eq!(report["exact_hostname_isolation"], false);
    assert_eq!(report["config_generation"].as_f64(), Some(7.0));
    assert_eq!(report["routing_generation"].as_f64(), Some(9.0));
    assert_eq!(report["published_at"], PUBLISHED_AT);
}

#[tokio::test]
async fn targets_routes_lists_full_provenance_and_survives_malformed_config() -> Result<()> {
    let mut fixture = InventoryFixture::new()?;
    for malformed in [false, true] {
        if malformed {
            std::fs::write(&fixture.config_path, b"[settings\nmalformed = true\n")?;
        }
        for format in ["json", "toon"] {
            fixture.refresh_heartbeat()?;
            fixture.publish(true)?;
            let report = fixture.machine(&["targets", "routes"], format).await?;
            assert_available(&report);
            for (field, expected) in [
                ("dns_entries", 1.0),
                ("provider_entries", 1.0),
                ("upstream_exclusion_entries", 1.0),
                ("system_exclusion_entries", 1.0),
                ("distinct_target_entries", 2.0),
                ("stale_sources", 1.0),
            ] {
                assert_eq!(
                    report["summary"][field].as_f64(),
                    Some(expected),
                    "{report}"
                );
            }
            let sources = report["sources"]
                .as_array()
                .context("full source inventory")?;
            assert_eq!(sources.len(), 4);
            assert_eq!(sources[0]["source"], "dns:listed.invalid");
            assert_eq!(sources[0]["entries"], json!(["192.0.2.7"]));
            assert_eq!(sources[1]["kind"], "provider");
            assert_eq!(sources[1]["entries"], json!(["203.0.113.0/24"]));
            assert_eq!(sources[1]["stale"], true);
            assert_eq!(sources[1]["last_success_at"], PUBLISHED_AT);
            assert_eq!(sources[2]["kind"], "upstream");
            assert_eq!(sources[3]["kind"], "system");
            assert_eq!(report["addresses"], json!([]));
        }
    }
    Ok(())
}

#[tokio::test]
async fn targets_routes_explains_shared_provider_upstream_and_loopback_addresses() -> Result<()> {
    let mut fixture = InventoryFixture::new()?;
    for format in ["json", "toon"] {
        fixture.refresh_heartbeat()?;
        fixture.publish(true)?;
        let report = fixture
            .machine(
                &[
                    "targets",
                    "routes",
                    "--address",
                    "203.0.113.9,192.0.2.7,203.0.113.8,127.0.0.1,198.51.100.2,192.0.2.7",
                ],
                format,
            )
            .await?;
        assert_available(&report);
        assert!(
            report["sources"].is_null(),
            "filtered view repeated the full inventory"
        );
        assert_eq!(
            report["addresses"]
                .as_array()
                .context("address list")?
                .len(),
            5
        );
        let shared = address(&report, "192.0.2.7")?;
        assert_eq!(shared["would_proxy"], true);
        assert_eq!(shared["matches"][0]["source"], "dns:listed.invalid");
        assert_eq!(shared["matches"][0]["entry"], "192.0.2.7");
        assert_eq!(shared["exclusions"], json!([]));
        let provider = address(&report, "203.0.113.8")?;
        assert_eq!(provider["would_proxy"], true);
        assert_eq!(provider["matches"][0]["source"], "provider:aws");
        assert_eq!(provider["matches"][0]["entry"], "203.0.113.0/24");
        assert_eq!(provider["matches"][0]["stale"], true);
        let upstream = address(&report, "203.0.113.9")?;
        assert_eq!(upstream["would_proxy"], false);
        assert_eq!(upstream["matches"][0]["source"], "provider:aws");
        assert_eq!(upstream["exclusions"][0]["source"], "upstream:203.0.113.9");
        let loopback = address(&report, "127.0.0.1")?;
        assert_eq!(loopback["would_proxy"], false);
        assert_eq!(loopback["exclusions"][0]["source"], "system:loopback");
        assert_eq!(loopback["exclusions"][0]["entry"], "127.0.0.0/8");
        let direct = address(&report, "198.51.100.2")?;
        assert_eq!(direct["would_proxy"], false);
        assert_eq!(direct["matches"], json!([]));
        assert_eq!(direct["exclusions"], json!([]));
    }
    Ok(())
}

#[tokio::test]
async fn test_uses_published_shared_ip_and_exclusion_evidence_when_kernel_is_unavailable(
) -> Result<()> {
    let mut fixture = InventoryFixture::new()?;
    for format in ["json", "toon"] {
        for (input, expected) in [
            ("192.0.2.7", true),
            ("203.0.113.8", true),
            ("203.0.113.9", false),
            ("127.0.0.1", false),
        ] {
            fixture.refresh_heartbeat()?;
            fixture.publish(true)?;
            let report = fixture.machine(&["test", input], format).await?;
            assert_eq!(report["daemon_running"], true, "{report}");
            assert_eq!(report["routing_decision"]["domain_in_targets"], false);
            assert_eq!(report["resolved_ips"], json!([input]));
            assert!(report["dns_error"].is_null());
            assert_eq!(report["inventory_status"], "available");
            assert_eq!(report["prediction_basis"], "applied_inventory");
            assert_eq!(report["applied_inventory_match"], expected);
            assert_eq!(report["would_proxy"], expected);
            assert!(report["live_ipset_match"].is_null());
            assert_eq!(report["kernel_verified"], false);
            assert_eq!(report["exact_hostname_isolation"], false);
            let rows = report["address_routes"]
                .as_array()
                .context("test address routes")?;
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0]["would_proxy"], expected);
            if input == "192.0.2.7" {
                assert_eq!(rows[0]["matches"][0]["source"], "dns:listed.invalid");
            } else if input == "203.0.113.8" {
                assert_eq!(rows[0]["matches"][0]["stale"], true);
            } else {
                let kind = if input == "127.0.0.1" {
                    "system"
                } else {
                    "upstream"
                };
                assert_eq!(rows[0]["exclusions"][0]["kind"], kind);
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn test_and_status_require_complete_kernel_routing_instead_of_redirect_presence() -> Result<()>
{
    let mut fixture = InventoryFixture::new()?;
    for fault in [
        "marked",
        "unmarked",
        "nft-active",
        "nft-dormant",
        "nft-missing",
        "unconditional-return",
        "unconditional-drop",
        "udp-exclusion",
        "port-exclusion",
        "marked-exclusion",
        "foreign-owner",
        "foreign-mark",
    ] {
        fixture.install_firewall_inspection(fault)?;
        fixture.refresh_heartbeat()?;
        fixture.publish(true)?;
        let complete = matches!(fault, "marked" | "unmarked" | "nft-active");
        let status = fixture.machine(&["status"], "json").await?;
        assert_eq!(status["rules_active"], complete, "{fault}: {status}");

        let cases: &[(&str, bool)] = if complete {
            &[
                ("192.0.2.7", true),
                ("203.0.113.8", true),
                ("203.0.113.9", false),
                ("127.0.0.1", false),
                ("198.51.100.7", false),
            ]
        } else {
            &[("192.0.2.7", true)]
        };
        for &(address, expected) in cases {
            fixture.refresh_heartbeat()?;
            fixture.publish(true)?;
            let report = fixture.machine(&["test", address], "json").await?;
            assert_eq!(report["would_proxy"], expected, "{fault}: {report}");
            assert_eq!(report["kernel_verified"], complete, "{fault}: {report}");
            if complete {
                assert_eq!(
                    report["prediction_basis"], "live_ipset",
                    "{fault}: {report}"
                );
                assert_eq!(report["live_ipset_match"], expected, "{fault}: {report}");
            } else {
                assert!(report["live_ipset_match"].is_null(), "{fault}: {report}");
                assert_eq!(
                    report["prediction_basis"], "applied_inventory",
                    "An altered live chain must not turn retained inventory into kernel proof: {fault}: {report}"
                );
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn test_and_status_refuse_unverified_kernel_state_instead_of_certifying_direct_traffic(
) -> Result<()> {
    let mut fixture = InventoryFixture::new()?;
    for fault in [
        "nft-unreadable",
        "set-counters",
        "set-timeout",
        "set-forceadd",
        "temporary-counters",
        "temporary-timeout",
        "member-counters",
        "member-comment",
        "member-timeout",
        "member-nomatch",
        "member-invalid",
    ] {
        fixture.install_firewall_inspection(fault)?;
        fixture.refresh_heartbeat()?;
        fixture.publish(true)?;
        let status = fixture.machine(&["status"], "json").await?;
        assert!(status["rules_active"].is_null(), "{fault}: {status}");
        fixture.refresh_heartbeat()?;
        fixture.publish(true)?;
        let report = fixture.machine(&["test", "192.0.2.7"], "json").await?;
        assert_eq!(report["kernel_verified"], false, "{fault}: {report}");
        assert!(report["live_ipset_match"].is_null(), "{fault}: {report}");
        assert_eq!(
            report["prediction_basis"], "applied_inventory",
            "{fault}: {report}"
        );
        assert_eq!(
            report["would_proxy"], true,
            "Unsupported kernel data must not become a verified direct route: {fault}: {report}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn routing_inventory_rejects_mismatched_foreign_missing_invalid_and_stale_evidence(
) -> Result<()> {
    for (case, expected) in [
        ("config_generation", "generation_mismatch"),
        ("routing_generation", "generation_mismatch"),
        ("identity", "foreign"),
        ("config_path", "foreign"),
        ("missing", "missing"),
        ("invalid", "invalid"),
        ("schema", "unsupported"),
        ("not_published", "not_published"),
        ("test_mode", "test_mode"),
        ("stale_runtime", "runtime_unavailable"),
    ] {
        let mut fixture = InventoryFixture::new()?;
        match case {
            "config_generation" => fixture.inventory["config_generation"] = 8.into(),
            "routing_generation" => fixture.inventory["routing_generation"] = 10.into(),
            "identity" => {
                let ticks = fixture.inventory["identity"]["start_ticks"]
                    .as_u64()
                    .context("fixture start ticks")?;
                fixture.inventory["identity"]["start_ticks"] = (ticks + 1).into();
            }
            "config_path" => {
                fixture.inventory["config_path"] =
                    json!(fixture._home.path().join("foreign-config.toml"));
            }
            "schema" => fixture.inventory["schema_version"] = 2.into(),
            "not_published" => {
                fixture.runtime["applied"]["route_inventory_available"] = false.into()
            }
            "test_mode" => fixture.runtime["test_mode"] = true.into(),
            "stale_runtime" => {
                fixture.runtime["captured_boot_nanos"] = boot_time_nanos()?
                    .checked_sub(6_000_000_000)
                    .context("host uptime must exceed six seconds for stale fixture")?
                    .into();
            }
            "missing" | "invalid" => {}
            _ => anyhow::bail!("unknown inventory fixture case"),
        }
        fixture.publish(case != "missing")?;
        if case == "invalid" {
            std::fs::write(fixture.state_dir.join("routing.json"), b"{invalid sidecar")?;
        }
        let report = fixture
            .machine(&["targets", "routes", "--address", "192.0.2.7"], "json")
            .await?;
        assert_eq!(report["status"], expected, "{case}: {report}");
        let daemon_status = if case == "stale_runtime" {
            "stale"
        } else {
            "ready"
        };
        assert_eq!(report["daemon_status"], daemon_status, "{case}: {report}");
        assert_eq!(report["inventory_available"], false);
        assert_eq!(report["kernel_verified"], false);
        for field in [
            "config_generation",
            "routing_generation",
            "summary",
            "sources",
            "addresses",
        ] {
            assert!(
                report[field].is_null(),
                "{case} exposed untrusted {field}: {report}"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn live_test_without_inventory_reports_unknown_instead_of_direct() -> Result<()> {
    let mut fixture = InventoryFixture::new()?;
    for format in ["json", "toon"] {
        fixture.refresh_heartbeat()?;
        fixture.publish(false)?;
        let report = fixture.machine(&["test", "192.0.2.7"], format).await?;
        assert_eq!(report["daemon_running"], true, "{report}");
        assert_eq!(report["resolved_ips"], json!(["192.0.2.7"]));
        assert!(report["dns_error"].is_null());
        assert_eq!(report["inventory_status"], "missing");
        assert_eq!(report["prediction_basis"], "unknown");
        assert!(
            report["would_proxy"].is_null(),
            "missing evidence certified a direct route: {report}"
        );
        assert!(report["live_ipset_match"].is_null());
        assert!(report["applied_inventory_match"].is_null());
        assert!(report["address_routes"].is_null());
        assert_eq!(report["kernel_verified"], false);
    }
    Ok(())
}

#[tokio::test]
async fn terminal_health_summary_uses_live_observations_or_labelled_history() -> Result<()> {
    let mut fixture = InventoryFixture::new()?;
    let id = "inventory-proxy";
    let config = &mut fixture.runtime["applied"]["config"];
    config["settings"]["health_check_enabled"] = true.into();
    std::fs::write(&fixture.config_path, toml::to_string(config)?)?;
    let history = json!({
        "bytes_sent": 0, "bytes_received": 0, "ping_samples": 0,
        "health_status": "unhealthy", "consecutive_failures": 7
    });
    std::fs::write(
        fixture.state_dir.join("state.json"),
        serde_json::to_vec(&json!({"proxies": {(id): history}}))?,
    )?;
    for (ready, sampled, expected, source) in [
        (true, true, "Healthy", "running daemon"),
        (true, false, "Unknown", "running daemon"),
        (false, false, "Unhealthy", "persisted history"),
    ] {
        fixture.runtime["ready"] = ready.into();
        fixture.runtime["proxy_health"] = if sampled {
            let mut live = history.clone();
            live["health_status"] = "healthy".into();
            live["consecutive_failures"] = 0.into();
            json!({(id): live})
        } else {
            json!({})
        };
        fixture.refresh_heartbeat()?;
        fixture.publish(false)?;

        // util-linux script supplies a real terminal; a pipe selects JSON.
        // Limit PATH for the observed CLI so it cannot run firewall tools.
        let mut terminal = Command::new("script");
        terminal
            .args([
                "-qec",
                r#"PATH="$EMPTY_PATH" exec "$STATUS_BINARY" status"#,
                "/dev/null",
            ])
            .env("SHELL", "/bin/sh")
            .env("STATUS_BINARY", env!("CARGO_BIN_EXE_rust_proxy"))
            .env("EMPTY_PATH", &fixture.empty_path)
            .env("RUST_PROXY_CONFIG", &fixture.config_path)
            .env("RUST_PROXY_STATE_DIR", &fixture.state_dir)
            .env_remove("CI")
            .env_remove("GITHUB_ACTIONS")
            .env_remove("CLAUDE_CODE")
            .env_remove("CODEX_CLI")
            .env_remove("NO_COLOR")
            .stdin(Stdio::null())
            .kill_on_drop(true);
        let output = tokio::time::timeout(Duration::from_secs(5), terminal.output()).await??;
        let text = String::from_utf8(output.stdout)?;
        anyhow::ensure!(output.status.success(), "terminal status failed: {text}");
        let row = text
            .lines()
            .find(|line| line.trim_start().starts_with(id))
            .context("missing proxy row in terminal health summary")?;
        assert!(row.contains(expected), "expected {expected} in {row}");
        let label = format!("Proxy health source: {source}");
        assert!(text.contains(&label), "{text}");
    }
    Ok(())
}
