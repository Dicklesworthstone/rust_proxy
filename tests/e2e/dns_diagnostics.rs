//! DNS diagnostics through the actual CLI, without public DNS dependencies.

use anyhow::{Context as _, Result};
use serde_json::Value;
use std::process::Output;
use std::time::Duration;

async fn trace_output(target: &str, format: &str) -> Result<Output> {
    let directory = tempfile::tempdir()?;
    let config_path = directory.path().join("config.toml");
    // No upstream is needed to observe the DNS phase. Selection fails after
    // that phase, preventing later connection work from hiding its result.
    std::fs::write(&config_path, "proxies = []\ntargets = []\n")?;
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_rust_proxy"));
    command
        .args(["trace", target, "--format", format])
        .env("RUST_PROXY_CONFIG", &config_path)
        .env("RUST_PROXY_STATE_DIR", directory.path().join("state"))
        .env_remove("RUST_PROXY_OUTPUT_FORMAT")
        .env_remove("TOON_DEFAULT_FORMAT")
        .kill_on_drop(true);
    tokio::time::timeout(Duration::from_secs(15), command.output())
        .await
        .context("trace exceeded the diagnostic watchdog")?
        .context("failed to execute trace")
}

fn trace_report(output: &Output, format: &str) -> Result<Value> {
    assert!(
        output.status.success(),
        "trace failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!output.stdout.contains(&0x1b), "ANSI in machine output");
    if format == "toon" {
        Ok(toon_rust::try_decode(std::str::from_utf8(&output.stdout)?, None)?.into())
    } else {
        Ok(serde_json::from_slice(&output.stdout)?)
    }
}

#[tokio::test]
async fn trace_reports_real_lookup_failure_instead_of_empty_success() -> Result<()> {
    // A DNS label longer than 63 bytes is rejected by the system resolver;
    // this failure requires neither a public nameserver nor a network outage.
    let host = format!("{}.invalid", "a".repeat(64));
    let output = trace_output(&format!("http://{host}/"), "json").await?;
    let report = trace_report(&output, "json")?;
    assert_eq!(report["resolved_ips"], serde_json::json!([]));
    let error = report["dns_error"].as_str().context("missing DNS error")?;
    assert!(error.contains("no usable IPv4 addresses"), "{error}");
    assert!(error.contains(&host), "{error}");
    assert_eq!(report["steps"][0]["name"], "DNS resolution");
    assert_eq!(report["steps"][0]["status"], "failed");
    assert_eq!(report["steps"][0]["detail"], error);
    assert!(!String::from_utf8_lossy(&output.stdout).contains("Resolved 0"));
    Ok(())
}

#[tokio::test]
async fn trace_distinguishes_ipv6_only_answers_in_json_and_toon() -> Result<()> {
    for format in ["json", "toon"] {
        let output = trace_output("http://[::1]:8080/", format).await?;
        let report = trace_report(&output, format)?;
        assert_eq!(report["resolved_ips"], serde_json::json!([]));
        let error = report["dns_error"].as_str().context("missing DNS error")?;
        assert!(error.contains("::1: IPv6-only answers"), "{error}");
        assert_eq!(report["steps"][0]["status"], "failed");
        assert_eq!(report["steps"][0]["detail"], error);
    }
    Ok(())
}

#[tokio::test]
async fn trace_reports_success_for_local_ipv4_literal() -> Result<()> {
    let output = trace_output("http://127.0.0.1:8080/", "json").await?;
    let report = trace_report(&output, "json")?;
    assert_eq!(report["resolved_ips"], serde_json::json!(["127.0.0.1"]));
    assert!(report["dns_error"].is_null());
    assert_eq!(report["steps"][0]["status"], "ok");
    assert!(report["steps"][0]["detail"]
        .as_str()
        .context("missing DNS detail")?
        .contains("127.0.0.1"));
    Ok(())
}

#[tokio::test]
async fn trace_reports_and_parse_errors_redact_target_credentials() -> Result<()> {
    for (target, success) in [
        (
            "http://dns-private-user:dns-private-password@127.0.0.1:8080/",
            true,
        ),
        ("http://dns-private-user:dns-private-password@[", false),
    ] {
        let output = trace_output(target, "json").await?;
        assert_eq!(output.status.success(), success);
        for bytes in [&output.stdout, &output.stderr] {
            let text = String::from_utf8_lossy(bytes);
            assert!(!text.contains("dns-private-user"), "{text}");
            assert!(!text.contains("dns-private-password"), "{text}");
        }
        if success {
            let report = trace_report(&output, "json")?;
            assert_eq!(report["input"], "http://127.0.0.1:8080/");
            assert!(report["dns_error"].is_null());
        } else {
            assert!(String::from_utf8_lossy(&output.stderr).contains("Invalid target"));
        }
    }
    Ok(())
}
