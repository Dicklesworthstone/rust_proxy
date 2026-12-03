//! DNS and connection diagnostics through the actual CLI and local endpoints.

use anyhow::{Context as _, Result};
use serde_json::Value;
use std::process::Output;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn trace_output(target: &str, format: &str) -> Result<Output> {
    let directory = tempfile::tempdir()?;
    let config_path = directory.path().join("config.toml");
    // No upstream is needed to observe the DNS phase. Selection fails after
    // that phase, preventing later connection work from hiding its result.
    std::fs::write(&config_path, "proxies = []\ntargets = []\n")?;
    run_trace(&config_path, directory.path(), target, format, false).await
}

async fn run_trace(
    config_path: &std::path::Path,
    state_dir: &std::path::Path,
    target: &str,
    format: &str,
    tls: bool,
) -> Result<Output> {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_rust_proxy"));
    command
        .args(["trace", target, "--format", format])
        .env("RUST_PROXY_CONFIG", config_path)
        .env("RUST_PROXY_STATE_DIR", state_dir.join("state"))
        .env_remove("RUST_PROXY_OUTPUT_FORMAT")
        .env_remove("TOON_DEFAULT_FORMAT")
        .kill_on_drop(true);
    if tls {
        command.arg("--tls");
    }
    tokio::time::timeout(Duration::from_secs(15), command.output())
        .await
        .context("trace exceeded the diagnostic watchdog")?
        .context("failed to execute trace")
}

fn trace_report(output: &Output, format: &str) -> Result<Value> {
    assert!(!output.stdout.contains(&0x1b), "ANSI in machine output");
    let report: Value = if format == "toon" {
        toon_rust::try_decode(std::str::from_utf8(&output.stdout)?, None)?.into()
    } else {
        serde_json::from_slice(&output.stdout)?
    };
    let success = report["success"]
        .as_bool()
        .context("trace report is missing its success result")?;
    assert_eq!(
        output.status.code(),
        Some(if success { 0 } else { 1 }),
        "trace exit status disagrees with its report: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(report)
}

fn trace_proxy_config(url: &str) -> Result<String> {
    let mut config: toml::Value =
        toml::from_str(&crate::common::fixtures::single_proxy_config(12345, url))?;
    config["targets"] = toml::Value::Array(Vec::new());
    config["settings"]
        .as_table_mut()
        .context("trace settings fixture")?
        .insert("health_check_timeout_ms".into(), 250.into());
    Ok(toml::to_string(&config)?)
}

#[tokio::test]
async fn trace_reports_real_lookup_failure_instead_of_empty_success() -> Result<()> {
    // A DNS label longer than 63 bytes is rejected by the system resolver;
    // this failure requires neither a public nameserver nor a network outage.
    let host = format!("{}.invalid", "a".repeat(64));
    let output = trace_output(&format!("http://{host}/"), "json").await?;
    let report = trace_report(&output, "json")?;
    assert_eq!(report["success"], false);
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
        assert_eq!(report["success"], false);
        assert_eq!(report["resolved_ips"], serde_json::json!([]));
        let error = report["dns_error"].as_str().context("missing DNS error")?;
        assert!(error.contains("::1: IPv6-only answers"), "{error}");
        assert_eq!(report["steps"][0]["status"], "failed");
        assert_eq!(report["steps"][0]["detail"], error);
    }
    Ok(())
}

#[tokio::test]
async fn trace_reports_success_for_local_ipv4_lookup_but_failed_proxy_selection() -> Result<()> {
    let output = trace_output("http://127.0.0.1:8080/", "json").await?;
    let report = trace_report(&output, "json")?;
    assert_eq!(report["success"], false);
    assert_eq!(report["resolved_ips"], serde_json::json!(["127.0.0.1"]));
    assert!(report["dns_error"].is_null());
    assert_eq!(report["steps"][0]["status"], "ok");
    assert_eq!(report["steps"][1]["status"], "failed");
    assert!(report["steps"][0]["detail"]
        .as_str()
        .context("missing DNS detail")?
        .contains("127.0.0.1"));
    Ok(())
}

#[tokio::test]
async fn trace_reports_and_parse_errors_redact_target_credentials() -> Result<()> {
    for (target, parsed) in [
        (
            "http://dns-private-user:dns-private-password@127.0.0.1:8080/",
            true,
        ),
        ("http://dns-private-user:dns-private-password@[", false),
    ] {
        let output = trace_output(target, "json").await?;
        assert_eq!(output.status.code(), Some(1));
        for bytes in [&output.stdout, &output.stderr] {
            let text = String::from_utf8_lossy(bytes);
            assert!(!text.contains("dns-private-user"), "{text}");
            assert!(!text.contains("dns-private-password"), "{text}");
        }
        if parsed {
            let report = trace_report(&output, "json")?;
            assert_eq!(report["input"], "http://127.0.0.1:8080/");
            assert!(report["dns_error"].is_null());
        } else {
            assert!(String::from_utf8_lossy(&output.stderr).contains("Invalid target"));
        }
    }
    Ok(())
}

#[tokio::test]
async fn trace_transport_results_control_exit_status_and_preserve_machine_reports() -> Result<()> {
    for format in ["json", "toon"] {
        for (response, tls, success, failed_phase) in [
            (
                Some("HTTP/1.1 200 Connection Established\r\n\r\n"),
                false,
                true,
                None,
            ),
            (
                Some("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"),
                false,
                false,
                Some("Proxy response"),
            ),
            (
                Some("HTTP/1.1 503 Unavailable\r\n\r\n"),
                false,
                false,
                Some("Proxy response"),
            ),
            (None, false, false, Some("Proxy response")),
            (
                Some("HTTP/1.1 200 Connection Established\r\n\r\nUNSOLICITED"),
                true,
                false,
                Some("TLS handshake"),
            ),
        ] {
            let directory = tempfile::tempdir()?;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            let url = format!("http://trace-user:trace-password@{address}");
            let config_path = directory.path().join("config.toml");
            std::fs::write(&config_path, trace_proxy_config(&url)?)?;

            // The peer has no timeout shorter than the command watchdog. A
            // silent reply therefore exercises the production response budget.
            let peer = async {
                let (mut socket, _) = listener.accept().await?;
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let byte = socket.read_u8().await?;
                    request.push(byte);
                    anyhow::ensure!(request.len() <= 16 * 1024, "oversized CONNECT request");
                }
                let request = String::from_utf8(request)?;
                assert!(request.starts_with("CONNECT 127.0.0.1:8080 HTTP/1.1\r\n"));
                assert!(request.contains(
                    "Proxy-Authorization: Basic dHJhY2UtdXNlcjp0cmFjZS1wYXNzd29yZA==\r\n"
                ));
                if let Some(response) = response {
                    socket.write_all(response.as_bytes()).await?;
                }
                let mut remaining = Vec::new();
                match socket.read_to_end(&mut remaining).await {
                    Ok(_) => {}
                    Err(error) if tls && error.kind() == std::io::ErrorKind::ConnectionReset => {}
                    Err(error) => return Err(error.into()),
                }
                if !tls {
                    assert!(
                        remaining.is_empty(),
                        "trace sent application bytes after a completed or failed diagnostic"
                    );
                }
                Ok::<(), anyhow::Error>(())
            };
            let (output, ()) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::try_join!(
                    run_trace(
                        &config_path,
                        directory.path(),
                        "http://127.0.0.1:8080/",
                        format,
                        tls,
                    ),
                    peer,
                )
            })
            .await
            .context("trace transport test exceeded its watchdog")??;
            let report = trace_report(&output, format)?;
            assert_eq!(report["success"], success, "{report}");
            assert_eq!(report["proxy"]["id"], "test-proxy");
            if let Some(phase) = failed_phase {
                assert!(report["steps"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|step| step["name"] == phase && step["status"] == "failed"));
            }
            for bytes in [&output.stdout, &output.stderr] {
                let text = String::from_utf8_lossy(bytes);
                assert!(!text.contains("trace-password"), "{text}");
                assert!(
                    !text.contains("dHJhY2UtdXNlcjp0cmFjZS1wYXNzd29yZA=="),
                    "{text}"
                );
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn trace_reports_tcp_and_credential_failures_before_connect_exchange() -> Result<()> {
    for format in ["json", "toon"] {
        for invalid_credentials in [false, true] {
            // Bind without listening: the port stays reserved while TCP
            // connects receive a real refusal, avoiding a released-port race.
            let reserved = socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::STREAM,
                Some(socket2::Protocol::TCP),
            )?;
            reserved.bind(&std::net::SocketAddr::from(([127, 0, 0, 1], 0)).into())?;
            let address = reserved
                .local_addr()?
                .as_socket()
                .context("reserved port")?;
            let password = if invalid_credentials {
                "trace-password%0A"
            } else {
                "trace-password"
            };
            let url = format!("http://trace-user:{password}@{address}");
            let directory = tempfile::tempdir()?;
            let config_path = directory.path().join("config.toml");
            std::fs::write(&config_path, trace_proxy_config(&url)?)?;
            let output = run_trace(
                &config_path,
                directory.path(),
                "http://127.0.0.1:8080/",
                format,
                false,
            )
            .await?;
            let report = trace_report(&output, format)?;
            assert_eq!(report["success"], false);
            let phase = if invalid_credentials {
                "Proxy selection"
            } else {
                "Proxy connect"
            };
            assert!(report["steps"]
                .as_array()
                .context("trace phases")?
                .iter()
                .any(|step| step["name"] == phase && step["status"] == "failed"));
            assert_eq!(report["proxy"].is_null(), invalid_credentials);
            for bytes in [&output.stdout, &output.stderr] {
                assert!(!String::from_utf8_lossy(bytes).contains("trace-password"));
            }
        }
    }
    Ok(())
}
