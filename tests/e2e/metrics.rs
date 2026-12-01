//! Real HTTP metrics and daemon startup checks through the rootless seam.
//!
//! Only these tests set RUST_PROXY_TEST_METRICS=1. The normal test seam still
//! skips metrics, and neither mode exercises or modifies the host firewall.

use anyhow::{Context, Result};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};

use crate::common::mock_proxy::{MockBehavior, MockProxy};
use crate::common::TestHarness;

const ORIGINAL_DST: &str = "metrics-test.invalid:443";
const PAYLOAD: &[u8] = b"metrics-endpoint-real-tunnel-payload";

fn require_non_root() -> Result<()> {
    anyhow::ensure!(
        unsafe { libc::geteuid() } != 0,
        "metrics daemon tests must run as a non-root user"
    );
    Ok(())
}

fn command(harness: &TestHarness) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rust_proxy"));
    command
        .env("RUST_PROXY_CONFIG", &harness.config_path)
        .env("RUST_PROXY_STATE_DIR", &harness.state_dir)
        .env("RUST_LOG", "debug")
        .env_remove("RUST_PROXY_OUTPUT_FORMAT")
        .env_remove("TOON_DEFAULT_FORMAT")
        .env_remove("RUST_PROXY_TEST_MODE")
        .env_remove("RUST_PROXY_TEST_METRICS")
        .env_remove("RUST_PROXY_TEST_ORIGINAL_DST")
        .stdin(Stdio::null())
        .kill_on_drop(true);
    command
}

async fn metrics_harness(
    mock: &MockProxy,
    metrics_port: u16,
    path: &str,
    enabled: bool,
) -> Result<TestHarness> {
    let harness = TestHarness::new().await?;
    let mut config: toml::Value = toml::from_str(&std::fs::read_to_string(&harness.config_path)?)?;
    let table = config.as_table_mut().context("config table")?;
    let mut proxy = toml::Table::new();
    proxy.insert("id".into(), "metrics-proxy".into());
    proxy.insert("url".into(), mock.url().into());
    table.insert("proxies".into(), vec![toml::Value::Table(proxy)].into());
    table.insert("active_proxy".into(), "metrics-proxy".into());
    table.insert(
        "targets".into(),
        vec![toml::Value::String("metrics-test.invalid".into())].into(),
    );
    let settings = table
        .get_mut("settings")
        .and_then(toml::Value::as_table_mut)
        .context("settings table")?;
    settings.insert("metrics_enabled".into(), enabled.into());
    settings.insert("metrics_bind".into(), "127.0.0.1".into());
    settings.insert("metrics_port".into(), i64::from(metrics_port).into());
    settings.insert("metrics_path".into(), path.into());
    settings.insert("health_check_enabled".into(), false.into());
    std::fs::write(&harness.config_path, toml::to_string(&config)?)?;
    Ok(harness)
}

fn spawn(harness: &TestHarness, metrics_opt_in: bool) -> Result<(Child, PathBuf)> {
    let log_path = harness.temp_dir.path().join("metrics-daemon.stderr.log");
    let log = std::fs::File::create(&log_path)?;
    let mut command = command(harness);
    command
        .arg("daemon")
        .env("RUST_PROXY_TEST_MODE", "1")
        .env("RUST_PROXY_TEST_ORIGINAL_DST", ORIGINAL_DST)
        .stdout(Stdio::null())
        .stderr(Stdio::from(log));
    if metrics_opt_in {
        command.env("RUST_PROXY_TEST_METRICS", "1");
    }
    Ok((command.spawn().context("start metrics daemon")?, log_path))
}

fn read_log(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

async fn wait_for_owned_runtime(harness: &TestHarness, child: &mut Child) -> Result<()> {
    let pid = child.id().context("daemon PID")?;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            anyhow::ensure!(
                child.try_wait()?.is_none(),
                "daemon exited before owned readiness"
            );
            if let Ok(bytes) = std::fs::read(harness.state_dir.join("runtime.json")) {
                let snapshot: Value = serde_json::from_slice(&bytes)?;
                if snapshot["ready"] == true && snapshot["identity"]["pid"] == pid {
                    return Ok::<(), anyhow::Error>(());
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .context("daemon did not publish owned readiness within five seconds")?
}

async fn wait_for_failed_start(child: &mut Child) -> Result<ExitStatus> {
    tokio::time::timeout(Duration::from_secs(3), child.wait())
        .await
        .context("failed startup did not terminate within three seconds")?
        .context("wait for failed daemon")
}

async fn stop(child: &mut Child) -> Result<()> {
    let pid = child.id().context("daemon exited before SIGTERM")?;
    let signal = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .await?;
    anyhow::ensure!(signal.success(), "SIGTERM delivery failed");
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .context("daemon exceeded its five-second stop budget")??;
    anyhow::ensure!(status.success(), "daemon shutdown failed: {status}");
    Ok(())
}

async fn relay(harness: &TestHarness) -> Result<()> {
    let mut stream = TcpStream::connect(("127.0.0.1", harness.listen_port())).await?;
    stream.write_all(PAYLOAD).await?;
    let mut reply = vec![0; PAYLOAD.len()];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut reply)).await??;
    anyhow::ensure!(reply == PAYLOAD, "proxy payload did not round trip");
    stream.shutdown().await?;
    let mut tail = [0; 1];
    let received = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut tail)).await??;
    anyhow::ensure!(received == 0, "unexpected bytes after tunnel completion");
    Ok(())
}

fn metric_value(body: &str, name: &str) -> Result<f64> {
    let value = body
        .lines()
        .find_map(|line| {
            line.strip_prefix(name)
                .and_then(|value| value.strip_prefix(' '))
        })
        .with_context(|| format!("metric sample missing: {name}\n{body}"))?;
    value.parse().context("parse metric sample")
}

#[tokio::test]
async fn stalled_metrics_clients_cannot_exhaust_daemon_forwarding_descriptors() -> Result<()> {
    require_non_root()?;
    let reserved = TcpListener::bind("127.0.0.1:0").await?;
    let addr = reserved.local_addr()?;
    let mock = MockProxy::new(0, MockBehavior::TunnelEcho).await?;
    let mut harness = metrics_harness(&mock, addr.port(), "/metrics", true).await?;
    harness.temp_dir.disable_cleanup(true);
    let log_path = harness
        .temp_dir
        .path()
        .join("metrics-descriptor-pressure.stderr.log");
    let log = std::fs::File::create(&log_path)?;
    let mut daemon = command(&harness);
    daemon
        .arg("daemon")
        .env("RUST_PROXY_TEST_MODE", "1")
        .env("RUST_PROXY_TEST_METRICS", "1")
        .env("RUST_PROXY_TEST_ORIGINAL_DST", ORIGINAL_DST)
        .stdout(Stdio::null())
        .stderr(Stdio::from(log));
    // Restrict only this child. The fixture and host keep their normal limits;
    // a healthy daemon has ample descriptors for one real upstream tunnel.
    // SAFETY: pre_exec calls only async-signal-safe setrlimit before exec and
    // does not allocate, lock, or access parent-owned asynchronous resources.
    unsafe {
        daemon.pre_exec(|| {
            let limit = libc::rlimit {
                rlim_cur: 128,
                rlim_max: 128,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        });
    }
    drop(reserved);
    let mut child = daemon
        .spawn()
        .context("start descriptor-limited metrics daemon")?;
    let mut clients = Vec::new();
    let exercise = async {
        wait_for_owned_runtime(&harness, &mut child).await?;
        // A partial request forces the HTTP worker to retain each accepted
        // socket. Excess clients may wait in the kernel's bounded backlog;
        // they must not consume the forwarding process's descriptor budget.
        for _ in 0..192 {
            let mut client = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr))
                .await
                .context("metrics fixture could not queue a client")??;
            client.write_all(b"GET /metrics HTTP/1.1\r\nHost: ").await?;
            clients.push(client);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        relay(&harness)
            .await
            .context("stalled metrics clients exhausted descriptors needed for proxy forwarding")?;
        anyhow::ensure!(
            child.try_wait()?.is_none(),
            "metrics pressure stopped the daemon"
        );
        clients.clear();
        let response = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()?
            .get(format!("http://{addr}/metrics"))
            .send()
            .await?;
        anyhow::ensure!(response.status() == reqwest::StatusCode::OK);
        let body = response.text().await?;
        assert_eq!(
            metric_value(
                &body,
                r#"rust_proxy_bytes_sent_total{proxy="metrics-proxy"}"#
            )?,
            PAYLOAD.len() as f64
        );
        Ok::<(), anyhow::Error>(())
    }
    .await;
    clients.clear();
    let stopped = stop(&mut child).await;
    exercise.with_context(|| read_log(&log_path))?;
    stopped.with_context(|| read_log(&log_path))?;
    Ok(())
}

#[tokio::test]
async fn incomplete_metrics_requests_expire_without_interrupting_forwarding() -> Result<()> {
    require_non_root()?;
    let reserved = TcpListener::bind("127.0.0.1:0").await?;
    let addr = reserved.local_addr()?;
    let mock = MockProxy::new(0, MockBehavior::TunnelEcho).await?;
    let harness = metrics_harness(&mock, addr.port(), "/metrics", true).await?;
    drop(reserved);
    let (mut child, log_path) = spawn(&harness, true)?;
    let exercise = async {
        wait_for_owned_runtime(&harness, &mut child).await?;
        let mut partial = TcpStream::connect(addr).await?;
        partial
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: ")
            .await?;
        let mut byte = [0];
        let closed = tokio::time::timeout(Duration::from_secs(12), partial.read(&mut byte))
            .await
            .context("an incomplete HTTP request retained its metrics connection indefinitely")?;
        anyhow::ensure!(
            matches!(closed, Ok(0))
                || matches!(&closed, Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset),
            "expired metrics connection was not closed: {closed:?}"
        );
        relay(&harness).await?;
        let health = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()?
            .get(format!("http://{addr}/health"))
            .send()
            .await?;
        anyhow::ensure!(health.status() == reqwest::StatusCode::OK);
        anyhow::ensure!(health.text().await? == "OK");
        Ok::<(), anyhow::Error>(())
    }
    .await;
    let stopped = stop(&mut child).await;
    exercise.with_context(|| read_log(&log_path))?;
    stopped.with_context(|| read_log(&log_path))?;
    Ok(())
}

#[tokio::test]
async fn occupied_metrics_port_fails_before_listener_and_runtime_publication() -> Result<()> {
    require_non_root()?;
    let occupied = TcpListener::bind("127.0.0.1:0").await?;
    let addr = occupied.local_addr()?;
    let mock = MockProxy::new(0, MockBehavior::TunnelEcho).await?;
    let harness = metrics_harness(&mock, addr.port(), "/metrics", true).await?;
    let (mut child, log_path) = spawn(&harness, true)?;
    let status = wait_for_failed_start(&mut child)
        .await
        .with_context(|| read_log(&log_path))?;
    let log = read_log(&log_path);
    anyhow::ensure!(
        !status.success(),
        "occupied metrics port was accepted: {log}"
    );
    anyhow::ensure!(
        log.contains("Failed to bind metrics endpoint"),
        "bind failure context was lost: {log}"
    );
    anyhow::ensure!(!log.contains("panicked"), "startup panicked: {log}");
    anyhow::ensure!(
        !harness.state_dir.join("runtime.json").exists(),
        "failed startup published runtime readiness"
    );
    anyhow::ensure!(
        TcpStream::connect(("127.0.0.1", harness.listen_port()))
            .await
            .is_err(),
        "proxy listener survived metrics startup failure"
    );
    anyhow::ensure!(
        mock.get_requests().is_empty(),
        "startup admitted proxy work"
    );
    anyhow::ensure!(
        TcpStream::connect(addr).await.is_ok(),
        "the foreign metrics listener was disturbed"
    );
    Ok(())
}

#[tokio::test]
async fn custom_metrics_path_scrapes_live_traffic_and_stops_with_daemon() -> Result<()> {
    require_non_root()?;
    let reserved = TcpListener::bind("127.0.0.1:0").await?;
    let addr = reserved.local_addr()?;
    let mock = MockProxy::new(0, MockBehavior::TunnelEcho).await?;
    let harness = metrics_harness(&mock, addr.port(), "/observability/proxy-metrics", true).await?;
    drop(reserved);
    let (mut child, log_path) = spawn(&harness, true)?;
    let exercise = async {
        wait_for_owned_runtime(&harness, &mut child).await?;
        relay(&harness).await?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()?;
        let response = client
            .get(format!("http://{addr}/observability/proxy-metrics"))
            .send()
            .await?;
        anyhow::ensure!(response.status() == reqwest::StatusCode::OK);
        let body = response.text().await?;
        anyhow::ensure!(body.contains("# HELP rust_proxy_"), "{body}");
        anyhow::ensure!(body.contains("# TYPE rust_proxy_"), "{body}");
        assert_eq!(
            metric_value(
                &body,
                r#"rust_proxy_bytes_sent_total{proxy="metrics-proxy"}"#
            )?,
            PAYLOAD.len() as f64
        );
        assert_eq!(
            metric_value(
                &body,
                r#"rust_proxy_bytes_received_total{proxy="metrics-proxy"}"#
            )?,
            PAYLOAD.len() as f64
        );
        let health = client.get(format!("http://{addr}/health")).send().await?;
        anyhow::ensure!(health.status() == reqwest::StatusCode::OK);
        assert_eq!(health.text().await?, "OK");
        let absent = client.get(format!("http://{addr}/metrics")).send().await?;
        assert_eq!(absent.status(), reqwest::StatusCode::NOT_FOUND);
        anyhow::ensure!(child.try_wait()?.is_none(), "scraping stopped the daemon");
        Ok::<(), anyhow::Error>(())
    }
    .await;
    let stopped = stop(&mut child).await;
    exercise.with_context(|| read_log(&log_path))?;
    stopped.with_context(|| read_log(&log_path))?;
    anyhow::ensure!(
        TcpStream::connect(addr).await.is_err(),
        "metrics listener survived SIGTERM"
    );
    anyhow::ensure!(
        TcpStream::connect(("127.0.0.1", harness.listen_port()))
            .await
            .is_err(),
        "proxy listener survived SIGTERM"
    );
    let requests = mock.get_requests();
    anyhow::ensure!(
        requests.len() == 1
            && requests[0].request_line == format!("CONNECT {ORIGINAL_DST} HTTP/1.1"),
        "unexpected upstream requests: {requests:?}"
    );
    Ok(())
}

#[tokio::test]
async fn invalid_metrics_paths_are_rejected_by_check_and_daemon_without_panic() -> Result<()> {
    require_non_root()?;
    let occupied = TcpListener::bind("127.0.0.1:0").await?;
    let mock = MockProxy::new(0, MockBehavior::TunnelEcho).await?;
    for path in [
        "/health",
        "/{capture}",
        "/metrics/{*tail}",
        "/:legacy",
        "/*legacy",
        "/metrics?token=never-print-this-token",
        "/metrics#fragment",
        "/metrics\nsecond-line",
    ] {
        let harness = metrics_harness(&mock, occupied.local_addr()?.port(), path, true).await?;
        let checked = tokio::time::timeout(
            Duration::from_secs(3),
            command(&harness).args(["check", "--json"]).output(),
        )
        .await??;
        anyhow::ensure!(
            checked.status.code() == Some(1),
            "check accepted {path:?}: stdout={} stderr={}",
            String::from_utf8_lossy(&checked.stdout),
            String::from_utf8_lossy(&checked.stderr)
        );
        let report: Value = serde_json::from_slice(&checked.stdout)?;
        assert_eq!(report["valid"], false);
        anyhow::ensure!(
            report["errors"]
                .as_array()
                .context("check errors array")?
                .iter()
                .any(|error| error["id"] == "metrics_path"),
            "missing endpoint-specific validation: {report}"
        );
        anyhow::ensure!(
            !String::from_utf8_lossy(&checked.stdout).contains("never-print-this-token"),
            "rejected path leaked its query token"
        );
        let (mut child, log_path) = spawn(&harness, true)?;
        let status = wait_for_failed_start(&mut child)
            .await
            .with_context(|| read_log(&log_path))?;
        let log = read_log(&log_path);
        anyhow::ensure!(!status.success(), "daemon accepted {path:?}");
        anyhow::ensure!(
            log.contains("Invalid daemon configuration") && !log.contains("panicked"),
            "path validation did not run before startup: {log}"
        );
        anyhow::ensure!(
            !harness.state_dir.join("runtime.json").exists(),
            "invalid endpoint published runtime readiness"
        );
        anyhow::ensure!(
            TcpStream::connect(("127.0.0.1", harness.listen_port()))
                .await
                .is_err(),
            "invalid endpoint admitted the proxy listener"
        );
    }
    anyhow::ensure!(mock.get_requests().is_empty());
    Ok(())
}

#[tokio::test]
async fn metrics_config_and_explicit_test_opt_in_are_both_required() -> Result<()> {
    require_non_root()?;
    let occupied = TcpListener::bind("127.0.0.1:0").await?;
    let mock = MockProxy::new(0, MockBehavior::TunnelEcho).await?;
    for (configured, opt_in) in [(true, false), (false, true)] {
        let harness =
            metrics_harness(&mock, occupied.local_addr()?.port(), "/metrics", configured).await?;
        let (mut child, log_path) = spawn(&harness, opt_in)?;
        let exercise = async {
            wait_for_owned_runtime(&harness, &mut child).await?;
            relay(&harness).await?;
            anyhow::ensure!(child.try_wait()?.is_none());
            Ok::<(), anyhow::Error>(())
        }
        .await;
        let stopped = stop(&mut child).await;
        exercise.with_context(|| read_log(&log_path))?;
        stopped.with_context(|| read_log(&log_path))?;
        let log = read_log(&log_path);
        anyhow::ensure!(
            !log.contains("Metrics endpoint bound") && !log.contains("Starting metrics server"),
            "disabled metrics unexpectedly acquired a socket: {log}"
        );
    }
    Ok(())
}
