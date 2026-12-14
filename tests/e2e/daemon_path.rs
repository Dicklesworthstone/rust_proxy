//! Daemon-path E2E: first true traffic test through the real binary.
//!
//! These tests exercise the runtime-gated rootless test seam:
//! - `RUST_PROXY_TEST_MODE=1` skips the root requirement, all firewall
//!   mutations, background refresh/ping tasks, and the metrics server.
//!   `RUST_PROXY_TEST_PING=1` opts this seam into the production latency loop.
//! - `RUST_PROXY_TEST_ORIGINAL_DST=host:port` stands in for the
//!   SO_ORIGINAL_DST lookup that only iptables REDIRECT can provide.
//!
//! NO-CLAIM: this proves the daemon-path wiring (env-gated seam -> CONNECT ->
//! byte-exact tunnel relay), NOT real SO_ORIGINAL_DST or iptables behavior on
//! a root box.

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::common::mock_proxy::{MockBehavior, MockProxy};

/// Distinctive payload relayed through the daemon under test.
const PAYLOAD: &[u8] = b"rust-proxy-daemon-seam-e2e-payload/0123456789";

/// The injected original destination carried through the upstream CONNECT.
const ORIGINAL_DST: &str = "api.seam-test.invalid:443";

/// These tests exercise the non-root gate itself; running them as root would
/// make the negative control meaningless (and would touch real firewall
/// state in the positive path). Fail loudly instead of silently skipping.
fn require_non_root() {
    if unsafe { libc::geteuid() } == 0 {
        // ubs:ignore[rust.ownership.panic-macro] — deliberately fails the test when its negative privilege control would be invalid.
        panic!("daemon-path seam tests must run as a non-root user");
    }
}

/// Path to the freshly built rust_proxy binary (cargo test harness).
fn proxy_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_rust_proxy"))
}

/// Reserve a free TCP port by binding and releasing an OS-assigned listener.
fn free_listen_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind probe listener")
        .local_addr()
        .expect("probe local addr")
        .port()
}

struct TestHome {
    _temp: TempDir,
}

/// Create an isolated HOME whose default config path holds a single-proxy
/// configuration pointing at the given mock, listening on `listen_port`.
fn write_test_config(mock_port: u16, listen_port: u16) -> Result<TestHome> {
    let temp = TempDir::new().context("create temp HOME")?;
    let config_dir = temp.path().join(".config").join("rust_proxy");
    std::fs::create_dir_all(&config_dir)?;

    let config = format!(
        "active_proxy = \"mock\"\n\
         targets = [\"seam-test.invalid\"]\n\
         \n\
         [[proxies]]\n\
         id = \"mock\"\n\
         url = \"http://127.0.0.1:{mock_port}\"\n\
         \n\
         [settings]\n\
         listen_port = {listen_port}\n\
         dns_refresh_secs = 3600\n\
         ping_interval_secs = 3600\n\
         ping_timeout_ms = 1000\n\
         ipset_name = \"test_seam_ipset\"\n\
         chain_name = \"TEST_SEAM_CHAIN\"\n\
         include_aws_ip_ranges = false\n\
         include_cloudflare_ip_ranges = false\n\
         include_google_ip_ranges = false\n\
         metrics_enabled = false\n\
         health_check_enabled = false\n",
        mock_port = mock_port,
        listen_port = listen_port,
    );
    std::fs::write(config_dir.join("config.toml"), config)?;
    Ok(TestHome { _temp: temp })
}

/// Spawn the real binary as `daemon` with the isolated HOME. When `test_mode`
/// is true the runtime seam envs are injected; otherwise the daemon runs its
/// production startup path (which refuses non-root users).
fn daemon_command(home: &TestHome, test_mode: bool, stderr_file: &Path) -> Result<Command> {
    let stderr = std::fs::File::create(stderr_file)?;
    let mut cmd = Command::new(proxy_binary());
    cmd.args(["daemon"])
        .env("HOME", home._temp.path())
        .env("XDG_CONFIG_HOME", home._temp.path().join(".config"))
        .env("XDG_STATE_HOME", home._temp.path().join(".state"))
        .env(
            "RUST_PROXY_CONFIG",
            home._temp.path().join(".config/rust_proxy/config.toml"),
        )
        .env(
            "RUST_PROXY_STATE_DIR",
            home._temp.path().join(".state/rust_proxy"),
        )
        .env("RUST_LOG", "debug")
        .env_remove("NOTIFY_SOCKET")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr));
    if test_mode {
        cmd.env("RUST_PROXY_TEST_MODE", "1")
            .env("RUST_PROXY_TEST_ORIGINAL_DST", ORIGINAL_DST);
    }
    Ok(cmd)
}

fn spawn_daemon(home: &TestHome, test_mode: bool, stderr_file: &Path) -> Result<Child> {
    daemon_command(home, test_mode, stderr_file)?
        .spawn()
        .context("spawn rust_proxy daemon")
}

fn read_stderr(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

// A regular file can still stall inside a filesystem read after validation.
// This preload fixture affects only the selected subprocess: the test arms one
// exact inode and waits for its actual read entry. Only recovery tests supply
// a release marker. All other stalls last until the process exits.
const STALLED_REGULAR_READ_SHIM: &str = include_str!("stalled_regular_read.c");

fn stalled_regular_read_library() -> Result<&'static Path> {
    use std::io::Write as _;
    use std::sync::OnceLock;

    static LIBRARY: OnceLock<std::result::Result<PathBuf, String>> = OnceLock::new();
    let library = LIBRARY.get_or_init(|| {
        let compile = || -> Result<PathBuf> {
            let work = TempDir::new()?.keep();
            let library = work.join("stalled-regular-read.so");
            let mut compiler = Command::new("cc")
                .args([
                    "-std=c11", "-shared", "-fPIC", "-O2", "-Wall", "-Wextra", "-Werror", "-x",
                    "c", "-", "-o",
                ])
                .arg(&library)
                .arg("-ldl")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .context("native-read fault fixture requires a working C compiler (cc)")?;
            compiler
                .stdin
                .take()
                .context("C compiler has no input pipe")?
                .write_all(STALLED_REGULAR_READ_SHIM.as_bytes())?;
            let output = compiler.wait_with_output()?;
            anyhow::ensure!(
                output.status.success(),
                "native-read fault fixture compilation failed: {}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            Ok(library)
        };
        compile().map_err(|error| format!("{error:#}"))
    });
    match library {
        Ok(path) => Ok(path.as_path()),
        Err(error) => anyhow::bail!("cannot prepare native-read fault fixture: {error}"),
    }
}

struct StalledRegularRead {
    target: PathBuf,
    armed: PathBuf,
    entered: PathBuf,
    locked_directory: Option<PathBuf>,
}

impl StalledRegularRead {
    fn new(target: &Path) -> Self {
        Self {
            target: target.to_path_buf(),
            armed: target.with_extension("read-stall.armed"),
            entered: target.with_extension("read-stall.entered"),
            locked_directory: None,
        }
    }

    fn configure(&self, command: &mut Command) -> Result<()> {
        anyhow::ensure!(
            !self.entered.try_exists()?,
            "native-read entry marker already exists before daemon spawn"
        );
        command
            .env("LD_PRELOAD", stalled_regular_read_library()?)
            .env("RUST_PROXY_STALLED_READ_TARGET", &self.target)
            .env("RUST_PROXY_STALLED_READ_ARMED", &self.armed)
            .env_remove("RUST_PROXY_STALLED_READ_RELEASE")
            .env("RUST_PROXY_STALLED_READ_ENTERED", &self.entered);
        if let Some(directory) = &self.locked_directory {
            command.env("RUST_PROXY_STALLED_READ_LOCKED_DIRECTORY", directory);
        } else {
            command.env_remove("RUST_PROXY_STALLED_READ_LOCKED_DIRECTORY");
        }
        Ok(())
    }

    fn arm(&self) -> Result<()> {
        anyhow::ensure!(
            std::fs::metadata(&self.target)?.is_file(),
            "native-read fault target must be a regular file"
        );
        std::fs::write(&self.armed, b"armed")?;
        Ok(())
    }

    async fn wait_until_entered(&self, child: &mut Child, budget: Duration) -> Result<()> {
        let deadline = tokio::time::Instant::now() + budget;
        loop {
            anyhow::ensure!(
                child.try_wait()?.is_none(),
                "daemon exited before entering the native read of {}",
                self.target.display()
            );
            match std::fs::read(&self.entered) {
                Ok(bytes) if bytes == b"1" => return Ok(()),
                // The marker is visible between creation and its one-byte
                // write. Neither this empty state nor absence proves entry.
                Ok(bytes) if bytes.is_empty() => {}
                Ok(bytes) => anyhow::bail!("invalid native-read entry marker: {bytes:?}"),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error).context("read native-read entry marker"),
            }
            anyhow::ensure!(
                tokio::time::Instant::now() < deadline,
                "native-read fixture never entered {}; preload must be active",
                self.target.display()
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}

/// Wait until the daemon's transparent-proxy listener accepts connections.
async fn wait_for_listener(
    addr: std::net::SocketAddr,
    home: &TestHome,
    child: &mut Child,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if tokio::time::Instant::now() >= deadline {
            anyhow::bail!("daemon listener never came up at {}", addr);
        }
        anyhow::ensure!(
            child.try_wait()?.is_none(),
            "daemon exited before owned readiness"
        );
        let observation = Command::new(proxy_binary())
            .args(["status", "--json"])
            .env(
                "RUST_PROXY_CONFIG",
                home._temp.path().join(".config/rust_proxy/config.toml"),
            )
            .env(
                "RUST_PROXY_STATE_DIR",
                home._temp.path().join(".state/rust_proxy"),
            )
            .env_remove("RUST_PROXY_OUTPUT_FORMAT")
            .env_remove("TOON_DEFAULT_FORMAT")
            .output()?;
        eprintln!(
            "daemon readiness status: {}\nstdout:\n{}\nstderr:\n{}",
            observation.status,
            String::from_utf8_lossy(&observation.stdout),
            String::from_utf8_lossy(&observation.stderr)
        );
        anyhow::ensure!(observation.status.success(), "readiness CLI failed");
        let status: serde_json::Value = serde_json::from_slice(&observation.stdout)?;
        if status["daemon_running"] == true
            && status["daemon"]["snapshot"]["identity"]["pid"] == child.id()
            && TcpStream::connect(addr).await.is_ok()
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// POSITIVE: with RUST_PROXY_TEST_MODE=1 the full daemon boots unprivileged,
/// the seam substitutes the injected original destination, the upstream mock
/// receives `CONNECT api.seam-test.invalid:443`, and the client's bytes come
/// back through the established tunnel byte-exact.
#[tokio::test]
async fn test_mode_daemon_relays_tunnel_traffic_as_non_root() -> Result<()> {
    require_non_root();

    let mock = MockProxy::new(0, MockBehavior::TunnelEcho).await?;
    let listen_port = free_listen_port();
    let home = write_test_config(mock.port, listen_port)?;
    let workdir = TempDir::new()?;
    let stderr_path = workdir.path().join("daemon.stderr.log");

    let notify_path = workdir.path().join("notify");
    let receiver = tokio::net::UnixDatagram::bind(&notify_path)?;
    let mut child = daemon_command(&home, true, &stderr_path)?
        .env("NOTIFY_SOCKET", &notify_path)
        .spawn()?;

    // Use the manager's readiness datagram as the only gate before the client.
    let result: Result<Vec<u8>> = async {
        let mut message = [0; 64];
        let count = tokio::time::timeout(Duration::from_secs(5), receiver.recv(&mut message))
            .await
            .context("service readiness timed out")??;
        anyhow::ensure!(&message[..count] == b"READY=1", "unexpected notification");
        let runtime: serde_json::Value = serde_json::from_slice(&std::fs::read(
            home._temp.path().join(".state/rust_proxy/runtime.json"),
        )?)?;
        anyhow::ensure!(
            runtime["ready"] == true && runtime["identity"]["pid"] == child.id(),
            "service notification preceded the owned readiness snapshot"
        );
        let mut client = TcpStream::connect(("127.0.0.1", listen_port)).await?;
        client.write_all(PAYLOAD).await?;
        client.flush().await?;
        let mut echoed = vec![0u8; PAYLOAD.len()];
        tokio::time::timeout(Duration::from_secs(10), client.read_exact(&mut echoed))
            .await
            .context("tunnel echo timed out")??;
        Ok(echoed)
    }
    .await;
    let shutdown = graceful_shutdown(&mut child);
    let echoed = result.with_context(|| read_stderr(&stderr_path))?;

    assert_eq!(
        echoed, PAYLOAD,
        "client bytes must survive the daemon->mock round trip byte-exact"
    );
    let saw_connect = mock.get_requests().iter().any(|r| {
        r.request_line
            .starts_with(&format!("CONNECT {ORIGINAL_DST}"))
    });
    assert!(
        saw_connect,
        "mock proxy must observe CONNECT {}: got {:?}",
        ORIGINAL_DST,
        mock.get_requests()
            .iter()
            .map(|r| r.request_line.clone())
            .collect::<Vec<_>>()
    );
    shutdown?;

    Ok(())
}

/// PLANTED NEGATIVE CONTROL: identical setup WITHOUT RUST_PROXY_TEST_MODE.
/// The gate must gate: the production path requires root, so the daemon exits
/// nonzero immediately with a root-related error on stderr.
#[tokio::test]
async fn without_test_mode_daemon_refuses_non_root() -> Result<()> {
    require_non_root();

    let mock = MockProxy::new(0, MockBehavior::Healthy { latency_ms: 0 }).await?;
    let listen_port = free_listen_port();
    let home = write_test_config(mock.port, listen_port)?;
    let workdir = TempDir::new()?;
    let stderr_path = workdir.path().join("daemon.stderr.log");

    let mut child = spawn_daemon(&home, false, &stderr_path)?;

    // Must exit promptly as non-root; no lingering process, no listener.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let status = loop {
        match child.try_wait()? {
            Some(status) => break status,
            None => {
                if std::time::Instant::now() > deadline {
                    let _ = child.kill();
                    // ubs:ignore[rust.ownership.panic-macro] — fails the planted negative when the production root gate leaks.
                    panic!(
                        "daemon without RUST_PROXY_TEST_MODE kept running as non-root \
                         (root bypass leaked)\n--- stderr ---\n{}",
                        read_stderr(&stderr_path)
                    );
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    };

    let stderr = read_stderr(&stderr_path);
    assert!(
        !status.success(),
        "non-root daemon must exit nonzero without test mode"
    );
    assert!(
        stderr.contains("root"),
        "stderr must mention the root requirement, got: {stderr}"
    );

    Ok(())
}

/// Fill a real manager socket before starting the binary. Its configured
/// routes must serve while notification waits for space. A drained queue, a
/// service stop and a permanently full queue exercise all three exit paths.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn service_readiness_backpressure_preserves_traffic_and_bounds_startup() -> Result<()> {
    use std::os::unix::net::UnixDatagram;

    require_non_root();
    let upstream = MockProxy::new(0, MockBehavior::TunnelEcho).await?;
    for outcome in ["drain", "stop", "timeout"] {
        let port = free_listen_port();
        let home = write_test_config(upstream.port, port)?;
        let notify_path = home._temp.path().join("manager.socket");
        let receiver = tokio::net::UnixDatagram::bind(&notify_path)?;
        let mut queued = 0;
        let mut senders = Vec::new();
        loop {
            // One sender can exhaust its own send buffer before the manager
            // reaches max_dgram_qlen. Only a fresh sender failing on its very
            // first datagram proves the daemon will encounter backpressure.
            let filler = UnixDatagram::unbound()?;
            filler.set_nonblocking(true)?;
            filler.connect(&notify_path)?;
            let before = queued;
            loop {
                match filler.send(b"busy") {
                    Ok(4) => queued += 1,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    other => anyhow::bail!("could not fill manager queue: {other:?}"),
                }
            }
            if queued == before {
                break;
            }
            senders.push(filler);
        }
        anyhow::ensure!(queued > 0, "manager queue started full");
        let stderr_path = home._temp.path().join("daemon.stderr");
        let mut child = daemon_command(&home, true, &stderr_path)?
            .env("NOTIFY_SOCKET", &notify_path)
            .spawn()?;
        let result: Result<()> = async {
            let runtime_path = home._temp.path().join(".state/rust_proxy/runtime.json");
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    anyhow::ensure!(child.try_wait()?.is_none(), "daemon exited before serving");
                    if let Ok(bytes) = std::fs::read(&runtime_path) {
                        let runtime: serde_json::Value = serde_json::from_slice(&bytes)?;
                        if runtime["ready"] == true && runtime["identity"]["pid"] == child.id() {
                            break Ok::<_, anyhow::Error>(());
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await
            .context("initial service status was never published")??;
            let mut client = TcpStream::connect(("127.0.0.1", port)).await?;
            client.write_all(PAYLOAD).await?;
            let mut echoed = vec![0; PAYLOAD.len()];
            tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut echoed)).await??;
            anyhow::ensure!(echoed == PAYLOAD, "tunnel stalled behind manager readiness");
            drop(client);

            if outcome == "stop" {
                graceful_shutdown(&mut child)?;
            } else if outcome == "timeout" {
                let status = tokio::time::timeout(Duration::from_secs(15), async {
                    loop {
                        if let Some(status) = child.try_wait()? {
                            break std::io::Result::Ok(status);
                        }
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                })
                .await
                .context("full manager queue kept daemon alive past its deadline")??;
                anyhow::ensure!(!status.success(), "startup deadline returned success");
                anyhow::ensure!(
                    read_stderr(&stderr_path).contains(
                        "Systemd readiness notification exceeded its ten-second startup budget"
                    ),
                    "daemon failed without reporting its readiness deadline"
                );
            }
            let mut buf = [0; 32];
            for _ in 0..queued {
                let size =
                    tokio::time::timeout(Duration::from_secs(1), receiver.recv(&mut buf)).await??;
                anyhow::ensure!(&buf[..size] == b"busy", "manager queue was reordered");
            }
            if outcome == "drain" {
                let size = tokio::time::timeout(Duration::from_secs(2), receiver.recv(&mut buf))
                    .await
                    .context("manager drain never woke readiness delivery")??;
                anyhow::ensure!(&buf[..size] == b"READY=1", "unexpected notification");
                graceful_shutdown(&mut child)?;
            }
            match receiver.try_recv(&mut buf) {
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error.into()),
                Ok(size) => anyhow::bail!(
                    "{outcome}: late or duplicate notification after {queued} filler packets from {} senders: {:?}",
                    senders.len(), &buf[..size]
                ),
            }
            anyhow::ensure!(
                TcpStream::connect(("127.0.0.1", port)).await.is_err(),
                "service stop left the listener open"
            );
            Ok(())
        }
        .await;
        if !matches!(child.try_wait(), Ok(Some(_))) {
            let _ = child.kill();
            let _ = child.wait();
        }
        result.with_context(|| format!("{outcome}: {}", read_stderr(&stderr_path)))?;
    }
    Ok(())
}

/// An unavailable first TCP endpoint must not delay useful latency samples or
/// LeastLatency routing through a later peer when health checks are disabled.
#[tokio::test]
async fn latency_probes_keep_later_proxy_fresh_and_route_while_first_connect_stalls() -> Result<()>
{
    require_non_root();
    use socket2::{Domain, Protocol, Socket, Type};

    let slow_listener = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    slow_listener.bind(&"127.0.0.1:0".parse::<std::net::SocketAddr>()?.into())?;
    slow_listener.listen(1)?;
    let slow_address = slow_listener
        .local_addr()?
        .as_socket()
        .context("slow listener has no IP address")?;
    // Linux admits backlog + one completed handshake. Keep both connections
    // queued without accepting so subsequent real SYNs remain pending.
    let mut queued = Vec::new();
    for _ in 0..2 {
        queued.push(
            tokio::time::timeout(Duration::from_secs(1), TcpStream::connect(slow_address))
                .await??,
        );
    }
    anyhow::ensure!(
        tokio::time::timeout(Duration::from_millis(150), TcpStream::connect(slow_address))
            .await
            .is_err(),
        "the first endpoint must actually have a stalled TCP handshake"
    );

    let fast = MockProxy::new(0, MockBehavior::TunnelEcho).await?;
    let listen_port = free_listen_port();
    let home = write_test_config(slow_address.port(), listen_port)?;
    let config_path = home._temp.path().join(".config/rust_proxy/config.toml");
    let mut config: toml::Value = toml::from_str(&std::fs::read_to_string(&config_path)?)?;
    let settings = config["settings"]
        .as_table_mut()
        .context("settings table")?;
    settings.insert("load_balance_strategy".into(), "least_latency".into());
    settings.insert("ping_interval_secs".into(), 1.into());
    settings.insert("ping_timeout_ms".into(), 10_000.into());
    let mut fast_config = toml::Table::new();
    fast_config.insert("id".into(), "fast".into());
    fast_config.insert(
        "url".into(),
        format!("http://127.0.0.1:{}", fast.port).into(),
    );
    config["proxies"]
        .as_array_mut()
        .context("proxy array")?
        .push(toml::Value::Table(fast_config));
    std::fs::write(&config_path, toml::to_string(&config)?)?;

    let stderr_path = home._temp.path().join("concurrent-latency.stderr.log");
    let mut command = daemon_command(&home, true, &stderr_path)?;
    command.env("RUST_PROXY_TEST_PING", "1");
    let mut child = command.spawn()?;
    let result: Result<()> = async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        let runtime_path = home._temp.path().join(".state/rust_proxy/runtime.json");
        loop {
            anyhow::ensure!(child.try_wait()?.is_none(), "latency daemon exited");
            let snapshot = match std::fs::read(&runtime_path) {
                Ok(bytes) => Some(serde_json::from_slice::<serde_json::Value>(&bytes)?),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
            };
            if let Some(snapshot) = snapshot {
                let fresh_samples = snapshot["proxy_health"]["fast"]["ping_samples"]
                    .as_u64()
                    .unwrap_or(0);
                if snapshot["ready"] == true
                    && snapshot["identity"]["pid"] == child.id()
                    && fresh_samples >= 3
                {
                    anyhow::ensure!(
                        snapshot["proxy_health"]["mock"]["ping_samples"]
                            .as_u64()
                            .unwrap_or(0)
                            == 0,
                        "the blocked endpoint unexpectedly completed a latency probe"
                    );
                    break;
                }
            }
            anyhow::ensure!(
                tokio::time::Instant::now() < deadline,
                "healthy later endpoint did not receive independent repeated latency samples"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        // Exercise the actual admission and load balancer, rather than only
        // checking that a background probe updated a counter.
        let mut client = TcpStream::connect(("127.0.0.1", listen_port)).await?;
        client.write_all(PAYLOAD).await?;
        let mut echoed = vec![0; PAYLOAD.len()];
        tokio::time::timeout(Duration::from_secs(1), client.read_exact(&mut echoed))
            .await
            .context("least-latency routing waited for the stalled first proxy")??;
        anyhow::ensure!(echoed == PAYLOAD, "least-latency tunnel changed payload");
        anyhow::ensure!(
            fast.get_requests().iter().any(|request| request
                .request_line
                .starts_with(&format!("CONNECT {ORIGINAL_DST}"))),
            "later proxy did not carry the real CONNECT tunnel"
        );
        drop(client);
        Ok(())
    }
    .await;
    let shutdown = graceful_shutdown(&mut child);
    if !matches!(child.try_wait(), Ok(Some(_))) {
        let _ = child.kill();
        let _ = child.wait();
    }
    result.with_context(|| read_stderr(&stderr_path))?;
    shutdown?;
    drop(queued);
    drop(slow_listener);
    Ok(())
}

/// SIGTERM the daemon and require it to exit within a bounded window.
fn graceful_shutdown(child: &mut Child) -> Result<std::process::ExitStatus> {
    shutdown_with_signal(child, "-TERM")
}

fn shutdown_with_signal(child: &mut Child, signal: &str) -> Result<std::process::ExitStatus> {
    let pid = child.id().to_string();
    let sent = std::process::Command::new("kill")
        .args([signal, &pid])
        .output()
        .context("send stop signal to daemon")?;
    anyhow::ensure!(sent.status.success(), "stop signal failed: {:?}", sent);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                anyhow::ensure!(status.success(), "daemon stop must exit normally: {status}");
                return Ok(status);
            }
            Ok(None) => {
                if std::time::Instant::now() > deadline {
                    let _ = child.kill();
                    anyhow::bail!("daemon did not shut down within 5s of {signal}");
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// A HUP must reload and return to supervision, including while a tunnel is
/// open. Require three distinct acknowledgements and new byte-exact tunnels.
#[tokio::test]
async fn repeated_sighup_keeps_process_and_tunnels_alive() -> Result<()> {
    require_non_root();
    let mock = MockProxy::new(0, MockBehavior::TunnelEcho).await?;
    let listen_port = free_listen_port();
    let mut home = write_test_config(mock.port, listen_port)?;
    home._temp.disable_cleanup(true);
    let logs = TempDir::new()?.keep();
    let stderr_path = logs.join("daemon.stderr.log");
    eprintln!(
        "SIGHUP fixture {}, daemon log {}",
        home._temp.path().display(),
        stderr_path.display()
    );
    let mut child = spawn_daemon(&home, true, &stderr_path)?;
    let addr = format!("127.0.0.1:{listen_port}").parse()?;
    let exercise = async {
        wait_for_listener(addr, &home, &mut child).await?;
        let mut retained = TcpStream::connect(addr).await?;
        for generation in 1..=3 {
            let sent = Command::new("kill")
                .args(["-HUP", &child.id().to_string()])
                .output()?;
            anyhow::ensure!(sent.status.success(), "SIGHUP delivery failed");
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            while read_stderr(&stderr_path)
                .matches("Configuration hot-reloaded")
                .count()
                < generation
            {
                anyhow::ensure!(
                    tokio::time::Instant::now() < deadline,
                    "reload not acknowledged: {}",
                    read_stderr(&stderr_path)
                );
                if let Some(status) = child.try_wait()? {
                    anyhow::bail!(
                        "SIGHUP check observed daemon exit {status}; log:\n{}",
                        read_stderr(&stderr_path)
                    );
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            for client in [&mut retained, &mut TcpStream::connect(addr).await?] {
                client.write_all(PAYLOAD).await?;
                let mut echoed = vec![0; PAYLOAD.len()];
                tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut echoed))
                    .await??;
                assert_eq!(echoed, PAYLOAD);
            }
            anyhow::ensure!(child.try_wait()?.is_none(), "daemon stopped after reload");
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;
    let stopped = graceful_shutdown(&mut child);
    exercise?;
    stopped?;
    assert!(read_stderr(&stderr_path).contains("test mode: skipping iptables cleanup"));
    Ok(())
}

#[tokio::test]
async fn sigint_and_sigterm_drain_an_open_tunnel_and_exit_normally() -> Result<()> {
    require_non_root();
    for signal in ["-INT", "-TERM"] {
        let mock = MockProxy::new(0, MockBehavior::TunnelEcho).await?;
        let listen_port = free_listen_port();
        let home = write_test_config(mock.port, listen_port)?;
        let logs = TempDir::new()?;
        let stderr_path = logs.path().join("daemon.stderr.log");
        let mut child = spawn_daemon(&home, true, &stderr_path)?;
        let addr = format!("127.0.0.1:{listen_port}").parse()?;
        if let Err(err) = wait_for_listener(addr, &home, &mut child).await {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err.context(read_stderr(&stderr_path)));
        }
        let mut client = TcpStream::connect(addr).await?;
        client.write_all(PAYLOAD).await?;
        let mut echoed = vec![0; PAYLOAD.len()];
        tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut echoed)).await??;
        assert_eq!(echoed, PAYLOAD);
        shutdown_with_signal(&mut child, signal)?;
        let stderr = read_stderr(&stderr_path);
        assert!(
            stderr.contains("test mode: skipping iptables cleanup"),
            "{stderr}"
        );
        assert!(
            stderr.contains("Tunnel drain budget expired"),
            "open tunnel must be bounded: {stderr}"
        );
        assert!(
            TcpStream::connect(addr).await.is_err(),
            "listener survived shutdown"
        );
    }
    Ok(())
}

#[tokio::test]
async fn reloaded_shutdown_budget_preserves_a_transfer_past_the_old_deadline() -> Result<()> {
    require_non_root();
    let mock = MockProxy::new(0, MockBehavior::TunnelEcho).await?;
    let listen_port = free_listen_port();
    let home = write_test_config(mock.port, listen_port)?;
    let config_path = home._temp.path().join(".config/rust_proxy/config.toml");
    let state_dir = home._temp.path().join(".state/rust_proxy");
    let stderr_path = home._temp.path().join("drain-daemon.stderr.log");
    let notify_path = home._temp.path().join("notify");
    let receiver = tokio::net::UnixDatagram::bind(&notify_path)?;
    let mut child = daemon_command(&home, true, &stderr_path)?
        .env("NOTIFY_SOCKET", &notify_path)
        .spawn()?;
    let result: Result<()> = async {
        let mut message = [0; 64];
        let count =
            tokio::time::timeout(Duration::from_secs(5), receiver.recv(&mut message)).await??;
        assert_eq!(&message[..count], b"READY=1");
        let address = std::net::SocketAddr::from(([127, 0, 0, 1], listen_port));
        let mut client = TcpStream::connect(address).await?;
        client.write_all(PAYLOAD).await?;
        let mut echoed = vec![0; PAYLOAD.len()];
        tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut echoed)).await??;
        assert_eq!(echoed, PAYLOAD);

        // Change the stop policy after this tunnel was established. The next
        // stop must use the applied generation, not admission/startup config.
        let mut config: toml::Value = toml::from_str(&std::fs::read_to_string(&config_path)?)?;
        config["settings"]
            .as_table_mut()
            .context("settings table")?
            .insert("shutdown_drain_timeout_secs".into(), 6.into());
        std::fs::write(&config_path, toml::to_string(&config)?)?;
        let reload = tokio::time::timeout(
            Duration::from_secs(8),
            tokio::process::Command::new(proxy_binary())
                .args(["reload", "--wait", "--timeout-secs", "5"])
                .env("RUST_PROXY_CONFIG", &config_path)
                .env("RUST_PROXY_STATE_DIR", &state_dir)
                .env_remove("RUST_PROXY_OUTPUT_FORMAT")
                .env_remove("TOON_DEFAULT_FORMAT")
                .kill_on_drop(true)
                .output(),
        )
        .await??;
        let reply: serde_json::Value = serde_json::from_slice(&reload.stdout)?;
        assert!(reload.status.success(), "{reload:?}");
        assert_eq!(reply["result"], "applied", "{reply}");
        assert_eq!(reply["pid"], child.id(), "{reply}");

        let stopped = tokio::time::Instant::now();
        let signal = Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .output()?;
        assert!(signal.status.success(), "{signal:?}");
        // Both the former two-second tunnel budget and three-second owner
        // timeout have passed. A live, idle tunnel must still carry new bytes.
        tokio::time::sleep_until(stopped + Duration::from_millis(3250)).await;
        assert!(
            child.try_wait()?.is_none(),
            "daemon ignored the applied drain budget"
        );
        assert!(
            TcpStream::connect(address).await.is_err(),
            "shutdown still admitted new clients"
        );
        client.write_all(PAYLOAD).await?;
        let mut later = vec![0; PAYLOAD.len()];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut later)).await??;
        assert_eq!(later, PAYLOAD, "draining transfer lost bytes");
        client.shutdown().await?;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), client.read(&mut [0])).await??,
            0,
            "half-close did not complete the tunnel"
        );
        let status = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Some(status) = child.try_wait()? {
                    return Ok::<_, anyhow::Error>(status);
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await??;
        assert!(status.success(), "{status}");
        assert!(!read_stderr(&stderr_path).contains("Tunnel drain budget expired"));
        let requests = mock.get_requests();
        assert_eq!(
            requests.len(),
            1,
            "drain replayed or admitted another connection: {requests:?}"
        );
        assert_eq!(
            requests[0].request_line,
            format!("CONNECT {ORIGINAL_DST} HTTP/1.1")
        );
        let state: serde_json::Value =
            serde_json::from_slice(&std::fs::read(state_dir.join("state.json"))?)?;
        assert_eq!(state["proxies"]["mock"]["bytes_sent"], 2 * PAYLOAD.len());
        assert_eq!(
            state["proxies"]["mock"]["bytes_received"],
            2 * PAYLOAD.len()
        );
        Ok(())
    }
    .await;
    if !matches!(child.try_wait(), Ok(Some(_))) {
        let _ = child.kill();
        let _ = child.wait();
    }
    result.with_context(|| read_stderr(&stderr_path))
}

#[tokio::test]
async fn shutdown_budget_bounds_established_and_pending_tunnels_and_flushes_bytes() -> Result<()> {
    require_non_root();
    for (budget, signal) in [(0, "-INT"), (1, "-TERM")] {
        let mock = MockProxy::new(0, MockBehavior::TunnelEcho).await?;
        let listen_port = free_listen_port();
        let home = write_test_config(mock.port, listen_port)?;
        let config_path = home._temp.path().join(".config/rust_proxy/config.toml");
        let mut config: toml::Value = toml::from_str(&std::fs::read_to_string(&config_path)?)?;
        config["settings"]
            .as_table_mut()
            .context("settings table")?
            .insert("shutdown_drain_timeout_secs".into(), budget.into());
        std::fs::write(&config_path, toml::to_string(&config)?)?;
        let stderr_path = home._temp.path().join("bounded-drain-daemon.stderr.log");
        let notify_path = home._temp.path().join("notify");
        let receiver = tokio::net::UnixDatagram::bind(&notify_path)?;
        let mut child = daemon_command(&home, true, &stderr_path)?
            .env("NOTIFY_SOCKET", &notify_path)
            .spawn()?;
        let result: Result<()> = async {
            let mut message = [0; 64];
            let count =
                tokio::time::timeout(Duration::from_secs(5), receiver.recv(&mut message)).await??;
            assert_eq!(&message[..count], b"READY=1");
            let address = std::net::SocketAddr::from(([127, 0, 0, 1], listen_port));
            let mut established = TcpStream::connect(address).await?;
            established.write_all(PAYLOAD).await?;
            let mut echoed = vec![0; PAYLOAD.len()];
            tokio::time::timeout(Duration::from_secs(3), established.read_exact(&mut echoed))
                .await??;
            assert_eq!(echoed, PAYLOAD);
            mock.set_behavior(MockBehavior::Failing {
                error: crate::common::mock_proxy::MockError::Timeout,
            });
            let mut pending = TcpStream::connect(address).await?;
            pending.write_all(PAYLOAD).await?;
            tokio::time::timeout(Duration::from_secs(3), async {
                while mock.get_requests().len() < 2 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await?;

            let stopped = tokio::time::Instant::now();
            let sent = Command::new("kill")
                .args([signal, &child.id().to_string()])
                .output()?;
            assert!(sent.status.success(), "{sent:?}");
            let close_budget = if budget == 0 {
                Duration::from_millis(1500)
            } else {
                Duration::from_secs(3)
            };
            tokio::time::timeout(close_budget, async {
                for client in [&mut established, &mut pending] {
                    match client.read(&mut [0]).await {
                        Ok(0) => {}
                        Err(error)
                            if matches!(
                                error.kind(),
                                std::io::ErrorKind::ConnectionReset
                                    | std::io::ErrorKind::ConnectionAborted
                            ) => {}
                        result => anyhow::bail!(
                            "stop left a tunnel open or relayed pending bytes: {result:?}"
                        ),
                    }
                }
                Ok::<_, anyhow::Error>(())
            })
            .await
            .context("configured stop did not bound admitted connections")??;
            if budget == 1 {
                assert!(
                    stopped.elapsed() >= Duration::from_secs(1),
                    "nonzero drain was skipped"
                );
            }
            let status = tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    if let Some(status) = child.try_wait()? {
                        return Ok::<_, anyhow::Error>(status);
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await??;
            assert!(status.success(), "{status}");
            assert!(
                TcpStream::connect(address).await.is_err(),
                "listener survived stop"
            );
            let requests = mock.get_requests();
            assert_eq!(
                requests.len(),
                2,
                "shutdown started unexpected upstream attempts: {requests:?}"
            );
            assert!(requests
                .iter()
                .all(|request| request.request_line == format!("CONNECT {ORIGINAL_DST} HTTP/1.1")));
            let state: serde_json::Value = serde_json::from_slice(&std::fs::read(
                home._temp.path().join(".state/rust_proxy/state.json"),
            )?)?;
            assert_eq!(state["proxies"]["mock"]["bytes_sent"], PAYLOAD.len());
            assert_eq!(state["proxies"]["mock"]["bytes_received"], PAYLOAD.len());
            Ok(())
        }
        .await;
        if !matches!(child.try_wait(), Ok(Some(_))) {
            let _ = child.kill();
            let _ = child.wait();
        }
        result.with_context(|| read_stderr(&stderr_path))?;
    }
    Ok(())
}

/// Keep the fixture's echo peer running while awaiting the actual subprocess.
/// Absolute deadlines bound both expected shutdown and forced failure cleanup.
async fn wait_for_drain_exit(
    child: &mut Child,
    deadline: tokio::time::Instant,
) -> Result<std::process::ExitStatus> {
    tokio::time::timeout_at(deadline, async {
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok::<_, anyhow::Error>(status);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .context("daemon did not exit within the drain fixture's deadline")?
}

#[tokio::test]
async fn maintenance_drain_uses_live_policy_and_finishes_retained_tunnels() -> Result<()> {
    require_non_root();
    const AFTER_STOP: &[u8] = b"\x00maintenance-drain-after-three-seconds\xff/0123456789";
    for signal in ["-INT", "-TERM"] {
        let mock = MockProxy::new(0, MockBehavior::TunnelEcho).await?;
        let port = free_listen_port();
        let home = write_test_config(mock.port, port)?;
        let path = home._temp.path().join(".config/rust_proxy/config.toml");
        let runtime_path = home._temp.path().join(".state/rust_proxy/runtime.json");
        let mut config: toml::Value = toml::from_str(&std::fs::read_to_string(&path)?)?;
        let settings = config["settings"]
            .as_table_mut()
            .context("settings table")?;
        settings.insert("shutdown_drain_timeout_secs".into(), 0.into());
        settings.insert("connection_idle_timeout_secs".into(), 0.into());
        std::fs::write(&path, toml::to_string_pretty(&config)?)?;
        let logs = TempDir::new()?;
        let stderr_path = logs.path().join("maintenance-drain.stderr.log");
        let notify_path = logs.path().join("notify");
        let receiver = tokio::net::UnixDatagram::bind(&notify_path)?;
        let mut child = daemon_command(&home, true, &stderr_path)?
            .env("NOTIFY_SOCKET", &notify_path)
            .spawn()?;
        let exercise: Result<()> = async {
            let mut message = [0; 64];
            let count = tokio::time::timeout(Duration::from_secs(5), receiver.recv(&mut message))
                .await
                .context("maintenance daemon never became service-ready")??;
            anyhow::ensure!(
                &message[..count] == b"READY=1",
                "unexpected readiness message"
            );
            let initial: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&runtime_path)?)?;
            anyhow::ensure!(
                initial["identity"]["pid"] == child.id()
                    && initial["ready"] == true
                    && initial["applied"]["config"]["settings"]["shutdown_drain_timeout_secs"]
                        == 0,
                "initial zero-second drain was not the ready applied policy"
            );
            let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
            let mut client = TcpStream::connect(address).await?;
            client.write_all(PAYLOAD).await?;
            let mut echoed = vec![0; PAYLOAD.len()];
            tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut echoed)).await??;
            anyhow::ensure!(echoed == PAYLOAD, "initial tunnel changed payload bytes");

            // The retained connection was admitted under zero drain. Confirm
            // a live change, then reject a parseable edit that requests zero
            // again: neither initial nor uncommitted settings may win at stop.
            let mut acknowledged = 0;
            for (requested, accepted) in [(8, true), (0, false)] {
                config["settings"]["shutdown_drain_timeout_secs"] = requested.into();
                if !accepted {
                    config["settings"]["listen_port"] = 0.into();
                }
                std::fs::write(&path, toml::to_string_pretty(&config)?)?;
                let sent = Command::new("kill")
                    .args(["-HUP", &child.id().to_string()])
                    .output()?;
                anyhow::ensure!(sent.status.success(), "drain reload signal failed");
                let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                loop {
                    anyhow::ensure!(
                        child.try_wait()?.is_none(),
                        "drain reload stopped the daemon"
                    );
                    let observed: serde_json::Value =
                        serde_json::from_slice(&std::fs::read(&runtime_path)?)?;
                    let applied = &observed["applied"];
                    let ack = &applied["last_signal_reload"];
                    let received = ack["received_boot_nanos"].as_u64().unwrap_or(0);
                    if observed["identity"]["pid"] == child.id()
                        && observed["ready"] == true
                        && received > acknowledged
                        && ack["applied"] == accepted
                    {
                        anyhow::ensure!(
                            applied["config"]["settings"]["shutdown_drain_timeout_secs"] == 8
                                && applied["config"]["settings"]["listen_port"] == port,
                            "reload acknowledgement did not preserve the applied drain policy: {observed}"
                        );
                        anyhow::ensure!(
                            applied["pending_restart_fields"]
                                .as_array()
                                .context("missing pending-restart fields")?
                                .iter()
                                .all(|field| field != "shutdown_drain_timeout_secs"),
                            "maintenance drain was incorrectly deferred until restart"
                        );
                        if !accepted {
                            anyhow::ensure!(
                                applied["last_reload_result"] == "rejected",
                                "invalid later edit was not rejected"
                            );
                        }
                        acknowledged = received;
                        break;
                    }
                    anyhow::ensure!(
                        tokio::time::Instant::now() < deadline,
                        "maintenance drain reload was not acknowledged (accepted={accepted})"
                    );
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            }

            let stopped_at = tokio::time::Instant::now();
            let sent = Command::new("kill")
                .args([signal, &child.id().to_string()])
                .output()?;
            anyhow::ensure!(sent.status.success(), "maintenance stop signal failed");
            tokio::time::timeout_at(stopped_at + Duration::from_secs(2), async {
                while !read_stderr(&stderr_path).contains("Draining admitted tunnels") {
                    anyhow::ensure!(
                        child.try_wait()?.is_none(),
                        "daemon exited before draining"
                    );
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Ok::<_, anyhow::Error>(())
            })
            .await
            .context("maintenance drain never closed admission")??;
            anyhow::ensure!(
                TcpStream::connect(address).await.is_err(),
                "maintenance stop left the listener accepting new tunnels"
            );

            tokio::time::sleep_until(stopped_at + Duration::from_millis(3250)).await;
            anyhow::ensure!(
                child.try_wait()?.is_none(),
                "applied drain reverted to the initial, rejected or old two-second policy"
            );
            tokio::time::timeout(Duration::from_secs(1), async {
                client.write_all(AFTER_STOP).await?;
                let mut later = vec![0; AFTER_STOP.len()];
                client.read_exact(&mut later).await?;
                anyhow::ensure!(
                    later == AFTER_STOP,
                    "maintenance drain changed later tunnel bytes"
                );
                Ok::<_, anyhow::Error>(())
            })
            .await
            .context("retained tunnel stopped relaying after the former two-second deadline")??;

            let completed_by = tokio::time::Instant::now() + Duration::from_secs(2);
            client.shutdown().await?;
            let mut tail = [0; 1];
            let count = tokio::time::timeout_at(completed_by, client.read(&mut tail))
                .await
                .context("half-closed maintenance tunnel did not complete")??;
            anyhow::ensure!(
                count == 0,
                "completed tunnel produced unexpected trailing bytes"
            );
            let status = wait_for_drain_exit(&mut child, completed_by).await?;
            anyhow::ensure!(status.success(), "completed drain failed shutdown: {status}");
            anyhow::ensure!(
                stopped_at.elapsed() < Duration::from_secs(8),
                "finished tunnel waited for the full maintenance deadline"
            );
            anyhow::ensure!(
                !read_stderr(&stderr_path).contains("Tunnel drain budget expired"),
                "completed tunnel was cancelled instead of drained"
            );
            let requests = mock.get_requests();
            anyhow::ensure!(
                requests.len() == 1
                    && requests[0].request_line == format!("CONNECT {ORIGINAL_DST} HTTP/1.1"),
                "retained maintenance tunnel reconnected or changed destination"
            );
            Ok(())
        }
        .await;
        let cleanup = if matches!(child.try_wait(), Ok(Some(_))) {
            Ok(())
        } else {
            let _ = child.kill();
            wait_for_drain_exit(
                &mut child,
                tokio::time::Instant::now() + Duration::from_secs(2),
            )
            .await
            .map(|_| ())
        };
        cleanup.with_context(|| format!("{signal}: {}", read_stderr(&stderr_path)))?;
        exercise.with_context(|| format!("{signal}: {}", read_stderr(&stderr_path)))?;
    }
    Ok(())
}

#[tokio::test]
async fn maintenance_drain_zero_and_short_budgets_bound_unfinished_tunnels() -> Result<()> {
    require_non_root();
    for (drain_secs, signal) in [(0_u16, "-TERM"), (1, "-INT")] {
        let mock = MockProxy::new(0, MockBehavior::TunnelEcho).await?;
        let port = free_listen_port();
        let home = write_test_config(mock.port, port)?;
        let path = home._temp.path().join(".config/rust_proxy/config.toml");
        let mut config: toml::Value = toml::from_str(&std::fs::read_to_string(&path)?)?;
        let settings = config["settings"]
            .as_table_mut()
            .context("settings table")?;
        settings.insert(
            "shutdown_drain_timeout_secs".into(),
            i64::from(drain_secs).into(),
        );
        settings.insert("connection_idle_timeout_secs".into(), 0.into());
        std::fs::write(&path, toml::to_string_pretty(&config)?)?;
        let logs = TempDir::new()?;
        let stderr_path = logs.path().join("short-drain.stderr.log");
        let notify_path = logs.path().join("notify");
        let receiver = tokio::net::UnixDatagram::bind(&notify_path)?;
        let mut child = daemon_command(&home, true, &stderr_path)?
            .env("NOTIFY_SOCKET", &notify_path)
            .spawn()?;
        let exercise: Result<()> = async {
            let mut message = [0; 64];
            let count = tokio::time::timeout(Duration::from_secs(5), receiver.recv(&mut message))
                .await
                .context("short-drain daemon never became service-ready")??;
            anyhow::ensure!(
                &message[..count] == b"READY=1",
                "unexpected readiness message"
            );
            let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
            let mut client = TcpStream::connect(address).await?;
            client.write_all(PAYLOAD).await?;
            let mut echoed = vec![0; PAYLOAD.len()];
            tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut echoed)).await??;
            anyhow::ensure!(
                echoed == PAYLOAD,
                "unfinished tunnel never relayed exact bytes"
            );
            let stopped_at = tokio::time::Instant::now();
            let sent = Command::new("kill")
                .args([signal, &child.id().to_string()])
                .output()?;
            anyhow::ensure!(sent.status.success(), "short-drain stop signal failed");
            // Neither endpoint supplies EOF or a server-side timeout. Only the
            // daemon's configured drain can terminate this admitted tunnel.
            let mut tail = [0; 1];
            let closed = tokio::time::timeout_at(
                stopped_at + Duration::from_millis(u64::from(drain_secs) * 1000 + 1500),
                client.read(&mut tail),
            )
            .await
            .context("unfinished tunnel outlived the configured maintenance drain")?;
            anyhow::ensure!(
                matches!(closed, Ok(0))
                    || closed.as_ref().is_err_and(|error| {
                        error.kind() == std::io::ErrorKind::ConnectionReset
                    }),
                "unfinished tunnel did not close cleanly or by cancellation: {closed:?}"
            );
            if drain_secs == 1 {
                anyhow::ensure!(
                    stopped_at.elapsed() >= Duration::from_millis(750),
                    "nonzero maintenance drain was cancelled immediately"
                );
            }
            let status = wait_for_drain_exit(
                &mut child,
                stopped_at + Duration::from_secs(u64::from(drain_secs) + 3),
            )
            .await?;
            anyhow::ensure!(status.success(), "bounded drain failed shutdown: {status}");
            anyhow::ensure!(
                read_stderr(&stderr_path).contains("Tunnel drain budget expired"),
                "unfinished tunnel was not ended by its drain deadline"
            );
            anyhow::ensure!(
                TcpStream::connect(address).await.is_err(),
                "listener survived the configured drain deadline"
            );
            Ok(())
        }
        .await;
        let cleanup = if matches!(child.try_wait(), Ok(Some(_))) {
            Ok(())
        } else {
            let _ = child.kill();
            wait_for_drain_exit(
                &mut child,
                tokio::time::Instant::now() + Duration::from_secs(2),
            )
            .await
            .map(|_| ())
        };
        cleanup.with_context(|| {
            format!(
                "drain={drain_secs}, {signal}: {}",
                read_stderr(&stderr_path)
            )
        })?;
        exercise.with_context(|| {
            format!(
                "drain={drain_secs}, {signal}: {}",
                read_stderr(&stderr_path)
            )
        })?;
    }
    Ok(())
}

#[tokio::test]
async fn sigterm_bounds_final_flush_with_a_stalled_native_state_reader() -> Result<()> {
    use std::os::fd::AsRawFd;

    require_non_root();
    let mock = MockProxy::new(0, MockBehavior::TunnelEcho).await?;
    let listen_port = free_listen_port();
    let mut home = write_test_config(mock.port, listen_port)?;
    home._temp.disable_cleanup(true);
    let state_dir = home._temp.path().join(".state/rust_proxy");
    std::fs::create_dir_all(&state_dir)?;
    let state_path = state_dir.join("state.json");
    let preserved_path = state_dir.join("state.before-stall.json");
    std::fs::write(&state_path, b"{\"proxies\":{}}\n")?;
    let stderr_path = home._temp.path().join("stalled-state-daemon.stderr.log");
    eprintln!(
        "stalled-state shutdown fixture {}, daemon log {}",
        home._temp.path().display(),
        stderr_path.display()
    );
    let stalled_read = StalledRegularRead::new(&state_path);
    let mut command = daemon_command(&home, true, &stderr_path)?;
    stalled_read.configure(&mut command)?;
    let mut child = command.spawn()?;
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], listen_port));
    let result: Result<()> = async {
        wait_for_listener(address, &home, &mut child).await?;

        // Arm the native-read fault under the real directory-scoped writer
        // lock. The existing regular file and its bytes remain in place.
        let directory = std::fs::File::open(&state_dir)?;
        let lock_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            // SAFETY: directory owns the live descriptor; flock touches no
            // borrowed memory and closing the file releases this fixture lock.
            if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                break;
            }
            let error = std::io::Error::last_os_error();
            anyhow::ensure!(
                error.kind() == std::io::ErrorKind::WouldBlock,
                "cannot lock state fixture: {error}"
            );
            anyhow::ensure!(
                tokio::time::Instant::now() < lock_deadline,
                "state fixture remained busy before fault injection"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let preserved = std::fs::read(&state_path)?;
        std::fs::write(&preserved_path, &preserved)?;
        stalled_read.arm()?;
        drop(directory);

        // The preload marks only a nonempty read of this exact regular inode.
        // It supplies neither bytes nor EOF, even after a handled signal.
        stalled_read
            .wait_until_entered(&mut child, Duration::from_secs(8))
            .await?;

        let signal = Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .output()?;
        anyhow::ensure!(
            signal.status.success(),
            "SIGTERM delivery failed: {signal:?}"
        );
        // This fault case allows the production flush, stopped-publication,
        // and runtime worker budgets. Normal shutdown retains its five-second
        // gate in shutdown_with_signal; no timeout setting is changed here.
        let status = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Some(status) = child.try_wait()? {
                    break Ok::<_, anyhow::Error>(status);
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .context("daemon did not exit after SIGTERM with its native state reader stalled")??;
        anyhow::ensure!(
            status.code().is_some_and(|code| code != 0),
            "incomplete final persistence must report a failure exit: {status}"
        );
        let stderr = read_stderr(&stderr_path);
        anyhow::ensure!(
            stderr.contains("Final state flush exceeded its three-second shutdown budget"),
            "missing final persistence timeout: {stderr}"
        );
        anyhow::ensure!(
            stderr.contains("test mode: skipping iptables cleanup")
                && stderr.contains("Stopped runtime observation exceeded its one-second budget"),
            "stalled persistence bypassed cleanup or stopped publication: {stderr}"
        );
        anyhow::ensure!(
            std::fs::read(&preserved_path)? == preserved
                && std::fs::read(&state_path)? == preserved
                && std::fs::symlink_metadata(&state_path)?.is_file(),
            "fault fixture did not preserve the original regular state file"
        );
        Ok(())
    }
    .await;
    if !matches!(child.try_wait(), Ok(Some(_))) {
        let _ = child.kill();
        let _ = child.wait();
    }
    result.with_context(|| read_stderr(&stderr_path))
}

#[tokio::test]
async fn startup_persistence_waits_are_interruptible_and_bounded() -> Result<()> {
    require_non_root();
    let mock = MockProxy::new(0, MockBehavior::TunnelEcho).await?;
    // Interrupt native configuration/state readers, and independently exercise
    // configuration and service-publication deadlines without a stop signal.
    for (filename, signal) in [
        ("config.toml", Some("-TERM")),
        ("config.toml", Some("-INT")),
        ("config.toml", None),
        ("state.json", Some("-TERM")),
        ("runtime.json", Some("-INT")),
        ("runtime.json", Some("-TERM")),
        ("runtime.json", None),
    ] {
        let listen_port = free_listen_port();
        let home = write_test_config(mock.port, listen_port)?;
        let state_dir = home._temp.path().join(".state/rust_proxy");
        std::fs::create_dir_all(&state_dir)?;
        if filename != "state.json" {
            std::fs::write(state_dir.join("state.json"), b"{\"proxies\":{}}\n")?;
        }
        // SIGINT also covers rollback before any traffic with the ordinary
        // shared state/heartbeat directory locked by the stuck publisher.
        let exercise_early_tunnel = filename == "runtime.json" && signal != Some("-INT");
        let stalled_path = if filename == "config.toml" {
            home._temp.path().join(".config/rust_proxy/config.toml")
        } else if exercise_early_tunnel {
            // Stall only the heartbeat directory. The final state flush must
            // still persist traffic accepted before manager notification.
            let observations = home._temp.path().join("observations");
            std::fs::create_dir(&observations)?;
            let heartbeat = observations.join(filename);
            std::os::unix::fs::symlink(&heartbeat, state_dir.join(filename))?;
            heartbeat
        } else {
            state_dir.join(filename)
        };
        let preserved = if filename == "config.toml" {
            std::fs::read(&stalled_path)?
        } else if filename == "state.json" {
            b"{\"proxies\":{}}\n".to_vec()
        } else {
            b"{}\n".to_vec()
        };
        std::fs::write(&stalled_path, &preserved)?;
        let stalled_read = StalledRegularRead::new(&stalled_path);
        stalled_read.arm()?;
        let notify_path = home._temp.path().join("startup-notify");
        let receiver = std::os::unix::net::UnixDatagram::bind(&notify_path)?;
        receiver.set_nonblocking(true)?;
        let stderr_path = home._temp.path().join("startup-persistence.stderr.log");
        let mut command = daemon_command(&home, true, &stderr_path)?;
        command.env("NOTIFY_SOCKET", &notify_path);
        stalled_read.configure(&mut command)?;
        let mut child = command.spawn()?;
        let result: Result<()> = async {
            // Only entry into the selected regular file's native read can
            // create this marker. No fixture timeout or EOF releases it.
            stalled_read
                .wait_until_entered(&mut child, Duration::from_secs(5))
                .await?;

            if exercise_early_tunnel {
                let mut client = TcpStream::connect(("127.0.0.1", listen_port)).await?;
                client.write_all(PAYLOAD).await?;
                let mut echoed = vec![0; PAYLOAD.len()];
                tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut echoed))
                    .await
                    .context("committed tunnel stalled behind initial status publication")??;
                anyhow::ensure!(echoed == PAYLOAD, "initial tunnel corrupted the payload");
            }
            if let Some(signal) = signal {
                shutdown_with_signal(&mut child, signal)?;
            } else {
                let status = tokio::time::timeout(Duration::from_secs(15), async {
                    loop {
                        if let Some(status) = child.try_wait()? {
                            break Ok::<_, anyhow::Error>(status);
                        }
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                })
                .await
                .context("initial persistence operation never reached its deadline")??;
                anyhow::ensure!(
                    status.code().is_some_and(|code| code != 0),
                    "unpublished readiness must fail startup: {status}"
                );
                let expected = if filename == "config.toml" {
                    "Initial config preparation exceeded its ten-second configuration I/O budget"
                } else {
                    "Initial service status exceeded its ten-second startup budget"
                };
                anyhow::ensure!(
                    read_stderr(&stderr_path).contains(expected),
                    "startup did not report its own deadline: {expected}"
                );
            }

            if exercise_early_tunnel {
                let history: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(state_dir.join("state.json"))?)?;
                let stats = &history["proxies"]["mock"];
                anyhow::ensure!(
                    stats["bytes_sent"].as_u64() == Some(PAYLOAD.len() as u64)
                        && stats["bytes_received"].as_u64() == Some(PAYLOAD.len() as u64),
                    "startup rollback lost established tunnel traffic: {stats}"
                );
            }
            let mut message = [0; 128];
            anyhow::ensure!(
                receiver.recv(&mut message).unwrap_err().kind() == std::io::ErrorKind::WouldBlock,
                "systemd received readiness before the required publication"
            );
            anyhow::ensure!(
                TcpStream::connect(("127.0.0.1", listen_port))
                    .await
                    .is_err(),
                "startup cancellation left the listener open"
            );
            anyhow::ensure!(
                std::fs::symlink_metadata(&stalled_path)?.is_file()
                    && std::fs::read(&stalled_path)? == preserved,
                "startup changed the stalled regular file instead of bounding its wait"
            );
            Ok(())
        }
        .await;
        if !matches!(child.try_wait(), Ok(Some(_))) {
            let _ = child.kill();
            let _ = child.wait();
        }
        result.with_context(|| format!("{filename}, {signal:?}: {}", read_stderr(&stderr_path)))?;
    }
    Ok(())
}

#[tokio::test]
async fn reload_commands_bound_native_identity_reads_before_sending_any_signal() -> Result<()> {
    require_non_root();
    let proxy = MockProxy::new(0, MockBehavior::TunnelEcho).await?;
    let port = free_listen_port();
    let home = write_test_config(proxy.port, port)?;
    let config_path = home._temp.path().join(".config/rust_proxy/config.toml");
    let live_path = home._temp.path().join(".state/rust_proxy/runtime.json");
    let stderr_path = home._temp.path().join("reload-command-stall.stderr.log");
    let mut daemon = spawn_daemon(&home, true, &stderr_path)?;
    let result: Result<()> = async {
        let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        wait_for_listener(address, &home, &mut daemon).await?;
        let before: serde_json::Value = serde_json::from_slice(&std::fs::read(&live_path)?)?;
        for wait in [true, false] {
            // Copy a genuine, current heartbeat so identity checks would pass
            // if the native read returned. Only the command's read is stalled;
            // the daemon remains observable and continues forwarding traffic.
            let observed_dir = home._temp.path().join(format!("reload-observation-{wait}"));
            std::fs::create_dir(&observed_dir)?;
            let observed_path = observed_dir.join("runtime.json");
            std::fs::copy(&live_path, &observed_path)?;
            let stalled = StalledRegularRead::new(&observed_path);
            stalled.arm()?;
            let mut command = Command::new(proxy_binary());
            command
                .arg("--config")
                .arg(&config_path)
                .arg("--state-dir")
                .arg(&observed_dir)
                .arg("reload")
                .env_remove("RUST_PROXY_OUTPUT_FORMAT")
                .env_remove("TOON_DEFAULT_FORMAT")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            if wait {
                command.args(["--wait", "--timeout-secs", "1"]);
            }
            stalled.configure(&mut command)?;
            let started = tokio::time::Instant::now();
            let mut request = command.spawn()?;
            let completed = async {
                stalled
                    .wait_until_entered(&mut request, Duration::from_secs(3))
                    .await?;
                tokio::time::timeout(Duration::from_secs(4), async {
                    loop {
                        if let Some(status) = request.try_wait()? {
                            return Ok::<_, anyhow::Error>(status);
                        }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                })
                .await
                .context("reload command waited indefinitely for native identity I/O")?
            }
            .await;
            if !matches!(request.try_wait(), Ok(Some(_))) {
                let _ = request.kill();
            }
            let output = request.wait_with_output()?;
            completed?;
            assert!(!output.status.success(), "{output:?}");
            let reply: serde_json::Value = serde_json::from_slice(&output.stdout)?;
            assert_eq!(reply["signal_sent"], false, "{reply}");
            assert_eq!(reply["result"], "timeout", "{reply}");
            assert!(reply["pid"].is_null(), "{reply}");
            assert!(started.elapsed() >= Duration::from_secs(if wait { 1 } else { 2 }));
            assert!(started.elapsed() < Duration::from_secs(4));

            let mut client = TcpStream::connect(address).await?;
            client.write_all(PAYLOAD).await?;
            let mut echoed = vec![0; PAYLOAD.len()];
            tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut echoed)).await??;
            assert_eq!(echoed, PAYLOAD);
            let after: serde_json::Value = serde_json::from_slice(&std::fs::read(&live_path)?)?;
            assert_eq!(after["identity"], before["identity"]);
            assert_eq!(
                after["applied"]["last_signal_reload"], before["applied"]["last_signal_reload"],
                "a timed-out preparation sent SIGHUP: {after}"
            );
        }
        Ok(())
    }
    .await;
    let shutdown = graceful_shutdown(&mut daemon);
    result.with_context(|| read_stderr(&stderr_path))?;
    shutdown?;
    Ok(())
}

#[tokio::test]
async fn stalled_config_reload_preserves_traffic_and_cancels_before_cleanup() -> Result<()> {
    use std::os::fd::AsRawFd;

    require_non_root();
    // Exercise both the initial reload read and the final reread under the
    // real publication lock. Neither native read is released by the fixture.
    for locked_recheck in [false, true] {
        let applied = MockProxy::new(0, MockBehavior::TunnelEcho).await?;
        let requested = MockProxy::new(0, MockBehavior::TunnelEcho).await?;
        let listen_port = free_listen_port();
        let home = write_test_config(applied.port, listen_port)?;
        let config_path = home._temp.path().join(".config/rust_proxy/config.toml");
        let config_directory = config_path.parent().context("configuration parent")?;
        let original = std::fs::read_to_string(&config_path)?;
        let next = original.replace(
            &format!("http://127.0.0.1:{}", applied.port),
            &format!("http://127.0.0.1:{}", requested.port),
        );
        anyhow::ensure!(
            next != original,
            "fixture did not change the requested upstream"
        );
        let mut stalled = StalledRegularRead::new(&config_path);
        if locked_recheck {
            stalled.locked_directory = Some(config_directory.to_path_buf());
        }
        let stderr_path = home._temp.path().join("config-reload-stall.stderr.log");
        let mut command = daemon_command(&home, true, &stderr_path)?;
        stalled.configure(&mut command)?;
        let mut child = command.spawn()?;
        let result: Result<()> = async {
            let address = std::net::SocketAddr::from(([127, 0, 0, 1], listen_port));
            wait_for_listener(address, &home, &mut child).await?;
            stalled.arm()?;
            std::fs::write(&config_path, &next)?;
            let hup = Command::new("kill")
                .args(["-HUP", &child.id().to_string()])
                .output()?;
            anyhow::ensure!(hup.status.success(), "failed signaling reload: {hup:?}");
            stalled
                .wait_until_entered(&mut child, Duration::from_secs(5))
                .await?;

            tokio::time::timeout(Duration::from_secs(12), async {
                loop {
                    anyhow::ensure!(
                        child.try_wait()?.is_none(),
                        "stalled reload stopped the daemon"
                    );
                    if read_stderr(&stderr_path)
                        .contains("Config reload exceeded its ten-second configuration I/O budget")
                    {
                        return Ok::<(), anyhow::Error>(());
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await
            .context("reload did not reject the stalled native read at its own deadline")??;

            // A detached read must not retain the transaction lock after its
            // deadline. Probe the actual directory lock used by CLI writers.
            let directory = std::fs::File::open(config_directory)?;
            let lock_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                // SAFETY: the File owns this descriptor; flock borrows no memory.
                if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0
                {
                    break;
                }
                let error = std::io::Error::last_os_error();
                anyhow::ensure!(
                    error.kind() == std::io::ErrorKind::WouldBlock,
                    "could not inspect the configuration writer lock: {error}"
                );
                anyhow::ensure!(
                    tokio::time::Instant::now() < lock_deadline,
                    "timed-out config reader retained the writer lock"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            drop(directory);

            let before = applied.get_requests().len();
            let mut client = TcpStream::connect(address).await?;
            client.write_all(PAYLOAD).await?;
            let mut echoed = vec![0; PAYLOAD.len()];
            tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut echoed))
                .await
                .context("applied upstream stopped forwarding during stalled config reload")??;
            anyhow::ensure!(echoed == PAYLOAD, "stalled reload changed tunnel bytes");
            anyhow::ensure!(
                applied.get_requests().len() > before && requested.get_requests().is_empty(),
                "unread configuration reached forwarding before publication"
            );

            // Further requests encounter the occupied reader admission slot;
            // cancellation must also interrupt that wait, not only the worker.
            for _ in 0..2 {
                let hup = Command::new("kill")
                    .args(["-HUP", &child.id().to_string()])
                    .output()?;
                anyhow::ensure!(hup.status.success(), "repeat reload signal failed");
            }
            shutdown_with_signal(&mut child, if locked_recheck { "-INT" } else { "-TERM" })?;
            // Keep an established tunnel open across the signal so the
            // native read and the tunnel drain always exercise the same stop.
            let mut byte = [0];
            anyhow::ensure!(
                tokio::time::timeout(Duration::from_secs(1), client.read(&mut byte)).await?? == 0,
                "daemon left the established tunnel open after shutdown"
            );
            anyhow::ensure!(
                read_stderr(&stderr_path).contains("test mode: skipping iptables cleanup"),
                "configuration I/O prevented the daemon from reaching owned cleanup"
            );
            anyhow::ensure!(
                TcpStream::connect(address).await.is_err(),
                "stalled reload left the proxy listener alive after shutdown"
            );
            anyhow::ensure!(
                std::fs::read_to_string(&config_path)? == next,
                "cancelling the read changed the operator's pending configuration"
            );
            Ok(())
        }
        .await;
        if !matches!(child.try_wait(), Ok(Some(_))) {
            let _ = child.kill();
            let _ = child.wait();
        }
        result.with_context(|| {
            format!(
                "locked_recheck={locked_recheck}: {}",
                read_stderr(&stderr_path)
            )
        })?;
    }
    Ok(())
}

#[tokio::test]
async fn timed_out_reload_applies_proxy_change_after_reader_recovers() -> Result<()> {
    recover_timed_out_reload(false).await
}

#[tokio::test]
async fn timed_out_locked_reload_honors_disable_after_reader_recovers() -> Result<()> {
    recover_timed_out_reload(true).await
}

async fn recover_timed_out_reload(locked_disable: bool) -> Result<()> {
    async fn echo(address: std::net::SocketAddr) -> Result<()> {
        let mut stream = TcpStream::connect(address).await?;
        stream.write_all(PAYLOAD).await?;
        let mut echoed = vec![0; PAYLOAD.len()];
        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut echoed)).await??;
        anyhow::ensure!(echoed == PAYLOAD, "reload changed tunnel bytes");
        Ok(())
    }

    require_non_root();
    let applied = MockProxy::new(0, MockBehavior::TunnelEcho).await?;
    let requested = MockProxy::new(0, MockBehavior::TunnelEcho).await?;
    let listen_port = free_listen_port();
    let home = write_test_config(applied.port, listen_port)?;
    let root = home._temp.path();
    let path = root.join(".config/rust_proxy/config.toml");
    let mut stalled = StalledRegularRead::new(&path);
    let original = std::fs::read_to_string(&path)?;
    let next = if locked_disable {
        stalled.locked_directory = Some(path.parent().context("config parent")?.to_path_buf());
        format!("{original}routing_enabled = false\n")
    } else {
        original.replace(
            &format!("http://127.0.0.1:{}", applied.port),
            &format!("http://127.0.0.1:{}", requested.port),
        )
    };
    anyhow::ensure!(next != original, "fixture did not change routing intent");
    let staged = root.join("next.toml");
    std::fs::write(&staged, &next)?;
    let release = root.join("release");
    let stderr_path = root.join("reload-recovery.stderr.log");
    let mut command = daemon_command(&home, true, &stderr_path)?;
    stalled.configure(&mut command)?;
    let mut child = command
        .env("RUST_PROXY_STALLED_READ_RELEASE", &release)
        .spawn()?;
    let result: Result<()> = async {
        let address = std::net::SocketAddr::from(([127, 0, 0, 1], listen_port));
        wait_for_listener(address, &home, &mut child).await?;
        stalled.arm()?;
        // A single atomic save is the only trigger. DNS refresh is an hour away.
        std::fs::rename(staged, &path)?;
        stalled
            .wait_until_entered(&mut child, Duration::from_secs(5))
            .await?;
        tokio::time::timeout(Duration::from_secs(12), async {
            while !read_stderr(&stderr_path)
                .contains("Config reload exceeded its ten-second configuration I/O budget")
            {
                anyhow::ensure!(child.try_wait()?.is_none(), "daemon exited during reload");
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Ok::<(), anyhow::Error>(())
        })
        .await
        .context("stalled reload never reached its deadline")??;
        let before = applied.request_count();
        echo(address).await?;
        anyhow::ensure!(
            applied.request_count() > before && requested.request_count() == 0,
            "timed-out reload replaced the working route"
        );

        // This marker is outside the subscribed configuration directory.
        std::fs::write(release, b"resume")?;
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(status) = child.try_wait()? {
                    anyhow::ensure!(
                        locked_disable && status.success(),
                        "unexpected exit: {status}"
                    );
                    break;
                }
                if !locked_disable
                    && read_stderr(&stderr_path).contains("Configuration hot-reloaded")
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Ok::<(), anyhow::Error>(())
        })
        .await
        .context("daemon lost the pending edit after a transient read stall")??;
        if locked_disable {
            anyhow::ensure!(
                TcpStream::connect(address).await.is_err(),
                "disabled listener still active"
            );
            anyhow::ensure!(
                read_stderr(&stderr_path).contains("test mode: skipping iptables cleanup"),
                "disable skipped normal routing cleanup"
            );
        } else {
            let before = applied.request_count();
            echo(address).await?;
            anyhow::ensure!(
                requested.request_count() == 1 && applied.request_count() == before,
                "new tunnel did not use the requested proxy"
            );
            graceful_shutdown(&mut child)?;
        }
        anyhow::ensure!(
            std::fs::read_to_string(&path)? == next,
            "pending edit was rewritten"
        );
        Ok(())
    }
    .await;
    if !matches!(child.try_wait(), Ok(Some(_))) {
        let _ = child.kill();
        let _ = child.wait();
    }
    result.with_context(|| read_stderr(&stderr_path))
}

#[tokio::test]
async fn occupied_listener_and_invalid_config_fail_startup() -> Result<()> {
    require_non_root();
    let mock = MockProxy::new(0, MockBehavior::TunnelEcho).await?;
    let occupied = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = occupied.local_addr()?.port();
    for invalid in [false, true] {
        let home = write_test_config(mock.port, port)?;
        if invalid {
            let path = home._temp.path().join(".config/rust_proxy/config.toml");
            let config = std::fs::read_to_string(&path)?.replace(
                "health_check_enabled = false",
                "health_check_enabled = true\nhealth_check_interval_secs = 0",
            );
            std::fs::write(path, config)?;
        }
        let logs = TempDir::new()?;
        let stderr_path = logs.path().join("daemon.stderr.log");
        let notify_path = logs.path().join("notify");
        let receiver = std::os::unix::net::UnixDatagram::bind(&notify_path)?;
        receiver.set_nonblocking(true)?;
        let mut child = daemon_command(&home, true, &stderr_path)?
            .env("NOTIFY_SOCKET", &notify_path)
            .spawn()?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if tokio::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                anyhow::bail!("startup failure did not terminate daemon");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        assert!(!status.success());
        let error = receiver.recv(&mut [0; 64]).expect_err("false readiness");
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
        let expected = if invalid {
            "Invalid daemon configuration"
        } else {
            "Failed to bind"
        };
        assert!(
            read_stderr(&stderr_path).contains(expected),
            "{}",
            read_stderr(&stderr_path)
        );
        assert!(mock.get_requests().is_empty());
    }
    Ok(())
}

/// Exercise the production upstream-resolution guard through the rootless
/// startup path. This checks resolver refusal, not firewall installation.
#[tokio::test]
async fn unresolved_upstream_refuses_startup_without_opening_listener() -> Result<()> {
    require_non_root();
    let mock = MockProxy::new(0, MockBehavior::TunnelEcho).await?;
    let port = free_listen_port();
    let home = write_test_config(mock.port, port)?;
    let path = home._temp.path().join(".config/rust_proxy/config.toml");
    let config = std::fs::read_to_string(&path)?.replace(
        &format!("http://127.0.0.1:{}", mock.port),
        &format!("http://unresolvable-upstream.invalid:{}", mock.port),
    );
    std::fs::write(path, config)?;
    let logs = TempDir::new()?;
    let stderr_path = logs.path().join("daemon.stderr.log");
    let mut child = spawn_daemon(&home, true, &stderr_path)?;
    // Native lookup: two five-second attempts plus 100ms backoff, then the
    // three-second blocking-pool shutdown limit. No upstream server deadline
    // can satisfy this assertion on the daemon's own startup guard.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if tokio::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!("unresolved upstream did not terminate startup");
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert!(!status.success());
    let stderr = read_stderr(&stderr_path);
    assert!(stderr.contains("Refusing to start"), "{stderr}");
    assert!(
        stderr.contains("Fix name resolution, then retry"),
        "{stderr}"
    );
    assert!(mock.get_requests().is_empty());
    assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
    Ok(())
}

/// A failed backup must not take a working selection offline when the daemon
/// has no interception rules. Kernel admission is covered separately by the
/// marked versus unmarked routing-generation tests.
#[tokio::test]
async fn unresolved_backup_preserves_startup_reload_and_selected_proxy_traffic() -> Result<()> {
    require_non_root();
    let first = MockProxy::new(0, MockBehavior::TunnelEcho).await?;
    let next = MockProxy::new(0, MockBehavior::TunnelEcho).await?;
    let port = free_listen_port();
    let home = write_test_config(first.port, port)?;
    let path = home._temp.path().join(".config/rust_proxy/config.toml");
    let mut config: toml::Value = toml::from_str(&std::fs::read_to_string(&path)?)?;
    config["proxies"]
        .as_array_mut()
        .context("proxy fixture array")?
        .push(toml::from_str(
            "id = 'unavailable'\nurl = 'http://unresolvable-backup.invalid:3128'\n",
        )?);
    std::fs::write(&path, toml::to_string_pretty(&config)?)?;
    let logs = TempDir::new()?;
    let stderr_path = logs.path().join("daemon.stderr.log");
    let notify_path = logs.path().join("notify");
    let receiver = tokio::net::UnixDatagram::bind(&notify_path)?;
    let mut child = daemon_command(&home, true, &stderr_path)?
        .env("NOTIFY_SOCKET", &notify_path)
        .spawn()?;
    let original_pid = child.id();
    let runtime_path = home._temp.path().join(".state/rust_proxy/runtime.json");
    let exercise = async {
        let mut message = [0; 64];
        let count = tokio::time::timeout(Duration::from_secs(15), receiver.recv(&mut message))
            .await
            .context("an unavailable backup prevented usable startup")??;
        anyhow::ensure!(
            &message[..count] == b"READY=1",
            "unexpected readiness message"
        );
        let initial: serde_json::Value = serde_json::from_slice(&std::fs::read(&runtime_path)?)?;
        anyhow::ensure!(
            initial["ready"] == true && initial["identity"]["pid"] == original_pid,
            "readiness did not belong to this daemon"
        );
        let failed_source = initial["applied"]["sources"]
            .as_array()
            .context("missing source observations")?
            .iter()
            .find(|source| source["source"] == "upstream:unresolvable-backup.invalid")
            .context("failed backup source was hidden")?;
        anyhow::ensure!(
            failed_source["stale"] == true
                && failed_source["entry_count"] == 0
                && failed_source["last_success_at"].is_null(),
            "backup unexpectedly resolved or its failure provenance was lost"
        );

        let mut retained = TcpStream::connect(("127.0.0.1", port)).await?;
        retained.write_all(PAYLOAD).await?;
        let mut echoed = vec![0; PAYLOAD.len()];
        tokio::time::timeout(Duration::from_secs(3), retained.read_exact(&mut echoed)).await??;
        anyhow::ensure!(
            echoed == PAYLOAD,
            "initial selected proxy did not relay exact bytes"
        );
        anyhow::ensure!(
            first.request_count() == 1,
            "first proxy did not receive the tunnel"
        );

        config["proxies"]
            .as_array_mut()
            .context("proxy fixture array")?
            .push(toml::from_str(&format!(
                "id = 'next'\nurl = 'http://127.0.0.1:{}'\n",
                next.port
            ))?);
        config["active_proxy"] = "next".into();
        std::fs::write(&path, toml::to_string_pretty(&config)?)?;
        let sent = Command::new("kill")
            .args(["-HUP", &original_pid.to_string()])
            .output()?;
        anyhow::ensure!(sent.status.success(), "SIGHUP failed");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            anyhow::ensure!(child.try_wait()?.is_none(), "reload stopped the daemon");
            let observed: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&runtime_path)?)?;
            if observed["identity"]["pid"] == original_pid
                && observed["ready"] == true
                && observed["applied"]["config"]["active_proxy"] == "next"
            {
                break;
            }
            anyhow::ensure!(
                tokio::time::Instant::now() < deadline,
                "failed backup blocked unrelated proxy reload"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let mut fresh = TcpStream::connect(("127.0.0.1", port)).await?;
        for stream in [&mut retained, &mut fresh] {
            stream.write_all(PAYLOAD).await?;
            tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut echoed)).await??;
            anyhow::ensure!(echoed == PAYLOAD, "reload changed tunnel payload bytes");
        }
        anyhow::ensure!(first.request_count() == 1, "retained tunnel reconnected");
        anyhow::ensure!(
            next.request_count() == 1,
            "new tunnel did not use the selected proxy"
        );
        anyhow::ensure!(
            child.id() == original_pid,
            "reload replaced the daemon process"
        );
        Ok::<(), anyhow::Error>(())
    }
    .await;
    let shutdown = graceful_shutdown(&mut child);
    exercise.with_context(|| read_stderr(&stderr_path))?;
    shutdown?;
    Ok(())
}

/// Saturate the actual daemon's establishment slots with peers that never
/// reply. The daemon's deadline, not a server deadline, must release capacity.
/// The original destination still uses the documented rootless seam.
#[tokio::test]
async fn establishment_admission_recovers_after_silent_peer_timeouts() -> Result<()> {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::net::TcpListener;
    use tokio::task::JoinSet;
    require_non_root();
    const ADMISSION_LIMIT: usize = 256;
    let upstream = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_port = upstream.local_addr()?.port();
    let requests = Arc::new(AtomicUsize::new(0));
    let echo_enabled = Arc::new(AtomicBool::new(false));
    let counted = requests.clone();
    let echo = echo_enabled.clone();
    let server: tokio::task::JoinHandle<Result<()>> = tokio::spawn(async move {
        let mut clients = JoinSet::new();
        loop {
            tokio::select! {
                accepted = upstream.accept() => {
                    let (mut socket, _) = accepted?;
                    let counted = counted.clone();
                    let echo = echo.clone();
                    clients.spawn(async move {
                        let mut head = Vec::new();
                        let mut bytes = [0; 4096];
                        while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                            let n = socket.read(&mut bytes).await?;
                            anyhow::ensure!(n > 0 && head.len() + n <= 16 * 1024, "invalid CONNECT request");
                            head.extend_from_slice(&bytes[..n]);
                        }
                        anyhow::ensure!(head.starts_with(format!("CONNECT {ORIGINAL_DST} ").as_bytes()), "wrong destination");
                        let echo_this_connection = echo.load(Ordering::SeqCst);
                        counted.fetch_add(1, Ordering::SeqCst);
                        if echo_this_connection {
                            socket.write_all(b"HTTP/1.1 200 Connection established\r\n\r\nEARLY42").await?;
                        }
                        loop {
                            let n = socket.read(&mut bytes).await?;
                            if n == 0 { break; }
                            if echo_this_connection { socket.write_all(&bytes[..n]).await?; }
                        }
                        Ok::<(), anyhow::Error>(())
                    });
                }
                result = clients.join_next(), if !clients.is_empty() => {
                    result.context("missing server task")???;
                }
            }
        }
    });
    let port = free_listen_port();
    let home = write_test_config(upstream_port, port)?;
    let logs = TempDir::new()?;
    let stderr_path = logs.path().join("daemon.stderr.log");
    let mut child = spawn_daemon(&home, true, &stderr_path)?;
    let addr = format!("127.0.0.1:{port}").parse()?;
    let exercise = async {
        wait_for_listener(addr, &home, &mut child).await?;
        let mut clients = Vec::new();
        // The readiness connection occupies one silent establishment slot.
        for _ in 1..ADMISSION_LIMIT {
            clients.push(TcpStream::connect(addr).await?);
        }
        let filled_by = tokio::time::Instant::now() + Duration::from_secs(5);
        while requests.load(Ordering::SeqCst) < ADMISSION_LIMIT {
            anyhow::ensure!(
                tokio::time::Instant::now() < filled_by,
                "admission slots did not fill: {}",
                read_stderr(&stderr_path)
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(requests.load(Ordering::SeqCst), ADMISSION_LIMIT);
        echo_enabled.store(true, Ordering::SeqCst);
        let mut queued = TcpStream::connect(addr).await?;
        queued.write_all(PAYLOAD).await?;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            requests.load(Ordering::SeqCst),
            ADMISSION_LIMIT,
            "outstanding establishment work exceeded the admission cap"
        );
        let expected = [b"EARLY42".as_slice(), PAYLOAD].concat();
        let mut echoed = vec![0; expected.len()];
        tokio::time::timeout(Duration::from_secs(12), queued.read_exact(&mut echoed)).await??;
        assert_eq!(
            echoed, expected,
            "timeout must release slots and preserve early bytes before the client payload"
        );
        assert!(requests.load(Ordering::SeqCst) > ADMISSION_LIMIT);
        assert!(read_stderr(&stderr_path).contains("CONNECT establishment timed out"));
        // Establishment deadlines must not become an idle timeout on an
        // established tunnel. Exercise it again after a full ten-second budget.
        tokio::time::sleep(Duration::from_secs(11)).await;
        queued.write_all(PAYLOAD).await?;
        let mut later = vec![0; PAYLOAD.len()];
        tokio::time::timeout(Duration::from_secs(3), queued.read_exact(&mut later)).await??;
        assert_eq!(
            later, PAYLOAD,
            "established tunnel was expired by the handshake budget"
        );
        drop(clients);
        Ok::<(), anyhow::Error>(())
    }
    .await;
    let stopped = graceful_shutdown(&mut child);
    server.abort();
    let _ = server.await;
    exercise?;
    stopped?;
    Ok(())
}
