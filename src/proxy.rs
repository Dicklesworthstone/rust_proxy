use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::STANDARD as Base64;
use base64::Engine as _;
use futures::future::select_all;
use std::collections::{HashSet, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
use std::pin::Pin;
use std::sync::{Arc, LazyLock, OnceLock, RwLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

use crate::config::{AppConfig, DegradationPolicy, ProxyConfig};
#[cfg(any(target_os = "linux", test))]
use crate::iptables::DIRECT_BYPASS_MARK;
use crate::load_balancer::LoadBalancer;
use crate::metrics;
use crate::state::{RuntimeState, StateStore, TrafficRecorder};

/// Total CONNECT establishment budget, shared across degraded/failover candidates.
const TRY_ALL_TIMEOUT_PER_PROXY_SECS: u64 = 10;
const CONNECT_HEADER_LIMIT: usize = 16 * 1024;
const MAX_PARALLEL_ADDRESSES: usize = 4;
const MAX_ADDRESS_DELAY: Duration = Duration::from_millis(250);

fn tcp_deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(5)
}

/// A probe or a failover candidate may have less time left than one normal
/// stagger. Spend at most half the remaining budget filling the initial
/// window, leaving time for the last socket to complete its operation.
fn address_launch_delay(deadline: tokio::time::Instant, alternatives: usize) -> Duration {
    let slots = alternatives.clamp(1, MAX_PARALLEL_ADDRESSES - 1) as u32;
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    MAX_ADDRESS_DELAY.min(remaining / 2 / slots)
}

/// A published firewall generation determines which unmarked IPv4 dials are
/// safe. DNS may change between refresh and connection establishment; a newly
/// returned address must not enter our own REDIRECT rule recursively.
#[derive(Default)]
struct DaemonSocketPolicy {
    mark: u32,
    approved_ipv4: Option<HashSet<Ipv4Addr>>,
}

impl DaemonSocketPolicy {
    fn for_firewall(mark: Option<u32>, excluded: &HashSet<String>) -> Result<Self> {
        anyhow::ensure!(mark != Some(0), "A daemon bypass mark must be nonzero");
        let approved_ipv4 = excluded
            .iter()
            .map(|entry| {
                entry
                    .strip_suffix("/32")
                    .unwrap_or(entry)
                    .parse::<Ipv4Addr>()
            })
            .collect::<std::result::Result<HashSet<_>, _>>()
            .context("Published upstream exclusions must contain literal IPv4 addresses")?;
        Ok(Self {
            mark: mark.unwrap_or(0),
            approved_ipv4: Some(approved_ipv4),
        })
    }

    fn permits(&self, address: SocketAddr) -> bool {
        if self.mark != 0 {
            return true;
        }
        let Some(approved) = &self.approved_ipv4 else {
            // CLI probes and the rootless daemon seam have no live NAT rules.
            return true;
        };
        let ipv4 = match address {
            SocketAddr::V4(address) => Some(*address.ip()),
            // A mapped IPv6 socket still emits IPv4 packets and traverses
            // the IPv4 OUTPUT rules. Native IPv6 is outside that ruleset.
            SocketAddr::V6(address) => address.ip().to_ipv4_mapped(),
        };
        ipv4.is_none_or(|address| approved.contains(&address))
    }
}

static DAEMON_SOCKET_POLICY: LazyLock<RwLock<Arc<DaemonSocketPolicy>>> =
    LazyLock::new(|| RwLock::new(Arc::new(DaemonSocketPolicy::default())));

/// Publish only after the corresponding kernel routing generation succeeds.
/// Without SO_MARK the routing owner must retain all old exclusions, so a
/// connection's immutable policy remains safe across a later publication.
pub fn set_daemon_firewall_context(mark: Option<u32>, excluded: &HashSet<String>) -> Result<()> {
    let next = Arc::new(DaemonSocketPolicy::for_firewall(mark, excluded)?);
    *DAEMON_SOCKET_POLICY
        .write()
        .map_err(|_| anyhow!("Daemon socket policy is unavailable"))? = next;
    Ok(())
}

#[derive(Clone, Copy)]
enum ConnectionPurpose {
    Forwarding,
    Probe,
    Latency,
}

/// Exempt daemon upstream traffic before SYN, including DNS changes and
/// connections accepted under a configuration whose exclusions were removed.
/// A required mark failure never falls back to an unmarked connection.
/// Transport-only forwarding is retained for resolver tests; production
/// forwarding keeps the address inventory through CONNECT establishment.
#[cfg(test)]
pub async fn connect_daemon_tcp(host: &str, port: u16) -> Result<TcpStream> {
    connect_daemon_tcp_for(host, port, ConnectionPurpose::Forwarding, tcp_deadline()).await
}

/// Keep health and diagnostic DNS work out of the capacity reserved for tunnels,
/// while retaining exactly the daemon's socket marks and routing exclusions.
#[cfg(test)]
pub(crate) async fn connect_probe_tcp(host: &str, port: u16) -> Result<TcpStream> {
    connect_daemon_tcp_for(host, port, ConnectionPurpose::Probe, tcp_deadline()).await
}

#[cfg(test)]
pub(crate) async fn connect_latency_tcp(host: &str, port: u16) -> Result<TcpStream> {
    connect_latency_tcp_until(host, port, tcp_deadline()).await
}

/// Latency sampling shares the daemon's routing safety and address fallback,
/// but its native DNS work cannot consume health or forwarding reservations.
pub(crate) async fn connect_latency_tcp_until(
    host: &str,
    port: u16,
    deadline: tokio::time::Instant,
) -> Result<TcpStream> {
    connect_daemon_tcp_for(host, port, ConnectionPurpose::Latency, deadline).await
}

async fn resolve_daemon_endpoint(
    host: &str,
    port: u16,
    purpose: ConnectionPurpose,
    deadline: tokio::time::Instant,
) -> Result<(Vec<SocketAddr>, Arc<DaemonSocketPolicy>)> {
    let policy = DAEMON_SOCKET_POLICY
        .read()
        .map_err(|_| anyhow!("Daemon socket policy is unavailable"))?
        .clone();
    // Only configured upstreams may reuse a recent DNS answer. Native lookup
    // work retains its purpose-specific reservation, and every returned address
    // still passes the captured firewall policy before a socket can be opened.
    let lookup = async {
        match purpose {
            ConnectionPurpose::Forwarding => {
                crate::dns::lookup_observed_socket_addrs(host, port).await
            }
            ConnectionPurpose::Probe => {
                crate::dns::lookup_observed_probe_socket_addrs(host, port).await
            }
            ConnectionPurpose::Latency => {
                crate::dns::lookup_observed_latency_socket_addrs(host, port).await
            }
        }
    };
    let addresses = crate::dns::lookup_upstream_with_fallback(host, port, deadline, lookup).await?;
    Ok((addresses, policy))
}

async fn connect_daemon_tcp_for(
    host: &str,
    port: u16,
    purpose: ConnectionPurpose,
    deadline: tokio::time::Instant,
) -> Result<TcpStream> {
    let (addresses, policy) = resolve_daemon_endpoint(host, port, purpose, deadline).await?;
    connect_approved_addresses_until(addresses, &policy, deadline).await
}

/// Preserve the same DNS and firewall generation after the first TCP success.
/// A TCP listener alone does not establish usable HTTP CONNECT service.
#[derive(Debug)]
struct ConnectedUpstream {
    socket: TcpStream,
    alternatives: VecDeque<SocketAddr>,
    mark: u32,
}

async fn connect_daemon_upstream(
    host: &str,
    port: u16,
    purpose: ConnectionPurpose,
    deadline: tokio::time::Instant,
) -> Result<ConnectedUpstream> {
    let (addresses, policy) = resolve_daemon_endpoint(host, port, purpose, deadline).await?;
    connect_approved_upstream_until(addresses, &policy, deadline).await
}

/// A health probe succeeds only when its complete operation succeeds. Keep
/// DNS admission, TCP and every address attempt within the caller's deadline.
/// The operation owns its socket, so losing or canceled probes close at once.
pub(crate) async fn probe_upstream_addresses<T, F, Fut>(
    upstream: &UpstreamProxy,
    deadline: tokio::time::Instant,
    probe: F,
) -> Result<T>
where
    T: Send,
    F: Fn(TcpStream) -> Fut + Clone + Send,
    Fut: std::future::Future<Output = Result<T>> + Send,
{
    tokio::time::timeout_at(deadline, async {
        let connected = connect_daemon_upstream(
            &upstream.host,
            upstream.port,
            ConnectionPurpose::Probe,
            deadline,
        )
        .await?;
        run_upstream_attempts(
            connected,
            deadline,
            "Upstream address health probe timed out",
            probe,
        )
        .await
    })
    .await
    .context("Proxy health probe timed out")?
}

/// Supply a deterministic resolver result while exercising the production
/// socket inventory, address race and complete health operation over real TCP.
#[cfg(test)]
pub(crate) async fn probe_resolved_upstream_addresses<T, F, Fut>(
    addresses: Vec<SocketAddr>,
    deadline: tokio::time::Instant,
    probe: F,
) -> Result<T>
where
    T: Send,
    F: Fn(TcpStream) -> Fut + Clone + Send,
    Fut: std::future::Future<Output = Result<T>> + Send,
{
    tokio::time::timeout_at(deadline, async {
        let connected =
            connect_approved_upstream_until(addresses, &DaemonSocketPolicy::default(), deadline)
                .await?;
        run_upstream_attempts(
            connected,
            deadline,
            "Upstream address health probe timed out",
            probe,
        )
        .await
    })
    .await
    .context("Proxy health probe timed out")?
}

async fn connect_approved_upstream_until(
    addresses: Vec<SocketAddr>,
    policy: &DaemonSocketPolicy,
    deadline: tokio::time::Instant,
) -> Result<ConnectedUpstream> {
    let candidates = approved_endpoints(addresses, policy)?;
    let socket = connect_resolved(&candidates, policy.mark, deadline).await?;
    let alternatives = if candidates.len() == 1 {
        VecDeque::new()
    } else {
        let selected = canonical_endpoint(socket.peer_addr()?);
        let remaining = candidates
            .into_iter()
            .filter(|address| canonical_endpoint(*address) != selected);
        // Continue alternating from the actual TCP winner's family.
        let mut ordered = interleave_addresses(selected, remaining);
        ordered.pop_front();
        ordered
    };
    Ok(ConnectedUpstream {
        socket,
        alternatives,
        mark: policy.mark,
    })
}

#[cfg(test)]
pub(crate) async fn connect_direct_tcp(host: &str, port: u16) -> Result<TcpStream> {
    connect_direct_tcp_until(host, port, tcp_deadline()).await
}

/// Supplemental CLI probes intentionally use ordinary direct sockets, while
/// sharing the probe resolver quota and address fallback behavior.
pub(crate) async fn connect_direct_tcp_until(
    host: &str,
    port: u16,
    deadline: tokio::time::Instant,
) -> Result<TcpStream> {
    let addresses = crate::dns::lookup_probe_socket_addrs(host, port).await?;
    connect_approved_addresses_until(addresses, &DaemonSocketPolicy::default(), deadline).await
}

async fn connect_approved_addresses_until(
    addresses: Vec<SocketAddr>,
    policy: &DaemonSocketPolicy,
    deadline: tokio::time::Instant,
) -> Result<TcpStream> {
    let candidates = approved_endpoints(addresses, policy)?;
    connect_resolved(&candidates, policy.mark, deadline).await
}

fn canonical_endpoint(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(ipv6) => ipv6
            .ip()
            .to_ipv4_mapped()
            .map_or(address, |ipv4| SocketAddr::from((ipv4, ipv6.port()))),
        _ => address,
    }
}

fn approved_endpoints(
    mut addresses: Vec<SocketAddr>,
    policy: &DaemonSocketPolicy,
) -> Result<Vec<SocketAddr>> {
    anyhow::ensure!(
        !addresses.is_empty(),
        "Upstream resolved to no socket addresses"
    );
    addresses.retain(|address| policy.permits(*address));
    anyhow::ensure!(!addresses.is_empty(), "Upstream DNS addresses are not covered by the applied firewall exclusions; refusing an unmarked connection until a safe routing generation is applied");
    // Duplicate answers, including mapped IPv4 aliases, would otherwise occupy
    // staggered TCP attempts and can exhaust the deadline before a usable peer.
    // Keep the resolver's first socket representation and native IPv6 scope.
    if addresses.len() > 1 {
        let mut seen = HashSet::new();
        addresses.retain(|address| seen.insert(canonical_endpoint(*address)));
    }
    Ok(addresses)
}

async fn dial_address(address: SocketAddr, mark: u32) -> Result<TcpStream> {
    if mark != 0 {
        connect_with_mark(address, mark).await
    } else {
        TcpStream::connect(address).await.map_err(Into::into)
    }
}

// IPv4-mapped IPv6 sockets use the IPv4 network path and must not consume the
// native IPv6 family's protected slot in either establishment phase.
fn upstream_address_family(address: SocketAddr) -> usize {
    match address {
        SocketAddr::V4(_) => 0,
        SocketAddr::V6(address) => usize::from(address.ip().to_ipv4_mapped().is_none()),
    }
}

// Honor the resolver's preferred family and its ordering within each family.
// Give the other family the next attempt even when DNS grouped the records.
fn interleave_addresses(
    first: SocketAddr,
    remaining: impl Iterator<Item = SocketAddr>,
) -> VecDeque<SocketAddr> {
    let family = upstream_address_family(first);
    let (mut same, mut other): (VecDeque<_>, VecDeque<_>) =
        remaining.partition(|address| upstream_address_family(*address) == family);
    let mut ordered = VecDeque::from([first]);
    while let Some(address) = other.pop_front() {
        ordered.push_back(address);
        if let Some(address) = same.pop_front() {
            ordered.push_back(address);
        }
    }
    ordered.append(&mut same);
    ordered
}

// Leave pending SYNs alive while trying another address. The first TCP
// success wins *before* any CONNECT, authentication, or application bytes
// are sent. Dropping these futures closes losing sockets on success or on
// cancellation by the caller's existing overall deadline.
async fn connect_resolved(
    addresses: &[SocketAddr],
    mark: u32,
    deadline: tokio::time::Instant,
) -> Result<TcpStream> {
    let (&first, remaining) = addresses
        .split_first()
        .context("Upstream resolved to no socket addresses")?;
    if remaining.is_empty() {
        return dial_address(first, mark).await;
    }
    let address_delay = address_launch_delay(deadline, remaining.len());
    let mut candidates = interleave_addresses(first, remaining.iter().copied());
    let mut pending: VecDeque<(
        SocketAddr,
        futures::future::BoxFuture<'static, Result<TcpStream>>,
    )> = VecDeque::with_capacity(MAX_PARALLEL_ADDRESSES);
    let mut last_error = None;
    let mut next_launch = tokio::time::Instant::now();
    loop {
        tokio::select! {
            biased;
            (index, result) = async {
                let (result, index, _) =
                    select_all(pending.iter_mut().map(|(_, attempt)| attempt)).await;
                (index, result)
            }, if !pending.is_empty() => {
                pending.remove(index);
                match result {
                    Ok(stream) => return Ok(stream),
                    Err(error) => {
                        last_error = Some(error);
                        next_launch = tokio::time::Instant::now();
                    }
                }
            }
            _ = tokio::time::sleep_until(next_launch), if !candidates.is_empty() => {
                if let Some(address) = candidates.pop_front() {
                    if pending.len() == MAX_PARALLEL_ADDRESSES {
                        // A full window of silent sockets must not starve later
                        // DNS answers. Retain the oldest viable attempt for
                        // each IP family through the caller's connect budget;
                        // otherwise an IPv6 blackhole can crowd out a delayed
                        // IPv4 SYN before it retransmits (or vice versa).
                        // Recompute after failures: protecting just the first
                        // two slots can pin two same-family survivors after
                        // the other family's first address is refused.
                        let mut protected_families = [false; 2];
                        let replacement = pending
                            .iter()
                            .position(|(address, _)| {
                                let seen = &mut protected_families[upstream_address_family(*address)];
                                std::mem::replace(seen, true)
                            })
                            .context("Pending TCP window has no replaceable address attempt")?;
                        pending.remove(replacement);
                    }
                    pending.push_back((address, Box::pin(dial_address(address, mark))));
                    next_launch = tokio::time::Instant::now() + address_delay;
                }
            }
            else => return Err(last_error.unwrap_or_else(|| anyhow!("Upstream resolved to no socket addresses"))),
        }
    }
}

/// Guard that tracks connection metrics with RAII pattern.
///
/// When dropped, automatically decrements active connections and records duration.
struct ConnectionGuard {
    proxy_id: String,
    start: Instant,
}

impl ConnectionGuard {
    fn new(proxy_id: String) -> Self {
        metrics::connection_started(&proxy_id);
        Self {
            proxy_id,
            start: Instant::now(),
        }
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        let duration_secs = self.start.elapsed().as_secs_f64();
        metrics::connection_ended(&self.proxy_id, duration_secs);
    }
}

/// Count only successful writes, rather than buffered reads. Each stream owns
/// cached metric/counter handles; cancellation needs no asynchronous finalizer.
struct AccountedStream<S> {
    stream: S,
    traffic: crate::state::TrafficRecorder,
    bytes: prometheus::Counter,
    to_upstream: bool,
    activity: Option<TunnelActivity>,
}

type TunnelActivity = Arc<parking_lot::Mutex<tokio::time::Instant>>;

impl<S> AccountedStream<S> {
    fn new(
        stream: S,
        traffic: crate::state::TrafficRecorder,
        proxy_id: &str,
        to_upstream: bool,
        activity: Option<TunnelActivity>,
    ) -> Self {
        let bytes = if to_upstream {
            metrics::BYTES_SENT.with_label_values(&[proxy_id])
        } else {
            metrics::BYTES_RECEIVED.with_label_values(&[proxy_id])
        };
        Self {
            stream,
            traffic,
            bytes,
            to_upstream,
            activity,
        }
    }

    fn record_activity(&self) {
        if let Some(activity) = &self.activity {
            *activity.lock() = tokio::time::Instant::now();
        }
    }

    fn record_written(&self, written: usize) {
        if written == 0 {
            return;
        }
        self.record_activity();
        if self.to_upstream {
            self.traffic.record(written as u64, 0);
        } else {
            self.traffic.record(0, written as u64);
        }
        self.bytes.inc_by(written as f64);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for AccountedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let this = self.get_mut();
        let result = Pin::new(&mut this.stream).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            this.record_activity();
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for AccountedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.stream).poll_write(cx, buf) {
            Poll::Ready(Ok(written)) => {
                this.record_written(written);
                Poll::Ready(Ok(written))
            }
            result => result,
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.stream).poll_write_vectored(cx, bufs) {
            Poll::Ready(Ok(written)) => {
                this.record_written(written);
                Poll::Ready(Ok(written))
            }
            result => result,
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

async fn wait_for_tunnel_idle(activity: &TunnelActivity, idle_timeout: Duration) {
    loop {
        let deadline = {
            let last_progress = activity.lock();
            *last_progress + idle_timeout
        };
        tokio::time::sleep_until(deadline).await;
        let idle = {
            let last_progress = activity.lock();
            tokio::time::Instant::now().saturating_duration_since(*last_progress) >= idle_timeout
        };
        if idle {
            return;
        }
        // Progress moves the deadline forward. Rearm at its actual timestamp
        // without cancelling or reconstructing the bidirectional copy future.
    }
}

/// All forwarding paths, including direct fallback and early CONNECT bytes,
/// share the same accounting and half-close behavior.
async fn relay_tunnel<C, U>(
    client: C,
    upstream: U,
    trailer: &[u8],
    proxy_id: &str,
    traffic: TrafficRecorder,
    idle_timeout: Duration,
) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let _guard = ConnectionGuard::new(proxy_id.to_string());
    let activity = (!idle_timeout.is_zero())
        .then(|| Arc::new(parking_lot::Mutex::new(tokio::time::Instant::now())));
    let mut client =
        AccountedStream::new(client, traffic.clone(), proxy_id, false, activity.clone());
    let mut upstream = AccountedStream::new(upstream, traffic, proxy_id, true, activity.clone());
    let transfer = async {
        forward_trailer_to_client(&mut client, trailer).await?;
        tokio::io::copy_bidirectional(&mut client, &mut upstream)
            .await
            .context("Tunnel relay failed")?;
        Ok(())
    };
    let outcome = if let Some(activity) = &activity {
        tokio::select! {
            biased;
            outcome = transfer => outcome,
            _ = wait_for_tunnel_idle(activity, idle_timeout) => {
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("Tunnel idle timeout elapsed after {} seconds without payload I/O", idle_timeout.as_secs()),
                ).into())
            }
        }
    } else {
        transfer.await
    };

    match &outcome {
        Ok(()) => metrics::record_request_success(proxy_id),
        Err(error) if is_timeout(error) => metrics::record_request_timeout(proxy_id),
        Err(_) => metrics::record_request_error(proxy_id),
    }
    outcome
}

/// Check if an accept() error is transient and should be retried.
///
/// Transient errors are temporary conditions that may resolve on their own.
/// We should log them, back off briefly, and continue accepting connections.
fn is_transient_accept_error(e: &std::io::Error) -> bool {
    use std::io::ErrorKind;

    // Check by ErrorKind first (portable)
    if matches!(
        e.kind(),
        ErrorKind::ConnectionReset     // Client reset during accept
            | ErrorKind::ConnectionAborted // Client aborted during accept
            | ErrorKind::Interrupted       // Signal interrupted syscall
            | ErrorKind::WouldBlock // Would block (shouldn't happen, but safe)
    ) {
        return true;
    }

    // Linux accept(2) reports pending network errors on the queued client.
    // These discard one connection, but the listening socket is still usable.
    // Also retry temporary process/kernel resource exhaustion.
    matches!(
        e.raw_os_error(),
        Some(
            libc::ENETDOWN
                | libc::EPROTO
                | libc::ENOPROTOOPT
                | libc::EHOSTDOWN
                | libc::EHOSTUNREACH
                | libc::EOPNOTSUPP
                | libc::ENETUNREACH
                | libc::ENFILE
                | libc::EMFILE
                | libc::ECONNABORTED
                | libc::ENOBUFS
                | libc::ENOMEM
        )
    ) || is_enonet(e)
}

/// Linux accept(2) reports ENONET for a vanished network. Darwin has no such errno.
fn is_enonet(error: &std::io::Error) -> bool {
    #[cfg(target_os = "linux")]
    {
        error.raw_os_error() == Some(libc::ENONET)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = error;
        false
    }
}

/// Manages exponential backoff for accept loop errors
struct AcceptBackoff {
    current_ms: u64,
    min_ms: u64,
    max_ms: u64,
    consecutive_errors: u32,
}

impl AcceptBackoff {
    fn new() -> Self {
        Self {
            current_ms: 10,
            min_ms: 10,
            max_ms: 5000,
            consecutive_errors: 0,
        }
    }

    fn record_error(&mut self) -> Duration {
        self.consecutive_errors += 1;
        let backoff = Duration::from_millis(self.current_ms);
        self.current_ms = (self.current_ms * 2).min(self.max_ms);
        backoff
    }

    fn record_success(&mut self) {
        self.current_ms = self.min_ms;
        self.consecutive_errors = 0;
    }
}

/// Configuration for connection retry with exponential backoff
#[derive(Debug, Clone, Copy)]
pub struct RetryConfig {
    pub max_retries: u32,
    pub initial_backoff_ms: u64,
    pub max_backoff_ms: u64,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_retries: 3,
            initial_backoff_ms: 100,
            max_backoff_ms: 5000,
        }
    }
}

#[cfg(target_os = "linux")]
const SO_ORIGINAL_DST: libc::c_int = 80;

#[derive(Clone)]
pub struct UpstreamProxy {
    pub id: String,
    pub host: String,
    pub port: u16,
    pub tls: bool,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl UpstreamProxy {
    pub fn from_config(proxy: &ProxyConfig) -> Result<Self> {
        let parsed = crate::util::parse_proxy_url(&proxy.url)?;
        let (user, pass) = proxy.auth.resolve(parsed.username, parsed.password)?;
        Ok(Self {
            id: proxy.id.clone(),
            host: parsed.host,
            port: parsed.port,
            tls: parsed.tls,
            username: user,
            password: pass,
        })
    }

    pub(crate) fn auth_header(&self) -> String {
        match (&self.username, &self.password) {
            (Some(user), Some(pass)) => format!(
                "Proxy-Authorization: Basic {}\r\n",
                Base64.encode(format!("{user}:{pass}"))
            ),
            _ => String::new(),
        }
    }
}

impl std::fmt::Debug for UpstreamProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamProxy")
            .field("id", &self.id)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("tls", &self.tls)
            .field("authenticated", &self.username.is_some())
            .finish()
    }
}

/// The application tunnel retains its upstream transport for its entire life.
/// TLS terminates at the configured proxy; tunneled target bytes remain opaque.
#[derive(Debug)]
pub(crate) enum UpstreamStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl UpstreamStream {
    #[cfg(test)]
    fn peer_addr(&self) -> std::io::Result<SocketAddr> {
        match self {
            Self::Plain(stream) => stream.peer_addr(),
            Self::Tls(stream) => stream.get_ref().0.peer_addr(),
        }
    }
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Plain(stream) => stream.is_write_vectored(),
            Self::Tls(stream) => stream.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Validate HTTPS upstream transport before sending CONNECT or credentials.
/// The caller's establishment deadline includes trust loading and TLS I/O.
pub(crate) async fn upgrade_proxy_socket(
    socket: TcpStream,
    upstream: &UpstreamProxy,
) -> Result<UpstreamStream> {
    upgrade_proxy_socket_with_config(socket, upstream, crate::health::native_tls_config()).await
}

pub(crate) async fn upgrade_proxy_socket_with_config(
    socket: TcpStream,
    upstream: &UpstreamProxy,
    config: impl std::future::Future<Output = Result<Arc<tokio_rustls::rustls::ClientConfig>>> + Send,
) -> Result<UpstreamStream> {
    if !upstream.tls {
        // Plain HTTP must not depend on native trust availability or I/O.
        return Ok(UpstreamStream::Plain(socket));
    }
    let server_name = tokio_rustls::rustls::pki_types::ServerName::try_from(upstream.host.clone())
        .context("Invalid HTTPS upstream server name")?;
    let stream = tokio_rustls::TlsConnector::from(
        config
            .await
            .context("Failed to load HTTPS upstream TLS trust")?,
    )
    .connect(server_name, socket)
    .await
    .context("HTTPS upstream TLS validation failed")?;
    Ok(UpstreamStream::Tls(Box::new(stream)))
}

/// Run the proxy with a single fixed upstream proxy.
///
/// This function is kept for backward compatibility and simple use cases
/// where load balancing is not needed.
#[allow(dead_code)]
pub async fn run_proxy(
    listen_port: u16,
    upstream: UpstreamProxy,
    state: Arc<StateStore>,
    retry_config: RetryConfig,
) -> Result<()> {
    let addr = SocketAddr::from(([0, 0, 0, 0], listen_port));
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("Failed to bind to {addr}"))?;
    tracing::info!("transparent proxy listening on {addr}");

    let mut backoff = AcceptBackoff::new();

    loop {
        let (client, _) = match listener.accept().await {
            Ok(conn) => {
                backoff.record_success();
                conn
            }
            Err(e) if is_transient_accept_error(&e) => {
                let delay = backoff.record_error();
                tracing::warn!(
                    error = %e,
                    error_code = ?e.raw_os_error(),
                    consecutive_errors = backoff.consecutive_errors,
                    backoff_ms = delay.as_millis(),
                    "Accept error (transient, will retry)"
                );
                tokio::time::sleep(delay).await;
                continue;
            }
            Err(e) => {
                tracing::error!(error = %e, "Accept error (fatal, exiting)");
                return Err(e.into());
            }
        };

        let upstream_clone = upstream.clone();
        let state_clone = state.clone();
        tokio::spawn(async move {
            if let Err(err) =
                handle_connection(client, upstream_clone, state_clone, retry_config).await
            {
                tracing::warn!("connection error: {err:#}");
            }
        });
    }
}

/// Run the proxy with load balancing - selects a proxy for each connection.
///
/// This function uses the configured load balancing strategy to select
/// a proxy for each incoming connection, enabling distribution across
/// multiple healthy proxies.
pub async fn run_proxy_with_load_balancing(
    listener: TcpListener,
    config_rx: tokio::sync::watch::Receiver<std::sync::Arc<AppConfig>>,
    state: Arc<StateStore>,
    runtime: Arc<RuntimeState>,
    load_balancer: Arc<LoadBalancer>,
    mut shutdown_rx: tokio::sync::watch::Receiver<Option<tokio::time::Instant>>,
) -> Result<()> {
    let config = config_rx.borrow().clone();
    let addr = listener.local_addr()?;
    tracing::info!(
        "transparent proxy listening on {addr} (strategy: {:?})",
        config.settings.load_balance_strategy
    );

    let mut connections = JoinSet::new();
    // An admission can be waiting for the configuration publisher or a state
    // snapshot after accept(). Cancel the entire admission on shutdown so
    // these waits cannot hold the listener open and postpone tunnel draining.
    let (outcome, drain_deadline) = tokio::select! {
        biased;
        requested = shutdown_rx.wait_for(Option::is_some) => (
            Ok(()),
            requested.ok().and_then(|deadline| *deadline)
                .unwrap_or_else(tokio::time::Instant::now),
        ),
        result = accept_connections(
            &listener, &config_rx, &state, &runtime, &load_balancer, &mut connections
        ) => (result, tokio::time::Instant::now()),
    };
    drop(listener);
    // The supervisor withdraws routing before closing admission and supplies
    // one absolute deadline to both the tunnel owner and its outer join. A
    // slow scheduling turn must not restart the configured maintenance budget.
    tracing::info!(
        remaining = connections.len(),
        drain_millis = drain_deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .as_millis(),
        "Draining admitted tunnels"
    );
    // Listener failure, a dropped controller or an already-expired deadline
    // cancels even unfinished CONNECT work before final traffic accounting.
    if drain_deadline <= tokio::time::Instant::now() {
        if !connections.is_empty() {
            tracing::info!(remaining = connections.len(), "Tunnel drain budget expired");
        }
        connections.abort_all();
        while connections.join_next().await.is_some() {}
        return outcome;
    }
    if tokio::time::timeout_at(drain_deadline, async {
        while let Some(result) = connections.join_next().await {
            if let Err(err) = result {
                tracing::warn!(error = %err, "Connection task failed while draining");
            }
        }
    })
    .await
    .is_err()
    {
        tracing::info!(remaining = connections.len(), "Tunnel drain budget expired");
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    }
    outcome
}

async fn accept_connections(
    listener: &TcpListener,
    config_rx: &tokio::sync::watch::Receiver<Arc<AppConfig>>,
    state: &StateStore,
    runtime: &RuntimeState,
    load_balancer: &Arc<LoadBalancer>,
    connections: &mut JoinSet<()>,
) -> Result<()> {
    let mut backoff = AcceptBackoff::new();
    let mut config_rx = config_rx.clone();
    let mut config_open = true;
    loop {
        let max_connections = config_rx.borrow_and_update().settings.max_connections;
        let accepted = tokio::select! {
            biased;
            result = connections.join_next(), if !connections.is_empty() => {
                if let Some(Err(err)) = result {
                    tracing::warn!(error = %err, "Connection task failed");
                }
                continue;
            }
            changed = config_rx.changed(), if config_open => {
                config_open = changed.is_ok();
                continue;
            }
            accepted = listener.accept(), if connections.len() < max_connections => accepted,
        };

        let (client, client_addr) = match accepted {
            Ok(conn) => {
                backoff.record_success();
                conn
            }
            Err(e) if is_transient_accept_error(&e) => {
                let delay = backoff.record_error();
                tracing::warn!(
                    error = %e,
                    error_code = ?e.raw_os_error(),
                    consecutive_errors = backoff.consecutive_errors,
                    backoff_ms = delay.as_millis(),
                    "Accept error (transient, will retry)"
                );
                tokio::time::sleep(delay).await;
                continue;
            }
            Err(e) => {
                tracing::error!(error = %e, "Accept error (fatal, exiting)");
                break Err(e.into());
            }
        };
        // Admission captures config, runtime preference/safety and endpoint
        // observations together. No generation guard survives network I/O.
        let (config_clone, state_clone, runtime_clone) = loop {
            let generation = runtime.configuration_gate().read_owned().await;
            let config_clone = config_rx.borrow_and_update().clone();
            if connections.len() < config_clone.settings.max_connections {
                let state_clone = state.routing_snapshot().await;
                let runtime_clone = runtime.routing_snapshot().await;
                break (config_clone, state_clone, runtime_clone);
            }
            // A publisher may have lowered capacity while this accepted
            // socket waited for the generation gate. Hold at most this one
            // pending client, without starting its upstream or evicting any
            // existing tunnel. Release the gate before waiting for capacity.
            drop(generation);
            tokio::select! {
                biased;
                result = connections.join_next(), if !connections.is_empty() => {
                    if let Some(Err(err)) = result {
                        tracing::warn!(error = %err, "Connection task failed");
                    }
                }
                changed = config_rx.changed(), if config_open => {
                    config_open = changed.is_ok();
                }
            }
        };
        let original = match get_original_dst(&client) {
            Ok(address) => address,
            Err(err) => {
                tracing::warn!(%client_addr, error = %err, "Could not read original destination");
                continue;
            }
        };
        let lb_clone = load_balancer.clone();
        connections.spawn(async move {
            if let Err(err) = handle_connection_with_load_balancing(
                client,
                client_addr,
                original,
                config_clone,
                state_clone,
                runtime_clone,
                lb_clone,
            )
            .await
            {
                tracing::warn!("connection error: {err:#}");
            }
        });
    }
}

/// Handle a single connection with load-balanced proxy selection.
async fn handle_connection_with_load_balancing(
    mut client: TcpStream,
    client_addr: SocketAddr,
    original: SocketAddr,
    config: Arc<AppConfig>,
    state: StateStore,
    runtime: RuntimeState,
    load_balancer: Arc<LoadBalancer>,
) -> Result<()> {
    let target = match original {
        SocketAddr::V4(v4) => v4,
        _ => {
            return Err(anyhow!("IPv6 destinations are not supported"));
        }
    };
    let target_host = original_dst_connect_host(*target.ip());
    let target_port = target.port();
    let retry_config = RetryConfig {
        max_retries: config.settings.connect_max_retries,
        initial_backoff_ms: config.settings.connect_initial_backoff_ms,
        max_backoff_ms: config.settings.connect_max_backoff_ms,
    };

    // Select proxy using load balancer
    let preferred = runtime.get_effective_proxy().await;
    let strict_unhealthy = config.settings.load_balance_strategy
        == crate::config::LoadBalanceStrategy::Single
        && !config.settings.auto_failover
        && match preferred.as_deref() {
            Some(id) => state.get_health_status(id).await == crate::state::HealthStatus::Unhealthy,
            None => false,
        };
    let proxy_id = if strict_unhealthy {
        None
    } else {
        load_balancer
            .select_proxy(
                config.settings.load_balance_strategy,
                &config.proxies,
                &state,
                // Steer Single-strategy routing from the live failover state.
                preferred.as_deref(),
            )
            .await
    };

    // If no healthy proxy, apply degradation policy
    let (proxy_id, upstream_socket, trailer) = match proxy_id {
        Some(id) => {
            tracing::debug!(
                proxy = %id,
                strategy = ?config.settings.load_balance_strategy,
                client = %client_addr,
                "Selected proxy for connection"
            );

            let (id, _, socket, trailer) = connect_selected_with_failover(
                id,
                &config,
                &state,
                &load_balancer,
                (&target_host, target_port),
                &retry_config,
            )
            .await?;
            (id, socket, trailer)
        }
        None => {
            // No healthy proxy - apply degradation policy
            match handle_degradation(
                &config,
                &state,
                &runtime,
                &target_host,
                target_port,
                &retry_config,
            )
            .await
            {
                Ok(Some((socket, id, _, trailer))) => {
                    tracing::info!(
                        proxy = %id,
                        client = %client_addr,
                        policy = ?config.settings.degradation_policy,
                        "Degradation policy succeeded"
                    );
                    (id, socket, trailer)
                }
                Ok(None) => {
                    // Degradation delay not yet elapsed - use fail_closed behavior
                    tracing::warn!(
                        client = %client_addr,
                        delay_secs = config.settings.degradation_delay_secs,
                        "Rejecting connection: no healthy proxy (within degradation delay)"
                    );
                    if let Err(err) = send_degradation_error(&mut client).await {
                        tracing::debug!(error = %err, "Failed to send degradation response");
                    }
                    return Err(anyhow!(
                        "No healthy proxy available (within degradation delay)"
                    ));
                }
                Err(e) => {
                    tracing::error!(
                        client = %client_addr,
                        error = %e,
                        policy = ?config.settings.degradation_policy,
                        "Degradation policy failed"
                    );
                    if let Err(err) = send_degradation_error(&mut client).await {
                        tracing::debug!(error = %err, "Failed to send degradation response");
                    }
                    return Err(e);
                }
            }
        }
    };

    // Establishment committed to this upstream. Delivery failures are terminal;
    // all successful writes, including partial early-byte delivery, stay counted.
    let traffic = state.traffic_recorder(&proxy_id);
    let idle_timeout = Duration::from_secs(config.settings.connection_idle_timeout_secs);
    // Long-lived tunnels need only the chosen endpoint's counters. Release
    // the admission generation (including config and credentials) before I/O.
    drop((state, config, runtime, load_balancer));
    relay_tunnel(
        client,
        upstream_socket,
        &trailer,
        &proxy_id,
        traffic,
        idle_timeout,
    )
    .await
}

/// Before a timeout, give the preferred candidate half the remaining deadline
/// regardless of the standby count. After the first timeout, reserve half of
/// the fallback window in equal shares. Earlier candidates may also consume
/// half the surplus, but a series of silent peers cannot halve a later peer's
/// reserved window at each step. Fast failures release their unused time.
struct CandidateBudgets {
    deadline: tokio::time::Instant,
    fallback_share: Duration,
}

impl CandidateBudgets {
    fn new(deadline: tokio::time::Instant) -> Self {
        Self {
            deadline,
            fallback_share: Duration::ZERO,
        }
    }

    fn attempt_deadline(&self, alternatives: usize) -> tokio::time::Instant {
        if alternatives == 0 {
            return self.deadline;
        }
        let now = tokio::time::Instant::now();
        let remaining = self.deadline.saturating_duration_since(now);
        let count = u32::try_from(alternatives.saturating_add(1)).unwrap_or(u32::MAX);
        // Account for time spent outside the socket operation as well.
        let share = self.fallback_share.min(remaining / count);
        let surplus = remaining - share * count;
        now + share + surplus / 2
    }

    fn reserve_after_timeout(&mut self, alternatives: usize) {
        if self.fallback_share.is_zero() && alternatives != 0 {
            let remaining = self
                .deadline
                .saturating_duration_since(tokio::time::Instant::now());
            let count = u32::try_from(alternatives).unwrap_or(u32::MAX);
            self.fallback_share = remaining / 2 / count;
        }
    }
}

/// DNS, TCP retries, address fallback, proxy TLS and CONNECT all use the
/// candidate's actual deadline, including when several endpoints share it.
async fn connect_candidate(
    proxy: &ProxyConfig,
    target: (&str, u16),
    retry_config: &RetryConfig,
    deadline: tokio::time::Instant,
) -> Result<(UpstreamProxy, UpstreamStream, Vec<u8>)> {
    let upstream = UpstreamProxy::from_config(proxy)?;
    let (socket, trailer) = tokio::time::timeout_at(
        deadline,
        connect_tunnel_once(
            &upstream,
            target.0,
            target.1,
            retry_config,
            ConnectionPurpose::Forwarding,
            deadline,
        ),
    )
    .await
    .context("Proxy CONNECT establishment timed out (candidate exhausted its budget)")??;
    Ok((upstream, socket, trailer))
}

/// Establish a tunnel before consuming or relaying any application bytes.
/// A selected endpoint can fail between health probes; retry only eligible
/// alternatives from this connection's captured configuration/health generation.
/// Target-specific CONNECT failures never change the daemon's global health or
/// effective preference, and an established tunnel is never replayed elsewhere.
async fn connect_selected_with_failover(
    mut selected_id: String,
    config: &AppConfig,
    state: &StateStore,
    load_balancer: &LoadBalancer,
    target: (&str, u16),
    retry_config: &RetryConfig,
) -> Result<(String, UpstreamProxy, UpstreamStream, Vec<u8>)> {
    let deadline =
        tokio::time::Instant::now() + Duration::from_secs(TRY_ALL_TIMEOUT_PER_PROXY_SECS);
    let mut attempt_error_recorded = false;
    let establishment = async {
        let mut budgets = CandidateBudgets::new(deadline);
        let mut remaining = Vec::new();
        if config.settings.auto_failover {
            for proxy in &config.proxies {
                if proxy.id != selected_id
                    && state.get_health_status(&proxy.id).await
                        != crate::state::HealthStatus::Unhealthy
                {
                    remaining.push(proxy.clone());
                }
            }
            // Zero is an exclusion whenever the original weighted eligible
            // set has a positive weight. Removing failed positive candidates
            // must not turn an intentionally excluded endpoint into an
            // all-zero fallback. Preserve the configured all-zero contract.
            if config.settings.load_balance_strategy == crate::config::LoadBalanceStrategy::Weighted
                && (config
                    .proxies
                    .iter()
                    .any(|proxy| proxy.id == selected_id && proxy.weight > 0)
                    || remaining.iter().any(|proxy| proxy.weight > 0))
            {
                remaining.retain(|proxy| proxy.weight > 0);
            }
        }

        loop {
            let proxy_cfg = config
                .proxies
                .iter()
                .find(|proxy| proxy.id == selected_id)
                .ok_or_else(|| anyhow!("Selected proxy '{}' not found in config", selected_id))?;
            let connected = connect_candidate(
                proxy_cfg,
                target,
                retry_config,
                budgets.attempt_deadline(remaining.len()),
            )
            .await;
            match connected {
                Ok((upstream, socket, trailer)) => {
                    return Ok((selected_id.clone(), upstream, socket, trailer));
                }
                Err(error) => {
                    if is_timeout(&error) {
                        budgets.reserve_after_timeout(remaining.len());
                        metrics::record_request_timeout(&selected_id);
                    } else {
                        metrics::record_request_error(&selected_id);
                    }
                    attempt_error_recorded = true;
                    let next = load_balancer
                        .select_fallback_proxy(
                            config.settings.load_balance_strategy,
                            &remaining,
                            state,
                        )
                        .await;
                    let Some(next) = next else {
                        return Err(error).with_context(|| {
                            format!("Proxy '{}' could not establish the tunnel", selected_id)
                        });
                    };
                    tracing::warn!(
                        from = %selected_id,
                        to = %next,
                        error = %error,
                        "Selected proxy failed before tunnel establishment; trying an eligible alternative"
                    );
                    remaining.retain(|proxy| proxy.id != next);
                    selected_id = next;
                    attempt_error_recorded = false;
                }
            }
        }
    };

    match tokio::time::timeout_at(deadline, establishment).await {
        Ok(result) => result,
        Err(error) => {
            // Expiry while choosing an alternate must not count the previous
            // attempt twice. Only an outstanding attempt owns a new timeout.
            if !attempt_error_recorded {
                metrics::record_request_timeout(&selected_id);
            }
            Err(error)
                .context("Proxy CONNECT establishment timed out (ten-second total failover budget)")
        }
    }
}

async fn send_degradation_error(stream: &mut TcpStream) -> Result<()> {
    let response = concat!(
        "HTTP/1.1 503 Service Unavailable\r\n",
        "Content-Type: text/plain\r\n",
        "Connection: close\r\n",
        "\r\n",
        "No healthy proxy available"
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

/// Apply the configured degradation policy when no healthy proxy is available.
///
/// Proxy policies share one establishment deadline across distinct candidates.
/// A successful CONNECT commits to that upstream: early bytes are returned to
/// the caller for delivery, outside the candidate retry loop.
async fn handle_degradation(
    config: &AppConfig,
    state: &StateStore,
    runtime: &RuntimeState,
    target_host: &str,
    target_port: u16,
    retry_config: &RetryConfig,
) -> Result<Option<(UpstreamStream, String, UpstreamProxy, Vec<u8>)>> {
    if !runtime.is_degraded().await {
        tracing::debug!(
            policy = ?config.settings.degradation_policy,
            delay_secs = config.settings.degradation_delay_secs,
            "Degradation delay not yet elapsed, using fail_closed behavior"
        );
        return Ok(None);
    }

    tracing::debug!(
        policy = ?config.settings.degradation_policy,
        "Applying degradation policy"
    );

    match config.settings.degradation_policy {
        DegradationPolicy::FailClosed => {
            Err(anyhow!("No healthy proxy available (fail_closed policy)"))
        }
        DegradationPolicy::TryAll => {
            try_all_proxies(config, target_host, target_port, retry_config)
                .await
                .map(Some)
        }
        DegradationPolicy::UseLast => {
            use_last_proxy(config, state, target_host, target_port, retry_config)
                .await
                .map(Some)
        }
        DegradationPolicy::Direct => {
            let (stream, proxy_id, upstream) =
                direct_connect(config, runtime, target_host, target_port).await?;
            Ok(Some((stream, proxy_id, upstream, Vec::new())))
        }
    }
}

/// Try configured proxies in priority order within a shared deadline, even if
/// health probes failed.
async fn try_all_proxies(
    config: &AppConfig,
    target_host: &str,
    target_port: u16,
    retry_config: &RetryConfig,
) -> Result<(UpstreamStream, String, UpstreamProxy, Vec<u8>)> {
    tracing::warn!("All proxies unhealthy, trying each sequentially (try_all policy)");
    connect_degraded_candidates(config, None, target_host, target_port, retry_config).await
}

/// Prefer the most recently healthy configured proxy, then try the remaining
/// proxies in priority order. The preferred endpoint is never attempted twice.
async fn use_last_proxy(
    config: &AppConfig,
    state: &StateStore,
    target_host: &str,
    target_port: u16,
    retry_config: &RetryConfig,
) -> Result<(UpstreamStream, String, UpstreamProxy, Vec<u8>)> {
    let last_healthy_id = state.get_last_healthy_proxy().await;
    let preferred = last_healthy_id
        .as_deref()
        .filter(|id| config.proxies.iter().any(|proxy| proxy.id == *id));
    if let Some(id) = preferred {
        tracing::info!(proxy = %id, "Trying last healthy proxy first (use_last policy)");
    } else {
        tracing::warn!(
            "No last healthy proxy remains configured, trying all proxies in priority order"
        );
    }
    connect_degraded_candidates(config, preferred, target_host, target_port, retry_config).await
}

/// Establish one tunnel under a shared ten-second deadline. Reserve time for
/// fallbacks without dividing a usable endpoint's CONNECT window by pool size.
/// No application bytes are read from or written to the client until this
/// function has returned the committed tunnel.
async fn connect_degraded_candidates(
    config: &AppConfig,
    preferred: Option<&str>,
    target_host: &str,
    target_port: u16,
    retry_config: &RetryConfig,
) -> Result<(UpstreamStream, String, UpstreamProxy, Vec<u8>)> {
    let mut proxies: Vec<_> = config.proxies.iter().collect();
    proxies.sort_by_key(|proxy| {
        (
            preferred != Some(proxy.id.as_str()),
            proxy.priority.unwrap_or(100),
        )
    });
    if proxies.is_empty() {
        return Err(anyhow!("No proxies configured"));
    }

    let deadline =
        tokio::time::Instant::now() + Duration::from_secs(TRY_ALL_TIMEOUT_PER_PROXY_SECS);
    let mut pending_proxy = None;
    let establishment = async {
        let mut budgets = CandidateBudgets::new(deadline);
        let mut last_error = None;
        for (index, proxy_cfg) in proxies.iter().enumerate() {
            pending_proxy = Some(proxy_cfg.id.as_str());
            let alternatives = proxies.len() - index - 1;
            tracing::debug!(
                proxy = %proxy_cfg.id,
                attempt = index + 1,
                total = proxies.len(),
                "Attempting degraded connection within shared deadline"
            );

            let connected = connect_candidate(
                proxy_cfg,
                (target_host, target_port),
                retry_config,
                budgets.attempt_deadline(alternatives),
            )
            .await;
            match connected {
                Ok((upstream, socket, trailer)) => {
                    tracing::info!(
                        proxy = %proxy_cfg.id,
                        "Degraded connection established"
                    );
                    return Ok((socket, proxy_cfg.id.clone(), upstream, trailer));
                }
                Err(error) => {
                    if is_timeout(&error) {
                        budgets.reserve_after_timeout(alternatives);
                        metrics::record_request_timeout(&proxy_cfg.id);
                    } else {
                        metrics::record_request_error(&proxy_cfg.id);
                    }
                    pending_proxy = None;
                    tracing::debug!(
                        proxy = %proxy_cfg.id,
                        error = %error,
                        "Degraded connection attempt failed"
                    );
                    last_error = Some(error.context(format!(
                        "Proxy '{}' could not establish the degraded tunnel",
                        proxy_cfg.id
                    )));
                }
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow!("No proxies configured")))
    };

    match tokio::time::timeout_at(deadline, establishment).await {
        Ok(result) => result,
        Err(error) => {
            // The outer deadline can win the race with the final candidate's
            // deadline. Count that outstanding attempt exactly once.
            if let Some(id) = pending_proxy {
                metrics::record_request_timeout(id);
            }
            Err(error).context(
                "Proxy CONNECT establishment timed out (ten-second total degradation budget)",
            )
        }
    }
}

/// Establish a direct connection to the target, bypassing all proxies.
///
/// This is used by the Direct degradation policy when all proxies are unhealthy
/// and allow_direct_fallback is enabled in the configuration.
///
/// **Security Warning**: Direct connections bypass all proxy security controls,
/// may expose the client's IP address to targets, and skip any proxy-based
/// audit logging. This should only be used when availability is more important
/// than proxy enforcement.
async fn direct_connect(
    config: &AppConfig,
    runtime: &RuntimeState,
    target_host: &str,
    target_port: u16,
) -> Result<(UpstreamStream, String, UpstreamProxy)> {
    // Verify direct fallback is explicitly enabled in configuration
    if !config.settings.allow_direct_fallback {
        return Err(anyhow!(
            "Direct fallback requested but allow_direct_fallback is false. \
             Set allow_direct_fallback = true in config to enable direct connections."
        ));
    }

    let (firewall_active, bypass_mark) = runtime.firewall_context().await;
    if firewall_active && bypass_mark.is_none() {
        return Err(anyhow!(
            "Direct degradation policy unavailable: the daemon's own connections \
             have no firewall self-exemption, so a direct connect to a targeted \
             IP would be re-redirected into this proxy in an unbounded loop. \
             Run the daemon with CAP_NET_ADMIN available (SO_MARK exemption)."
        ));
    }

    tracing::warn!(
        target = %target_host,
        port = target_port,
        "DIRECT CONNECTION: All proxies unhealthy, connecting directly. \
         This bypasses proxy security controls!"
    );

    // Connect directly to the target
    let target_addr: SocketAddr = format!("{target_host}:{target_port}")
        .parse()
        .with_context(|| format!("Invalid direct target {target_host}:{target_port}"))?;
    let socket = tokio::time::timeout(Duration::from_secs(TRY_ALL_TIMEOUT_PER_PROXY_SECS), async {
        let res: Result<TcpStream> = match bypass_mark {
            Some(mark) => connect_with_mark(target_addr, mark).await,
            None => TcpStream::connect(target_addr)
                .await
                .context(format!("Direct connection to {target_addr} failed")),
        };
        res
    })
    .await
    .map_err(|_| anyhow!("Direct connection to {target_addr} timed out"))??;

    // Create a synthetic UpstreamProxy to track as "direct"
    let direct_upstream = UpstreamProxy {
        id: "direct".to_string(),
        host: target_host.to_string(),
        port: target_port,
        tls: false,
        username: None,
        password: None,
    };

    Ok((
        UpstreamStream::Plain(socket),
        "direct".to_string(),
        direct_upstream,
    ))
}

/// Open a TCP connection whose packets carry `mark` (SO_MARK), exempting them
/// from our own nat OUTPUT REDIRECT via the `-m mark` RETURN rule installed by
/// [`crate::iptables::apply_rules`].
///
/// The mark MUST be set before `connect(2)`: it is copied onto the socket's
/// sk_buff at SYN time, which is exactly what keeps this flow out of the
/// redirect that would otherwise loop it back into our listener.
async fn connect_with_mark(addr: SocketAddr, mark: u32) -> Result<TcpStream> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (addr, mark);
        anyhow::bail!(
            "SO_MARK self-exemption is Linux-only; transparent redirect is not available on this OS"
        );
    }
    #[cfg(target_os = "linux")]
    {
        use socket2::{Domain, Protocol, Socket, Type};
        let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))
            .context("Failed creating marked daemon socket")?;
        sock.set_mark(mark)
            .context("Failed setting SO_MARK on daemon socket")?;
        sock.set_nonblocking(true)
            .context("Failed setting non-blocking mode on daemon socket")?;
        // A cancellable async connect releases the socket on timeout. A blocking
        // pool connect would survive cancellation and could stall runtime shutdown.
        tokio::net::TcpSocket::from_std_stream(std::net::TcpStream::from(sock))
            .connect(addr)
            .await
            .context("Marked daemon connect failed")
    }
}

/// Probe whether this process may set SO_MARK (requires CAP_NET_ADMIN).
/// Called once at daemon startup to choose the self-exemption mechanism
/// before any firewall rules are built.
pub fn can_set_so_mark() -> bool {
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
    #[cfg(target_os = "linux")]
    {
        use socket2::{Domain, Protocol, Socket, Type};
        match Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)) {
            Ok(sock) => sock.set_mark(DIRECT_BYPASS_MARK).is_ok(),
            Err(_) => false,
        }
    }
}

/// Try to establish a CONNECT tunnel through a single proxy.
///
/// Returns the connected upstream socket ready for bidirectional copy, along with
/// any early bytes the proxy pipelined after the 2xx CONNECT response header
/// (`header_buf[header_end..]`). Callers MUST forward those bytes to the client
/// before entering the tunnel copy phase; dropping them corrupts the stream
/// whenever the upstream sends data immediately after establishing the tunnel.
pub(crate) async fn try_proxy_connect(
    upstream: &UpstreamProxy,
    target_host: &str,
    target_port: u16,
    retry_config: &RetryConfig,
) -> Result<(UpstreamStream, Vec<u8>)> {
    try_proxy_connect_for(
        upstream,
        target_host,
        target_port,
        retry_config,
        ConnectionPurpose::Forwarding,
    )
    .await
}

/// Probe the same authenticated CONNECT contract without consuming native
/// DNS capacity reserved for user traffic. Health probes do not retry TCP.
#[cfg(test)]
pub(crate) async fn try_proxy_probe_connect(
    upstream: &UpstreamProxy,
    target_host: &str,
    target_port: u16,
) -> Result<(UpstreamStream, Vec<u8>)> {
    try_proxy_connect_for(
        upstream,
        target_host,
        target_port,
        &RetryConfig {
            max_retries: 0,
            ..RetryConfig::default()
        },
        ConnectionPurpose::Probe,
    )
    .await
}

async fn try_proxy_connect_for(
    upstream: &UpstreamProxy,
    target_host: &str,
    target_port: u16,
    retry_config: &RetryConfig,
    purpose: ConnectionPurpose,
) -> Result<(UpstreamStream, Vec<u8>)> {
    let deadline =
        tokio::time::Instant::now() + Duration::from_secs(TRY_ALL_TIMEOUT_PER_PROXY_SECS);
    tokio::time::timeout_at(
        deadline,
        connect_tunnel_once(
            upstream,
            target_host,
            target_port,
            retry_config,
            purpose,
            deadline,
        ),
    )
    .await
    .context("Proxy CONNECT establishment timed out (ten-second total budget)")?
}

async fn connect_tunnel_once(
    upstream: &UpstreamProxy,
    target_host: &str,
    target_port: u16,
    retry_config: &RetryConfig,
    purpose: ConnectionPurpose,
    deadline: tokio::time::Instant,
) -> Result<(UpstreamStream, Vec<u8>)> {
    // TCP retries retain the endpoint's approved alternatives for CONNECT.
    let connected = connect_with_retry(upstream, retry_config, purpose, deadline).await?;
    finish_upstream_tunnel(connected, upstream, target_host, target_port, deadline).await
}

async fn finish_upstream_tunnel(
    connected: ConnectedUpstream,
    upstream: &UpstreamProxy,
    target_host: &str,
    target_port: u16,
    deadline: tokio::time::Instant,
) -> Result<(UpstreamStream, Vec<u8>)> {
    finish_upstream_tunnel_with_config(
        connected,
        upstream,
        target_host,
        target_port,
        deadline,
        crate::health::native_tls_config,
    )
    .await
}

async fn finish_upstream_tunnel_with_config<C, F>(
    connected: ConnectedUpstream,
    upstream: &UpstreamProxy,
    target_host: &str,
    target_port: u16,
    deadline: tokio::time::Instant,
    tls_config: C,
) -> Result<(UpstreamStream, Vec<u8>)>
where
    C: Fn() -> F + Clone + Send,
    F: std::future::Future<Output = Result<Arc<tokio_rustls::rustls::ClientConfig>>> + Send,
{
    // Forwarding commits after CONNECT, before any application bytes. Only
    // explicit health operations may include a GET in an address attempt.
    run_upstream_attempts(
        connected,
        deadline,
        "Upstream address CONNECT establishment timed out",
        move |socket| {
            let config = tls_config();
            async move {
                let socket = upgrade_proxy_socket_with_config(socket, upstream, config).await?;
                connect_proxy_on_transport(socket, upstream, target_host, target_port).await
            }
        },
    )
    .await
}

pub(crate) fn connect_request(
    upstream: &UpstreamProxy,
    target_host: &str,
    target_port: u16,
) -> String {
    let auth_header = upstream.auth_header();

    // CONNECT needs an authority even when a health target supplies bare IPv6.
    // Preserve existing brackets and use the same authority in both fields.
    let authority = if target_host.contains(':') && !target_host.starts_with('[') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };
    format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n{auth_header}\r\n")
}

/// Perform only this socket's authenticated CONNECT handshake. Health may
/// validate TLS and GET on it before choosing the successful address.
pub(crate) async fn connect_proxy_on_socket(
    socket: TcpStream,
    upstream: &UpstreamProxy,
    target_host: &str,
    target_port: u16,
) -> Result<(UpstreamStream, Vec<u8>)> {
    let socket = upgrade_proxy_socket(socket, upstream).await?;
    connect_proxy_on_transport(socket, upstream, target_host, target_port).await
}

/// CONNECT on an established transport, including validated HTTPS upstreams.
pub(crate) async fn connect_proxy_on_transport(
    socket: UpstreamStream,
    upstream: &UpstreamProxy,
    target_host: &str,
    target_port: u16,
) -> Result<(UpstreamStream, Vec<u8>)> {
    let request = connect_request(upstream, target_host, target_port);
    finish_connect_handshake(socket, request.as_bytes()).await
}

/// A rejected credential is permanent for this configured proxy. Preserve its
/// status without reflecting an upstream reason phrase or header into logs.
#[derive(Debug)]
pub(crate) struct ProxyAuthenticationRejected;

impl std::fmt::Display for ProxyAuthenticationRejected {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Proxy authentication failed: HTTP status 407")
    }
}

impl std::error::Error for ProxyAuthenticationRejected {}

#[derive(Debug)]
struct ConnectResponseRejected(u16);

impl std::fmt::Display for ConnectResponseRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Proxy CONNECT failed: HTTP status {}", self.0)
    }
}

impl std::error::Error for ConnectResponseRejected {}

async fn finish_connect_handshake(
    mut socket: UpstreamStream,
    request: &[u8],
) -> Result<(UpstreamStream, Vec<u8>)> {
    socket.write_all(request).await?;
    socket.flush().await?;
    let (status, trailer) = read_response_head(&mut socket).await?;
    require_connect_success(status)?;
    Ok((socket, trailer))
}

pub(crate) fn require_connect_success(status: u16) -> Result<()> {
    if status == 407 {
        return Err(ProxyAuthenticationRejected.into());
    }
    if !(200..300).contains(&status) {
        return Err(ConnectResponseRejected(status).into());
    }
    Ok(())
}

fn pending_upstream_attempt<'a, T, F, Fut>(
    socket: impl std::future::Future<Output = Result<TcpStream>> + Send + 'a,
    attempt: F,
    deadline: tokio::time::Instant,
    timeout_context: &'static str,
) -> futures::future::BoxFuture<'a, Result<T>>
where
    T: Send + 'a,
    F: FnOnce(TcpStream) -> Fut + Send + 'a,
    Fut: std::future::Future<Output = Result<T>> + Send + 'a,
{
    Box::pin(async move {
        tokio::time::timeout_at(deadline, async {
            let socket = socket.await?;
            attempt(socket).await
        })
        .await
        .context(timeout_context)?
    })
}

/// First complete operation wins, rather than the first TCP listener. Every
/// pending future owns its socket until it succeeds or the caller stops. The
/// forwarding operation contains only CONNECT; health may validate a full GET.
async fn run_upstream_attempts<T, F, Fut>(
    connected: ConnectedUpstream,
    deadline: tokio::time::Instant,
    timeout_context: &'static str,
    attempt: F,
) -> Result<T>
where
    T: Send,
    F: Fn(TcpStream) -> Fut + Clone + Send,
    Fut: std::future::Future<Output = Result<T>> + Send,
{
    const FALLBACK_ADDRESS_BUDGET: Duration = Duration::from_secs(1);
    let ConnectedUpstream {
        socket,
        mut alternatives,
        mark,
    } = connected;
    if alternatives.is_empty() {
        return tokio::time::timeout_at(deadline, attempt(socket))
            .await
            .context(timeout_context)?;
    }

    // Preserve the selected socket and the oldest surviving attempt in each
    // family through CONNECT/TLS, not just through the first TCP success.
    // Other sockets also retain their deadline unless queued addresses need
    // their slots; a drained queue never imposes a separate response timeout.
    let selected = socket.peer_addr()?;
    let mut pending = VecDeque::with_capacity(MAX_PARALLEL_ADDRESSES);
    pending.push_back((
        pending_upstream_attempt(
            std::future::ready(Ok(socket)),
            attempt.clone(),
            deadline,
            timeout_context,
        ),
        selected,
        None::<tokio::time::Instant>,
    ));
    // TCP and DNS have already consumed part of the caller's budget.
    let address_delay = address_launch_delay(deadline, alternatives.len());
    let mut next_launch = tokio::time::Instant::now() + address_delay;
    let mut last_error = None;
    loop {
        let recycle = if !alternatives.is_empty() && pending.len() == MAX_PARALLEL_ADDRESSES {
            let mut protected_families = [false; 2];
            pending
                .iter()
                .enumerate()
                .filter_map(|(index, (_, address, at))| {
                    let seen = &mut protected_families[upstream_address_family(*address)];
                    if std::mem::replace(seen, true) {
                        at.map(|at| (index, at))
                    } else {
                        None
                    }
                })
                .min_by_key(|(_, at)| *at)
        } else {
            None
        };
        tokio::select! {
            biased;
            (index, result) = async {
                let (result, index, _) =
                    select_all(pending.iter_mut().map(|(future, _, _)| future)).await;
                (index, result)
            }, if !pending.is_empty() => {
                pending.remove(index);
                match result {
                    Ok(result) => return Ok(result),
                    Err(error) => {
                        if error.is::<ProxyAuthenticationRejected>() {
                            return Err(error);
                        }
                        last_error = Some(error);
                        next_launch = tokio::time::Instant::now();
                    }
                }
            }
            _ = tokio::time::sleep_until(next_launch),
                if !alternatives.is_empty() && pending.len() < MAX_PARALLEL_ADDRESSES =>
            {
                if let Some(address) = alternatives.pop_front() {
                    // Record when this slot may be reused under pressure.
                    // Do not put that timer around the operation itself:
                    // small/final cohorts can all use the remaining deadline.
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    let recycle_after = (remaining / 2).min(FALLBACK_ADDRESS_BUDGET);
                    let recycle_at = tokio::time::Instant::now() + recycle_after;
                    let connect = async move {
                        tokio::time::timeout(Duration::from_secs(5), dial_address(address, mark))
                            .await
                            .context("Upstream address TCP connect timed out")?
                    };
                    pending.push_back((
                        pending_upstream_attempt(
                            connect,
                            attempt.clone(),
                            deadline,
                            timeout_context,
                        ),
                        address,
                        Some(recycle_at),
                    ));
                    next_launch = tokio::time::Instant::now() + address_delay;
                }
            }
            _ = tokio::time::sleep_until(recycle.map_or(deadline, |(_, at)| at)),
                if recycle.is_some() =>
            {
                if let Some((index, _)) = recycle {
                    // Completions are polled first, so a ready successful
                    // operation wins before we retire an occupied slot.
                    // Dropping the future closes its socket before admitting
                    // another address; parallelism remains bounded at four.
                    pending.remove(index);
                    last_error = Some(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        timeout_context,
                    ).into());
                    next_launch = tokio::time::Instant::now();
                }
            }
            else => {
                return Err(last_error.unwrap_or_else(|| anyhow!("No usable upstream address")));
            }
        }
    }
}

/// Read through informational responses to the final HTTP/1.x head. Limit
/// the cumulative header bytes; bytes after the final head belong to the
/// established tunnel or GET response body and must be preserved verbatim.
pub(crate) async fn read_response_head<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(u16, Vec<u8>)> {
    let response = read_response_head_with_headers(stream).await?;
    Ok((response.status, response.body_prefix))
}

/// Keep the validated final head for HTTP consumers that must determine body
/// framing. CONNECT consumers deliberately ignore these fields after a 2xx.
pub(crate) struct ResponseHead {
    pub status: u16,
    pub headers: Vec<u8>,
    pub body_prefix: Vec<u8>,
}

pub(crate) async fn read_response_head_with_headers<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<ResponseHead> {
    let mut header_buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 512];
    let mut head_start = 0;
    let mut search_start = 0;
    loop {
        if let Some(pos) = header_buf[search_start..]
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
        {
            let end = search_start + pos + 4;
            if end > CONNECT_HEADER_LIMIT {
                return Err(anyhow!("Proxy response header too large"));
            }
            let status = parse_response_head(&header_buf[head_start..end])?;
            if status == 101 || status >= 200 {
                // A protocol switch has no subsequent HTTP response. Return
                // 101 immediately so CONNECT and health GET reject it.
                let body_prefix = header_buf.split_off(end);
                header_buf.drain(..head_start);
                return Ok(ResponseHead {
                    status,
                    headers: header_buf,
                    body_prefix,
                });
            }
            head_start = end;
            search_start = end;
            continue;
        }
        if header_buf.len() >= CONNECT_HEADER_LIMIT {
            return Err(anyhow!("Proxy response header too large"));
        }
        search_start = head_start.max(header_buf.len().saturating_sub(3));
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(anyhow!("Upstream proxy closed connection during CONNECT"));
        }
        header_buf.extend_from_slice(&tmp[..n]);
    }
}

fn parse_response_head(header_bytes: &[u8]) -> Result<u16> {
    let status_end = header_bytes
        .windows(2)
        .position(|w| w == b"\r\n")
        .context("Proxy response missing status-line terminator")?;
    let status_line = &header_bytes[..status_end];
    let invalid_control = |b: &u8| *b == 127 || *b < 32 && *b != b'\t';
    if status_line.iter().any(invalid_control) {
        return Err(anyhow!("Proxy response has control bytes in status line"));
    }
    let mut fields = status_line
        .split(|b| *b == b' ' || *b == b'\t')
        .filter(|field| !field.is_empty());
    let version = fields.next().unwrap_or_default();
    let token = fields.next().unwrap_or_default();
    if !matches!(version, b"HTTP/1.0" | b"HTTP/1.1")
        || token.len() != 3
        || !token.iter().all(u8::is_ascii_digit)
    {
        // An untrusted upstream may echo credentials in its reason phrase.
        return Err(anyhow!("Proxy response invalid status line"));
    }
    let status_code = u16::from(token[0] - b'0') * 100
        + u16::from(token[1] - b'0') * 10
        + u16::from(token[2] - b'0');
    if !(100..600).contains(&status_code) {
        return Err(anyhow!("Proxy response invalid status code: {status_code}"));
    }
    for line in header_bytes[status_end + 2..header_bytes.len() - 2].split(|b| *b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let line = line
            .strip_suffix(b"\r")
            .context("Proxy response header requires CRLF")?;
        if line.iter().any(invalid_control) {
            return Err(anyhow!("Proxy response has control bytes in header"));
        }
        let colon = line
            .iter()
            .position(|b| *b == b':')
            .context("Proxy response has malformed header")?;
        let name = &line[..colon];
        if name.is_empty()
            || !name
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b))
        {
            return Err(anyhow!("Proxy response has invalid header name"));
        }
    }
    Ok(status_code)
}

/// Forward post-CONNECT-header bytes to the client, mirroring the primary path's
/// trailer relay. A failure here means the client stream is broken; callers must
/// treat the connection attempt as failed rather than entering the tunnel phase.
async fn forward_trailer_to_client<W: AsyncWrite + Unpin>(
    client: &mut W,
    trailer: &[u8],
) -> Result<()> {
    if trailer.is_empty() {
        return Ok(());
    }
    client.write_all(trailer).await?;
    client.flush().await?;
    Ok(())
}

/// Handle a single connection with a fixed upstream proxy.
#[allow(dead_code)]
async fn handle_connection(
    client: TcpStream,
    upstream: UpstreamProxy,
    state: Arc<StateStore>,
    retry_config: RetryConfig,
) -> Result<()> {
    let original = get_original_dst(&client)?;
    let target = match original {
        SocketAddr::V4(v4) => v4,
        _ => return Err(anyhow!("IPv6 destinations are not supported")),
    };
    let target_host = original_dst_connect_host(*target.ip());
    let target_port = target.port();

    let (upstream_socket, trailer) =
        try_proxy_connect(&upstream, &target_host, target_port, &retry_config).await?;
    let traffic = state.traffic_recorder(&upstream.id);
    relay_tunnel(
        client,
        upstream_socket,
        &trailer,
        &upstream.id,
        traffic,
        Duration::ZERO,
    )
    .await
}

/// Context wrappers must not hide transport timeouts in generic failures.
pub(crate) fn is_timeout(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.is::<tokio::time::error::Elapsed>()
            || cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::TimedOut)
    })
}

/// Retry TCP failures, including each attempt's application deadline.
/// The enclosing CONNECT operation retains its overall establishment budget.
async fn connect_with_retry(
    upstream: &UpstreamProxy,
    config: &RetryConfig,
    purpose: ConnectionPurpose,
    deadline: tokio::time::Instant,
) -> Result<ConnectedUpstream> {
    let host = upstream.host.as_str();
    let port = upstream.port;
    let mut last_error = None;
    let mut backoff_ms = config.initial_backoff_ms;

    for attempt in 0..=config.max_retries {
        let attempt_deadline = tcp_deadline();
        let connected = tokio::time::timeout_at(
            attempt_deadline,
            connect_daemon_upstream(host, port, purpose, deadline.min(attempt_deadline)),
        )
        .await
        .context("Upstream TCP connect timed out")
        .and_then(|result| result);
        match connected {
            Ok(stream) => {
                if attempt > 0 {
                    tracing::info!(
                        "Connected to upstream {}:{} after {} retries",
                        host,
                        port,
                        attempt
                    );
                }
                return Ok(stream);
            }
            Err(e) => {
                last_error = Some(e);
                if attempt < config.max_retries {
                    tracing::warn!(
                        "Failed to connect to upstream {}:{} (attempt {}/{}), retrying in {}ms: {}",
                        host,
                        port,
                        attempt + 1,
                        u64::from(config.max_retries) + 1,
                        backoff_ms,
                        last_error.as_ref().unwrap()
                    );
                    metrics::CONNECTION_RETRIES
                        .with_label_values(&[&upstream.id])
                        .inc();
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                    // Exponential backoff: double the delay, capped at max_backoff_ms
                    backoff_ms = backoff_ms.saturating_mul(2).min(config.max_backoff_ms);
                }
            }
        }
    }

    let error = last_error.unwrap();
    let message = format!(
        "Failed to connect to upstream {}:{} after {} attempts: {}",
        host,
        port,
        u64::from(config.max_retries) + 1,
        error
    );
    Err(error).context(message)
}

/// Runtime-gated test mode flag, resolved once per process so the production
/// hot path never touches the environment.
static TEST_MODE_ENABLED: LazyLock<bool> =
    LazyLock::new(|| std::env::var("RUST_PROXY_TEST_MODE").as_deref() == Ok("1"));

/// Hostname captured from `RUST_PROXY_TEST_ORIGINAL_DST` when the seam value is
/// a DNS name rather than a literal IP. A `SocketAddr` cannot carry a hostname,
/// so the connection plumbing gets a placeholder IP while the upstream CONNECT
/// request line uses this name. Only ever set under RUST_PROXY_TEST_MODE.
static TEST_ORIGINAL_DST_HOST: OnceLock<String> = OnceLock::new();

/// Parse the `RUST_PROXY_TEST_ORIGINAL_DST` seam value ("host:port") into a
/// placeholder IPv4 socket address. Returns `None` unless the operator opted
/// into RUST_PROXY_TEST_MODE, leaving production behavior untouched.
fn test_original_dst_fallback() -> Option<SocketAddr> {
    if !*TEST_MODE_ENABLED {
        return None;
    }
    let raw = std::env::var("RUST_PROXY_TEST_ORIGINAL_DST").ok()?;
    let (host, port) = raw.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    tracing::debug!(
        host,
        port,
        "SO_ORIGINAL_DST replaced by RUST_PROXY_TEST_ORIGINAL_DST seam value"
    );
    match host.parse::<Ipv4Addr>() {
        Ok(ip) => Some(SocketAddr::V4(SocketAddrV4::new(ip, port))),
        Err(_) => {
            let _ = TEST_ORIGINAL_DST_HOST.set(host.to_string());
            Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)))
        }
    }
}

/// Host placed in the upstream CONNECT request line for the given original
/// destination IP: the injected seam hostname when the test-mode fallback
/// captured one, otherwise the IP string exactly as before the seam existed.
fn original_dst_connect_host(target_ip: Ipv4Addr) -> String {
    match TEST_ORIGINAL_DST_HOST.get() {
        Some(host) => host.clone(),
        None => target_ip.to_string(),
    }
}

fn get_original_dst(stream: &TcpStream) -> Result<SocketAddr> {
    // Runtime-gated test seam: when the operator opts into RUST_PROXY_TEST_MODE
    // with RUST_PROXY_TEST_ORIGINAL_DST set, the injected destination replaces
    // the SO_ORIGINAL_DST lookup. It is probed first because some kernels
    // return a spurious success (the socket's own address) instead of failing
    // on connections that never traversed iptables REDIRECT.
    if let Some(addr) = test_original_dst_fallback() {
        return Ok(addr);
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = stream;
        anyhow::bail!(
            "SO_ORIGINAL_DST is Linux-only; this connection was not redirected by iptables"
        );
    }
    #[cfg(target_os = "linux")]
    {
        let fd = stream.as_raw_fd();
        unsafe {
            let mut addr = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: 0,
                sin_addr: libc::in_addr { s_addr: 0 },
                sin_zero: [0; 8],
            };
            let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            if libc::getsockopt(
                fd,
                libc::SOL_IP,
                SO_ORIGINAL_DST,
                &mut addr as *mut _ as *mut libc::c_void,
                &mut len,
            ) != 0
            {
                return Err(std::io::Error::last_os_error().into());
            }

            let ip = std::net::Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
            let port = u16::from_be(addr.sin_port);
            let original = SocketAddr::V4(SocketAddrV4::new(ip, port));
            // Linux can return the listener itself for a local, unredirected
            // connection. Forwarding that destination in direct mode would open
            // another connection to this listener for every accepted connection.
            anyhow::ensure!(
                original != stream.local_addr()?,
                "Socket was connected directly to the transparent proxy listener"
            );
            Ok(original)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};
    use std::sync::atomic::{AtomicU32, Ordering};

    async fn accounting_tunnel(
        proxy_id: &str,
        trailer: Vec<u8>,
        idle_timeout: Duration,
    ) -> (
        TcpStream,
        TcpStream,
        Arc<StateStore>,
        tokio::task::JoinHandle<Result<()>>,
    ) {
        let (client, client_socket) = loopback_pair().await;
        let (target, upstream_socket) = loopback_pair().await;
        let state = Arc::new(StateStore::new_for_testing());
        let traffic = state.traffic_recorder(proxy_id);
        let proxy_id = proxy_id.to_string();
        let task = tokio::spawn(async move {
            relay_tunnel(
                client_socket,
                upstream_socket,
                &trailer,
                &proxy_id,
                traffic,
                idle_timeout,
            )
            .await
        });
        (client, target, state, task)
    }

    #[tokio::test]
    async fn streaming_traffic_is_visible_before_eof_and_preserves_half_close() -> Result<()> {
        tokio::time::timeout(Duration::from_secs(3), async {
            let id = "traffic-live-half-close";
            let early = b"\0EARLY\xff";
            let (mut client, mut target, state, relay) =
                accounting_tunnel(id, early.to_vec(), Duration::ZERO).await;
            let mut received = vec![0; early.len()];
            client.read_exact(&mut received).await?;
            assert_eq!(received, early);

            client.write_all(b"request").await?;
            let mut request = [0; 7];
            target.read_exact(&mut request).await?;
            assert_eq!(&request, b"request");
            target.write_all(b"stream").await?;
            let mut response = [0; 6];
            client.read_exact(&mut response).await?;
            assert_eq!(&response, b"stream");

            assert!(!relay.is_finished(), "active tunnel has not reached EOF");
            let stats = state.get_all_stats().await;
            assert_eq!(stats[id].bytes_sent, 7);
            assert_eq!(stats[id].bytes_received, (early.len() + 6) as u64);
            assert_eq!(metrics::BYTES_SENT.with_label_values(&[id]).get(), 7.0);
            assert_eq!(
                metrics::BYTES_RECEIVED.with_label_values(&[id]).get(),
                (early.len() + 6) as f64
            );

            client.shutdown().await?;
            let mut eof = [0];
            assert_eq!(target.read(&mut eof).await?, 0);
            // A half-close still permits the target's final response.
            target.write_all(b"tail").await?;
            let mut tail = [0; 4];
            client.read_exact(&mut tail).await?;
            assert_eq!(&tail, b"tail");
            target.shutdown().await?;
            relay.await??;
            let stats = state.get_all_stats().await;
            assert_eq!(stats[id].bytes_sent, 7);
            assert_eq!(stats[id].bytes_received, (early.len() + 10) as u64);
            assert_eq!(
                metrics::BYTES_RECEIVED.with_label_values(&[id]).get(),
                (early.len() + 10) as f64
            );
            assert_eq!(
                metrics::ACTIVE_CONNECTIONS.with_label_values(&[id]).get(),
                0.0
            );
            Ok::<(), anyhow::Error>(())
        })
        .await?
    }

    #[tokio::test]
    async fn streaming_traffic_survives_tunnel_cancellation() -> Result<()> {
        tokio::time::timeout(Duration::from_secs(3), async {
            let id = "traffic-cancelled-tunnel";
            let (mut client, mut target, state, relay) =
                accounting_tunnel(id, Vec::new(), Duration::ZERO).await;
            client.write_all(b"before-cancel").await?;
            let mut sent = [0; 13];
            target.read_exact(&mut sent).await?;
            assert_eq!(&sent, b"before-cancel");
            target.write_all(b"reply").await?;
            let mut received = [0; 5];
            client.read_exact(&mut received).await?;
            assert_eq!(&received, b"reply");
            relay.abort();
            assert!(relay.await.unwrap_err().is_cancelled());

            let stats = state.get_all_stats().await;
            assert_eq!((stats[id].bytes_sent, stats[id].bytes_received), (13, 5));
            assert_eq!(metrics::BYTES_SENT.with_label_values(&[id]).get(), 13.0);
            assert_eq!(metrics::BYTES_RECEIVED.with_label_values(&[id]).get(), 5.0);
            assert_eq!(
                metrics::ACTIVE_CONNECTIONS.with_label_values(&[id]).get(),
                0.0
            );
            Ok::<(), anyhow::Error>(())
        })
        .await?
    }

    #[tokio::test]
    async fn streaming_traffic_survives_upstream_reset() -> Result<()> {
        tokio::time::timeout(Duration::from_secs(3), async {
            let id = "traffic-reset-tunnel";
            let (mut client, mut target, state, relay) =
                accounting_tunnel(id, Vec::new(), Duration::ZERO).await;
            client.write_all(b"before-reset").await?;
            let mut sent = [0; 12];
            target.read_exact(&mut sent).await?;
            assert_eq!(&sent, b"before-reset");
            target.write_all(b"partial-reply").await?;
            let mut received = [0; 13];
            client.read_exact(&mut received).await?;
            assert_eq!(&received, b"partial-reply");

            let reset = socket2::Socket::from(target.into_std()?);
            reset.set_linger(Some(Duration::ZERO))?;
            drop(reset);
            assert!(
                relay.await?.is_err(),
                "RST must end the relay with an I/O error"
            );
            let stats = state.get_all_stats().await;
            assert_eq!((stats[id].bytes_sent, stats[id].bytes_received), (12, 13));
            assert_eq!(metrics::BYTES_SENT.with_label_values(&[id]).get(), 12.0);
            assert_eq!(metrics::BYTES_RECEIVED.with_label_values(&[id]).get(), 13.0);
            assert_eq!(
                metrics::REQUESTS_TOTAL
                    .with_label_values(&[id, "failure"])
                    .get(),
                1.0
            );
            assert_eq!(
                metrics::ACTIVE_CONNECTIONS.with_label_values(&[id]).get(),
                0.0
            );
            Ok::<(), anyhow::Error>(())
        })
        .await?
    }

    #[tokio::test]
    async fn streaming_traffic_counts_only_completed_prefix_of_cancelled_write() -> Result<()> {
        tokio::time::timeout(Duration::from_secs(3), async {
            let id = "traffic-partial-write";
            let state = StateStore::new_for_testing();
            let (socket, mut peer) = tokio::io::duplex(4);
            let mut writer =
                AccountedStream::new(socket, state.traffic_recorder(id), id, true, None);
            let writing = tokio::spawn(async move { writer.write_all(b"12345678").await });
            loop {
                let stats = state.get_all_stats().await;
                if stats.get(id).is_some_and(|stats| stats.bytes_sent == 4) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            assert!(
                !writing.is_finished(),
                "the remaining four bytes are backpressured"
            );
            writing.abort();
            assert!(writing.await.unwrap_err().is_cancelled());
            let mut delivered = Vec::new();
            peer.read_to_end(&mut delivered).await?;
            assert_eq!(delivered, b"1234");
            let stats = state.get_all_stats().await;
            assert_eq!((stats[id].bytes_sent, stats[id].bytes_received), (4, 0));
            assert_eq!(metrics::BYTES_SENT.with_label_values(&[id]).get(), 4.0);
            Ok::<(), anyhow::Error>(())
        })
        .await?
    }

    #[tokio::test]
    async fn connection_idle_timeout_preserves_one_direction_streams_and_half_closes() -> Result<()>
    {
        tokio::time::timeout(Duration::from_secs(6), async {
            for from_upstream in [false, true] {
                let id = if from_upstream {
                    "idle-progress-from-upstream"
                } else {
                    "idle-progress-from-client"
                };
                let early = b"early";
                let (mut client, mut target, state, relay) =
                    accounting_tunnel(id, early.to_vec(), Duration::from_millis(600)).await;
                let mut received = [0; 5];
                client.read_exact(&mut received).await?;
                assert_eq!(&received, early);
                if from_upstream {
                    client.shutdown().await?;
                    assert_eq!(target.read(&mut [0u8; 1]).await?, 0);
                }
                // Each individual direction can keep the shared tunnel alive
                // past its original deadline, including after the other EOF.
                for sequence in 0..6 {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    let payload = [0, sequence, 255];
                    let mut echoed = [0; 3];
                    if from_upstream {
                        target.write_all(&payload).await?;
                        client.read_exact(&mut echoed).await?;
                    } else {
                        client.write_all(&payload).await?;
                        target.read_exact(&mut echoed).await?;
                    }
                    assert_eq!(echoed, payload);
                }
                assert!(
                    !relay.is_finished(),
                    "payload progress cannot expire a tunnel"
                );
                if !from_upstream {
                    client.shutdown().await?;
                    assert_eq!(target.read(&mut [0u8; 1]).await?, 0);
                }
                target.write_all(b"tail").await?;
                let mut tail = [0; 4];
                client.read_exact(&mut tail).await?;
                assert_eq!(&tail, b"tail");
                target.shutdown().await?;
                relay.await??;
                let stats = state.get_all_stats().await;
                let expected = if from_upstream { (0, 27) } else { (18, 9) };
                assert_eq!((stats[id].bytes_sent, stats[id].bytes_received), expected);
                assert_eq!(
                    metrics::REQUESTS_TOTAL
                        .with_label_values(&[id, "timeout"])
                        .get(),
                    0.0
                );
                assert_eq!(
                    metrics::ACTIVE_CONNECTIONS.with_label_values(&[id]).get(),
                    0.0
                );
            }
            Ok::<_, anyhow::Error>(())
        })
        .await?
    }

    #[tokio::test]
    async fn connection_idle_timeout_keeps_only_delivered_bytes_when_a_write_stalls() -> Result<()>
    {
        tokio::time::timeout(Duration::from_secs(3), async {
            let id = "idle-partial-upstream-write";
            let (mut client, client_socket) = tokio::io::duplex(16);
            let (mut target, upstream_socket) = tokio::io::duplex(4);
            let state = StateStore::new_for_testing();
            let traffic = state.traffic_recorder(id);
            let relay = tokio::spawn(async move {
                relay_tunnel(
                    client_socket,
                    upstream_socket,
                    &[],
                    id,
                    traffic,
                    Duration::from_millis(200),
                )
                .await
            });
            client.write_all(b"12345678").await?;
            let error = relay
                .await?
                .expect_err("a stalled write must reach the idle deadline");
            assert!(is_timeout(&error));
            let mut delivered = Vec::new();
            target.read_to_end(&mut delivered).await?;
            assert_eq!(delivered, b"1234");
            assert_eq!(client.read(&mut [0u8; 1]).await?, 0);
            let stats = state.get_all_stats().await;
            assert_eq!((stats[id].bytes_sent, stats[id].bytes_received), (4, 0));
            assert_eq!(metrics::BYTES_SENT.with_label_values(&[id]).get(), 4.0);
            assert_eq!(
                metrics::REQUESTS_TOTAL
                    .with_label_values(&[id, "timeout"])
                    .get(),
                1.0
            );
            assert_eq!(
                metrics::ACTIVE_CONNECTIONS.with_label_values(&[id]).get(),
                0.0
            );
            Ok::<_, anyhow::Error>(())
        })
        .await?
    }

    #[tokio::test]
    async fn connection_idle_timeout_tracks_slow_writes_after_the_last_payload_read() -> Result<()>
    {
        tokio::time::timeout(Duration::from_secs(3), async {
            let id = "idle-progress-buffered-write";
            let payload = b"abcdefghijklmnopqrstuvwx";
            let (mut client, client_socket) = tokio::io::duplex(64);
            let (mut target, upstream_socket) = tokio::io::duplex(4);
            let state = StateStore::new_for_testing();
            let traffic = state.traffic_recorder(id);
            let relay = tokio::spawn(async move {
                relay_tunnel(
                    client_socket,
                    upstream_socket,
                    &[],
                    id,
                    traffic,
                    Duration::from_millis(300),
                )
                .await
            });
            // The entire request fits in one read. Only the backpressured
            // writes can advance the deadline during the following drain.
            client.write_all(payload).await?;
            client.shutdown().await?;
            for expected in payload.as_chunks::<4>().0 {
                tokio::time::sleep(Duration::from_millis(150)).await;
                let mut delivered = [0; 4];
                target.read_exact(&mut delivered).await?;
                assert_eq!(&delivered, expected);
            }
            assert_eq!(target.read(&mut [0u8; 1]).await?, 0);
            target.write_all(b"done").await?;
            let mut reply = [0; 4];
            client.read_exact(&mut reply).await?;
            assert_eq!(&reply, b"done");
            target.shutdown().await?;
            relay.await??;
            let stats = state.get_all_stats().await;
            assert_eq!((stats[id].bytes_sent, stats[id].bytes_received), (24, 4));
            Ok::<_, anyhow::Error>(())
        })
        .await?
    }

    #[tokio::test]
    async fn nested_timeout_errors_remain_distinct_from_refusal() {
        let elapsed = tokio::time::timeout(Duration::ZERO, std::future::pending::<()>())
            .await
            .expect_err("pending operation must time out");
        let elapsed = anyhow::Error::new(elapsed).context("outer transport context");
        assert!(is_timeout(&elapsed));
        let timed_out = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::TimedOut))
            .context("socket deadline");
        assert!(is_timeout(&timed_out));
        let refused =
            anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::ConnectionRefused))
                .context("socket refusal");
        assert!(!is_timeout(&refused));
        assert!(!is_timeout(&anyhow!("non-timeout establishment error")));
    }

    /// A connected (client, peer) loopback socket pair for asserting bytes.
    async fn loopback_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind listener");
        let addr = listener.local_addr().expect("local addr");
        let client = TcpStream::connect(addr).await.expect("connect loopback");
        let (peer, _) = listener.accept().await.expect("accept loopback");
        (client, peer)
    }

    /// Spawn a scripted fake CONNECT proxy on loopback. Each step is
    /// (delay_ms_before_write, bytes). The proxy first drains the client's
    /// CONNECT request headers, then plays the script. When `hold_open` is true
    /// the connection is held open afterwards (tunnel usable); when false it is
    /// closed so any subsequent connect attempt fails fast. Returns the bound address.
    async fn spawn_scripted_proxy(
        script: &[(u64, &[u8])],
        hold_open: bool,
    ) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake proxy");
        let addr = listener.local_addr().expect("fake proxy addr");
        let script: Vec<(u64, Vec<u8>)> = script
            .iter()
            .map(|(delay, data)| (*delay, data.to_vec()))
            .collect();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                // Drain the CONNECT request up to end of headers.
                let mut buf = [0u8; 4096];
                let mut request = Vec::new();
                while request.len() < 4096 {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            request.extend_from_slice(&buf[..n]);
                            if request.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                for (delay, data) in &script {
                    if *delay > 0 {
                        tokio::time::sleep(Duration::from_millis(*delay)).await;
                    }
                    if sock.write_all(data).await.is_err() {
                        return;
                    }
                    let _ = sock.flush().await;
                }
                if hold_open {
                    // Hold the tunnel open so the stream stays usable.
                    let mut hold = [0u8; 64];
                    while matches!(sock.read(&mut hold).await, Ok(n) if n > 0) {}
                }
                // Dropping `sock` closes the connection.
            }
        });
        addr
    }

    fn single_proxy_config(proxy_addr: std::net::SocketAddr) -> AppConfig {
        use crate::config::{ProxyAuth, ProxyConfig, Settings};
        AppConfig {
            settings: Settings {
                degradation_policy: DegradationPolicy::UseLast,
                degradation_delay_secs: 0,
                ..Settings::default()
            },
            proxies: vec![ProxyConfig {
                id: "fake-proxy".to_string(),
                url: format!("http://{}", proxy_addr),
                auth: ProxyAuth::default(),
                priority: Some(1),
                health_check_url: None,
                weight: 100,
            }],
            ..AppConfig::default()
        }
    }

    #[tokio::test]
    async fn established_tunnel_releases_its_admission_generation_before_eof() -> Result<()> {
        tokio::time::timeout(Duration::from_secs(3), async {
            let upstream =
                spawn_scripted_proxy(&[(0, b"HTTP/1.1 200 OK\r\n\r\nREADY")], true).await;
            let id = "released-admission-generation";
            let mut config = single_proxy_config(upstream);
            config.proxies[0].id = id.into();
            let config = Arc::new(config);
            let retired = Arc::downgrade(&config);
            let state = StateStore::new_for_testing();
            let admitted = state.routing_snapshot().await;
            let (mut peer, client) = loopback_pair().await;
            let relay = tokio::spawn(handle_connection_with_load_balancing(
                client,
                peer.local_addr()?,
                SocketAddr::from(([192, 0, 2, 10], 443)),
                config,
                admitted,
                RuntimeState::new(None),
                Arc::new(LoadBalancer::new()),
            ));
            let mut ready = [0u8; 5];
            peer.read_exact(&mut ready).await?;
            assert_eq!(&ready, b"READY");
            assert!(!relay.is_finished());
            assert!(retired.upgrade().is_none());
            peer.write_all(b"request").await?;
            peer.shutdown().await?;
            relay.await??;
            let counters = state.get_all_stats().await;
            assert_eq!(counters[id].bytes_sent, 7);
            assert_eq!(counters[id].bytes_received, 5);
            Ok(())
        })
        .await?
    }

    #[tokio::test]
    async fn selected_failover_excludes_unhealthy_and_preserves_early_tunnel_bytes() {
        let failed = spawn_scripted_proxy(&[(0, b"HTTP/1.1 407 Rejected\r\n\r\n")], false).await;
        let excluded = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let zero_weight = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let usable = spawn_scripted_proxy(
            &[(0, b"HTTP/1.1 200 Established\r\n\r\nFALLBACK-EARLY")],
            true,
        )
        .await;
        let mut config = single_proxy_config(failed);
        config.settings.load_balance_strategy = crate::config::LoadBalanceStrategy::Weighted;
        config.proxies[0].id = "failed-selected-early".into();
        let mut excluded_proxy =
            single_proxy_config(excluded.local_addr().unwrap()).proxies[0].clone();
        excluded_proxy.id = "excluded-selected-early".into();
        excluded_proxy.priority = Some(0);
        let mut usable_proxy = single_proxy_config(usable).proxies[0].clone();
        usable_proxy.id = "usable-selected-early".into();
        let mut zero_proxy =
            single_proxy_config(zero_weight.local_addr().unwrap()).proxies[0].clone();
        zero_proxy.id = "zero-selected-early".into();
        zero_proxy.weight = 0;
        config
            .proxies
            .extend([excluded_proxy, zero_proxy, usable_proxy]);
        let state = StateStore::new_for_testing();
        state
            .record_health_check(
                "excluded-selected-early",
                false,
                None,
                Some("fixture exclusion".into()),
                1,
            )
            .await;
        let balancer = LoadBalancer::new();
        let error_count = metrics::REQUESTS_TOTAL
            .with_label_values(&["failed-selected-early", "failure"])
            .get();
        let (id, _, mut socket, mut received) = connect_selected_with_failover(
            "failed-selected-early".into(),
            &config,
            &state,
            &balancer,
            ("target.invalid", 443),
            &RetryConfig {
                max_retries: 0,
                ..RetryConfig::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(id, "usable-selected-early");
        while received.len() < b"FALLBACK-EARLY".len() {
            let mut bytes = [0; 64];
            let count = tokio::time::timeout(Duration::from_secs(1), socket.read(&mut bytes))
                .await
                .unwrap()
                .unwrap();
            assert!(count > 0);
            received.extend_from_slice(&bytes[..count]);
        }
        assert_eq!(received, b"FALLBACK-EARLY");
        assert!(
            tokio::time::timeout(Duration::from_millis(50), excluded.accept())
                .await
                .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), zero_weight.accept())
                .await
                .is_err()
        );
        assert_eq!(
            state.get_health_status("failed-selected-early").await,
            crate::state::HealthStatus::Unknown,
            "a target-specific failure must not mutate global health"
        );
        assert_eq!(
            metrics::REQUESTS_TOTAL
                .with_label_values(&["failed-selected-early", "failure"])
                .get(),
            error_count + 1.0
        );
    }

    #[tokio::test]
    async fn selected_failover_silent_candidates_share_one_establishment_deadline() {
        let mut config = AppConfig::default();
        for id in [
            "silent-selected-a",
            "silent-selected-b",
            "silent-selected-c",
        ] {
            let address = spawn_scripted_proxy(&[], true).await;
            let mut proxy = single_proxy_config(address).proxies[0].clone();
            proxy.id = id.into();
            config.proxies.push(proxy);
        }
        let state = StateStore::new_for_testing();
        let balancer = LoadBalancer::new();
        let started = Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(12),
            connect_selected_with_failover(
                "silent-selected-a".into(),
                &config,
                &state,
                &balancer,
                ("target.invalid", 443),
                &RetryConfig {
                    max_retries: 0,
                    ..RetryConfig::default()
                },
            ),
        )
        .await
        .expect("three failed proxies must share the ten-second total budget");
        assert!(is_timeout(&result.unwrap_err()));
        assert!(started.elapsed() >= Duration::from_secs(9));
        for proxy in &config.proxies {
            assert_eq!(
                metrics::REQUESTS_TOTAL
                    .with_label_values(&[&proxy.id, "timeout"])
                    .get(),
                1.0,
                "every eligible proxy must receive one bounded establishment attempt"
            );
        }
    }

    #[tokio::test]
    async fn selected_failover_never_revives_zero_weight_after_positive_candidates_fail() {
        let primary = spawn_scripted_proxy(&[(0, b"HTTP/1.1 502 Failed\r\n\r\n")], false).await;
        let alternate = spawn_scripted_proxy(&[(0, b"HTTP/1.1 407 Failed\r\n\r\n")], false).await;
        let zero = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = single_proxy_config(primary);
        config.settings.load_balance_strategy = crate::config::LoadBalanceStrategy::Weighted;
        config.proxies[0].id = "failed-positive-primary".into();
        let mut second = single_proxy_config(alternate).proxies[0].clone();
        second.id = "failed-positive-alternate".into();
        let mut excluded = single_proxy_config(zero.local_addr().unwrap()).proxies[0].clone();
        excluded.id = "excluded-zero-fallback".into();
        excluded.weight = 0;
        config.proxies.extend([second, excluded]);
        let state = StateStore::new_for_testing();
        let balancer = LoadBalancer::new();
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            connect_selected_with_failover(
                "failed-positive-primary".into(),
                &config,
                &state,
                &balancer,
                ("target.invalid", 443),
                &RetryConfig {
                    max_retries: 0,
                    ..RetryConfig::default()
                },
            ),
        )
        .await
        .expect("failure must not wait on the excluded zero-weight endpoint");
        assert!(result.is_err());
        assert!(
            tokio::time::timeout(Duration::from_millis(50), zero.accept())
                .await
                .is_err()
        );
        assert!(!balancer
            .get_stats()
            .selections
            .contains_key("excluded-zero-fallback"));
    }

    struct DegradationTestProxy {
        address: SocketAddr,
        requests: Arc<AtomicU32>,
        disconnected: Arc<AtomicU32>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for DegradationTestProxy {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    /// A real CONNECT peer that either remains silent until the caller closes
    /// it or sends the supplied response. The listener stays up so duplicate
    /// attempts cannot hide behind connection-refused errors.
    async fn spawn_degradation_test_proxy(response: &'static [u8]) -> DegradationTestProxy {
        spawn_delayed_degradation_test_proxy(response, Duration::ZERO).await
    }

    async fn spawn_delayed_degradation_test_proxy(
        response: &'static [u8],
        response_delay: Duration,
    ) -> DegradationTestProxy {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicU32::new(0));
        let disconnected = Arc::new(AtomicU32::new(0));
        let request_count = requests.clone();
        let disconnect_count = disconnected.clone();
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((mut socket, _)) = accepted else {
                            break;
                        };
                        let request_count = request_count.clone();
                        let disconnect_count = disconnect_count.clone();
                        connections.spawn(async move {
                            let mut request = Vec::new();
                            let mut buffer = [0; 512];
                            while !request.windows(4).any(|part| part == b"\r\n\r\n") {
                                match socket.read(&mut buffer).await {
                                    Ok(0) | Err(_) => return,
                                    Ok(count) => request.extend_from_slice(&buffer[..count]),
                                }
                                assert!(request.len() <= 4096, "fixture CONNECT head is bounded");
                            }
                            request_count.fetch_add(1, Ordering::Relaxed);
                            if response.is_empty() {
                                while matches!(socket.read(&mut buffer).await, Ok(count) if count > 0) {}
                                disconnect_count.fetch_add(1, Ordering::Relaxed);
                            } else {
                                if !response_delay.is_zero() {
                                    tokio::time::sleep(response_delay).await;
                                }
                                let _ = socket.write_all(response).await;
                            }
                        });
                    }
                    _ = connections.join_next(), if !connections.is_empty() => {}
                }
            }
        });
        DegradationTestProxy {
            address,
            requests,
            disconnected,
            task,
        }
    }

    async fn assert_large_pool_keeps_delayed_candidate_usable(
        policy: Option<DegradationPolicy>,
        failed_predecessors: usize,
    ) {
        assert_delayed_candidate_usable(
            policy,
            failed_predecessors,
            100,
            b"HTTP/1.1 502 Unavailable\r\n\r\n",
            Duration::from_secs(3),
        )
        .await;
    }

    async fn assert_delayed_candidate_usable(
        policy: Option<DegradationPolicy>,
        failed_predecessors: usize,
        pool_size: usize,
        predecessor_response: &'static [u8],
        test_deadline: Duration,
    ) {
        let unavailable = spawn_degradation_test_proxy(predecessor_response).await;
        let usable = spawn_delayed_degradation_test_proxy(
            b"HTTP/1.1 200 Established\r\n\r\nLARGE-POOL-TUNNEL",
            Duration::from_millis(500),
        )
        .await;
        let mut config = AppConfig::default();
        if let Some(policy) = policy {
            config.settings.degradation_policy = policy;
        }
        config.settings.degradation_delay_secs = 0;
        for index in 0..pool_size {
            let address = if index == failed_predecessors {
                usable.address
            } else {
                unavailable.address
            };
            let mut proxy = single_proxy_config(address).proxies[0].clone();
            proxy.id = format!("pool-{pool_size}-{policy:?}-{failed_predecessors}-{index}");
            proxy.priority = Some(u32::try_from(index).unwrap());
            config.proxies.push(proxy);
        }
        let state = StateStore::new_for_testing();
        let first_id = config.proxies[0].id.clone();
        let expected_id = config.proxies[failed_predecessors].id.clone();
        if policy.is_some() {
            // Retain the first endpoint as use_last history while every
            // endpoint is currently unhealthy, as in a real degraded cohort.
            state
                .record_health_check(&first_id, true, None, None, 1)
                .await;
            for proxy in &config.proxies {
                state
                    .record_health_check(&proxy.id, false, None, Some("fixture outage".into()), 1)
                    .await;
            }
        }
        let retry = RetryConfig {
            max_retries: 0,
            ..RetryConfig::default()
        };
        let (mut socket, id, _, mut received) = tokio::time::timeout(test_deadline, async {
            if policy.is_some() {
                let runtime = RuntimeState::new(Some(first_id.clone()));
                runtime.update_degradation_state(&[], 0).await;
                handle_degradation(&config, &state, &runtime, "large-pool.invalid", 443, &retry)
                    .await?
                    .context("fixture must enter degradation")
            } else {
                connect_selected_with_failover(
                    first_id,
                    &config,
                    &state,
                    &LoadBalancer::new(),
                    ("large-pool.invalid", 443),
                    &retry,
                )
                .await
                .map(|(id, upstream, socket, trailer)| (socket, id, upstream, trailer))
            }
        })
        .await
        .expect("all candidates must stay within the shared establishment deadline")
        .expect("unavailable peers must leave time for the working 500 ms CONNECT response");
        assert_eq!(id, expected_id);
        tokio::time::timeout(Duration::from_secs(1), socket.read_to_end(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, b"LARGE-POOL-TUNNEL");
        assert_eq!(usable.requests.load(Ordering::Relaxed), 1);
        assert_eq!(
            unavailable.requests.load(Ordering::Relaxed),
            u32::try_from(failed_predecessors).unwrap(),
            "only failed predecessors may be contacted before the tunnel commits"
        );
    }

    #[tokio::test]
    async fn selected_and_degraded_failover_reach_a_delayed_peer_after_five_timeouts() {
        // Repeatedly halving a ten-second deadline leaves only 312 ms for
        // the sixth peer. Exercise all three endpoint-selection paths with
        // real silent CONNECT listeners and a final 500 ms response.
        let check =
            |policy| assert_delayed_candidate_usable(policy, 5, 6, b"", Duration::from_secs(12));
        tokio::join!(
            check(None),
            check(Some(DegradationPolicy::TryAll)),
            check(Some(DegradationPolicy::UseLast)),
        );
    }

    #[tokio::test]
    async fn selected_large_pool_preserves_delayed_primary() {
        assert_large_pool_keeps_delayed_candidate_usable(None, 0).await;
    }

    #[tokio::test]
    async fn selected_large_pool_preserves_delayed_fallback() {
        assert_large_pool_keeps_delayed_candidate_usable(None, 12).await;
    }

    #[tokio::test]
    async fn degraded_try_all_large_pool_preserves_delayed_primary() {
        assert_large_pool_keeps_delayed_candidate_usable(Some(DegradationPolicy::TryAll), 0).await;
    }

    #[tokio::test]
    async fn degraded_try_all_large_pool_preserves_delayed_fallback() {
        assert_large_pool_keeps_delayed_candidate_usable(Some(DegradationPolicy::TryAll), 12).await;
    }

    #[tokio::test]
    async fn degraded_use_last_large_pool_preserves_delayed_primary() {
        assert_large_pool_keeps_delayed_candidate_usable(Some(DegradationPolicy::UseLast), 0).await;
    }

    #[tokio::test]
    async fn degraded_use_last_large_pool_preserves_delayed_fallback() {
        assert_large_pool_keeps_delayed_candidate_usable(Some(DegradationPolicy::UseLast), 12)
            .await;
    }

    async fn assert_degradation_shared_deadline(policy: DegradationPolicy) {
        let mut config = AppConfig::default();
        config.settings.degradation_policy = policy;
        config.settings.degradation_delay_secs = 0;
        let mut peers = Vec::new();
        for index in 0..3 {
            let peer = spawn_degradation_test_proxy(b"").await;
            let mut proxy = single_proxy_config(peer.address).proxies[0].clone();
            proxy.id = format!("degraded-deadline-{policy:?}-{index}");
            proxy.priority = Some(index);
            config.proxies.push(proxy);
            peers.push(peer);
        }
        let state = StateStore::new_for_testing();
        state
            .record_health_check(&config.proxies[2].id, true, None, None, 1)
            .await;
        for proxy in &config.proxies {
            state
                .record_health_check(&proxy.id, false, None, Some("fixture outage".into()), 1)
                .await;
        }
        let runtime = RuntimeState::new(Some(config.proxies[2].id.clone()));
        runtime.update_degradation_state(&[], 0).await;
        let started = Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(12),
            handle_degradation(
                &config,
                &state,
                &runtime,
                "deadline.invalid",
                443,
                &RetryConfig {
                    max_retries: 0,
                    ..RetryConfig::default()
                },
            ),
        )
        .await
        .expect("all degraded candidates must share one ten-second deadline");
        assert!(is_timeout(&result.unwrap_err()));
        assert!(started.elapsed() >= Duration::from_secs(9));
        for (peer, proxy) in peers.iter().zip(&config.proxies) {
            assert_eq!(
                peer.requests.load(Ordering::Relaxed),
                1,
                "each endpoint must receive one distinct CONNECT attempt"
            );
            assert_eq!(
                metrics::REQUESTS_TOTAL
                    .with_label_values(&[&proxy.id, "timeout"])
                    .get(),
                1.0
            );
            assert_eq!(
                metrics::REQUESTS_TOTAL
                    .with_label_values(&[&proxy.id, "failure"])
                    .get(),
                0.0
            );
        }
        tokio::time::timeout(Duration::from_secs(1), async {
            while peers
                .iter()
                .any(|peer| peer.disconnected.load(Ordering::Relaxed) != 1)
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("deadline cancellation must close every upstream socket");
    }

    #[tokio::test]
    async fn degraded_try_all_silent_candidates_share_one_establishment_deadline() {
        assert_degradation_shared_deadline(DegradationPolicy::TryAll).await;
    }

    #[tokio::test]
    async fn degraded_use_last_silent_candidates_share_one_establishment_deadline() {
        assert_degradation_shared_deadline(DegradationPolicy::UseLast).await;
    }

    #[tokio::test]
    async fn degraded_silent_candidates_leave_time_for_usable_fallback() {
        let silent_a = spawn_degradation_test_proxy(b"").await;
        let silent_b = spawn_degradation_test_proxy(b"").await;
        let usable =
            spawn_degradation_test_proxy(b"HTTP/1.1 200 Established\r\n\r\nDEGRADED-FALLBACK")
                .await;
        let mut config = AppConfig::default();
        for (index, peer) in [&silent_a, &silent_b, &usable].iter().enumerate() {
            let mut proxy = single_proxy_config(peer.address).proxies[0].clone();
            proxy.id = format!("degraded-fallback-{index}");
            proxy.priority = Some(u32::try_from(index).unwrap());
            config.proxies.push(proxy);
        }
        let (mut socket, id, _, mut received) = tokio::time::timeout(
            Duration::from_secs(12),
            try_all_proxies(
                &config,
                "fallback.invalid",
                443,
                &RetryConfig {
                    max_retries: 0,
                    ..RetryConfig::default()
                },
            ),
        )
        .await
        .expect("silent predecessors must leave a usable candidate time to connect")
        .expect("last degraded candidate is usable");
        assert_eq!(id, "degraded-fallback-2");
        tokio::time::timeout(Duration::from_secs(1), socket.read_to_end(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, b"DEGRADED-FALLBACK");
        for peer in [&silent_a, &silent_b, &usable] {
            assert_eq!(peer.requests.load(Ordering::Relaxed), 1);
        }
    }

    #[tokio::test]
    async fn degraded_use_last_attempts_preferred_once_before_priority_fallback() {
        // Preferred first in priority order catches a repeated try_all attempt;
        // preferred last in priority order proves history still takes precedence.
        for preferred_priority in [0, 99] {
            let rejected = spawn_degradation_test_proxy(b"HTTP/1.1 502 Unavailable\r\n\r\n").await;
            let usable =
                spawn_degradation_test_proxy(b"HTTP/1.1 200 Established\r\n\r\nBACKUP").await;
            let mut config = single_proxy_config(rejected.address);
            let preferred_id = format!("degraded-preferred-{preferred_priority}");
            config.proxies[0].id.clone_from(&preferred_id);
            config.proxies[0].priority = Some(preferred_priority);
            let mut backup = single_proxy_config(usable.address).proxies[0].clone();
            backup.id = format!("degraded-backup-{preferred_priority}");
            backup.priority = Some(1);
            config.proxies.push(backup);
            let state = StateStore::new_for_testing();
            state
                .record_health_check(&preferred_id, true, None, None, 1)
                .await;
            let (mut socket, id, _, mut received) = tokio::time::timeout(
                Duration::from_secs(2),
                use_last_proxy(
                    &config,
                    &state,
                    "preferred.invalid",
                    443,
                    &RetryConfig {
                        max_retries: 0,
                        ..RetryConfig::default()
                    },
                ),
            )
            .await
            .expect("local rejection must fall back promptly")
            .expect("backup is usable");
            assert_eq!(id, config.proxies[1].id);
            tokio::time::timeout(Duration::from_secs(1), socket.read_to_end(&mut received))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(received, b"BACKUP");
            assert_eq!(
                rejected.requests.load(Ordering::Relaxed),
                1,
                "the failed last-healthy endpoint must not be retried by try_all"
            );
            assert_eq!(usable.requests.load(Ordering::Relaxed), 1);
            assert_eq!(
                metrics::REQUESTS_TOTAL
                    .with_label_values(&[&preferred_id, "failure"])
                    .get(),
                1.0
            );
        }
    }

    #[tokio::test]
    async fn degraded_tunnel_commits_before_broken_client_delivery() {
        for policy in [DegradationPolicy::TryAll, DegradationPolicy::UseLast] {
            let committed =
                spawn_degradation_test_proxy(b"HTTP/1.1 200 Established\r\n\r\nCOMMITTED").await;
            let unused =
                spawn_degradation_test_proxy(b"HTTP/1.1 200 Established\r\n\r\nUNUSED").await;
            let mut config = single_proxy_config(committed.address);
            config.settings.degradation_policy = policy;
            let mut backup = single_proxy_config(unused.address).proxies[0].clone();
            backup.id = "must-remain-unused".into();
            backup.priority = Some(2);
            config.proxies.push(backup);
            let state = StateStore::new_for_testing();
            state
                .record_health_check("fake-proxy", true, None, None, 1)
                .await;
            let runtime = RuntimeState::new(Some("fake-proxy".into()));
            runtime.update_degradation_state(&[], 0).await;
            let (mut client, _peer) = loopback_pair().await;
            client.shutdown().await.unwrap();
            let (mut socket, id, _, mut received) = handle_degradation(
                &config,
                &state,
                &runtime,
                "committed.invalid",
                443,
                &RetryConfig::default(),
            )
            .await
            .unwrap()
            .expect("degradation is active");
            assert_eq!(id, "fake-proxy");
            tokio::time::timeout(Duration::from_secs(1), socket.read_to_end(&mut received))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(received, b"COMMITTED");
            assert!(
                forward_trailer_to_client(&mut client, &received)
                    .await
                    .is_err(),
                "the locally shut down client must reject delivery"
            );
            assert_eq!(committed.requests.load(Ordering::Relaxed), 1);
            assert_eq!(
                unused.requests.load(Ordering::Relaxed),
                0,
                "successful CONNECT commits before client delivery can fail"
            );
        }
    }

    async fn connect_approved_upstream(
        addresses: Vec<SocketAddr>,
        policy: &DaemonSocketPolicy,
    ) -> Result<ConnectedUpstream> {
        connect_approved_upstream_until(addresses, policy, tcp_deadline()).await
    }

    async fn connect_approved_addresses(
        addresses: Vec<SocketAddr>,
        policy: &DaemonSocketPolicy,
    ) -> Result<TcpStream> {
        connect_approved_addresses_until(addresses, policy, tcp_deadline()).await
    }

    async fn address_pool(count: u8) -> Result<(Vec<TcpListener>, Vec<SocketAddr>)> {
        let first = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = first.local_addr()?.port();
        let mut listeners = vec![first];
        for octet in 2..=count {
            listeners.push(TcpListener::bind((Ipv4Addr::new(127, 0, 0, octet), port)).await?);
        }
        let addresses = listeners
            .iter()
            .map(TcpListener::local_addr)
            .collect::<std::io::Result<Vec<_>>>()?;
        Ok((listeners, addresses))
    }

    fn address_pool_upstream(port: u16) -> UpstreamProxy {
        UpstreamProxy {
            id: "address-pool".into(),
            host: "pool.invalid".into(),
            port,
            tls: false,
            username: Some("user".into()),
            password: Some("pass".into()),
        }
    }

    async fn read_address_connect<S: AsyncRead + Unpin>(socket: &mut S) -> Result<()> {
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            anyhow::ensure!(request.len() < 4096, "address fixture request is too large");
            request.push(socket.read_u8().await?);
        }
        let request = String::from_utf8(request)?;
        assert!(request.starts_with("CONNECT target.invalid:443 HTTP/1.1\r\n"));
        assert!(request.contains("Host: target.invalid:443\r\n"));
        assert!(request.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"));
        Ok(())
    }

    #[tokio::test]
    async fn upstream_dns_outage_preserves_authenticated_tunnel_bytes() -> Result<()> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let mut upstream = address_pool_upstream(address.port());
        upstream.host = "cached-forwarding-outage.invalid".into();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        crate::dns::lookup_upstream_with_fallback(
            &upstream.host,
            upstream.port,
            deadline,
            std::future::ready(Ok(crate::dns::NativeDnsAnswer::new(vec![address]))),
        )
        .await?;

        // The real forwarding entry point performs another native lookup of
        // the deliberately unresolvable name. Its recent answer must still
        // reach this authenticated proxy and preserve binary tunnel traffic.
        tokio::time::timeout_at(deadline, async {
            let forward = async {
                let (mut socket, mut received) = try_proxy_connect(
                    &upstream,
                    "target.invalid",
                    443,
                    &RetryConfig {
                        max_retries: 0,
                        ..RetryConfig::default()
                    },
                )
                .await?;
                assert_eq!(socket.peer_addr()?, address);
                socket.write_all(b"\0REQUEST\xff").await?;
                socket.shutdown().await?;
                socket.read_to_end(&mut received).await?;
                assert_eq!(received, b"\0READY\xff\0REQUEST\xff");
                Ok::<_, anyhow::Error>(())
            };
            let server = async {
                let (mut socket, _) = listener.accept().await?;
                read_address_connect(&mut socket).await?;
                socket
                    .write_all(b"HTTP/1.1 200 Established\r\n\r\n\0READY\xff")
                    .await?;
                let mut request = Vec::new();
                socket.read_to_end(&mut request).await?;
                assert_eq!(request, b"\0REQUEST\xff");
                socket.write_all(&request).await?;
                socket.shutdown().await?;
                Ok::<_, anyhow::Error>(())
            };
            tokio::try_join!(forward, server)?;
            Ok::<_, anyhow::Error>(())
        })
        .await?
    }

    #[tokio::test]
    async fn upstream_dns_outage_still_requires_a_complete_authenticated_health_get() -> Result<()>
    {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let host = "cached-health-outage.invalid";
        let mut config = single_proxy_config(address);
        let proxy = &mut config.proxies[0];
        proxy.url = format!("http://{host}:{}", address.port());
        proxy.auth.username = Some("user".into());
        proxy.auth.password = Some("pass".into());
        let target = crate::config::HealthCheckTarget::parse("GET http://target.invalid/health")?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        crate::dns::lookup_upstream_with_fallback(
            host,
            address.port(),
            deadline,
            std::future::ready(Ok(crate::dns::NativeDnsAnswer::new(vec![address]))),
        )
        .await?;

        tokio::time::timeout_at(deadline, async {
            let probe = async {
                let result = crate::health::check_proxy_health(proxy, 2000, &target).await;
                assert!(result.success(), "{:?}", result.failure_reason);
                Ok::<_, anyhow::Error>(())
            };
            let server = async {
                let (mut socket, _) = listener.accept().await?;
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    anyhow::ensure!(request.len() < 4096, "health request too large");
                    request.push(socket.read_u8().await?);
                }
                let request = String::from_utf8(request)?;
                assert!(request.starts_with("GET http://target.invalid/health HTTP/1.1\r\n"));
                assert!(request.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"));
                socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nready")
                    .await?;
                // A complete body ends the probe without waiting for this
                // keep-open fixture to close its transport first.
                let mut extra = [0u8; 1];
                assert_eq!(socket.read(&mut extra).await?, 0);
                Ok::<_, anyhow::Error>(())
            };
            tokio::try_join!(probe, server)?;
            Ok::<_, anyhow::Error>(())
        })
        .await?
    }

    #[tokio::test]
    async fn upstream_dns_cache_does_not_change_direct_target_resolution() -> Result<()> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let host = "cached-direct-control.invalid";
        crate::dns::lookup_upstream_with_fallback(
            host,
            address.port(),
            tokio::time::Instant::now() + Duration::from_secs(1),
            std::future::ready(Ok(crate::dns::NativeDnsAnswer::new(vec![address]))),
        )
        .await?;
        let result = crate::health::check_target_reachable(
            300,
            &crate::config::HealthCheckTarget::Connect {
                host: host.into(),
                port: address.port(),
            },
        )
        .await;
        assert!(
            !result.success(),
            "a direct target probe must not adopt a saved upstream address"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(30), listener.accept())
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn upstream_dns_stall_leaves_time_for_cached_connect_establishment() -> Result<()> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let upstream = address_pool_upstream(address.port());
        let cache = crate::dns::UpstreamDnsCache::default();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(1800);
        cache
            .lookup(
                &upstream.host,
                upstream.port,
                deadline,
                std::future::ready(Ok(vec![address])),
            )
            .await?;

        tokio::time::timeout_at(deadline, async {
            let forward = async {
                let addresses = cache
                    .lookup(
                        &upstream.host,
                        upstream.port,
                        deadline,
                        std::future::pending(),
                    )
                    .await?;
                let connected = connect_approved_upstream_until(
                    addresses,
                    &DaemonSocketPolicy::default(),
                    deadline,
                )
                .await?;
                let (mut socket, mut received) =
                    finish_upstream_tunnel(connected, &upstream, "target.invalid", 443, deadline)
                        .await?;
                socket.read_to_end(&mut received).await?;
                assert_eq!(received, b"AFTER-DNS-STALL");
                Ok::<_, anyhow::Error>(())
            };
            let server = async {
                let (mut socket, _) = listener.accept().await?;
                read_address_connect(&mut socket).await?;
                // The caller has time for actual protocol negotiation after
                // the resolver stalls; DNS cannot consume its whole budget.
                tokio::time::sleep(Duration::from_millis(600)).await;
                socket
                    .write_all(b"HTTP/1.1 200 OK\r\n\r\nAFTER-DNS-STALL")
                    .await?;
                socket.shutdown().await?;
                Ok::<_, anyhow::Error>(())
            };
            tokio::try_join!(forward, server)?;
            Ok::<_, anyhow::Error>(())
        })
        .await?
    }

    #[tokio::test]
    async fn upstream_dns_cache_never_bypasses_current_firewall_exclusions() -> Result<()> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let cache = crate::dns::UpstreamDnsCache::default();
        let host = "cached-firewall-outage.invalid";
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        cache
            .lookup(
                host,
                address.port(),
                deadline,
                std::future::ready(Ok(vec![address])),
            )
            .await?;
        let cached = cache
            .lookup(
                host,
                address.port(),
                deadline,
                std::future::ready(Err(anyhow!("controlled DNS failure"))),
            )
            .await?;
        let blocked = DaemonSocketPolicy::for_firewall(None, &HashSet::new())?;
        let error = connect_approved_upstream_until(cached.clone(), &blocked, deadline)
            .await
            .expect_err("cached addresses still require a safe routing generation");
        assert!(error.to_string().contains("applied firewall exclusions"));
        assert!(
            tokio::time::timeout(Duration::from_millis(30), listener.accept())
                .await
                .is_err(),
            "a cached but unapproved address must receive no socket"
        );
        let allowed =
            DaemonSocketPolicy::for_firewall(None, &HashSet::from([address.ip().to_string()]))?;
        let socket = connect_approved_addresses_until(cached, &allowed, deadline).await?;
        assert_approved_socket_relays(socket, &listener, b"approved cached address").await
    }

    #[tokio::test]
    async fn fresh_upstream_dns_replaces_cache_without_retrying_old_address_on_rejection(
    ) -> Result<()> {
        let (listeners, addresses) = address_pool(2).await?;
        let cache = crate::dns::UpstreamDnsCache::default();
        let upstream = address_pool_upstream(addresses[0].port());
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        for &address in &addresses {
            cache
                .lookup(
                    &upstream.host,
                    upstream.port,
                    deadline,
                    std::future::ready(Ok(vec![address])),
                )
                .await?;
        }
        let refreshed = cache
            .lookup(
                &upstream.host,
                upstream.port,
                deadline,
                std::future::ready(Err(anyhow!("controlled DNS failure"))),
            )
            .await?;
        assert_eq!(refreshed, vec![addresses[1]]);
        tokio::time::timeout_at(deadline, async {
            let forward = async {
                let connected = connect_approved_upstream_until(
                    refreshed,
                    &DaemonSocketPolicy::default(),
                    deadline,
                )
                .await?;
                let error =
                    finish_upstream_tunnel(connected, &upstream, "target.invalid", 443, deadline)
                        .await
                        .expect_err("DNS fallback never changes the authentication contract");
                assert!(error.is::<ProxyAuthenticationRejected>());
                Ok::<_, anyhow::Error>(())
            };
            let server = async {
                let (mut socket, _) = listeners[1].accept().await?;
                read_address_connect(&mut socket).await?;
                socket.write_all(b"HTTP/1.1 407 Rejected\r\n\r\n").await?;
                Ok::<_, anyhow::Error>(())
            };
            tokio::try_join!(forward, server)?;
            assert!(
                tokio::time::timeout(Duration::from_millis(30), listeners[0].accept())
                    .await
                    .is_err(),
                "a retired DNS address must never receive a fallback connection"
            );
            Ok::<_, anyhow::Error>(())
        })
        .await?
    }

    fn tls_upstream_fixture() -> Result<(
        Arc<tokio_rustls::rustls::ServerConfig>,
        Arc<tokio_rustls::rustls::ClientConfig>,
    )> {
        use tokio_rustls::rustls::{
            pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
            ClientConfig, RootCertStore, ServerConfig,
        };
        // Public test-only localhost certificate/key, valid through 2036-10-10.
        // These roots are injected into this fixture, never production trust.
        let cert = CertificateDer::from(Base64.decode("MIIBUDCCAQKgAwIBAgIULmnM1+XLhtNukcbaA14gGFGiG5EwBQYDK2VwMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDAeFw0yNjEwMTMyMzEzMDRaFw0zNjEwMTAyMzEzMDRaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDAqMAUGAytlcAMhALYa962bMj17JGFmOxgZH9kXD0ttqdAMMiVNIc6wo7TIo2YwZDAdBgNVHQ4EFgQUH2t/rhROpYaECVM8h2lBBM0uZocwHwYDVR0jBBgwFoAUH2t/rhROpYaECVM8h2lBBM0uZocwFAYDVR0RBA0wC4IJbG9jYWxob3N0MAwGA1UdEwEB/wQCMAAwBQYDK2VwA0EAauAETyQzW6rUFYIv7C9jIZzLq4F9DBsE7tjU2tNt/PLOhOs89yRvf4XuvEsoFng+j4M9kxz3DAzoFmoosk5aBQ==")?);
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            Base64.decode("MC4CAQAwBQYDK2VwBCIEIFiwy4LYMtUWxMvfd8cYBG+nlCvuEXsIyOq3MJSZGwLa")?,
        ));
        let server = Arc::new(
            ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert.clone()], key)?,
        );
        let mut roots = RootCertStore::empty();
        roots.add(cert)?;
        let client = Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        Ok((server, client))
    }

    #[tokio::test]
    async fn short_probe_deadline_reaches_fourth_address_after_stalled_tcp_connects() -> Result<()>
    {
        let mut blocked = Vec::new();
        for _ in 0..3 {
            blocked.push(saturated_listener().await);
        }
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let expected = listener.local_addr()?;
        let mut addresses: Vec<_> = blocked.iter().map(|peer| peer.2).collect();
        addresses.push(expected);
        // Three fixed 250 ms delays would consume the entire probe before
        // attempting the only reachable address.
        let deadline = tokio::time::Instant::now() + Duration::from_millis(600);
        let socket =
            probe_resolved_upstream_addresses(
                addresses,
                deadline,
                |socket| async move { Ok(socket) },
            )
            .await?;
        assert_eq!(socket.peer_addr()?, expected);
        assert_approved_socket_relays(socket, &listener, b"short TCP probe").await
    }

    #[tokio::test]
    async fn short_probe_deadline_reaches_fourth_address_after_stalled_tls() -> Result<()> {
        let (listeners, addresses) = address_pool(4).await?;
        let expected = addresses[3];
        let mut upstream = address_pool_upstream(expected.port());
        upstream.host = "localhost".into();
        upstream.tls = true;
        let (server, client) = tls_upstream_fixture()?;
        let mut peers = JoinSet::new();
        for listener in listeners {
            let server = server.clone();
            peers.spawn(async move {
                let (mut socket, _) = listener.accept().await?;
                if socket.local_addr()? == expected {
                    let mut tls = tokio_rustls::TlsAcceptor::from(server)
                        .accept(socket)
                        .await?;
                    read_address_connect(&mut tls).await?;
                    tls.write_all(b"HTTP/1.1 200 Established\r\n\r\n").await?;
                    tls.flush().await?;
                } else {
                    // Each losing socket must close after sending only TLS.
                    let mut wire = Vec::new();
                    socket.read_to_end(&mut wire).await?;
                    assert_eq!(wire.first(), Some(&22));
                    assert!(!wire.windows(8).any(|bytes| bytes == b"CONNECT "));
                }
                Ok::<_, anyhow::Error>(())
            });
        }
        let deadline = tokio::time::Instant::now() + Duration::from_millis(600);
        let (socket, _) = probe_resolved_upstream_addresses(addresses, deadline, |socket| async {
            let transport = upgrade_proxy_socket_with_config(
                socket,
                &upstream,
                std::future::ready(Ok(client.clone())),
            )
            .await?;
            connect_proxy_on_transport(transport, &upstream, "target.invalid", 443).await
        })
        .await?;
        assert_eq!(socket.peer_addr()?, expected);
        tokio::time::timeout(Duration::from_secs(1), async {
            while let Some(result) = peers.join_next().await {
                result??;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        Ok(())
    }

    #[tokio::test]
    async fn https_upstream_fallback_relays_authenticated_binary_tunnels() -> Result<()> {
        let (listeners, addresses) = address_pool(2).await?;
        let expected = addresses[1];
        let mut upstream = address_pool_upstream(addresses[0].port());
        upstream.host = "localhost".into();
        upstream.tls = true;
        let connected =
            connect_approved_upstream(addresses, &DaemonSocketPolicy::default()).await?;
        let (server_config, client_config) = tls_upstream_fixture()?;
        tokio::time::timeout(Duration::from_secs(5), async {
            let forward = async {
                let (transport, trailer) = finish_upstream_tunnel_with_config(
                    connected,
                    &upstream,
                    "target.invalid",
                    443,
                    tokio::time::Instant::now() + Duration::from_secs(3),
                    || std::future::ready(Ok(client_config.clone())),
                )
                .await?;
                assert_eq!(transport.peer_addr()?, expected);
                let (mut client, client_socket) = loopback_pair().await;
                let state = StateStore::new_for_testing();
                let traffic = state.traffic_recorder("https-upstream-relay");
                let relay = tokio::spawn(async move {
                    relay_tunnel(
                        client_socket,
                        transport,
                        &trailer,
                        "https-upstream-relay",
                        traffic,
                        Duration::ZERO,
                    )
                    .await
                });
                let mut early = [0; 7];
                client.read_exact(&mut early).await?;
                assert_eq!(&early, b"\0EARLY\xff");
                client.write_all(b"\0encrypted-payload\xff").await?;
                client.shutdown().await?;
                let mut echoed = Vec::new();
                client.read_to_end(&mut echoed).await?;
                assert_eq!(echoed, b"\0encrypted-payload\xff");
                relay.await??;
                let stats = state.get_all_stats().await;
                assert_eq!(
                    stats["https-upstream-relay"].bytes_sent,
                    echoed.len() as u64
                );
                assert_eq!(
                    stats["https-upstream-relay"].bytes_received,
                    (early.len() + echoed.len()) as u64
                );
                Ok::<_, anyhow::Error>(())
            };
            let stalled = async {
                let (mut socket, _) = listeners[0].accept().await?;
                let mut wire = Vec::new();
                socket.read_to_end(&mut wire).await?;
                assert_eq!(wire.first(), Some(&22), "expected a TLS handshake record");
                assert!(!wire.windows(8).any(|bytes| bytes == b"CONNECT "));
                assert!(!wire
                    .windows(19)
                    .any(|bytes| bytes == b"Proxy-Authorization"));
                Ok::<_, anyhow::Error>(())
            };
            let usable = async {
                let (socket, _) = listeners[1].accept().await?;
                let mut tls = tokio_rustls::TlsAcceptor::from(server_config)
                    .accept(socket)
                    .await?;
                read_address_connect(&mut tls).await?;
                tls.write_all(b"HTTP/1.1 200 Established\r\n\r\n\0EARLY\xff")
                    .await?;
                tls.flush().await?;
                let mut payload = Vec::new();
                tls.read_to_end(&mut payload).await?;
                assert_eq!(payload, b"\0encrypted-payload\xff");
                tls.write_all(&payload).await?;
                tls.shutdown().await?;
                Ok::<_, anyhow::Error>(())
            };
            tokio::try_join!(forward, stalled, usable)?;
            Ok::<_, anyhow::Error>(())
        })
        .await?
    }

    #[tokio::test]
    async fn https_upstream_rejects_untrusted_or_wrong_identity_before_connect() -> Result<()> {
        for (trusted, host) in [
            (false, "localhost"),
            (true, "wrong.invalid"),
            (true, "127.0.0.1"),
        ] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let address = listener.local_addr()?;
            let mut upstream = address_pool_upstream(address.port());
            upstream.host = host.into();
            upstream.tls = true;
            let (server_config, trusted_config) = tls_upstream_fixture()?;
            let client_config = if trusted {
                trusted_config
            } else {
                Arc::new(
                    tokio_rustls::rustls::ClientConfig::builder()
                        .with_root_certificates(tokio_rustls::rustls::RootCertStore::empty())
                        .with_no_client_auth(),
                )
            };
            tokio::time::timeout(Duration::from_secs(2), async {
                let client = async {
                    let socket = TcpStream::connect(address).await?;
                    let error = upgrade_proxy_socket_with_config(
                        socket,
                        &upstream,
                        std::future::ready(Ok(client_config)),
                    )
                    .await
                    .expect_err("untrusted or wrong-name upstream TLS must fail closed");
                    assert!(error.to_string().contains("TLS validation failed"));
                    Ok::<_, anyhow::Error>(())
                };
                let server = async {
                    let (socket, _) = listener.accept().await?;
                    assert!(
                        tokio_rustls::TlsAcceptor::from(server_config)
                            .accept(socket)
                            .await
                            .is_err(),
                        "certificate rejection must abort TLS before CONNECT or credentials"
                    );
                    Ok::<_, anyhow::Error>(())
                };
                tokio::try_join!(client, server)?;
                Ok::<_, anyhow::Error>(())
            })
            .await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn https_upstream_deadline_and_cancellation_close_stalled_tls_sockets() -> Result<()> {
        for cancel in [false, true] {
            let (listeners, addresses) = address_pool(2).await?;
            let mut upstream = address_pool_upstream(addresses[0].port());
            upstream.host = "localhost".into();
            upstream.tls = true;
            let connected =
                connect_approved_upstream(addresses, &DaemonSocketPolicy::default()).await?;
            let (_, client_config) = tls_upstream_fixture()?;
            let (started, mut observed) = tokio::sync::mpsc::unbounded_channel();
            let mut servers = JoinSet::new();
            for listener in listeners {
                let started = started.clone();
                servers.spawn(async move {
                    let (mut socket, _) = listener.accept().await?;
                    assert_eq!(socket.read_u8().await?, 22);
                    started.send(())?;
                    let mut remaining = Vec::new();
                    socket.read_to_end(&mut remaining).await?;
                    assert!(!remaining.windows(8).any(|bytes| bytes == b"CONNECT "));
                    Ok::<_, anyhow::Error>(())
                });
            }
            drop(started);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            let mut task = tokio::spawn(async move {
                finish_upstream_tunnel_with_config(
                    connected,
                    &upstream,
                    "target.invalid",
                    443,
                    deadline,
                    || std::future::ready(Ok(client_config.clone())),
                )
                .await
            });
            for _ in 0..2 {
                assert!(
                    tokio::time::timeout(Duration::from_secs(1), observed.recv())
                        .await?
                        .is_some()
                );
            }
            if cancel {
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
            } else {
                let result = tokio::time::timeout(Duration::from_secs(3), &mut task).await??;
                assert!(is_timeout(&result.unwrap_err()));
            }
            tokio::time::timeout(Duration::from_secs(1), async {
                while let Some(result) = servers.join_next().await {
                    result??;
                }
                Ok::<_, anyhow::Error>(())
            })
            .await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn http_upstream_does_not_wait_for_native_tls_trust() -> Result<()> {
        let (socket, mut peer) = loopback_pair().await;
        let upstream = address_pool_upstream(peer.local_addr()?.port());
        let mut transport = tokio::time::timeout(
            Duration::from_millis(100),
            upgrade_proxy_socket_with_config(socket, &upstream, std::future::pending()),
        )
        .await??;
        transport.write_all(b"plain-http-control").await?;
        let mut received = [0; 18];
        peer.read_exact(&mut received).await?;
        assert_eq!(&received, b"plain-http-control");
        Ok(())
    }

    #[tokio::test]
    async fn complete_attempts_preserve_slow_other_family_under_socket_pressure() -> Result<()> {
        for (primary_ipv6, preceding_rejection, mapped_ipv4) in [
            (true, false, false),
            (true, true, false),
            (true, false, true),
            (false, false, true),
        ] {
            let ipv4 = std::net::IpAddr::V4(Ipv4Addr::LOCALHOST);
            let ipv6 = std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
            let primary_ip = if primary_ipv6 { ipv6 } else { ipv4 };
            let other_ip = if primary_ipv6 { ipv4 } else { ipv6 };
            let mut listeners = Vec::new();
            // The rejection control keeps another address queued after the
            // first recycle, so the replacement family representative must
            // remain protected through a second full-window decision.
            let primary_count = if preceding_rejection { 5 } else { 4 };
            for _ in 0..primary_count {
                listeners.push(TcpListener::bind((primary_ip, 0)).await?);
            }
            let rejected_index = if preceding_rejection {
                listeners.push(TcpListener::bind((other_ip, 0)).await?);
                Some(primary_count)
            } else {
                None
            };
            let usable_index = listeners.len();
            listeners.push(TcpListener::bind((other_ip, 0)).await?);
            // Group by family, as real resolvers often do. Separate loopback
            // ports let the test exercise independent same-family services.
            let addresses = listeners
                .iter()
                .map(|listener| {
                    let address = listener.local_addr()?;
                    Ok(match address {
                        SocketAddr::V4(address) if mapped_ipv4 => {
                            SocketAddr::from((address.ip().to_ipv6_mapped(), address.port()))
                        }
                        _ => address,
                    })
                })
                .collect::<std::io::Result<Vec<_>>>()?;
            let expected = addresses[usable_index];
            let upstream = address_pool_upstream(addresses[0].port());
            let connected =
                connect_approved_upstream(addresses.clone(), &DaemonSocketPolicy::default())
                    .await?;
            assert_eq!(connected.socket.peer_addr()?.port(), addresses[0].port());
            assert_eq!(
                connected.alternatives.front(),
                Some(&addresses[rejected_index.unwrap_or(usable_index)]),
                "the first protocol fallback must use the other network family"
            );
            let final_admitted = Arc::new(tokio::sync::Notify::new());
            let mut peers = JoinSet::new();
            for (index, listener) in listeners.into_iter().enumerate() {
                let final_admitted = final_admitted.clone();
                peers.spawn(async move {
                    let (mut socket, _) = listener.accept().await?;
                    read_address_connect(&mut socket).await?;
                    if index + 1 == primary_count {
                        // The final same-family peer requires recycling a full
                        // four-socket window. Do not let a fast test runner
                        // accept the useful response before that pressure.
                        final_admitted.notify_one();
                    }
                    if index == usable_index {
                        tokio::time::sleep(Duration::from_millis(1250)).await;
                        final_admitted.notified().await;
                        socket
                            .write_all(b"HTTP/1.1 200 Established\r\n\r\n\0EARLY\xff")
                            .await?;
                    } else if Some(index) == rejected_index {
                        socket.write_all(b"HTTP/1.1 502 Rejected\r\n\r\n").await?;
                    }
                    let mut payload = Vec::new();
                    socket.read_to_end(&mut payload).await?;
                    if index == usable_index {
                        assert_eq!(payload, b"protected-family-payload");
                        socket.write_all(&payload).await?;
                        socket.shutdown().await?;
                    } else {
                        assert!(
                            payload.is_empty(),
                            "losing address received application bytes"
                        );
                    }
                    Ok::<_, anyhow::Error>(())
                });
            }
            tokio::time::timeout(Duration::from_secs(6), async {
                let (mut socket, mut received) = finish_upstream_tunnel(
                    connected,
                    &upstream,
                    "target.invalid",
                    443,
                    tokio::time::Instant::now() + Duration::from_secs(4),
                )
                .await?;
                assert_eq!(socket.peer_addr()?.port(), expected.port());
                assert_eq!(
                    upstream_address_family(socket.peer_addr()?),
                    upstream_address_family(expected)
                );
                socket.write_all(b"protected-family-payload").await?;
                socket.shutdown().await?;
                socket.read_to_end(&mut received).await?;
                assert_eq!(received, b"\0EARLY\xffprotected-family-payload");
                while let Some(result) = peers.join_next().await {
                    result??;
                }
                Ok::<_, anyhow::Error>(())
            })
            .await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn connect_address_inventory_excludes_duplicates_and_unapproved_routes() -> Result<()> {
        let (listeners, addresses) = address_pool(3).await?;
        let mapped = |address: SocketAddr| match address {
            SocketAddr::V4(ipv4) => SocketAddr::from((ipv4.ip().to_ipv6_mapped(), ipv4.port())),
            _ => unreachable!(),
        };
        let policy = DaemonSocketPolicy::for_firewall(
            None,
            &HashSet::from([addresses[0].ip().to_string(), addresses[1].ip().to_string()]),
        )?;
        let connected = connect_approved_upstream(
            vec![
                addresses[0],
                mapped(addresses[0]),
                addresses[1],
                addresses[1],
                mapped(addresses[1]),
                addresses[2],
            ],
            &policy,
        )
        .await?;
        assert_eq!(connected.socket.peer_addr()?, addresses[0]);
        assert_eq!(connected.alternatives, VecDeque::from([addresses[1]]));
        assert_eq!(connected.mark, 0);
        drop(connected);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listeners[2].accept())
                .await
                .is_err(),
            "unapproved address must not receive a TCP connection"
        );
        Ok(())
    }

    #[tokio::test]
    async fn connect_address_fallback_handles_rejected_and_silent_tcp_winners() -> Result<()> {
        for silent in [false, true] {
            let (listeners, addresses) = address_pool(2).await?;
            let upstream = address_pool_upstream(addresses[0].port());
            let connected =
                connect_approved_upstream(addresses.clone(), &DaemonSocketPolicy::default())
                    .await?;
            assert_eq!(connected.socket.peer_addr()?, addresses[0]);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            tokio::time::timeout(Duration::from_secs(4), async {
                let forward = async {
                    let (mut socket, mut received) = finish_upstream_tunnel(
                        connected,
                        &upstream,
                        "target.invalid",
                        443,
                        deadline,
                    )
                    .await?;
                    assert_eq!(socket.peer_addr()?, addresses[1]);
                    socket.write_all(b"payload").await?;
                    socket.shutdown().await?;
                    socket.read_to_end(&mut received).await?;
                    assert_eq!(received, b"\0EARLY\xffpayload");
                    Ok::<_, anyhow::Error>(())
                };
                let failed = async {
                    let (mut socket, _) = listeners[0].accept().await?;
                    read_address_connect(&mut socket).await?;
                    if !silent {
                        socket
                            .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                            .await?;
                    }
                    let mut extra = Vec::new();
                    socket.read_to_end(&mut extra).await?;
                    assert!(
                        extra.is_empty(),
                        "losing address received application bytes"
                    );
                    Ok::<_, anyhow::Error>(())
                };
                let usable = async {
                    let (mut socket, _) = listeners[1].accept().await?;
                    read_address_connect(&mut socket).await?;
                    socket
                        .write_all(
                            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\n\0EARLY\xff",
                        )
                        .await?;
                    let mut payload = Vec::new();
                    socket.read_to_end(&mut payload).await?;
                    assert_eq!(payload, b"payload");
                    socket.write_all(&payload).await?;
                    socket.shutdown().await?;
                    Ok::<_, anyhow::Error>(())
                };
                tokio::try_join!(forward, failed, usable)?;
                Ok::<_, anyhow::Error>(())
            })
            .await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn connect_address_fallback_keeps_its_deadline_when_the_pool_fits() -> Result<()> {
        // Adding unusable DNS answers must not shorten a usable fallback's
        // CONNECT window when every attempt fits in the bounded socket pool.
        // The two-address control already succeeds; the third/fourth answers
        // previously imposed an unrelated one-second timeout on address two.
        // In the five-address case a rejected peer clears the initial backlog,
        // so the still-usable fallback must also retain its remaining window.
        for count in [2, 3, 4, 5] {
            let (listeners, addresses) = address_pool(count).await?;
            let expected = addresses[1];
            let upstream = address_pool_upstream(addresses[0].port());
            let connected =
                connect_approved_upstream(addresses, &DaemonSocketPolicy::default()).await?;
            let mut peers = JoinSet::new();
            for (index, listener) in listeners.into_iter().enumerate() {
                peers.spawn(async move {
                    let (mut socket, _) = listener.accept().await?;
                    read_address_connect(&mut socket).await?;
                    if index == 1 {
                        tokio::time::sleep(Duration::from_millis(1250)).await;
                        socket
                            .write_all(b"HTTP/1.1 200 Established\r\n\r\n\0EARLY\xff")
                            .await?;
                    } else if count == 5 && index == 2 {
                        socket
                            .write_all(b"HTTP/1.1 502 Unavailable\r\n\r\n")
                            .await?;
                    }
                    let mut payload = Vec::new();
                    socket.read_to_end(&mut payload).await?;
                    if index == 1 {
                        assert_eq!(payload, b"delayed-fallback-payload");
                        socket.write_all(&payload).await?;
                        socket.shutdown().await?;
                    } else {
                        assert!(
                            payload.is_empty(),
                            "losing address received application bytes"
                        );
                    }
                    Ok::<_, anyhow::Error>(())
                });
            }
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            tokio::time::timeout(Duration::from_secs(4), async {
                let (mut socket, mut received) =
                    finish_upstream_tunnel(connected, &upstream, "target.invalid", 443, deadline)
                        .await?;
                assert_eq!(socket.peer_addr()?, expected);
                socket.write_all(b"delayed-fallback-payload").await?;
                socket.shutdown().await?;
                socket.read_to_end(&mut received).await?;
                assert_eq!(received, b"\0EARLY\xffdelayed-fallback-payload");
                while let Some(result) = peers.join_next().await {
                    result??;
                }
                Ok::<_, anyhow::Error>(())
            })
            .await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn proxy_authentication_rejection_does_not_retry_another_dns_address() -> Result<()> {
        let (listeners, addresses) = address_pool(2).await?;
        let upstream = address_pool_upstream(addresses[0].port());
        let connected =
            connect_approved_upstream(addresses, &DaemonSocketPolicy::default()).await?;
        tokio::time::timeout(Duration::from_secs(2), async {
            let rejected = async {
                let error = finish_upstream_tunnel(
                    connected,
                    &upstream,
                    "target.invalid",
                    443,
                    tokio::time::Instant::now() + Duration::from_secs(1),
                )
                .await
                .expect_err("407 must reject this configured proxy");
                assert!(error.is::<ProxyAuthenticationRejected>());
                assert!(!format!("{error:#}").contains("reflected-secret"));
                Ok::<_, anyhow::Error>(())
            };
            let server = async {
                let (mut socket, _) = listeners[0].accept().await?;
                read_address_connect(&mut socket).await?;
                socket
                    .write_all(
                        b"HTTP/1.1 407 reflected-secret\r\nProxy-Authenticate: Negotiate\r\n\r\n",
                    )
                    .await?;
                Ok::<_, anyhow::Error>(())
            };
            tokio::try_join!(rejected, server)?;
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listeners[1].accept())
                .await
                .is_err(),
            "credential rejection must not be retried against a different address"
        );
        Ok(())
    }

    #[tokio::test]
    async fn connect_address_deadline_and_cancellation_close_every_pending_socket() -> Result<()> {
        for cancel in [false, true] {
            let (listeners, addresses) = address_pool(3).await?;
            let upstream = address_pool_upstream(addresses[0].port());
            let connected =
                connect_approved_upstream(addresses, &DaemonSocketPolicy::default()).await?;
            let (started, mut observed) = tokio::sync::mpsc::unbounded_channel();
            let mut peers = JoinSet::new();
            for listener in listeners {
                let started = started.clone();
                peers.spawn(async move {
                    let (mut socket, _) = listener.accept().await?;
                    read_address_connect(&mut socket).await?;
                    started.send(())?;
                    let mut extra = Vec::new();
                    socket.read_to_end(&mut extra).await?;
                    assert!(extra.is_empty(), "unestablished address received payload");
                    Ok::<_, anyhow::Error>(())
                });
            }
            drop(started);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            let mut task = tokio::spawn(async move {
                finish_upstream_tunnel(connected, &upstream, "target.invalid", 443, deadline).await
            });
            for _ in 0..3 {
                assert!(
                    tokio::time::timeout(Duration::from_secs(1), observed.recv())
                        .await?
                        .is_some(),
                    "later CONNECT candidate was starved by a silent TCP winner"
                );
            }
            if cancel {
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
            } else {
                let result = tokio::time::timeout(Duration::from_secs(3), &mut task).await??;
                assert!(is_timeout(&result.unwrap_err()));
            }
            tokio::time::timeout(Duration::from_secs(1), async {
                while let Some(result) = peers.join_next().await {
                    result??;
                }
                Ok::<_, anyhow::Error>(())
            })
            .await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn silent_connect_address_cohort_cannot_hide_a_later_usable_backend() -> Result<()> {
        let (listeners, addresses) = address_pool(5).await?;
        let expected = addresses[4];
        let upstream = address_pool_upstream(addresses[0].port());
        let connected =
            connect_approved_upstream(addresses, &DaemonSocketPolicy::default()).await?;
        let (started, mut observed) = tokio::sync::mpsc::unbounded_channel();
        let mut peers = JoinSet::new();
        for (index, listener) in listeners.into_iter().enumerate() {
            let started = started.clone();
            peers.spawn(async move {
                let (mut socket, _) = listener.accept().await?;
                read_address_connect(&mut socket).await?;
                started.send(index)?;
                if index == 4 {
                    socket
                        .write_all(b"HTTP/1.1 200 Established\r\n\r\n")
                        .await?;
                }
                let mut extra = Vec::new();
                socket.read_to_end(&mut extra).await?;
                assert!(extra.is_empty());
                Ok::<_, anyhow::Error>(())
            });
        }
        drop(started);
        // Production health and configured-proxy failover can wrap the
        // transport's ten-second deadline with a much smaller caller budget.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let (socket, trailer) = tokio::time::timeout(
            Duration::from_secs(2),
            finish_upstream_tunnel(connected, &upstream, "target.invalid", 443, deadline),
        )
        .await??;
        assert_eq!(socket.peer_addr()?, expected);
        assert!(trailer.is_empty());
        drop(socket);
        tokio::time::timeout(Duration::from_secs(1), async {
            while let Some(result) = peers.join_next().await {
                result??;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        let mut indices = Vec::new();
        while let Some(index) = observed.recv().await {
            indices.push(index);
        }
        indices.sort_unstable();
        assert_eq!(indices, [0, 1, 2, 3, 4]);
        Ok(())
    }

    #[tokio::test]
    async fn connect_authorities_preserve_tunnel_payloads() -> Result<()> {
        for (host, authority) in [
            ("2001:db8::1", "[2001:db8::1]:443"),
            ("[2001:db8::1]", "[2001:db8::1]:443"),
            ("192.0.2.1", "192.0.2.1:443"),
            ("target.example", "target.example:443"),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let config = single_proxy_config(listener.local_addr()?);
            let upstream = UpstreamProxy::from_config(&config.proxies[0])?;
            let payload = b"\x00\xfftunnel-payload";
            let client = async {
                let (mut stream, mut received) =
                    try_proxy_connect(&upstream, host, 443, &RetryConfig::default()).await?;
                stream.write_all(payload).await?;
                stream.shutdown().await?;
                stream.read_to_end(&mut received).await?;
                anyhow::ensure!(
                    received.as_slice() == payload,
                    "CONNECT tunnel changed its payload"
                );
                Ok::<_, anyhow::Error>(())
            };
            let server = async {
                let (mut stream, _) = listener.accept().await?;
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).await?;
                    request.push(byte[0]);
                    anyhow::ensure!(
                        request.len() <= 4096,
                        "CONNECT request exceeded fixture cap"
                    );
                }
                let request = String::from_utf8(request)?;
                anyhow::ensure!(
                    request.starts_with(&format!("CONNECT {authority} HTTP/1.1\r\n"))
                        && request
                            .lines()
                            .any(|line| line == format!("Host: {authority}")),
                    "unexpected CONNECT authority: {request:?}"
                );
                stream
                    .write_all(b"HTTP/1.1 200 Established\r\n\r\n")
                    .await?;
                let mut received = Vec::new();
                stream.read_to_end(&mut received).await?;
                anyhow::ensure!(
                    received.as_slice() == payload,
                    "CONNECT upload changed its payload"
                );
                stream.write_all(&received).await?;
                stream.shutdown().await?;
                Ok::<_, anyhow::Error>(())
            };
            tokio::time::timeout(Duration::from_secs(2), async {
                tokio::try_join!(client, server)
            })
            .await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn informational_responses_preserve_the_final_status_and_tunnel_bytes() -> Result<()> {
        let addr = spawn_scripted_proxy(
            &[
                (0, b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early"),
                (10, b" Hints\r\nLink: </asset>\r\n\r"),
                (10, b"\nHTTP/1.1 200 OK\r\n\r\n\x00\xffearly"),
            ],
            false,
        )
        .await;
        let config = single_proxy_config(addr);
        let upstream = UpstreamProxy::from_config(&config.proxies[0])?;
        let (mut socket, mut payload) =
            try_proxy_connect(&upstream, "target.invalid", 443, &RetryConfig::default()).await?;
        tokio::time::timeout(Duration::from_secs(1), socket.read_to_end(&mut payload)).await??;
        assert_eq!(payload, b"\x00\xffearly");
        Ok(())
    }

    /// Pins read_response_head's version/status/cap framing and
    /// try_proxy_connect's 2xx gate and post-header byte preservation.
    #[tokio::test]
    async fn connect_response_table_covers_framing_status_and_header_boundaries() {
        let mut cases = vec![
            ("minimal", b"HTTP/1.1 200\r\n\r\n".to_vec(), true),
            (
                "opaque_text",
                b"HTTP/1.1 200 Caf\xe9\r\nX-Text: \xff\r\n\r\n".to_vec(),
                true,
            ),
            ("bare_lf", b"HTTP/1.1 200\nInjected\r\n\r\n".to_vec(), false),
            ("http10", b"HTTP/1.0 204 No Content\r\n\r\n".to_vec(), true),
            ("last2xx", b"HTTP/1.1 299 OK\r\n\r\n".to_vec(), true),
            (
                "407",
                b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n".to_vec(),
                false,
            ),
            (
                "informational_then_auth_required",
                b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 407\r\n\r\n".to_vec(),
                false,
            ),
            (
                "informational_then_eof",
                b"HTTP/1.1 100 Continue\r\n\r\n".to_vec(),
                false,
            ),
            (
                "unexpected_switch",
                b"HTTP/1.1 101 Switching Protocols\r\n\r\nHTTP/1.1 200\r\n\r\n".to_vec(),
                false,
            ),
            (
                "malformed_informational",
                b"HTTP/1.1 103 Early Hints\r\nbad header\r\n\r\nHTTP/1.1 200\r\n\r\n".to_vec(),
                false,
            ),
            ("502", b"HTTP/1.1 502 Bad Gateway\r\n\r\n".to_vec(), false),
            ("garbage", b"garbage 200\r\n\r\n".to_vec(), false),
            (
                "four_digit_status",
                b"HTTP/1.1 2000\r\n\r\n".to_vec(),
                false,
            ),
            ("invalid_version", b"HTTP/9.0 200\r\n\r\n".to_vec(), false),
            ("invalid_status", b"HTTP/1.1 999\r\n\r\n".to_vec(), false),
            (
                "malformed_header",
                b"HTTP/1.1 200\r\nmissing-colon\r\n\r\n".to_vec(),
                false,
            ),
            (
                "truncated",
                b"HTTP/1.1 200\r\nX: unfinished".to_vec(),
                false,
            ),
        ];
        for (name, size, accepted) in [
            ("exact_cap", CONNECT_HEADER_LIMIT, true),
            ("over_cap_terminated", CONNECT_HEADER_LIMIT + 1, false),
        ] {
            let mut response = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
            response.resize(size - 4, b'x');
            response.extend_from_slice(b"\r\n\r\n");
            cases.push((name, response, accepted));
        }
        for (name, size, accepted) in [
            ("informational_chain_at_cap", CONNECT_HEADER_LIMIT, true),
            (
                "informational_chain_over_cap",
                CONNECT_HEADER_LIMIT + 1,
                false,
            ),
        ] {
            let mut response = b"HTTP/1.1 103 Early Hints\r\nX-Pad: ".to_vec();
            let tail = b"\r\n\r\nHTTP/1.1 200 OK\r\n\r\n";
            response.resize(size - tail.len(), b'x');
            response.extend_from_slice(tail);
            cases.push((name, response, accepted));
        }
        for (name, response, accepted) in cases {
            let addr = spawn_scripted_proxy(&[(0, &response)], false).await;
            let config = single_proxy_config(addr);
            let upstream = UpstreamProxy::from_config(&config.proxies[0]).unwrap();
            let result =
                try_proxy_connect(&upstream, "target.invalid", 443, &RetryConfig::default()).await;
            assert_eq!(
                result.is_ok(),
                accepted,
                "case={name}, error={:?}",
                result.as_ref().err()
            );
            if let Ok((_, early)) = result {
                assert!(early.is_empty(), "case={name}");
            }
        }
        let addr = spawn_scripted_proxy(
            &[
                (0, b"HTTP/1.1 2"),
                (10, b"00 OK\r\nX: value\r\n"),
                (10, b"\r\nEARLY42"),
            ],
            true,
        )
        .await;
        let config = single_proxy_config(addr);
        let upstream = UpstreamProxy::from_config(&config.proxies[0]).unwrap();
        let (mut stream, early) =
            try_proxy_connect(&upstream, "target.invalid", 443, &RetryConfig::default())
                .await
                .unwrap();
        // TCP may place early bytes in the next read, so collect both without
        // treating a packet boundary as part of the HTTP contract.
        let mut received = early;
        while received.len() < 7 {
            let mut bytes = [0; 7];
            let n = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut bytes))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0);
            received.extend_from_slice(&bytes[..n]);
        }
        assert_eq!(received, b"EARLY42");
    }

    #[tokio::test]
    async fn silent_connect_peer_expires_the_shared_total_budget() {
        let addr = spawn_scripted_proxy(&[(30_000, b"HTTP/1.1 200\r\n\r\n")], false).await;
        let config = single_proxy_config(addr);
        let upstream = UpstreamProxy::from_config(&config.proxies[0]).unwrap();
        let result = tokio::time::timeout(
            Duration::from_secs(12),
            try_proxy_connect(&upstream, "target.invalid", 443, &RetryConfig::default()),
        )
        .await
        .expect("establishment must be bounded");
        assert!(result.unwrap_err().is::<tokio::time::error::Elapsed>());
    }

    // A saturated loopback listen queue gives a real pending connect without
    // relying on DNS, external routes, or a particular firewall setup.
    async fn saturated_listener() -> (socket2::Socket, Vec<TcpStream>, SocketAddr) {
        saturated_listener_on(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)).await
    }

    async fn saturated_listener_on(
        ip: std::net::IpAddr,
    ) -> (socket2::Socket, Vec<TcpStream>, SocketAddr) {
        use socket2::{Domain, Protocol, Socket, Type};
        let address = SocketAddr::new(ip, 0);
        let listener = Socket::new(
            Domain::for_address(address),
            Type::STREAM,
            Some(Protocol::TCP),
        )
        .unwrap();
        listener.bind(&address.into()).unwrap();
        listener.listen(1).unwrap();
        let addr = listener.local_addr().unwrap().as_socket().unwrap();
        // Linux permits backlog + one completed handshake.
        let mut queued = Vec::new();
        for _ in 0..2 {
            queued.push(
                tokio::time::timeout(Duration::from_secs(1), TcpStream::connect(addr))
                    .await
                    .unwrap()
                    .unwrap(),
            );
        }
        (listener, queued, addr)
    }

    #[test]
    fn mapped_ipv6_addresses_share_the_ipv4_establishment_family() {
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:1".parse().unwrap();
        let ipv4: SocketAddr = "127.0.0.1:2".parse().unwrap();
        let other_mapped: SocketAddr = "[::ffff:127.0.0.2]:3".parse().unwrap();
        let ipv6: SocketAddr = "[::1]:4".parse().unwrap();
        let other_ipv6: SocketAddr = "[::1]:5".parse().unwrap();
        assert_eq!(
            upstream_address_family(mapped),
            upstream_address_family(ipv4)
        );
        assert_ne!(
            upstream_address_family(mapped),
            upstream_address_family(ipv6)
        );
        assert_eq!(
            interleave_addresses(mapped, [ipv4, other_mapped, ipv6, other_ipv6].into_iter()),
            [mapped, ipv6, ipv4, other_ipv6, other_mapped]
        );
        assert_eq!(
            interleave_addresses(ipv6, [other_ipv6, mapped, ipv4, other_mapped].into_iter()),
            [ipv6, mapped, other_ipv6, ipv4, other_mapped]
        );
    }

    #[test]
    fn upstream_address_order_preserves_resolver_preferences_within_each_family() {
        let addresses: [SocketAddr; 5] = [
            "[::1]:1",
            "[::1]:2",
            "[::1]:3",
            "127.0.0.1:4",
            "127.0.0.1:5",
        ]
        .map(|s| s.parse().unwrap());
        assert_eq!(
            interleave_addresses(addresses[0], addresses[1..].iter().copied()),
            [
                addresses[0],
                addresses[3],
                addresses[1],
                addresses[4],
                addresses[2]
            ]
        );
        assert_eq!(
            interleave_addresses(addresses[3], addresses[..3].iter().copied()),
            [addresses[3], addresses[0], addresses[1], addresses[2]]
        );
    }

    async fn assert_approved_socket_relays(
        mut client: TcpStream,
        listener: &TcpListener,
        payload: &[u8],
    ) -> Result<()> {
        tokio::time::timeout(Duration::from_secs(2), async {
            let (mut server, _) = listener.accept().await?;
            client.write_all(payload).await?;
            let mut received = vec![0; payload.len()];
            server.read_exact(&mut received).await?;
            assert_eq!(received, payload);
            server.write_all(&received).await?;
            let mut echoed = vec![0; payload.len()];
            client.read_exact(&mut echoed).await?;
            assert_eq!(echoed, payload);
            Ok::<_, anyhow::Error>(())
        })
        .await?
    }

    #[tokio::test]
    async fn bounded_resolver_connectors_relay_ipv4_and_ipv6_literals() -> Result<()> {
        let ipv4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let ipv6 = TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0)).await?;
        for (host, listener) in [
            ("127.0.0.1", &ipv4),
            ("::ffff:127.0.0.1", &ipv4),
            ("::1", &ipv6),
        ] {
            let port = listener.local_addr()?.port();
            let upstream =
                tokio::time::timeout(Duration::from_secs(2), connect_daemon_tcp(host, port))
                    .await??;
            assert_approved_socket_relays(upstream, listener, b"resolved upstream socket").await?;
            let direct =
                tokio::time::timeout(Duration::from_secs(2), connect_direct_tcp(host, port))
                    .await??;
            assert_approved_socket_relays(direct, listener, b"resolved direct probe").await?;
            let latency =
                tokio::time::timeout(Duration::from_secs(2), connect_latency_tcp(host, port))
                    .await??;
            assert_approved_socket_relays(latency, listener, b"resolved latency sample").await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn bounded_resolver_connectors_preserve_native_lookup_errors() -> Result<()> {
        // A NUL is rejected by getaddrinfo before any network request.
        for result in [
            connect_daemon_tcp("invalid\0hostname", 443).await,
            connect_direct_tcp("invalid\0hostname", 443).await,
            connect_latency_tcp("invalid\0hostname", 443).await,
        ] {
            let error = result.expect_err("invalid hostname must not produce a socket");
            assert!(error.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::InvalidInput)
            }));
        }
        Ok(())
    }

    #[tokio::test]
    async fn unmarked_upstream_dns_changes_wait_for_an_approved_firewall_generation() -> Result<()>
    {
        let retained = TcpListener::bind("127.0.0.1:0").await?;
        let changed_ip = Ipv4Addr::new(127, 0, 0, 2);
        let changed = TcpListener::bind((changed_ip, 0)).await?;
        let retained_address = retained.local_addr()?;
        let changed_address = changed.local_addr()?;
        let mapped_address =
            SocketAddr::from((changed_ip.to_ipv6_mapped(), changed_address.port()));
        let old_policy = Arc::new(DaemonSocketPolicy::for_firewall(
            None,
            &HashSet::from([retained_address.ip().to_string()]),
        )?);

        // Both representations reach the same IPv4 socket. Neither may emit
        // a SYN when the new address lacks a published upstream exemption.
        for address in [changed_address, mapped_address] {
            let error = tokio::time::timeout(
                Duration::from_secs(1),
                connect_approved_addresses(vec![address], &old_policy),
            )
            .await?
            .unwrap_err();
            assert!(error.to_string().contains("not covered"), "{error:#}");
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(50), changed.accept())
                .await
                .is_err()
        );

        // A changed first DNS answer must not hide a retained usable answer or
        // race an unapproved candidate against it in the parallel dialer.
        let client = tokio::time::timeout(
            Duration::from_secs(1),
            connect_approved_addresses(
                vec![changed_address, mapped_address, retained_address],
                &old_policy,
            ),
        )
        .await??;
        assert_eq!(client.peer_addr()?, retained_address);
        assert_approved_socket_relays(client, &retained, b"retained route").await?;
        assert!(
            tokio::time::timeout(Duration::from_millis(50), changed.accept())
                .await
                .is_err()
        );

        // Once the routing owner has published the enlarged generation, the
        // new address works, including its mapped-IPv6 socket representation.
        // Connections that captured the old immutable policy remain pinned.
        let new_policy = DaemonSocketPolicy::for_firewall(
            None,
            &HashSet::from([
                retained_address.ip().to_string(),
                changed_address.ip().to_string(),
            ]),
        )?;
        let captured_policy = old_policy.clone();
        assert!(
            connect_approved_addresses(vec![changed_address], &captured_policy)
                .await
                .is_err()
        );
        let client = tokio::time::timeout(
            Duration::from_secs(1),
            connect_approved_addresses(vec![mapped_address], &new_policy),
        )
        .await??;
        assert_approved_socket_relays(client, &changed, b"new published route").await?;
        Ok(())
    }

    #[tokio::test]
    async fn native_ipv6_and_standalone_probes_do_not_require_ipv4_exclusions() -> Result<()> {
        let ipv4 = TcpListener::bind("127.0.0.1:0").await?;
        let standalone = DaemonSocketPolicy::default();
        let client = tokio::time::timeout(
            Duration::from_secs(1),
            connect_approved_addresses(vec![ipv4.local_addr()?], &standalone),
        )
        .await??;
        assert_approved_socket_relays(client, &ipv4, b"standalone CLI probe").await?;

        let ipv6 = TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0)).await?;
        let unmarked_daemon = DaemonSocketPolicy::for_firewall(None, &HashSet::new())?;
        let client = tokio::time::timeout(
            Duration::from_secs(1),
            connect_approved_addresses(vec![ipv6.local_addr()?], &unmarked_daemon),
        )
        .await??;
        assert_approved_socket_relays(client, &ipv6, b"native IPv6 upstream").await?;
        Ok(())
    }

    #[test]
    fn firewall_socket_policy_rejects_broad_exclusions_and_preserves_marked_dials() -> Result<()> {
        for invalid in ["0.0.0.0/0", "192.0.2.0/24", "upstream.invalid", "::1"] {
            assert!(
                DaemonSocketPolicy::for_firewall(None, &HashSet::from([invalid.into()])).is_err()
            );
        }
        assert!(DaemonSocketPolicy::for_firewall(Some(0), &HashSet::new()).is_err());
        let unmarked =
            DaemonSocketPolicy::for_firewall(None, &HashSet::from(["192.0.2.10/32".into()]))?;
        assert!(unmarked.permits("192.0.2.10:3128".parse()?));
        assert!(!unmarked.permits("[::ffff:192.0.2.11]:3128".parse()?));
        let marked = DaemonSocketPolicy::for_firewall(Some(DIRECT_BYPASS_MARK), &HashSet::new())?;
        assert!(marked.permits("192.0.2.11:3128".parse()?));
        assert!(marked.permits("[::ffff:192.0.2.11]:3128".parse()?));
        Ok(())
    }

    #[tokio::test]
    async fn stalled_upstream_address_does_not_starve_a_working_address() -> Result<()> {
        let (_full_listener, _queued, stalled) = saturated_listener().await;
        let working = TcpListener::bind("127.0.0.1:0").await?;
        // Every slot is stalled before the usable address gets a turn.
        let candidates = [stalled, stalled, stalled, stalled, working.local_addr()?];
        let mut client = tokio::time::timeout(
            Duration::from_secs(4),
            connect_resolved(&candidates, 0, tcp_deadline()),
        )
        .await??;
        assert_eq!(client.peer_addr()?, working.local_addr()?);
        client.write_all(b"working").await?;
        let (mut server, _) = working.accept().await?;
        let mut received = [0; 7];
        server.read_exact(&mut received).await?;
        assert_eq!(&received, b"working");
        Ok(())
    }

    #[tokio::test]
    async fn repeated_stalled_dns_answers_leave_time_for_a_usable_peer() -> Result<()> {
        let (_full_listener, _queued, stalled) = saturated_listener().await;
        let port = stalled.port();
        let mapped = SocketAddr::from((Ipv4Addr::LOCALHOST.to_ipv6_mapped(), port));
        let working = TcpListener::bind((Ipv4Addr::new(127, 0, 0, 2), port)).await?;
        let mut answers = [mapped, stalled].repeat(12);
        answers.push(working.local_addr()?);
        let connected = tokio::time::timeout(
            Duration::from_secs(2),
            connect_approved_upstream(answers, &DaemonSocketPolicy::default()),
        )
        .await
        .context("duplicate TCP attempts exhausted the connection budget")??;
        assert_eq!(connected.socket.peer_addr()?, working.local_addr()?);
        assert_eq!(connected.alternatives, VecDeque::from([mapped]));
        assert_approved_socket_relays(connected.socket, &working, b"reachable backend").await
    }

    #[tokio::test]
    async fn delayed_preferred_tcp_address_survives_extra_dns_answers() -> Result<()> {
        // The one-address control proves this real TCP endpoint becomes usable
        // within the existing five-second connect budget. Extra silent DNS
        // answers must not shorten that budget to a single four-slot window.
        for candidate_count in [1, 5] {
            let (preferred, queued, address) = saturated_listener().await;
            let mut candidates = vec![address];
            let mut silent_peers = Vec::new();
            for _ in 1..candidate_count {
                let peer = saturated_listener().await;
                candidates.push(peer.2);
                silent_peers.push(peer);
            }

            assert_delayed_tcp_address_connects(
                preferred,
                queued,
                candidates,
                &format!("preferred address with {candidate_count} DNS answers"),
            )
            .await?;
            drop(silent_peers);
        }
        Ok(())
    }

    async fn assert_delayed_tcp_address_connects(
        preferred: socket2::Socket,
        queued: Vec<TcpStream>,
        candidates: Vec<SocketAddr>,
        phase: &str,
    ) -> Result<()> {
        const RELEASE_DELAY: Duration = Duration::from_millis(1500);
        let address = preferred
            .local_addr()?
            .as_socket()
            .context("TCP fixture address")?;
        preferred.set_nonblocking(true)?;
        let preferred = TcpListener::from_std(std::net::TcpListener::from(preferred))?;
        let started = tokio::time::Instant::now();
        let release = async {
            // Fill and rotate the four-socket window before freeing the usable
            // listener's queue. Its original SYN must survive the later dials.
            tokio::time::sleep(RELEASE_DELAY).await;
            for _ in &queued {
                preferred.accept().await?;
            }
            Ok::<_, anyhow::Error>(())
        };
        let policy = DaemonSocketPolicy::default();
        let dial = async {
            let connected = tokio::time::timeout(
                Duration::from_secs(5),
                connect_approved_addresses(candidates, &policy),
            )
            .await
            .with_context(|| format!("TCP attempt lost its connect budget: {phase}"))??;
            anyhow::ensure!(
                started.elapsed() >= RELEASE_DELAY,
                "TCP fixture did not keep the connection pending until queue release: {phase}"
            );
            Ok::<_, anyhow::Error>(connected)
        };
        let (connected, released) = tokio::join!(dial, release);
        released?;
        let client = connected?;
        assert_eq!(client.peer_addr()?, address);
        assert_approved_socket_relays(client, &preferred, b"delayed preferred address").await
    }

    #[tokio::test]
    async fn delayed_ipv4_survives_ipv6_blackholes_and_preceding_ipv4_refusal() -> Result<()> {
        use socket2::{Domain, Protocol, Socket, Type};
        for preceding_refusal in [false, true] {
            let (preferred, queued, address) = saturated_listener().await;
            let mut ipv6_peers = Vec::new();
            for _ in 0..3 {
                ipv6_peers.push(
                    saturated_listener_on(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST))
                        .await,
                );
            }
            let mut ipv4_peers = Vec::new();
            for _ in 0..2 {
                ipv4_peers.push(saturated_listener().await);
            }
            // Reserve an address without listening: the first IPv4 attempt in
            // this control is rejected promptly, promoting the next IPv4 peer.
            let refused = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
            refused.bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())?;
            let mut candidates: Vec<_> = ipv6_peers.iter().map(|peer| peer.2).collect();
            if preceding_refusal {
                candidates.push(
                    refused
                        .local_addr()?
                        .as_socket()
                        .context("refused address")?,
                );
            }
            candidates.push(address);
            candidates.extend(ipv4_peers.iter().map(|peer| peer.2));

            // Production interleaves this family-grouped DNS result. The
            // IPv4 anchor is second initially, or follows a refused address.
            // Retaining only the oldest socket, or blindly the oldest two,
            // loses a usable IPv4 path while the IPv6 attempts stay silent.
            assert_delayed_tcp_address_connects(
                preferred,
                queued,
                candidates,
                if preceding_refusal {
                    "IPv4 successor after refusal with earlier IPv6 blackholes"
                } else {
                    "delayed first IPv4 with earlier IPv6 blackholes"
                },
            )
            .await?;
            drop((ipv6_peers, ipv4_peers, refused));
        }
        Ok(())
    }

    #[tokio::test]
    async fn tcp_retry_exhaustion_preserves_the_connection_refused_cause() -> Result<()> {
        use socket2::{Domain, Protocol, Socket, Type};
        // Reserve an address without listening so every actual connect is
        // refused and another test cannot claim the port between attempts.
        let reserved = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
        reserved.bind(&"127.0.0.1:0".parse::<SocketAddr>()?.into())?;
        let address = reserved.local_addr()?.as_socket().unwrap();
        let mut config = single_proxy_config(address);
        config.proxies[0].id = "tcp-refusal-cause".to_string();
        let upstream = UpstreamProxy::from_config(&config.proxies[0])?;
        let error = tokio::time::timeout(
            Duration::from_secs(3),
            connect_with_retry(
                &upstream,
                &RetryConfig {
                    max_retries: 2,
                    initial_backoff_ms: 10,
                    max_backoff_ms: 20,
                },
                ConnectionPurpose::Forwarding,
                tcp_deadline(),
            ),
        )
        .await
        .context("refused loopback address did not fail promptly")?
        .expect_err("a bound, non-listening socket must refuse connects");
        assert!(error.to_string().contains("after 3 attempts"));
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .map(|source| source.kind()),
            Some(ErrorKind::ConnectionRefused),
            "retry exhaustion must preserve the transport cause: {error:#}"
        );
        assert!(!is_timeout(&error));
        assert_eq!(
            metrics::CONNECTION_RETRIES
                .with_label_values(&["tcp-refusal-cause"])
                .get(),
            2.0
        );
        Ok(())
    }

    #[tokio::test]
    async fn tcp_retry_recovers_after_a_real_connect_timeout() -> Result<()> {
        let (full_listener, queued, address) = saturated_listener().await;
        let mut config = single_proxy_config(address);
        config.proxies[0].id = "tcp-timeout-recovery".to_string();
        config.proxies[0].auth.username = Some("timeout-user".to_string());
        config.proxies[0].auth.password = Some("timeout-password".to_string());
        let upstream = UpstreamProxy::from_config(&config.proxies[0])?;
        let expected_auth = upstream.auth_header();
        let retries = metrics::CONNECTION_RETRIES.with_label_values(&["tcp-timeout-recovery"]);
        let retry_config = RetryConfig::default();
        let establishment =
            try_proxy_connect(&upstream, "timeout-recovery.invalid", 443, &retry_config);
        tokio::pin!(establishment);
        let started = Instant::now();
        // Keep the kernel's accept queue full until the product reports its
        // first retry. Only the five-second application deadline can make
        // progress; the listener never closes or rejects the pending SYN.
        tokio::select! {
            outcome = &mut establishment => {
                let error = outcome.expect_err("a full accept queue must not establish a tunnel");
                return Err(error).context("TCP timeout ended establishment instead of retrying");
            }
            waited = tokio::time::timeout(Duration::from_secs(7), async {
                while retries.get() == 0.0 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }) => {
                waited.context("TCP timeout did not reach the configured retry")?;
            }
        }
        assert!(started.elapsed() >= Duration::from_secs(5));
        full_listener.set_nonblocking(true)?;
        let listener = TcpListener::from_std(std::net::TcpListener::from(full_listener))?;
        for _ in &queued {
            let (socket, _) = listener.accept().await?;
            drop(socket);
        }
        drop(queued);
        let serving = async {
            let (mut socket, _) = listener.accept().await?;
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                socket.read_exact(&mut byte).await?;
                request.push(byte[0]);
            }
            assert!(request.starts_with(b"CONNECT timeout-recovery.invalid:443 HTTP/1.1\r\n"));
            assert!(String::from_utf8(request)?.contains(&expected_auth));
            socket
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nrecovered")
                .await?;
            Ok::<(), anyhow::Error>(())
        };
        // Both futures are owned by this test. A timeout or error drops every
        // pending socket; no detached server or connection task survives it.
        let ((mut socket, mut response), ()) =
            tokio::time::timeout(Duration::from_secs(5), async {
                tokio::try_join!(&mut establishment, serving)
            })
            .await??;
        tokio::time::timeout(Duration::from_secs(1), socket.read_to_end(&mut response)).await??;
        assert_eq!(response, b"recovered");
        assert_eq!(retries.get(), 1.0);
        Ok(())
    }

    #[tokio::test]
    async fn full_tcp_accept_queue_expires_connect_before_the_os_timeout() {
        let (_listener, _queued, addr) = saturated_listener().await;
        let config = single_proxy_config(addr);
        let upstream = UpstreamProxy::from_config(&config.proxies[0]).unwrap();
        let started = Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(7),
            try_proxy_connect(
                &upstream,
                "target.invalid",
                443,
                &RetryConfig {
                    max_retries: 0,
                    ..RetryConfig::default()
                },
            ),
        )
        .await
        .expect("TCP connect must expire before the kernel's SYN retries");
        assert!(result.unwrap_err().is::<tokio::time::error::Elapsed>());
        assert!(started.elapsed() >= Duration::from_secs(5));
    }

    #[tokio::test]
    async fn tcp_retry_timeouts_still_share_the_total_establishment_deadline() {
        let (_listener, _queued, address) = saturated_listener().await;
        let mut config = single_proxy_config(address);
        config.proxies[0].id = "tcp-retry-total-budget".to_string();
        let upstream = UpstreamProxy::from_config(&config.proxies[0]).unwrap();
        let started = Instant::now();
        let error = tokio::time::timeout(
            Duration::from_secs(12),
            try_proxy_connect(&upstream, "target.invalid", 443, &RetryConfig::default()),
        )
        .await
        .expect("configured retries must not multiply the overall CONNECT deadline")
        .expect_err("the accept queue stays full throughout every attempt");
        assert!(is_timeout(&error), "{error:#}");
        assert!(started.elapsed() >= Duration::from_secs(10));
        assert_eq!(
            metrics::CONNECTION_RETRIES
                .with_label_values(&["tcp-retry-total-budget"])
                .get(),
            1.0
        );
    }

    #[test]
    fn test_transient_error_by_error_kind() {
        // Transient errors should return true
        assert!(is_transient_accept_error(&Error::new(
            ErrorKind::ConnectionReset,
            "test"
        )));
        assert!(is_transient_accept_error(&Error::new(
            ErrorKind::ConnectionAborted,
            "test"
        )));
        assert!(is_transient_accept_error(&Error::new(
            ErrorKind::Interrupted,
            "test"
        )));
        assert!(is_transient_accept_error(&Error::new(
            ErrorKind::WouldBlock,
            "test"
        )));
    }

    #[test]
    fn test_transient_error_by_os_code() {
        // Linux-specific transient errors (by OS code)
        assert!(is_transient_accept_error(&Error::from_raw_os_error(24))); // EMFILE
        assert!(is_transient_accept_error(&Error::from_raw_os_error(23))); // ENFILE
        assert!(is_transient_accept_error(&Error::from_raw_os_error(103))); // ECONNABORTED
        assert!(is_transient_accept_error(&Error::from_raw_os_error(105))); // ENOBUFS
        assert!(is_transient_accept_error(&Error::from_raw_os_error(12))); // ENOMEM
    }

    #[test]
    fn pending_client_network_errors_do_not_terminate_the_listener() {
        for code in [
            libc::ENETDOWN,
            libc::EPROTO,
            libc::ENOPROTOOPT,
            libc::EHOSTDOWN,
            libc::EHOSTUNREACH,
            libc::EOPNOTSUPP,
            libc::ENETUNREACH,
        ] {
            let err = Error::from_raw_os_error(code);
            assert!(is_transient_accept_error(&err), "{err}");
        }
        assert!(!is_transient_accept_error(&Error::from_raw_os_error(
            libc::EBADF
        )));
    }

    #[tokio::test]
    async fn shutdown_cancels_admission_while_configuration_is_locked() -> Result<()> {
        for explicit_deadline in [true, false] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let addr = listener.local_addr()?;
            let runtime = Arc::new(RuntimeState::new(None));
            let gate = runtime.configuration_gate();
            let _publisher = gate.write().await;
            let references_before_admission = Arc::strong_count(&gate);
            let (_config, config_rx) = tokio::sync::watch::channel(Arc::new(AppConfig::default()));
            let (shutdown, shutdown_rx) = tokio::sync::watch::channel(None);
            let daemon = tokio::spawn(run_proxy_with_load_balancing(
                listener,
                config_rx,
                Arc::new(StateStore::new_for_testing()),
                runtime,
                Arc::new(LoadBalancer::new()),
                shutdown_rx,
            ));
            let mut client = TcpStream::connect(addr).await?;
            // The owned read-lock future holds a reference only after accept.
            tokio::time::timeout(Duration::from_secs(2), async {
                while Arc::strong_count(&gate) == references_before_admission {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .context("connection never reached the locked admission gate")?;
            if explicit_deadline {
                shutdown.send(Some(tokio::time::Instant::now()))?;
            }
            drop(shutdown);
            tokio::time::timeout(Duration::from_secs(2), daemon).await???;
            assert_eq!(client.read(&mut [0u8; 1]).await?, 0);
            assert!(TcpStream::connect(addr).await.is_err());
        }
        Ok(())
    }

    #[test]
    fn test_fatal_errors_not_transient() {
        // Fatal errors should return false
        assert!(!is_transient_accept_error(&Error::new(
            ErrorKind::AddrInUse,
            "test"
        )));
        assert!(!is_transient_accept_error(&Error::new(
            ErrorKind::PermissionDenied,
            "test"
        )));
        assert!(!is_transient_accept_error(&Error::new(
            ErrorKind::NotFound,
            "test"
        )));
        assert!(!is_transient_accept_error(&Error::from_raw_os_error(98))); // EADDRINUSE
        assert!(!is_transient_accept_error(&Error::from_raw_os_error(13))); // EACCES
    }

    #[test]
    fn test_backoff_exponential_growth() {
        let mut backoff = AcceptBackoff::new();

        // First error returns 10ms
        assert_eq!(backoff.record_error().as_millis(), 10);
        assert_eq!(backoff.consecutive_errors, 1);

        // Doubles each time
        assert_eq!(backoff.record_error().as_millis(), 20);
        assert_eq!(backoff.record_error().as_millis(), 40);
        assert_eq!(backoff.record_error().as_millis(), 80);
        assert_eq!(backoff.record_error().as_millis(), 160);
    }

    #[test]
    fn test_backoff_max_cap() {
        let mut backoff = AcceptBackoff::new();

        // Run many iterations to ensure we hit the cap
        for _ in 0..20 {
            backoff.record_error();
        }

        // Should be capped at 5000ms
        assert!(backoff.current_ms <= 5000);

        // Next error should still be capped
        let delay = backoff.record_error();
        assert_eq!(delay.as_millis(), 5000);
    }

    #[test]
    fn test_backoff_reset_on_success() {
        let mut backoff = AcceptBackoff::new();

        // Accumulate some errors
        backoff.record_error();
        backoff.record_error();
        backoff.record_error();
        assert!(backoff.current_ms > 10);
        assert_eq!(backoff.consecutive_errors, 3);

        // Success should reset
        backoff.record_success();
        assert_eq!(backoff.current_ms, 10);
        assert_eq!(backoff.consecutive_errors, 0);
    }

    #[test]
    fn test_backoff_exact_sequence() {
        let mut backoff = AcceptBackoff::new();

        let expected_sequence = [10, 20, 40, 80, 160, 320, 640, 1280, 2560, 5000, 5000];

        for (i, expected_ms) in expected_sequence.iter().enumerate() {
            let delay = backoff.record_error();
            assert_eq!(
                delay.as_millis(),
                *expected_ms as u128,
                "Mismatch at iteration {i}"
            );
        }
    }

    // Degradation policy unit tests

    #[tokio::test]
    async fn test_handle_degradation_returns_none_when_not_degraded() {
        use crate::config::{AppConfig, DegradationPolicy, Settings};

        // Create a config with try_all policy
        let mut config = AppConfig {
            settings: Settings {
                degradation_policy: DegradationPolicy::TryAll,
                ..Settings::default()
            },
            ..AppConfig::default()
        };
        config.settings.degradation_delay_secs = 10; // Long delay

        // Create StateStore using test constructor
        let state = crate::state::StateStore::new_for_testing();

        // Create RuntimeState that is NOT degraded
        let runtime = RuntimeState::new(Some("proxy-a".to_string()));
        // Don't call update_degradation_state, so is_degraded() returns false

        let retry_config = RetryConfig::default();

        let result =
            handle_degradation(&config, &state, &runtime, "example.com", 443, &retry_config).await;

        assert!(result.is_ok());
        assert!(result.unwrap().is_none()); // None means "within delay period"
    }

    #[tokio::test]
    async fn test_handle_degradation_fail_closed_returns_error() {
        use crate::config::{AppConfig, DegradationPolicy, Settings};

        // Create a config with fail_closed policy
        let mut config = AppConfig {
            settings: Settings {
                degradation_policy: DegradationPolicy::FailClosed,
                ..Settings::default()
            },
            ..AppConfig::default()
        };
        config.settings.degradation_delay_secs = 0; // Immediate

        // Create StateStore using test constructor
        let state = crate::state::StateStore::new_for_testing();

        // Create RuntimeState that IS degraded
        let runtime = RuntimeState::new(Some("proxy-a".to_string()));
        // Trigger degradation with empty healthy list and 0 delay
        let empty: Vec<String> = vec![];
        runtime.update_degradation_state(&empty, 0).await;
        assert!(runtime.is_degraded().await); // Verify it's degraded

        let retry_config = RetryConfig::default();

        let result =
            handle_degradation(&config, &state, &runtime, "example.com", 443, &retry_config).await;

        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("fail_closed"));
    }

    #[tokio::test]
    async fn test_handle_degradation_direct_requires_opt_in() {
        use crate::config::{AppConfig, DegradationPolicy, Settings};

        // Create a config with direct policy but NOT allowing direct fallback
        let config = AppConfig {
            settings: Settings {
                degradation_policy: DegradationPolicy::Direct,
                allow_direct_fallback: false, // Not allowed
                degradation_delay_secs: 0,
                ..Settings::default()
            },
            ..AppConfig::default()
        };

        // Create StateStore using test constructor
        let state = crate::state::StateStore::new_for_testing();

        // Create RuntimeState that IS degraded
        let runtime = RuntimeState::new(Some("proxy-a".to_string()));
        let empty: Vec<String> = vec![];
        runtime.update_degradation_state(&empty, 0).await;

        let retry_config = RetryConfig::default();

        let result =
            handle_degradation(&config, &state, &runtime, "example.com", 443, &retry_config).await;

        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("allow_direct_fallback"));
    }

    #[tokio::test]
    async fn test_handle_degradation_direct_refused_without_self_exemption_when_firewall_live() {
        use crate::config::{AppConfig, DegradationPolicy, Settings};

        let config = AppConfig {
            settings: Settings {
                degradation_policy: DegradationPolicy::Direct,
                allow_direct_fallback: true,
                degradation_delay_secs: 0,
                ..Settings::default()
            },
            ..AppConfig::default()
        };
        let state = crate::state::StateStore::new_for_testing();

        // Firewall is live but no self-exemption mark could be installed:
        // a direct connect would be re-redirected into the daemon (loop).
        let runtime = RuntimeState::new(Some("proxy-a".to_string()));
        runtime.set_firewall_context(true, None).await;
        let empty: Vec<String> = vec![];
        runtime.update_degradation_state(&empty, 0).await;

        let retry_config = RetryConfig::default();
        let result =
            handle_degradation(&config, &state, &runtime, "example.com", 443, &retry_config).await;

        let err = result.expect_err("direct fallback must be refused without self-exemption");
        assert!(
            err.to_string().contains("self-exemption"),
            "error should name the missing self-exemption, got: {err}"
        );
    }

    #[test]
    fn test_upstream_proxy_from_config() {
        use crate::config::{ProxyAuth, ProxyConfig};

        let proxy_cfg = ProxyConfig {
            id: "test-proxy".to_string(),
            url: "http://proxy.example.com:8080".to_string(),
            auth: ProxyAuth::default(),
            priority: Some(1),
            health_check_url: None,
            weight: 100,
        };

        let upstream = UpstreamProxy::from_config(&proxy_cfg).expect("should parse");
        assert_eq!(upstream.id, "test-proxy");
        assert_eq!(upstream.host, "proxy.example.com");
        assert_eq!(upstream.port, 8080);
        assert!(upstream.username.is_none());
        assert!(upstream.password.is_none());
    }

    #[test]
    fn test_upstream_proxy_from_config_with_auth() {
        use crate::config::{ProxyAuth, ProxyConfig};

        let proxy_cfg = ProxyConfig {
            id: "auth-proxy".to_string(),
            url: "http://secure.example.com:3128".to_string(),
            auth: ProxyAuth {
                username: Some("user".to_string()),
                password: Some("pass".to_string()),
                username_env: None,
                password_env: None,
            },
            priority: Some(1),
            health_check_url: None,
            weight: 100,
        };

        let upstream = UpstreamProxy::from_config(&proxy_cfg).expect("should parse");
        assert_eq!(upstream.id, "auth-proxy");
        assert_eq!(upstream.host, "secure.example.com");
        assert_eq!(upstream.port, 3128);
        assert_eq!(upstream.username, Some("user".to_string()));
        assert_eq!(upstream.password, Some("pass".to_string()));
    }

    #[test]
    fn test_connection_guard_tracks_metrics() {
        // Create a guard
        let guard = ConnectionGuard::new("test-proxy".to_string());
        assert_eq!(guard.proxy_id, "test-proxy");
        // Guard drop happens at end of scope - metrics are recorded
        // (Actual metrics testing would require checking prometheus counters)
    }

    // Additional degradation policy unit tests

    #[tokio::test]
    async fn test_handle_degradation_try_all_with_no_proxies() {
        use crate::config::{AppConfig, DegradationPolicy, Settings};

        // Create a config with try_all policy but NO proxies configured
        let config = AppConfig {
            settings: Settings {
                degradation_policy: DegradationPolicy::TryAll,
                degradation_delay_secs: 0,
                ..Settings::default()
            },
            proxies: vec![], // No proxies
            ..AppConfig::default()
        };

        let state = crate::state::StateStore::new_for_testing();

        let runtime = RuntimeState::new(None);
        let empty: Vec<String> = vec![];
        runtime.update_degradation_state(&empty, 0).await;
        assert!(runtime.is_degraded().await);

        let retry_config = RetryConfig::default();

        let result =
            handle_degradation(&config, &state, &runtime, "example.com", 443, &retry_config).await;

        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("No proxies"));
    }

    #[tokio::test]
    async fn test_handle_degradation_use_last_with_no_history() {
        use crate::config::{AppConfig, DegradationPolicy, ProxyAuth, ProxyConfig, Settings};

        // Create a config with use_last policy
        let config = AppConfig {
            settings: Settings {
                degradation_policy: DegradationPolicy::UseLast,
                degradation_delay_secs: 0,
                ..Settings::default()
            },
            proxies: vec![
                ProxyConfig {
                    id: "proxy-a".to_string(),
                    url: "http://proxy-a.invalid:8080".to_string(), // Non-routable for test
                    auth: ProxyAuth::default(),
                    priority: Some(1),
                    health_check_url: None,
                    weight: 100,
                },
                ProxyConfig {
                    id: "proxy-b".to_string(),
                    url: "http://proxy-b.invalid:8080".to_string(),
                    auth: ProxyAuth::default(),
                    priority: Some(2),
                    health_check_url: None,
                    weight: 100,
                },
            ],
            ..AppConfig::default()
        };

        // StateStore with NO last_healthy_proxy recorded
        let state = crate::state::StateStore::new_for_testing();
        // Don't record any health checks, so get_last_healthy_proxy returns None

        let runtime = RuntimeState::new(Some("proxy-a".to_string()));
        let empty: Vec<String> = vec![];
        runtime.update_degradation_state(&empty, 0).await;

        let retry_config = RetryConfig::default();

        // Call handle_degradation - use_last should fail since no proxy was ever healthy
        let result =
            handle_degradation(&config, &state, &runtime, "example.com", 443, &retry_config).await;

        // Should fail because we can't connect to the invalid proxies
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_handle_degradation_zero_delay_activates_immediately() {
        use crate::config::{AppConfig, DegradationPolicy, Settings};

        // Create a config with fail_closed policy and ZERO delay
        let config = AppConfig {
            settings: Settings {
                degradation_policy: DegradationPolicy::FailClosed,
                degradation_delay_secs: 0, // Immediate activation
                ..Settings::default()
            },
            ..AppConfig::default()
        };

        let state = crate::state::StateStore::new_for_testing();

        let runtime = RuntimeState::new(Some("proxy-a".to_string()));

        // With zero delay, update_degradation_state should immediately activate
        let empty: Vec<String> = vec![];
        runtime.update_degradation_state(&empty, 0).await;

        // Verify degradation is active
        assert!(runtime.is_degraded().await);

        let retry_config = RetryConfig::default();

        let result =
            handle_degradation(&config, &state, &runtime, "example.com", 443, &retry_config).await;

        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("fail_closed"));
    }

    #[tokio::test]
    async fn test_degradation_policy_routing() {
        use crate::config::DegradationPolicy;

        // Test that each policy variant is distinct and recognized
        let policies = [
            DegradationPolicy::FailClosed,
            DegradationPolicy::TryAll,
            DegradationPolicy::UseLast,
            DegradationPolicy::Direct,
        ];

        for policy in policies {
            match policy {
                DegradationPolicy::FailClosed => {
                    assert_eq!(format!("{:?}", policy), "FailClosed");
                }
                DegradationPolicy::TryAll => {
                    assert_eq!(format!("{:?}", policy), "TryAll");
                }
                DegradationPolicy::UseLast => {
                    assert_eq!(format!("{:?}", policy), "UseLast");
                }
                DegradationPolicy::Direct => {
                    assert_eq!(format!("{:?}", policy), "Direct");
                }
            }
        }
    }

    #[tokio::test]
    async fn test_use_last_proxy_forwards_trailer_after_2xx() {
        // REGRESSION: early data the proxy pipelined after the 2xx CONNECT
        // response must reach the client byte-exact before the tunnel phase.
        // With the old code (trailer discarded) this test fails because the
        // client would never receive EARLY42.
        let proxy_addr = spawn_scripted_proxy(
            &[(
                0,
                &b"HTTP/1.1 200 Connection established\r\n\r\nEARLY42"[..],
            )],
            true,
        )
        .await;
        let config = single_proxy_config(proxy_addr);
        let state = crate::state::StateStore::new_for_testing();
        state
            .record_health_check("fake-proxy", true, None, None, 1)
            .await;

        let retry_config = RetryConfig::default();
        let (mut client, mut client_peer) = loopback_pair().await;

        let result = use_last_proxy(&config, &state, "example.com", 443, &retry_config).await;

        let (_upstream_socket, proxy_id, _upstream, trailer) =
            result.expect("use_last_proxy should succeed");
        assert_eq!(proxy_id, "fake-proxy");
        forward_trailer_to_client(&mut client, &trailer)
            .await
            .expect("deliver committed tunnel bytes");

        let mut buf = [0u8; b"EARLY42".len()];
        tokio::time::timeout(Duration::from_secs(5), client_peer.read_exact(&mut buf))
            .await
            .expect("timely trailer delivery")
            .expect("peer read");
        assert_eq!(&buf, b"EARLY42");

        // Nothing else was pipelined: a further read must stay empty.
        let mut extra = [0u8; 1];
        match tokio::time::timeout(Duration::from_millis(150), client_peer.read(&mut extra)).await {
            Err(_) | Ok(Ok(0)) => {} // timed out or EOF: no extra bytes
            // ubs:ignore[rust.ownership.panic-macro] — regression assertion rejects duplicated trailer bytes.
            Ok(Ok(n)) => panic!("unexpected extra bytes after trailer: {n}"),
            // ubs:ignore[rust.ownership.panic-macro] — regression assertion fails on an unexpected transport error.
            Ok(Err(e)) => panic!("unexpected peer read error after trailer: {e}"),
        }
    }

    #[tokio::test]
    async fn degradation_accepts_successful_connect_without_early_bytes() {
        for use_last in [false, true] {
            let proxy_addr = spawn_scripted_proxy(
                &[(0, &b"HTTP/1.1 200 Connection established\r\n\r\n"[..])],
                true,
            )
            .await;
            let config = single_proxy_config(proxy_addr);
            let state = StateStore::new_for_testing();
            state
                .record_health_check("fake-proxy", true, None, None, 1)
                .await;
            let retry_config = RetryConfig::default();
            let (mut client, mut client_peer) = loopback_pair().await;
            let result = if use_last {
                use_last_proxy(&config, &state, "example.com", 443, &retry_config).await
            } else {
                try_all_proxies(&config, "example.com", 443, &retry_config).await
            };
            let (_socket, id, _, trailer) =
                result.expect("ordinary CONNECT without early data must succeed");
            assert_eq!(id, "fake-proxy");
            assert!(trailer.is_empty());
            forward_trailer_to_client(&mut client, &trailer)
                .await
                .expect("empty committed trailer");
            let mut bytes = [0; 1];
            assert!(
                tokio::time::timeout(Duration::from_millis(50), client_peer.read(&mut bytes),)
                    .await
                    .is_err(),
                "empty trailer must not invent bytes or close the client"
            );
        }
    }

    #[tokio::test]
    async fn test_407_yields_err_and_zero_trailer_bytes() {
        // NEGATIVE CONTROL: non-2xx CONNECT response yields Err and writes zero
        // bytes to the client stream, even though the proxy sent trailing bytes.
        let proxy_addr = spawn_scripted_proxy(
            &[(
                0,
                &b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\nDENIED!"[..],
            )],
            false,
        )
        .await;
        let config = single_proxy_config(proxy_addr);
        let state = crate::state::StateStore::new_for_testing();
        state
            .record_health_check("fake-proxy", true, None, None, 1)
            .await;

        let retry_config = RetryConfig::default();
        let (mut client, mut client_peer) = loopback_pair().await;

        let result = use_last_proxy(&config, &state, "example.com", 443, &retry_config).await;

        if let Ok((_, _, _, trailer)) = &result {
            forward_trailer_to_client(&mut client, trailer)
                .await
                .expect("deliver any incorrectly accepted tunnel bytes");
        }
        assert!(
            result.is_err(),
            "407 CONNECT response must fail the attempt"
        );

        // Client received nothing at all.
        let mut probe = [0u8; 1];
        match tokio::time::timeout(Duration::from_millis(150), client_peer.read(&mut probe)).await {
            Err(_) => {} // timed out: zero bytes delivered
            // ubs:ignore[rust.ownership.panic-macro] — planted negative fails if rejected CONNECT leaks bytes.
            Ok(Ok(n)) => panic!("client must receive zero bytes on failed CONNECT, got {n}"),
            // ubs:ignore[rust.ownership.panic-macro] — test assertion rejects an unexpected transport error.
            Ok(Err(e)) => panic!("unexpected peer read error on failed CONNECT: {e}"),
        }
    }

    #[tokio::test]
    async fn test_try_all_proxy_header_split_across_reads_forwards_trailer() {
        // Header split across multiple small reads must still parse and forward
        // its post-header bytes through try_all_proxies.
        let proxy_addr = spawn_scripted_proxy(
            &[
                (10, &b"HTTP/1.1 200 Connec"[..]),
                (10, &b"tion established\r\n"[..]),
                (20, &b"\r\nEARLY77"[..]),
            ],
            true,
        )
        .await;

        let config = single_proxy_config(proxy_addr);

        let retry_config = RetryConfig::default();
        let (mut client, mut client_peer) = loopback_pair().await;

        let result = try_all_proxies(&config, "example.com", 443, &retry_config).await;

        let (_upstream_socket, proxy_id, _upstream, trailer) =
            result.expect("try_all_proxies should succeed");
        assert_eq!(proxy_id, "fake-proxy");
        forward_trailer_to_client(&mut client, &trailer)
            .await
            .expect("deliver committed tunnel bytes");

        let mut buf = [0u8; b"EARLY77".len()];
        tokio::time::timeout(Duration::from_secs(5), client_peer.read_exact(&mut buf))
            .await
            .expect("timely trailer delivery")
            .expect("peer read");
        assert_eq!(&buf, b"EARLY77");
    }

    #[tokio::test]
    async fn test_degradation_respects_delay_before_activation() {
        use crate::config::{AppConfig, DegradationPolicy, Settings};

        // Create a config with a non-zero delay
        let config = AppConfig {
            settings: Settings {
                degradation_policy: DegradationPolicy::FailClosed,
                degradation_delay_secs: 60, // Long delay
                ..Settings::default()
            },
            ..AppConfig::default()
        };

        let state = crate::state::StateStore::new_for_testing();

        let runtime = RuntimeState::new(Some("proxy-a".to_string()));

        // Mark all unhealthy but delay hasn't elapsed
        let empty: Vec<String> = vec![];
        runtime.update_degradation_state(&empty, 60).await;

        // Should NOT be degraded yet
        assert!(!runtime.is_degraded().await);

        let retry_config = RetryConfig::default();

        let result =
            handle_degradation(&config, &state, &runtime, "example.com", 443, &retry_config).await;

        assert!(result.is_ok());
        assert!(result.unwrap().is_none()); // None = within delay period
    }

    #[tokio::test]
    async fn test_degradation_recovery_clears_degraded_state() {
        let runtime = RuntimeState::new(Some("proxy-a".to_string()));

        // Trigger degradation
        let empty: Vec<String> = vec![];
        runtime.update_degradation_state(&empty, 0).await;
        assert!(runtime.is_degraded().await);

        // Recovery - a proxy becomes healthy
        let healthy = vec!["proxy-a".to_string()];
        runtime.update_degradation_state(&healthy, 0).await;

        // Should no longer be degraded
        assert!(!runtime.is_degraded().await);
    }

    #[tokio::test]
    async fn test_degradation_status_tracking() {
        let runtime = RuntimeState::new(Some("proxy-a".to_string()));

        // Initially no degradation status
        let status = runtime.get_degradation_status().await;
        assert!(status.is_none());

        // After all unhealthy with delay, should have status but not active
        let empty: Vec<String> = vec![];
        runtime.update_degradation_state(&empty, 60).await;
        let status = runtime.get_degradation_status().await;
        assert!(status.is_some());
        let status = status.unwrap();
        assert!(!status.active); // Not yet active (delay not elapsed)
                                 // unhealthy_since is a DateTime, not Option - if we have DegradationStatus, tracking has started
        let _ = status.unhealthy_since; // Verify it's accessible (tracking started)
    }

    #[test]
    fn test_retry_config_default_values() {
        let config = RetryConfig::default();

        assert_eq!(config.max_retries, 3);
        assert_eq!(config.initial_backoff_ms, 100);
        assert_eq!(config.max_backoff_ms, 5000);
    }
}
