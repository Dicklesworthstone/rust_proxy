use crate::config::{AppConfig, HealthCheckTarget, ProxyConfig};
use crate::load_balancer::excludes_zero_weight;
use crate::metrics;
use crate::proxy::{
    connect_proxy_on_socket, connect_proxy_on_transport, probe_upstream_addresses,
    read_response_head_with_headers, upgrade_proxy_socket_with_config, ProxyAuthenticationRejected,
    ResponseHead, UpstreamProxy, UpstreamStream,
};
use crate::state::{HealthStatus, RuntimeState, StateStore};
use anyhow::{Context, Result};
use futures::{stream, FutureExt, StreamExt};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::Instant;

/// Bound simultaneous sockets without letting a silent proxy delay its peers.
pub(crate) const MAX_CONCURRENT_HEALTH_CHECKS: usize = 32;

// Local DNS contention must not spin the scheduler or wait a full health
// interval before trying an endpoint that never received a resolver worker.
const DEFERRED_HEALTH_RETRY: Duration = Duration::from_secs(1);

// Health endpoints should be small. Bound bytes drained, including chunk
// framing, without buffering a whole response or extending the probe deadline.
const MAX_HEALTH_BODY_BYTES: u64 = 1024 * 1024;
const MAX_HEALTH_BODY_LINE_BYTES: u64 = 8192;

const NATIVE_TRUST_RETRY: Duration = Duration::from_secs(5);

type HealthTlsConfig = futures::future::Shared<
    futures::future::BoxFuture<
        'static,
        std::result::Result<Arc<tokio_rustls::rustls::ClientConfig>, (Instant, String)>,
    >,
>;
static HEALTH_TLS_CONFIG: parking_lot::Mutex<Option<HealthTlsConfig>> =
    parking_lot::Mutex::new(None);

fn start_native_tls_load() -> HealthTlsConfig {
    let task = tokio::task::spawn_blocking(|| {
        let native = rustls_native_certs::load_native_certs();
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        // System bundles can contain legacy or malformed certificates alongside
        // valid trust anchors. One unusable entry must not disable every HTTPS
        // upstream and origin for the lifetime of the process.
        let (accepted, skipped) = roots.add_parsable_certificates(native.certs);
        if skipped > 0 || !native.errors.is_empty() {
            tracing::warn!(
                accepted,
                skipped,
                load_errors = native.errors.len(),
                "Some native TLS trust entries could not be loaded"
            );
        }
        if roots.is_empty() {
            return Err((
                Instant::now(),
                "No usable native TLS certificates available".to_owned(),
            ));
        }
        Ok(Arc::new(
            tokio_rustls::rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ))
    });
    async move {
        task.await.map_err(|error| {
            (
                Instant::now(),
                format!("Native TLS trust loader failed: {error}"),
            )
        })?
    }
    .boxed()
    .shared()
}

/// Forwarding, health checks and diagnostics share one native reader. A
/// canceled waiter leaves it available for the next caller. Cache a verified
/// configuration for the process lifetime and retry failed loads on demand.
pub(crate) async fn native_tls_config() -> Result<Arc<tokio_rustls::rustls::ClientConfig>> {
    loop {
        let attempt = {
            let mut cached = HEALTH_TLS_CONFIG.lock();
            if matches!(
                cached.as_ref().and_then(HealthTlsConfig::peek),
                Some(Err((failed, _))) if failed.elapsed() >= NATIVE_TRUST_RETRY
            ) {
                *cached = None;
            }
            cached.get_or_insert_with(start_native_tls_load).clone()
        };
        match attempt.await {
            Ok(config) => return Ok(config),
            Err((failed, reason)) if failed.elapsed() < NATIVE_TRUST_RETRY => {
                return Err(anyhow::Error::msg(reason));
            }
            // An abandoned reader can finish during a period without requests.
            // Its next observer polls the expired failure, then adopts the retry.
            Err(_) => continue,
        }
    }
}

/// Classify the underlying observation before formatting its diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeOutcome {
    Success,
    AuthRequired,
    Timeout,
    /// Local resolver capacity prevented an endpoint observation.
    Deferred,
    ConnectFailure,
}

impl ProbeOutcome {
    pub fn label(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::AuthRequired => "auth_required",
            Self::Timeout => "timeout",
            Self::Deferred => "deferred",
            Self::ConnectFailure => "connect_failure",
        }
    }

    fn from_error(error: &anyhow::Error) -> Self {
        if error.is::<ProxyAuthenticationRejected>() {
            Self::AuthRequired
        } else if error.is::<crate::dns::ProbeDnsCapacityUnavailable>() {
            Self::Deferred
        } else if crate::proxy::is_timeout(error) {
            Self::Timeout
        } else {
            Self::ConnectFailure
        }
    }
}

impl serde::Serialize for ProbeOutcome {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.label())
    }
}

/// Result of a health check
pub struct HealthCheckResult {
    pub outcome: ProbeOutcome,
    pub latency_ms: f64,
    pub failure_reason: Option<String>,
}

impl HealthCheckResult {
    fn proxy_error(error: anyhow::Error, latency_ms: f64) -> Self {
        let outcome = ProbeOutcome::from_error(&error);
        Self {
            outcome,
            latency_ms,
            failure_reason: Some(if outcome == ProbeOutcome::Timeout {
                "Connection timeout".to_owned()
            } else {
                format!("{error:#}")
            }),
        }
    }

    pub fn success(&self) -> bool {
        self.outcome == ProbeOutcome::Success
    }

    pub fn deferred(&self) -> bool {
        self.outcome == ProbeOutcome::Deferred
    }
}

/// Perform a health check on a single proxy by testing TCP connectivity
/// and HTTP CONNECT or GET capability based on the configured target
pub async fn check_proxy_health(
    proxy: &ProxyConfig,
    timeout_ms: u64,
    target: &HealthCheckTarget,
) -> HealthCheckResult {
    // Health may request a shorter deadline, never a larger transport budget.
    let timeout_dur = Duration::from_millis(timeout_ms.min(10_000));
    let start = Instant::now();
    let deadline = start + timeout_dur;

    let upstream = match UpstreamProxy::from_config(proxy) {
        Ok(upstream) => upstream,
        Err(e) => {
            return HealthCheckResult {
                outcome: ProbeOutcome::ConnectFailure,
                latency_ms: start.elapsed().as_millis() as f64,
                failure_reason: Some(e.to_string()),
            };
        }
    };

    let target = match proxy.health_target(target) {
        Ok(target) => target,
        Err(e) => {
            return HealthCheckResult {
                outcome: ProbeOutcome::ConnectFailure,
                latency_ms: start.elapsed().as_millis() as f64,
                failure_reason: Some(e.to_string()),
            }
        }
    };
    let result = tokio::time::timeout_at(
        deadline,
        check_proxy_with_target(&upstream, &target, deadline),
    )
    .await;
    let latency_ms = start.elapsed().as_millis() as f64;

    match result {
        Ok(Ok(())) => HealthCheckResult {
            outcome: ProbeOutcome::Success,
            latency_ms,
            failure_reason: None,
        },
        Ok(Err(e)) => HealthCheckResult::proxy_error(e, latency_ms),
        Err(_) => HealthCheckResult {
            outcome: ProbeOutcome::Timeout,
            latency_ms,
            failure_reason: Some("Connection timeout".to_string()),
        },
    }
}

/// Probe the configured health check target DIRECTLY (no proxy).
///
/// Supplemental evidence for `check --validate-health-target`, separate from
/// its authenticated probes through configured proxies. A direct connection
/// failure does not establish whether a proxy can reach the target; a direct
/// success does not prove that a proxy's authentication or GET check works.
///
/// `Connect` targets get a plain TCP connect. `Get` URLs get a
/// transport-level connect to the URL's host/port (TLS is not negotiated) —
/// enough to answer "is anything listening there".
pub async fn check_target_reachable(
    timeout_ms: u64,
    target: &HealthCheckTarget,
) -> HealthCheckResult {
    let timeout_dur = Duration::from_millis(timeout_ms);
    let start = Instant::now();

    let (host, port) = match target {
        HealthCheckTarget::Connect { host, port } => (host.clone(), *port),
        HealthCheckTarget::Get { url } => match probe_endpoint_for_url(url) {
            Ok(endpoint) => endpoint,
            Err(e) => {
                return HealthCheckResult {
                    outcome: ProbeOutcome::ConnectFailure,
                    latency_ms: start.elapsed().as_millis() as f64,
                    failure_reason: Some(e.to_string()),
                };
            }
        },
    };

    // CONNECT authorities and URL hosts can contain IPv6 brackets. Local
    // tuple-based resolution needs the literal address without those brackets;
    // retain an unambiguous authority only for diagnostic messages.
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(&host);
    let addr = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    // Use the same bounded resolver and address racing as forwarding without
    // selecting a proxy or inheriting the daemon's firewall socket policy.
    let deadline = start + timeout_dur;
    let connect = crate::proxy::connect_direct_tcp_until(host, port, deadline);
    let result = tokio::time::timeout_at(deadline, connect).await;
    let latency_ms = start.elapsed().as_millis() as f64;
    match result {
        Ok(Ok(_)) => HealthCheckResult {
            outcome: ProbeOutcome::Success,
            latency_ms,
            failure_reason: None,
        },
        Ok(Err(e)) => HealthCheckResult {
            outcome: ProbeOutcome::from_error(&e),
            latency_ms,
            failure_reason: Some(format!("Direct connect to {addr}: {e:#}")),
        },
        Err(_) => HealthCheckResult {
            outcome: ProbeOutcome::Timeout,
            latency_ms,
            failure_reason: Some(format!("Direct connect to {addr} timed out")),
        },
    }
}

/// Extract the host and port separately so IPv6 is never reparsed as a hostname.
fn probe_endpoint_for_url(url: &str) -> Result<(String, u16)> {
    let parsed = url::Url::parse(url)?;
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("URL missing host"))?;
    let port = parsed.port_or_known_default().unwrap_or(80);
    Ok((host.to_string(), port))
}

/// Test that the proxy is reachable using the configured health check target
async fn check_proxy_with_target(
    upstream: &UpstreamProxy,
    target: &HealthCheckTarget,
    deadline: Instant,
) -> Result<()> {
    match target {
        HealthCheckTarget::Connect { host, port } => {
            // Same credential header and parser as forwarding, with the
            // probe's actual deadline shared by all resolved addresses.
            probe_upstream_addresses(upstream, deadline, |stream| async move {
                connect_proxy_on_socket(stream, upstream, host, *port).await?;
                Ok(())
            })
            .await
        }
        HealthCheckTarget::Get { url } => check_proxy_get(upstream, url, deadline).await,
    }
}

/// Test that the proxy can perform an HTTP GET request to the specified URL
async fn check_proxy_get(upstream: &UpstreamProxy, url: &str, deadline: Instant) -> Result<()> {
    let parsed_url = url::Url::parse(url).context("Invalid health GET URL")?;
    parsed_url.host_str().context("Missing health GET host")?;
    // GET is an explicit, repeatable health operation. A TCP connection, a
    // CONNECT response, or partial body cannot elect this address as healthy.
    probe_upstream_addresses(upstream, deadline, |stream| {
        check_proxy_get_on_socket(stream, upstream, &parsed_url, native_tls_config())
    })
    .await
}

async fn check_proxy_get_on_socket(
    stream: TcpStream,
    upstream: &UpstreamProxy,
    url: &url::Url,
    tls_config: impl std::future::Future<Output = Result<Arc<tokio_rustls::rustls::ClientConfig>>>
        + Send,
) -> Result<()> {
    let host = url.host_str().context("Missing health GET host")?;
    let port = url.port_or_known_default().unwrap_or(80);
    if url.scheme() == "https" {
        // Proxy TLS and origin TLS validate separate server names against the
        // same native roots. HTTPS proxies need trust before CONNECT/auth;
        // plain proxies establish CONNECT before waiting for origin trust.
        // Both waits remain inside the caller's complete probe deadline.
        let (stream, tls_config) = if upstream.tls {
            let config = tls_config.await?;
            let stream = upgrade_proxy_socket_with_config(
                stream,
                upstream,
                std::future::ready(Ok(config.clone())),
            )
            .await?;
            (
                stream,
                futures::future::Either::Left(std::future::ready(Ok::<_, anyhow::Error>(config))),
            )
        } else {
            (
                UpstreamStream::Plain(stream),
                futures::future::Either::Right(tls_config),
            )
        };
        let (stream, early) = connect_proxy_on_transport(stream, upstream, host, port).await?;
        if !early.is_empty() {
            anyhow::bail!("Unexpected bytes before health-check TLS ClientHello");
        }
        return check_https_get(stream, url, tls_config.await?).await;
    }
    // Absolute-form HTTP GET still needs proxy TLS for an HTTPS upstream.
    // A plain HTTP upstream does not poll the native-trust future at all.
    let mut stream = upgrade_proxy_socket_with_config(stream, upstream, tls_config).await?;
    send_get(&mut stream, url, true, &upstream.auth_header()).await
}

async fn check_https_get<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: S,
    url: &url::Url,
    config: Arc<tokio_rustls::rustls::ClientConfig>,
) -> Result<()> {
    let host = url.host_str().context("Missing health GET host")?;
    let name = tokio_rustls::rustls::pki_types::ServerName::try_from(
        host.trim_matches(['[', ']']).to_string(),
    )
    .context("Invalid health GET TLS server name")?;
    let mut tls = tokio_rustls::TlsConnector::from(config)
        .connect(name, stream)
        .await
        .context("Health GET TLS validation failed")?;
    // Proxy credentials belong on CONNECT, never on the tunneled origin GET.
    send_get(&mut tls, url, false, "").await
}

async fn send_get<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    url: &url::Url,
    absolute: bool,
    auth: &str,
) -> Result<()> {
    let target = if absolute {
        url.as_str()
    } else {
        &url[url::Position::BeforePath..url::Position::AfterQuery]
    };
    let authority = &url[url::Position::BeforeHost..url::Position::AfterPort];
    let user_agent = crate::USER_AGENT;
    let request =
        format!("GET {target} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {user_agent}\r\nConnection: close\r\n{auth}\r\n");
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let response = read_response_head_with_headers(stream).await?;
    if absolute && response.status == 407 {
        return Err(ProxyAuthenticationRejected.into());
    }
    if !(200..300).contains(&response.status) {
        anyhow::bail!("Health GET failed: HTTP status {}", response.status);
    }
    finish_get_response(stream, response).await
}

enum HealthBodyFraming {
    Empty,
    Length(u64),
    Chunked,
    CloseDelimited,
}

/// RFC 9112 sections 6.3 and 8: a successful status alone does not make an
/// incomplete GET response usable. CONNECT retains its separate tunnel rules.
fn health_body_framing(response: &ResponseHead) -> Result<HealthBodyFraming> {
    if matches!(response.status, 100..=199 | 204 | 304) {
        return Ok(HealthBodyFraming::Empty);
    }
    let mut length = None;
    let mut has_transfer_encoding = false;
    let mut chunked_count = 0;
    for line in response.headers.split(|byte| *byte == b'\n').skip(1) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        let colon = line
            .iter()
            .position(|byte| *byte == b':')
            .context("Invalid health GET response field")?;
        let name = &line[..colon];
        let value = &line[colon + 1..];
        if name.eq_ignore_ascii_case(b"content-length") {
            for value in value.split(|byte| *byte == b',') {
                let value = trim_ows(value);
                anyhow::ensure!(
                    !value.is_empty() && value.iter().all(u8::is_ascii_digit),
                    "Invalid health GET Content-Length"
                );
                let parsed = std::str::from_utf8(value)?
                    .parse::<u64>()
                    .context("Invalid health GET Content-Length")?;
                anyhow::ensure!(
                    length.is_none_or(|previous| previous == parsed),
                    "Conflicting health GET Content-Length values"
                );
                length = Some(parsed);
            }
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            has_transfer_encoding = true;
            let mut value = trim_ows(value);
            loop {
                let coding = framing_token(&mut value)?;
                // GET advertises no TE extensions. RFC 9112 section 7.4
                // therefore permits only chunked; silently ignoring another
                // coding would claim usable content without decoding it.
                anyhow::ensure!(
                    coding.eq_ignore_ascii_case(b"chunked"),
                    "Unsupported health GET transfer coding"
                );
                chunked_count += 1;
                value = trim_ows(value);
                anyhow::ensure!(
                    !value.starts_with(b";"),
                    "Health GET chunked coding has parameters"
                );
                if value.is_empty() {
                    break;
                }
                anyhow::ensure!(value[0] == b',', "Invalid health GET Transfer-Encoding");
                value = trim_ows(&value[1..]);
            }
        }
    }
    anyhow::ensure!(
        !has_transfer_encoding || length.is_none(),
        "Ambiguous health GET framing: both Transfer-Encoding and Content-Length"
    );
    anyhow::ensure!(chunked_count <= 1, "Repeated health GET chunked coding");
    if has_transfer_encoding {
        let version = response
            .headers
            .split(u8::is_ascii_whitespace)
            .find(|field| !field.is_empty());
        anyhow::ensure!(
            version == Some(b"HTTP/1.1".as_slice()),
            "Health GET Transfer-Encoding requires HTTP/1.1"
        );
        return Ok(HealthBodyFraming::Chunked);
    }
    Ok(length.map_or(HealthBodyFraming::CloseDelimited, HealthBodyFraming::Length))
}

async fn finish_get_response<S: AsyncRead + Unpin>(
    stream: &mut S,
    response: ResponseHead,
) -> Result<()> {
    let framing = health_body_framing(&response)?;
    // Unlike 204, 205 still needs an explicitly empty message framing (or
    // clean EOF), but it must not contain content. Do not skip chunk trailers.
    let no_content = response.status == 205;
    // The shared header reader can receive the first body bytes in the same
    // packet. Consume those before reading the socket, including over TLS.
    let mut body = BufReader::new(response.body_prefix.as_slice().chain(stream));
    match framing {
        HealthBodyFraming::Empty => Ok(()),
        HealthBodyFraming::Length(length) => {
            anyhow::ensure!(
                !no_content || length == 0,
                "Health GET 205 response contains content"
            );
            check_health_body_limit(length)?;
            drain_exact_body(&mut body, length).await
        }
        HealthBodyFraming::CloseDelimited => {
            let limit = if no_content {
                1
            } else {
                MAX_HEALTH_BODY_BYTES + 1
            };
            let size = tokio::io::copy(&mut body.take(limit), &mut tokio::io::sink())
                .await
                .context("Health GET response body read failed")?;
            anyhow::ensure!(
                !no_content || size == 0,
                "Health GET 205 response contains content"
            );
            check_health_body_limit(size)
        }
        HealthBodyFraming::Chunked => {
            let mut remaining = MAX_HEALTH_BODY_BYTES;
            loop {
                let line = read_body_line(&mut body, &mut remaining).await?;
                let digits = line
                    .iter()
                    .take_while(|byte| byte.is_ascii_hexdigit())
                    .count();
                anyhow::ensure!(digits > 0, "Invalid health GET chunk size");
                let length = u64::from_str_radix(std::str::from_utf8(&line[..digits])?, 16)
                    .context("Invalid health GET chunk size")?;
                let mut extensions = &line[digits..];
                chunk_extensions(&mut extensions)?;
                anyhow::ensure!(extensions.is_empty(), "Invalid health GET chunk extension");
                anyhow::ensure!(
                    !no_content || length == 0,
                    "Health GET 205 response contains content"
                );
                if length == 0 {
                    loop {
                        let trailer = read_body_line(&mut body, &mut remaining).await?;
                        if trailer.is_empty() {
                            return Ok(());
                        }
                        validate_body_trailer(&trailer)?;
                    }
                }
                anyhow::ensure!(
                    length <= remaining,
                    "Health GET response exceeds 1 MiB limit"
                );
                remaining -= length;
                drain_exact_body(&mut body, length).await?;
                anyhow::ensure!(remaining >= 2, "Health GET response exceeds 1 MiB limit");
                remaining -= 2;
                let mut delimiter = [0; 2];
                body.read_exact(&mut delimiter)
                    .await
                    .context("Incomplete health GET chunk delimiter")?;
                anyhow::ensure!(delimiter == *b"\r\n", "Invalid health GET chunk delimiter");
            }
        }
    }
}

fn check_health_body_limit(size: u64) -> Result<()> {
    anyhow::ensure!(
        size <= MAX_HEALTH_BODY_BYTES,
        "Health GET response exceeds 1 MiB limit"
    );
    Ok(())
}

async fn drain_exact_body<R: AsyncRead + Unpin>(body: &mut R, length: u64) -> Result<()> {
    let received = tokio::io::copy(&mut body.take(length), &mut tokio::io::sink())
        .await
        .context("Health GET response body read failed")?;
    anyhow::ensure!(received == length, "Incomplete health GET response body");
    Ok(())
}

async fn read_body_line<R: AsyncBufRead + Unpin>(
    body: &mut R,
    remaining: &mut u64,
) -> Result<Vec<u8>> {
    let mut line = Vec::new();
    let read = body
        .take((*remaining + 1).min(MAX_HEALTH_BODY_LINE_BYTES + 1))
        .read_until(b'\n', &mut line)
        .await
        .context("Health GET framing read failed")? as u64;
    anyhow::ensure!(
        read <= *remaining,
        "Health GET response exceeds 1 MiB limit"
    );
    *remaining -= read;
    anyhow::ensure!(
        read <= MAX_HEALTH_BODY_LINE_BYTES,
        "Health GET framing line too large"
    );
    anyhow::ensure!(
        line.ends_with(b"\r\n"),
        "Incomplete or invalid health GET framing line"
    );
    line.truncate(line.len() - 2);
    Ok(line)
}

fn trim_ows(value: &[u8]) -> &[u8] {
    let whitespace = |byte: &u8| matches!(byte, b' ' | b'\t');
    let start = value.iter().take_while(|byte| whitespace(byte)).count();
    let value = &value[start..];
    let end = value.len()
        - value
            .iter()
            .rev()
            .take_while(|byte| whitespace(byte))
            .count();
    &value[..end]
}

fn is_framing_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn framing_token<'a>(value: &mut &'a [u8]) -> Result<&'a [u8]> {
    let length = value
        .iter()
        .take_while(|byte| is_framing_token(**byte))
        .count();
    anyhow::ensure!(length > 0, "Invalid health GET transfer framing token");
    let (token, rest) = value.split_at(length);
    *value = rest;
    Ok(token)
}

/// Validate chunk extensions' token/quoted-string syntax. Unknown extension
/// values are ignored without reflecting their bytes in diagnostics.
fn chunk_extensions(value: &mut &[u8]) -> Result<()> {
    loop {
        *value = trim_ows(value);
        if !value.starts_with(b";") {
            return Ok(());
        }
        *value = trim_ows(&value[1..]);
        framing_token(value)?;
        *value = trim_ows(value);
        if !value.starts_with(b"=") {
            continue;
        }
        *value = trim_ows(&value[1..]);
        if !value.starts_with(b"\"") {
            framing_token(value)?;
            continue;
        }
        *value = &value[1..];
        loop {
            let (&byte, rest) = value
                .split_first()
                .context("Incomplete health GET quoted framing parameter")?;
            *value = rest;
            if byte == b'"' {
                break;
            }
            let byte = if byte == b'\\' {
                let (&escaped, rest) = value
                    .split_first()
                    .context("Incomplete health GET framing escape")?;
                *value = rest;
                escaped
            } else {
                byte
            };
            anyhow::ensure!(
                byte == b'\t' || byte >= b' ' && byte != 127,
                "Invalid health GET quoted framing parameter"
            );
        }
    }
}

fn validate_body_trailer(line: &[u8]) -> Result<()> {
    let colon = line
        .iter()
        .position(|byte| *byte == b':')
        .context("Invalid health GET trailer field")?;
    let name = &line[..colon];
    anyhow::ensure!(
        !name.is_empty()
            && name.iter().all(|byte| is_framing_token(*byte))
            && line[colon + 1..]
                .iter()
                .all(|byte| *byte == b'\t' || *byte >= b' ' && *byte != 127),
        "Invalid health GET trailer field"
    );
    anyhow::ensure!(
        !name.eq_ignore_ascii_case(b"content-length")
            && !name.eq_ignore_ascii_case(b"transfer-encoding"),
        "Health GET trailer cannot change response framing"
    );
    Ok(())
}

/// Event indicating a failover occurred
#[derive(Debug, Clone)]
pub struct FailoverEvent {
    pub from_proxy: String,
    pub to_proxy: String,
    pub reason: String,
}

/// Check if failover should occur and return the event if so
pub async fn check_and_perform_failover(
    config: &AppConfig,
    state: &StateStore,
    runtime: &RuntimeState,
    observations: &[Option<bool>],
) -> Option<FailoverEvent> {
    // Only proceed if auto_failover is enabled
    if !config.settings.auto_failover {
        return None;
    }

    // Get the currently effective proxy
    let effective = runtime.get_effective_proxy().await?;

    // A weight reload can disable the old effective preference without
    // invalidating its health. Move that preference only to a fresh eligible
    // alternative, under the same generation gate as health-driven failover.
    let excluded_by_weight =
        excludes_zero_weight(config.settings.load_balance_strategy, &config.proxies)
            && config
                .proxies
                .iter()
                .any(|proxy| proxy.id == effective && proxy.weight == 0);
    let health = state.get_health_status(&effective).await;
    if health != HealthStatus::Unhealthy && !excluded_by_weight {
        return None; // Current proxy is still okay
    }

    // Find the best healthy alternative
    let alternative = find_best_healthy_proxy(config, observations, &effective)?;

    // Create the failover event
    Some(FailoverEvent {
        from_proxy: effective,
        to_proxy: alternative,
        reason: if excluded_by_weight {
            "proxy excluded from weighted routing".to_string()
        } else {
            "health check failure".to_string()
        },
    })
}

/// Find a fresh successful alternative without letting response order override
/// configured priority. Unknown or expired higher-priority candidates must
/// finish first; a known failure remains excluded until a successful retry.
fn find_best_healthy_proxy(
    config: &AppConfig,
    observations: &[Option<bool>],
    exclude: &str,
) -> Option<String> {
    let index = preferred_alternative_index(config, observations, exclude)?;
    observations[index]?.then(|| config.proxies[index].id.clone())
}

fn preferred_alternative_index(
    config: &AppConfig,
    observations: &[Option<bool>],
    exclude: &str,
) -> Option<usize> {
    let exclude_zero_weight =
        excludes_zero_weight(config.settings.load_balance_strategy, &config.proxies);
    // Keep pending candidates in this comparison. min_by_key preserves
    // configuration order on equal priority without sorting or allocating.
    config
        .proxies
        .iter()
        .enumerate()
        .filter(|(index, proxy)| {
            proxy.id != exclude
                && (!exclude_zero_weight || proxy.weight > 0)
                && observations[*index] != Some(false)
        })
        .min_by_key(|(_, proxy)| proxy.priority.unwrap_or(100))
        .map(|(index, _)| index)
}

/// Check if failback should occur (original proxy recovered)
pub async fn check_and_perform_failback(
    config: &AppConfig,
    state: &StateStore,
    runtime: &RuntimeState,
) -> bool {
    // Only proceed if auto_failback is enabled and we're in a failover state
    if !config.settings.auto_failback {
        return false;
    }

    if !runtime.is_failed_over().await {
        return false;
    }

    // Get the original proxy
    let original = match runtime.get_original_proxy().await {
        Some(p) => p,
        None => return false,
    };

    if excludes_zero_weight(config.settings.load_balance_strategy, &config.proxies)
        && config
            .proxies
            .iter()
            .any(|proxy| proxy.id == original && proxy.weight == 0)
    {
        runtime.clear_recovery_detected().await;
        return false;
    }

    // A failed probe below the exclusion threshold leaves HealthStatus::Healthy
    // so an active proxy can tolerate a transient error. Failback is stricter:
    // every failure restarts the recovery window before moving traffic back.
    if state.latest_health_check_succeeded(&original).await {
        // Original's latest check succeeded - record recovery detection.
        runtime.record_recovery_detected().await;

        // Check if failback delay has passed
        if runtime
            .failback_delay_passed(config.settings.failback_delay_secs)
            .await
        {
            return true;
        }
    } else {
        // Unknown, unhealthy, or a recent tolerated failure breaks recovery.
        runtime.clear_recovery_detected().await;
    }

    false
}

fn available_for_routing(
    proxy: &ProxyConfig,
    exclude_zero_weight: bool,
    status: HealthStatus,
) -> bool {
    (!exclude_zero_weight || proxy.weight > 0) && status != HealthStatus::Unhealthy
}

pub async fn available_proxy_ids(config: &AppConfig, state: &StateStore) -> Vec<String> {
    let mut available = Vec::new();
    let exclude_zero_weight =
        excludes_zero_weight(config.settings.load_balance_strategy, &config.proxies);
    for proxy in &config.proxies {
        if available_for_routing(
            proxy,
            exclude_zero_weight,
            state.get_health_status(&proxy.id).await,
        ) {
            available.push(proxy.id.clone());
        }
    }
    available
}

/// Strict Single admission cannot route through a healthy standby. Keep its
/// degradation clock tied to the effective endpoint, including after failback.
pub(crate) async fn normal_route_available(
    config: &AppConfig,
    state: &StateStore,
    runtime: &RuntimeState,
    pool_available: bool,
) -> bool {
    if pool_available
        && config.settings.load_balance_strategy == crate::config::LoadBalanceStrategy::Single
        && !config.settings.auto_failover
    {
        if let Some(id) = runtime.get_effective_proxy().await {
            return state.get_health_status(&id).await != HealthStatus::Unhealthy;
        }
    }
    pool_available
}

pub async fn health_check_loop(
    mut config_rx: watch::Receiver<std::sync::Arc<crate::AppConfig>>,
    state: Arc<StateStore>,
    runtime: RuntimeState,
    mut shutdown: watch::Receiver<bool>,
) {
    tracing::info!("Health check loop started");
    loop {
        let config = config_rx.borrow_and_update().clone();
        if !config.settings.health_check_enabled {
            tokio::select! {
                _ = shutdown.changed() => break,
                changed = config_rx.changed() => {
                    if changed.is_err() { break; }
                    continue;
                }
            }
        }
        let observed = config_rx.clone();
        tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            changed = config_rx.changed() => {
                if changed.is_err() { break; }
                continue;
            }
            _ = run_health_checks(&config, &observed, &state, &runtime) => {},
        };
    }
    tracing::info!("Health check loop shutting down");
}

/// Reconcile routing while the caller holds the current configuration's gate.
/// Each observation and the routing decision it permits form one publication,
/// so an unrelated reload cannot cancel a round between those two steps.
async fn reconcile_health_routing(
    config: &AppConfig,
    state: &StateStore,
    runtime: &RuntimeState,
    observations: &[Option<bool>],
    original_checked: bool,
) {
    if let Some(event) = check_and_perform_failover(config, state, runtime, observations).await {
        tracing::warn!(
            from = %event.from_proxy,
            to = %event.to_proxy,
            reason = %event.reason,
            "Failover triggered"
        );
        metrics::record_failover(&event.from_proxy, &event.to_proxy);
        runtime.failover_to(&event.to_proxy).await;
        metrics::set_effective_proxy(
            config.proxies.iter().map(|proxy| proxy.id.as_str()),
            Some(&event.to_proxy),
        );
    }

    // Recovery can proceed as soon as the original's current probe succeeds,
    // but never from an older success while that probe is still pending.
    if original_checked {
        publish_ready_failback(config, state, runtime).await;
    }
}

async fn publish_ready_failback(config: &AppConfig, state: &StateStore, runtime: &RuntimeState) {
    if check_and_perform_failback(config, state, runtime).await {
        let original = runtime.get_original_proxy().await;
        let effective = runtime.get_effective_proxy().await;
        tracing::info!(to = ?original, "Failback triggered - returning to original proxy");
        if let (Some(from), Some(to)) = (effective, original.clone()) {
            metrics::record_failover(&from, &to);
        }
        runtime.failback().await;
        metrics::set_effective_proxy(
            config.proxies.iter().map(|proxy| proxy.id.as_str()),
            original.as_deref(),
        );
    }
}

/// Probe deadlines are per endpoint. A slow sweep of alternatives must not
/// defer the next observation of the active proxy or a recovering original.
/// All futures remain owned here, so reload/shutdown drops every open probe.
async fn run_health_checks(
    config: &Arc<AppConfig>,
    observed: &watch::Receiver<Arc<AppConfig>>,
    state: &StateStore,
    runtime: &RuntimeState,
) {
    let mut scheduler = HealthScheduler::new(config, observed, state, runtime).await;
    while scheduler.step().await.is_some() {}
}

struct ProbeSchedule {
    next_due: Option<Instant>,
    in_flight: bool,
    latest: Option<bool>,
    deferred: bool,
}

impl ProbeSchedule {
    fn due(&self, now: Instant) -> bool {
        !self.in_flight && self.next_due.is_some_and(|due| due <= now)
    }

    fn observation(&self, now: Instant) -> Option<bool> {
        if self.deferred {
            // Local admission did not observe this endpoint. Exclude it from
            // candidate selection, including during a retry, so it cannot
            // indefinitely hold up a freshly healthy lower-priority peer.
            // This selection-only value never becomes endpoint health data.
            return Some(false);
        }
        match self.latest {
            // A failed endpoint does not become a pending preferred candidate
            // merely because its retry started. Only success restores it.
            Some(false) => Some(false),
            Some(true) if !self.in_flight && !self.due(now) => Some(true),
            _ => None,
        }
    }
}

struct HealthScheduler<'a> {
    config: &'a Arc<AppConfig>,
    observed: &'a watch::Receiver<Arc<AppConfig>>,
    state: &'a StateStore,
    runtime: &'a RuntimeState,
    schedules: Vec<ProbeSchedule>,
    checks: stream::FuturesUnordered<futures::future::BoxFuture<'a, (usize, HealthCheckResult)>>,
    priority_capacity: usize,
    original_index: Option<usize>,
    available: HashSet<String>,
    last_available: Option<bool>,
    exclude_zero_weight: bool,
}

impl<'a> HealthScheduler<'a> {
    async fn new(
        config: &'a Arc<AppConfig>,
        observed: &'a watch::Receiver<Arc<AppConfig>>,
        state: &'a StateStore,
        runtime: &'a RuntimeState,
    ) -> Self {
        let now = Instant::now();
        let effective = runtime.get_effective_proxy().await;
        let original = runtime.get_original_proxy().await;
        let exclude_zero_weight =
            excludes_zero_weight(config.settings.load_balance_strategy, &config.proxies);
        let mut available = HashSet::new();
        let mut schedules = Vec::with_capacity(config.proxies.len());
        for proxy in &config.proxies {
            let (status, failures) = state.health_status_and_failures(&proxy.id).await;
            if available_for_routing(proxy, exclude_zero_weight, status) {
                available.insert(proxy.id.clone());
            }
            // Reload invalidates live observations for changed endpoints. A
            // retained failure still excludes this candidate during its retry,
            // even below the threshold for withdrawing an active endpoint.
            // Prior successes must always wait for a fresh probe.
            schedules.push(ProbeSchedule {
                next_due: Some(now),
                in_flight: false,
                latest: (failures > 0).then_some(false),
                deferred: false,
            });
        }
        Self {
            config,
            observed,
            state,
            runtime,
            schedules,
            checks: stream::FuturesUnordered::new(),
            // Effective and original can diverge after failover. Keep room for
            // both plus a fresh replacement before ordinary work fills up.
            priority_capacity: if effective.is_some() || original.is_some() {
                config.proxies.len().min(3)
            } else {
                0
            },
            original_index: config
                .proxies
                .iter()
                .position(|proxy| Some(&proxy.id) == original.as_ref()),
            available,
            last_available: None,
            exclude_zero_weight,
        }
    }

    fn observations(&self, now: Instant) -> Vec<Option<bool>> {
        self.schedules
            .iter()
            .map(|schedule| schedule.observation(now))
            .collect()
    }

    async fn reserved_proxies(&mut self, now: Instant) -> Vec<usize> {
        let effective = self.runtime.get_effective_proxy().await;
        let mut reserved = Vec::with_capacity(3);
        if let Some(index) = self
            .config
            .proxies
            .iter()
            .position(|proxy| Some(&proxy.id) == effective.as_ref())
        {
            reserved.push(index);
        }
        if let Some(index) = self.original_index {
            if !reserved.contains(&index) {
                reserved.push(index);
            }
        }
        if self.config.settings.auto_failover {
            if let Some(effective) = effective {
                let candidate =
                    preferred_alternative_index(self.config, &self.observations(now), &effective)
                        .or_else(|| {
                            // When all alternatives failed, use the idle reservation
                            // to detect recovery. The failed observation still keeps
                            // this peer ineligible for failover until a probe succeeds.
                            self.config
                                .proxies
                                .iter()
                                .enumerate()
                                .filter(|(index, proxy)| {
                                    !reserved.contains(index)
                                        && (!self.exclude_zero_weight || proxy.weight > 0)
                                })
                                .min_by_key(|(_, proxy)| proxy.priority.unwrap_or(100))
                                .map(|(index, _)| index)
                        });
                if let Some(index) = candidate {
                    if !reserved.contains(&index) {
                        reserved.push(index);
                    }
                }
            }
        }
        reserved
    }

    fn start(&mut self, index: usize) {
        self.schedules[index].in_flight = true;
        let config = self.config;
        self.checks.push(
            async move {
                let result = check_proxy_health(
                    &config.proxies[index],
                    config.settings.health_check_timeout_ms,
                    &config.settings.health_check_target,
                )
                .await;
                (index, result)
            }
            .boxed(),
        );
    }

    fn reserved_capacity(&self, reserved: &[usize]) -> usize {
        let in_flight = reserved
            .iter()
            .filter(|&&index| self.schedules[index].in_flight)
            .count();
        self.priority_capacity.max(reserved.len()) - in_flight
    }

    fn admit_due(&mut self, reserved: &[usize], now: Instant) {
        let mut earlier_waiting = 0;
        for &index in reserved {
            if self.schedules[index].in_flight {
                continue;
            }
            if self.checks.len() + earlier_waiting < MAX_CONCURRENT_HEALTH_CHECKS
                && self.schedules[index].due(now)
            {
                self.start(index);
            } else {
                // A former role may still have an outstanding probe. A new
                // candidate must not consume the cooling active/original slot.
                earlier_waiting += 1;
            }
        }
        // Keep room for cooling-down priority probes. Refilling their slots
        // with silent peers would recreate the old whole-sweep cadence.
        let reserved_capacity = self.reserved_capacity(reserved);
        while self.checks.len() + reserved_capacity < MAX_CONCURRENT_HEALTH_CHECKS {
            let next = self
                .schedules
                .iter()
                .enumerate()
                .filter(|(index, schedule)| !reserved.contains(index) && schedule.due(now))
                .min_by_key(|(index, schedule)| {
                    (
                        schedule.next_due,
                        self.config.proxies[*index].priority.unwrap_or(100),
                        *index,
                    )
                })
                .map(|(index, _)| index);
            let Some(index) = next else { break };
            // Oldest due first means a fast ordinary peer cannot repeatedly
            // overtake alternatives that have not yet received a slot.
            self.start(index);
        }
    }

    fn next_wake(&self, reserved: &[usize], now: Instant) -> Option<Instant> {
        if self.checks.len() == MAX_CONCURRENT_HEALTH_CHECKS {
            return None;
        }
        let mut next = None;
        let mut earlier_waiting = 0;
        for &index in reserved {
            let schedule = &self.schedules[index];
            if schedule.in_flight {
                continue;
            }
            if self.checks.len() + earlier_waiting < MAX_CONCURRENT_HEALTH_CHECKS {
                if let Some(due) = schedule.next_due.filter(|due| *due > now) {
                    next = Some(next.map_or(due, |previous: Instant| previous.min(due)));
                }
            }
            earlier_waiting += 1;
        }
        if self.checks.len() + self.reserved_capacity(reserved) < MAX_CONCURRENT_HEALTH_CHECKS {
            for (index, schedule) in self.schedules.iter().enumerate() {
                if !schedule.in_flight && !reserved.contains(&index) {
                    if let Some(due) = schedule.next_due.filter(|due| *due > now) {
                        next = Some(next.map_or(due, |previous| previous.min(due)));
                    }
                }
            }
        }
        next
    }

    fn original_is_fresh(&self, now: Instant) -> bool {
        self.original_index
            .is_some_and(|i| self.schedules[i].observation(now) == Some(true))
    }

    async fn publish_availability(&mut self) {
        let available = normal_route_available(
            self.config,
            self.state,
            self.runtime,
            !self.available.is_empty(),
        )
        .await;
        if self.last_available != Some(available) {
            self.runtime
                .update_degradation_availability(
                    available,
                    self.config.settings.degradation_delay_secs,
                )
                .await;
            self.last_available = Some(available);
        }
    }

    /// Advance the production scheduler through one published observation.
    /// None means this immutable configuration was superseded before commit.
    async fn step(&mut self) -> Option<usize> {
        loop {
            let now = Instant::now();
            let reserved = self.reserved_proxies(now).await;
            self.admit_due(&reserved, now);
            let mut wake = self.next_wake(&reserved, now);
            if self.config.settings.auto_failback && self.original_is_fresh(now) {
                let delay = self.config.settings.failback_delay_secs;
                if let Some(deadline) = self.runtime.failback_deadline(delay).await {
                    if deadline <= now {
                        // Reload or the next probe can invalidate the evidence
                        // while we wait for the generation's publication gate.
                        let _generation = self.runtime.configuration_gate().write_owned().await;
                        if !Arc::ptr_eq(self.config, &self.observed.borrow()) {
                            return None;
                        }
                        if self.original_is_fresh(Instant::now()) {
                            publish_ready_failback(self.config, self.state, self.runtime).await;
                            self.publish_availability().await;
                        }
                        continue;
                    }
                    wake = Some(wake.map_or(deadline, |probe| probe.min(deadline)));
                }
            }
            let completed = tokio::select! {
                result = self.checks.next(), if !self.checks.is_empty() => result,
                _ = async {
                    if let Some(due) = wake {
                        tokio::time::sleep_until(due).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => None,
            };
            if let Some((index, result)) = completed {
                return self.publish(index, result).await.then_some(index);
            }
        }
    }

    async fn publish(&mut self, index: usize, result: HealthCheckResult) -> bool {
        // Admission and status both read endpoint health and runtime policy.
        // Publish these together so readers cannot combine opposite sides of
        // a failover or degradation transition. The probe I/O finished above.
        let generation = self.runtime.configuration_gate().write_owned().await;
        if !Arc::ptr_eq(self.config, &self.observed.borrow()) {
            return false;
        }
        let config = self.config;
        let state = self.state;
        let runtime = self.runtime;
        let proxy = &config.proxies[index];
        let now = Instant::now();
        if result.deferred() {
            self.schedules[index] = ProbeSchedule {
                next_due: now.checked_add(DEFERRED_HEALTH_RETRY),
                in_flight: false,
                latest: self.schedules[index].latest,
                deferred: true,
            };
            if self.original_index == Some(index) {
                runtime.clear_recovery_detected().await;
            }
            metrics::record_health_check_deferred(&proxy.id);
            tracing::debug!(
                proxy_id = %proxy.id,
                reason = ?result.failure_reason,
                "Health check deferred because local DNS capacity is occupied"
            );
            // Preserve endpoint health, failure/latency history and
            // availability. A newly excluded pending candidate may have been
            // blocking failover to an already observed healthy alternative.
            let observations = self.observations(Instant::now());
            let original_checked = self
                .original_index
                .is_some_and(|i| observations[i] == Some(true));
            reconcile_health_routing(config, state, runtime, &observations, original_checked).await;
            self.publish_availability().await;
            return true;
        }
        let success = result.success();
        self.schedules[index] = ProbeSchedule {
            // An unrepresentably large interval means no timed repeat, not
            // an Instant overflow panic. Reload/shutdown still interrupt it.
            next_due: now.checked_add(Duration::from_secs(
                config.settings.health_check_interval_secs,
            )),
            in_flight: false,
            latest: Some(success),
            deferred: false,
        };

        tracing::debug!(
            proxy_id = %proxy.id,
            success = success,
            latency_ms = result.latency_ms,
            failure_reason = ?result.failure_reason,
            "Health check completed"
        );

        // Record metrics for this health check
        let latency_secs = result.latency_ms / 1000.0;
        metrics::record_health_check(&proxy.id, success, latency_secs);

        state
            .record_health_check(
                &proxy.id,
                success,
                if success {
                    Some(result.latency_ms)
                } else {
                    None
                },
                result.failure_reason,
                config.settings.consecutive_failures_threshold,
            )
            .await;

        if !success {
            // Clear the recovery window as soon as the failed observation is
            // published. A reload can cancel the round before its failback
            // decision, and a later successful round must not reuse that window.
            if self.original_index == Some(index) {
                runtime.clear_recovery_detected().await;
            }
            tracing::warn!(
                proxy_id = %proxy.id,
                "Proxy health check failed"
            );
        }
        if available_for_routing(
            proxy,
            self.exclude_zero_weight,
            state.get_health_status(&proxy.id).await,
        ) {
            self.available.insert(proxy.id.clone());
        } else {
            self.available.remove(&proxy.id);
        }
        let observations = self.observations(Instant::now());
        let original_checked = self
            .original_index
            .is_some_and(|i| observations[i] == Some(true));
        reconcile_health_routing(config, state, runtime, &observations, original_checked).await;
        self.publish_availability().await;
        drop(generation);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProxyAuth;
    use base64::Engine as _;
    use tokio::io::AsyncReadExt;
    use tokio::time::timeout;

    /// Existing first-sweep assertions drive the same production scheduler.
    /// Only this harness stops after each proxy has published once; admission,
    /// deadlines, socket ownership and routing publication stay in step().
    async fn run_health_checks(
        config: &Arc<AppConfig>,
        observed: &watch::Receiver<Arc<AppConfig>>,
        state: &StateStore,
        runtime: &RuntimeState,
    ) -> bool {
        let mut scheduler = HealthScheduler::new(config, observed, state, runtime).await;
        let mut checked = vec![false; config.proxies.len()];
        while checked.iter().any(|checked| !checked) {
            let Some(index) = scheduler.step().await else {
                return false;
            };
            checked[index] = true;
        }
        true
    }

    #[tokio::test]
    async fn weighted_outage_and_recovery_only_count_routing_eligible_proxies() {
        let mut config = concurrent_probe_config("http://127.0.0.1:9", 3);
        config.settings.load_balance_strategy = crate::config::LoadBalanceStrategy::Weighted;
        config.settings.degradation_delay_secs = 0;
        config.settings.failback_delay_secs = 0;
        config.proxies[0].id = "weighted-health-primary".into();
        config.proxies[1].id = "weighted-health-disabled".into();
        config.proxies[1].weight = 0;
        config.proxies[1].priority = Some(0);
        config.proxies[2].id = "weighted-health-backup".into();
        config.active_proxy = Some(config.proxies[0].id.clone());
        let config = Arc::new(config);
        let (_config_tx, config_rx) = watch::channel(config.clone());
        let state = StateStore::new_for_testing();
        let runtime = RuntimeState::new(config.active_proxy.clone());
        let primary = config.proxies[0].id.as_str();
        let disabled = config.proxies[1].id.as_str();
        let backup = config.proxies[2].id.as_str();

        assert_eq!(
            available_proxy_ids(&config, &state).await,
            vec![primary, backup]
        );
        for disabled_observation in [None, Some(true)] {
            assert_eq!(
                preferred_alternative_index(
                    &config,
                    &[Some(false), disabled_observation, Some(true)],
                    primary,
                ),
                Some(2),
                "a disabled peer must not win or hold up a usable backup"
            );
        }

        let observation = |success| HealthCheckResult {
            outcome: if success {
                ProbeOutcome::Success
            } else {
                ProbeOutcome::ConnectFailure
            },
            latency_ms: 1.0,
            failure_reason: (!success).then(|| "fixture outage".into()),
        };
        let mut scheduler = HealthScheduler::new(&config, &config_rx, &state, &runtime).await;
        assert!(scheduler.publish(0, observation(false)).await);
        assert!(scheduler.publish(1, observation(true)).await);
        assert!(scheduler.publish(2, observation(false)).await);
        assert!(available_proxy_ids(&config, &state).await.is_empty());
        assert_eq!(
            state.get_health_status(disabled).await,
            HealthStatus::Healthy
        );
        assert!(runtime.is_degraded().await);
        assert_eq!(
            runtime.get_effective_proxy().await.as_deref(),
            Some(primary)
        );
        assert!(
            !scheduler
                .reserved_proxies(Instant::now())
                .await
                .contains(&1),
            "recovery reservations belong to eligible replacement candidates"
        );

        assert!(scheduler.publish(1, observation(true)).await);
        assert!(runtime.is_degraded().await);
        assert!(scheduler.publish(2, observation(true)).await);
        assert_eq!(available_proxy_ids(&config, &state).await, vec![backup]);
        assert!(!runtime.is_degraded().await);
        assert_eq!(runtime.get_effective_proxy().await.as_deref(), Some(backup));

        let disabled_preference = RuntimeState::new(Some(disabled.into()));
        let failover = check_and_perform_failover(
            &config,
            &state,
            &disabled_preference,
            &[Some(false), Some(true), Some(true)],
        )
        .await
        .expect("an eligible recovery must replace a disabled preference");
        assert_eq!(failover.from_proxy, disabled);
        assert_eq!(failover.to_proxy, backup);
        assert_eq!(failover.reason, "proxy excluded from weighted routing");

        let disabled_original = RuntimeState::new(Some(disabled.into()));
        disabled_original.failover_to(backup).await;
        disabled_original.record_recovery_detected().await;
        assert!(!check_and_perform_failback(&config, &state, &disabled_original).await);
        assert!(!disabled_original.failback_delay_passed(0).await);

        let mut all_zero = (*config).clone();
        for proxy in &mut all_zero.proxies {
            proxy.weight = 0;
        }
        assert_eq!(
            available_proxy_ids(&all_zero, &state).await,
            vec![disabled, backup]
        );
        assert_eq!(
            preferred_alternative_index(&all_zero, &[Some(false), Some(true), Some(true)], primary,),
            Some(1)
        );
        assert!(check_and_perform_failback(&all_zero, &state, &disabled_original).await);
        assert!(check_and_perform_failover(
            &all_zero,
            &state,
            &disabled_preference,
            &[Some(false), Some(true), Some(true)],
        )
        .await
        .is_none());
    }

    #[tokio::test]
    async fn deferred_probe_preserves_health_and_paces_retry_without_certifying_recovery(
    ) -> Result<()> {
        for previous_success in [true, false] {
            let mut config = concurrent_probe_config("http://127.0.0.1:9", 2);
            let id = format!("deferred-health-{previous_success}");
            config.proxies[0].id = id.clone();
            config.active_proxy = Some(id.clone());
            let backup = config.proxies[1].id.clone();
            let config = Arc::new(config);
            let (_config_tx, config_rx) = watch::channel(config.clone());
            let state = StateStore::new_for_testing();
            state
                .record_health_check(&id, previous_success, Some(7.0), None, 1)
                .await;
            let prior_stats = state.get_all_stats().await;
            let prior_status = state.get_health_status(&id).await;
            let prior_latency = state.get_latency(&id).await;
            let runtime = RuntimeState::new(Some(id.clone()));
            runtime.failover_to(&backup).await;
            runtime.record_recovery_detected().await;
            assert!(runtime.failback_delay_passed(0).await);

            metrics::record_health_check(&id, previous_success, 0.007);
            let healthy = metrics::HEALTH_CHECKS.with_label_values(&[&id, "healthy"]);
            let unhealthy = metrics::HEALTH_CHECKS.with_label_values(&[&id, "unhealthy"]);
            let deferred = metrics::HEALTH_CHECKS.with_label_values(&[&id, "deferred"]);
            let latency = metrics::HEALTH_CHECK_LATENCY.with_label_values(&[&id]);
            let gauge = metrics::PROXY_HEALTH.with_label_values(&[&id]);
            let prior_healthy = healthy.get();
            let prior_unhealthy = unhealthy.get();
            let prior_deferred = deferred.get();
            let prior_samples = latency.get_sample_count();
            let prior_gauge = gauge.get();

            let mut scheduler = HealthScheduler::new(&config, &config_rx, &state, &runtime).await;
            scheduler.schedules[0].latest = Some(previous_success);
            scheduler.schedules[0].in_flight = true;
            scheduler.schedules[1].next_due = Instant::now().checked_add(Duration::from_secs(60));
            let before = Instant::now();
            assert!(
                scheduler
                    .publish(
                        0,
                        HealthCheckResult {
                            outcome: ProbeOutcome::Deferred,
                            latency_ms: 0.0,
                            failure_reason: Some("Local DNS capacity is occupied".into()),
                        },
                    )
                    .await
            );
            let after = Instant::now();
            assert_eq!(state.get_all_stats().await, prior_stats);
            assert_eq!(state.get_health_status(&id).await, prior_status);
            assert_eq!(state.get_latency(&id).await, prior_latency);
            assert_eq!(healthy.get(), prior_healthy);
            assert_eq!(unhealthy.get(), prior_unhealthy);
            assert_eq!(deferred.get(), prior_deferred + 1.0);
            assert_eq!(latency.get_sample_count(), prior_samples);
            assert_eq!(gauge.get(), prior_gauge);
            assert_eq!(runtime.get_effective_proxy().await.as_ref(), Some(&backup));
            assert!(!runtime.is_degraded().await);
            assert!(!runtime.failback_delay_passed(0).await);
            assert_eq!(
                scheduler.observations(after)[0],
                Some(false),
                "a deferred probe must stay excluded from candidate selection"
            );
            assert_eq!(scheduler.schedules[0].latest, Some(previous_success));
            assert!(scheduler.schedules[0].deferred);
            let retry = scheduler.schedules[0]
                .next_due
                .context("deferred probe lost its retry")?;
            assert!(retry >= before + DEFERRED_HEALTH_RETRY);
            assert!(retry <= after + DEFERRED_HEALTH_RETRY);
            assert!(!scheduler.schedules[0].in_flight);
            assert!(
                timeout(Duration::from_millis(30), scheduler.step())
                    .await
                    .is_err(),
                "local saturation immediately retried instead of waiting"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn deferred_preferred_proxy_cannot_block_a_fresh_numeric_backup() -> Result<()> {
        for (deferred_first, previously_observed) in
            [(true, true), (true, false), (false, true), (false, false)]
        {
            let (failed, failed_server) =
                response_server(b"HTTP/1.1 502 Bad Gateway\r\n\r\n".to_vec()).await?;
            let failed_result =
                check_proxy_health(&failed, 2000, &HealthCheckTarget::default()).await;
            timeout(Duration::from_secs(2), failed_server).await???;
            assert!(!failed_result.success() && !failed_result.deferred());
            let (backup, backup_server) =
                response_server(b"HTTP/1.1 200 Established\r\n\r\n".to_vec()).await?;
            let backup_result =
                check_proxy_health(&backup, 2000, &HealthCheckTarget::default()).await;
            timeout(Duration::from_secs(2), backup_server).await???;
            assert!(backup_result.success() && !backup_result.deferred());
            let (preferred, preferred_server) =
                response_server(b"HTTP/1.1 200 Established\r\n\r\n".to_vec()).await?;

            let mut config = concurrent_probe_config("", 3);
            for (index, proxy) in config.proxies.iter_mut().enumerate() {
                proxy.id =
                    format!("deferred-routing-{deferred_first}-{previously_observed}-{index}");
                proxy.priority = Some(index as u32);
            }
            config.proxies[0].url = failed.url;
            config.proxies[1].url = preferred.url.replace("127.0.0.1", "localhost");
            config.proxies[2].url = backup.url;
            let active_id = config.proxies[0].id.clone();
            let preferred_id = config.proxies[1].id.clone();
            let backup_id = config.proxies[2].id.clone();
            config.active_proxy = Some(preferred_id.clone());
            config.settings.failback_delay_secs = 0;
            let config = Arc::new(config);
            let (_config_tx, config_rx) = watch::channel(config.clone());
            let state = StateStore::new_for_testing();
            if previously_observed {
                state
                    .record_health_check(&preferred_id, true, Some(5.0), None, 1)
                    .await;
            }
            let preferred_stats = state.get_all_stats().await.get(&preferred_id).cloned();
            let preferred_status = state.get_health_status(&preferred_id).await;
            let runtime = RuntimeState::new(Some(preferred_id.clone()));
            runtime.failover_to(&active_id).await;
            runtime.record_recovery_detected().await;
            let mut scheduler = HealthScheduler::new(&config, &config_rx, &state, &runtime).await;
            for schedule in &mut scheduler.schedules {
                schedule.in_flight = true;
            }
            scheduler.schedules[1].latest = previously_observed.then_some(true);
            let deferred = || HealthCheckResult {
                outcome: ProbeOutcome::Deferred,
                latency_ms: 0.0,
                failure_reason: Some("Local DNS capacity is occupied".into()),
            };
            if deferred_first {
                assert!(scheduler.publish(1, deferred()).await);
            }
            assert!(scheduler.publish(0, failed_result).await);
            assert!(scheduler.publish(2, backup_result).await);
            if !deferred_first {
                // An ordinary pending preferred check still retains priority.
                // Once it is locally deferred, an already healthy lower-priority
                // candidate must become usable without waiting another interval.
                assert_eq!(
                    runtime.get_effective_proxy().await.as_ref(),
                    Some(&active_id)
                );
                assert!(scheduler.publish(1, deferred()).await);
            }
            assert_eq!(
                runtime.get_effective_proxy().await.as_ref(),
                Some(&backup_id)
            );
            assert_eq!(
                state.get_health_status(&active_id).await,
                HealthStatus::Unhealthy
            );
            assert_eq!(
                state.get_health_status(&backup_id).await,
                HealthStatus::Healthy
            );
            assert_eq!(
                state.get_health_status(&preferred_id).await,
                preferred_status
            );
            assert_eq!(
                state.get_all_stats().await.get(&preferred_id).cloned(),
                preferred_stats,
                "local deferral fabricated a preferred endpoint health observation"
            );
            assert!(!runtime.failback_delay_passed(0).await);

            // Starting a retry cannot restore the preferred candidate's old
            // success or block the working backup while admission is unresolved.
            scheduler.start(1);
            let observations = scheduler.observations(Instant::now());
            assert_eq!(observations[1], Some(false));
            reconcile_health_routing(
                &config,
                &state,
                &runtime,
                &observations,
                observations[1] == Some(true),
            )
            .await;
            assert_eq!(
                runtime.get_effective_proxy().await.as_ref(),
                Some(&backup_id)
            );
            scheduler.checks.clear();

            // A real successful hostname probe clears the local exclusion and
            // can satisfy failback. Merely retrying the prior observation cannot.
            let recovered =
                check_proxy_health(&config.proxies[1], 2000, &HealthCheckTarget::default()).await;
            assert!(recovered.success() && !recovered.deferred());
            timeout(Duration::from_secs(2), preferred_server).await???;
            assert!(scheduler.publish(1, recovered).await);
            assert!(!scheduler.schedules[1].deferred);
            assert_eq!(scheduler.schedules[1].latest, Some(true));
            assert_eq!(
                runtime.get_effective_proxy().await.as_ref(),
                Some(&preferred_id)
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn failed_probe_below_exclusion_threshold_restarts_failback_recovery() {
        let mut config = AppConfig::default();
        config.settings.failback_delay_secs = 0;
        let state = StateStore::new_for_testing();
        let runtime = RuntimeState::new(Some("primary".into()));
        runtime.failover_to("secondary").await;

        assert!(!check_and_perform_failback(&config, &state, &runtime).await);
        state
            .record_health_check("primary", true, Some(1.0), None, 3)
            .await;
        assert!(check_and_perform_failback(&config, &state, &runtime).await);
        assert!(runtime.failback_delay_passed(0).await);

        state
            .record_health_check("primary", false, None, Some("HTTP status 502".into()), 3)
            .await;
        assert_eq!(
            state.get_health_status("primary").await,
            HealthStatus::Healthy
        );
        assert!(
            !check_and_perform_failback(&config, &state, &runtime).await,
            "a tolerated failure must not qualify the original proxy for failback"
        );
        assert!(
            !runtime.failback_delay_passed(0).await,
            "a failed check must discard the previous recovery window"
        );

        config.settings.failback_delay_secs = 60;
        state
            .record_health_check("primary", true, Some(1.0), None, 3)
            .await;
        assert!(!check_and_perform_failback(&config, &state, &runtime).await);
        assert!(runtime.failback_delay_passed(0).await);
        assert!(!runtime.failback_delay_passed(60).await);
        assert_eq!(
            runtime.get_effective_proxy().await.as_deref(),
            Some("secondary")
        );
        config.settings.failback_delay_secs = 0;
        assert!(check_and_perform_failback(&config, &state, &runtime).await);

        // A live endpoint invalidation must not reuse its persisted healthy history.
        state.invalidate_observations(&["primary".into()]).await;
        assert!(!check_and_perform_failback(&config, &state, &runtime).await);
        assert!(!runtime.failback_delay_passed(0).await);
    }

    struct RestoreEnv(&'static str, Option<std::ffi::OsString>);

    impl Drop for RestoreEnv {
        fn drop(&mut self) {
            match &self.1 {
                Some(value) => std::env::set_var(self.0, value),
                None => std::env::remove_var(self.0),
            }
        }
    }

    async fn read_request<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> Result<String> {
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            stream.read_exact(&mut byte).await?;
            bytes.push(byte[0]);
            anyhow::ensure!(bytes.len() <= 16 * 1024, "request exceeded fixture cap");
        }
        Ok(String::from_utf8(bytes)?)
    }

    async fn response_server(
        response: Vec<u8>,
    ) -> Result<(ProxyConfig, tokio::task::JoinHandle<Result<String>>)> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let proxy = ProxyConfig {
            id: "probe".into(),
            url: format!("http://{}", listener.local_addr()?),
            auth: ProxyAuth::default(),
            priority: None,
            health_check_url: None,
            weight: 100,
        };
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            let request = read_request(&mut stream).await?;
            // Force a split status token and split final delimiter over real TCP.
            for chunk in response.chunks(2) {
                if let Err(error) = stream.write_all(chunk).await {
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                    ) {
                        break; // A rejection control can close before the full response.
                    }
                    return Err(error).context("Failed writing fragmented health fixture");
                }
                tokio::task::yield_now().await;
            }
            Ok(request)
        });
        Ok((proxy, task))
    }

    /// Hold real probe sockets until the test supplies a response or cancellation.
    async fn pending_probe_server(
        count: usize,
    ) -> Result<(
        String,
        tokio::sync::mpsc::UnboundedReceiver<TcpStream>,
        tokio::task::JoinHandle<Result<()>>,
    )> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}", listener.local_addr()?);
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let server = tokio::spawn(async move {
            for _ in 0..count {
                let (mut stream, _) = listener.accept().await?;
                let request = read_request(&mut stream).await?;
                anyhow::ensure!(request.starts_with("CONNECT "));
                tx.send(stream).context("probe receiver closed")?;
            }
            Ok(())
        });
        Ok((url, rx, server))
    }

    fn concurrent_probe_config(url: &str, count: usize) -> AppConfig {
        let mut config = AppConfig {
            proxies: (0..count)
                .map(|index| ProxyConfig {
                    id: format!("concurrent-probe-{index}"),
                    url: url.to_owned(),
                    auth: ProxyAuth::default(),
                    priority: None,
                    health_check_url: None,
                    weight: 100,
                })
                .collect(),
            ..AppConfig::default()
        };
        config.settings.health_check_timeout_ms = 5000;
        config.settings.health_check_interval_secs = 3600;
        config.settings.consecutive_failures_threshold = 1;
        config
    }

    #[tokio::test]
    async fn recovery_publishes_health_and_degradation_together_for_admissions() -> Result<()> {
        let (url, mut probes, server) = pending_probe_server(1).await?;
        let config = Arc::new(concurrent_probe_config(&url, 1));
        let id = config.proxies[0].id.clone();
        let state = Arc::new(StateStore::new_for_testing());
        state.record_health_check(&id, false, None, None, 1).await;
        let runtime = RuntimeState::new(Some(id.clone()));
        runtime.update_degradation_state(&[], 0).await;
        assert!(runtime.is_degraded().await);

        // Hold the admission gate between capturing its health and policy views.
        let gate = runtime.configuration_gate();
        let admission = gate.read().await;
        let admitted_health = state.routing_snapshot().await;
        let (_tx, rx) = watch::channel(config.clone());
        let round_state = state.clone();
        let round_runtime = runtime.clone();
        let round = tokio::spawn(async move {
            run_health_checks(&config, &rx, &round_state, &round_runtime).await
        });
        let mut probe = timeout(Duration::from_secs(2), probes.recv())
            .await?
            .context("health probe did not run while admission was open")?;
        probe.write_all(b"HTTP/1.1 200 Established\r\n\r\n").await?;

        // Tokio queues writers before new readers. Wait for the result to
        // reach publication; an unprotected implementation finishes instead.
        timeout(Duration::from_secs(2), async {
            while gate.try_read().is_ok() && !round.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        let admitted_runtime = runtime.routing_snapshot().await;
        assert_eq!(
            admitted_health.get_health_status(&id).await,
            HealthStatus::Unhealthy
        );
        assert!(
            admitted_runtime.is_degraded().await,
            "admission lost the active degradation policy"
        );
        assert_eq!(state.get_health_status(&id).await, HealthStatus::Unhealthy);
        drop(admission);

        assert!(timeout(Duration::from_secs(2), round).await??);
        assert_eq!(state.get_health_status(&id).await, HealthStatus::Healthy);
        assert!(!runtime.is_degraded().await);
        server.await??;
        Ok(())
    }

    #[tokio::test]
    async fn health_round_publishes_fast_peer_before_silent_peer_finishes() -> Result<()> {
        let (url, mut pending, slow_server) = pending_probe_server(1).await?;
        let (fast, fast_server) =
            response_server(b"HTTP/1.1 200 Established\r\n\r\n".to_vec()).await?;
        let mut config = concurrent_probe_config(&url, 2);
        config.proxies[1].url = fast.url;
        let config = Arc::new(config);
        let (_config_tx, config_rx) = watch::channel(config.clone());
        let state = Arc::new(StateStore::new_for_testing());
        let state_task = state.clone();
        let round = tokio::spawn(async move {
            run_health_checks(&config, &config_rx, &state_task, &RuntimeState::new(None)).await
        });

        let mut slow = timeout(Duration::from_secs(2), pending.recv())
            .await?
            .context("silent proxy did not receive its probe")?;
        timeout(Duration::from_secs(2), async {
            while state.get_health_status("concurrent-probe-1").await != HealthStatus::Healthy {
                tokio::task::yield_now().await;
            }
        })
        .await
        .context("healthy peer was blocked behind a silent first proxy")?;
        assert_eq!(
            state.get_health_status("concurrent-probe-0").await,
            HealthStatus::Unknown
        );
        assert!(!round.is_finished(), "silent probe should still be pending");
        slow.write_all(b"HTTP/1.1 200 Established\r\n\r\n").await?;
        assert!(timeout(Duration::from_secs(2), round).await??);
        assert_eq!(
            state.get_health_status("concurrent-probe-0").await,
            HealthStatus::Healthy
        );
        slow_server.await??;
        fast_server.await??;
        Ok(())
    }

    #[tokio::test]
    async fn health_round_commits_fresh_priority_winner_before_unrelated_probes_finish(
    ) -> Result<()> {
        let mut config = concurrent_probe_config("", 4);
        config.active_proxy = Some(config.proxies[0].id.clone());
        config.settings.consecutive_failures_threshold = 3;
        let mut pending = Vec::new();
        let mut servers = Vec::new();
        for (index, proxy) in config.proxies.iter_mut().enumerate() {
            let (url, receiver, server) = pending_probe_server(1).await?;
            proxy.url = url;
            proxy.priority = Some(index as u32);
            pending.push(receiver);
            servers.push(server);
        }
        let state = Arc::new(StateStore::new_for_testing());
        for index in [0, 1] {
            state
                .record_health_check(&config.proxies[index].id, true, Some(1.0), None, 3)
                .await;
        }
        for _ in 0..2 {
            state
                .record_health_check(&config.proxies[0].id, false, None, None, 3)
                .await;
        }
        let runtime = RuntimeState::new(config.active_proxy.clone());
        let config = Arc::new(config);
        let (_config_tx, config_rx) = watch::channel(config.clone());
        let round_config = config.clone();
        let round_state = state.clone();
        let round_runtime = runtime.clone();
        let round = tokio::spawn(async move {
            run_health_checks(&round_config, &config_rx, &round_state, &round_runtime).await
        });
        let mut open = Vec::new();
        for receiver in &mut pending {
            open.push(
                timeout(Duration::from_secs(2), receiver.recv())
                    .await?
                    .context("probe was not admitted")?,
            );
        }

        open[0]
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            .await?;
        open[2]
            .write_all(b"HTTP/1.1 200 Established\r\n\r\n")
            .await?;
        timeout(Duration::from_secs(2), async {
            while state.get_health_status(&config.proxies[0].id).await != HealthStatus::Unhealthy
                || state.get_health_status(&config.proxies[2].id).await != HealthStatus::Healthy
            {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        assert_eq!(runtime.get_effective_proxy().await, config.active_proxy);
        assert!(
            !runtime.is_failed_over().await,
            "a faster lower-priority response must not bypass the pending preferred alternative"
        );

        open[1]
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            .await?;
        timeout(Duration::from_secs(2), async {
            while runtime.get_effective_proxy().await.as_deref()
                != Some(config.proxies[2].id.as_str())
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .context("completed failover was blocked behind an unrelated lower-priority probe")?;
        assert_eq!(
            state.get_health_status(&config.proxies[1].id).await,
            HealthStatus::Healthy,
            "the tolerated failure retains aggregate health but cannot qualify a fresh failover candidate"
        );
        assert!(runtime.is_failed_over().await);
        assert!(!round.is_finished());
        open[3]
            .write_all(b"HTTP/1.1 200 Established\r\n\r\n")
            .await?;
        assert!(timeout(Duration::from_secs(2), round).await??);
        for server in servers {
            server.await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn health_round_prioritizes_effective_and_backup_over_queued_silent_peers() -> Result<()>
    {
        // After failover, one silent peer itself becomes the third reserved
        // candidate. Only the original and effective slots are cooling down.
        let ordinary_capacity = MAX_CONCURRENT_HEALTH_CHECKS - 2;
        let (url, mut pending, slow_server) = pending_probe_server(ordinary_capacity).await?;
        let (failed, failed_server) =
            response_server(b"HTTP/1.1 502 Bad Gateway\r\n\r\n".to_vec()).await?;
        let (backup, backup_server) =
            response_server(b"HTTP/1.1 200 Established\r\n\r\n".to_vec()).await?;
        let mut config = concurrent_probe_config(&url, MAX_CONCURRENT_HEALTH_CHECKS + 2);
        let backup_index = MAX_CONCURRENT_HEALTH_CHECKS;
        let primary_index = backup_index + 1;
        config.proxies[backup_index].url = backup.url;
        config.proxies[backup_index].priority = Some(1);
        config.proxies[primary_index].url = failed.url;
        config.proxies[primary_index].priority = Some(0);
        config.active_proxy = Some(config.proxies[primary_index].id.clone());
        let backup_id = config.proxies[backup_index].id.clone();
        let runtime = RuntimeState::new(config.active_proxy.clone());
        let config = Arc::new(config);
        let (_config_tx, config_rx) = watch::channel(config.clone());
        let round_runtime = runtime.clone();
        let round = tokio::spawn(async move {
            run_health_checks(
                &config,
                &config_rx,
                &StateStore::new_for_testing(),
                &round_runtime,
            )
            .await
        });
        timeout(Duration::from_secs(2), async {
            while runtime.get_effective_proxy().await.as_deref() != Some(backup_id.as_str()) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .context("config ordering let silent peers occupy the active and backup probe slots")?;
        let mut open = Vec::new();
        for _ in 0..ordinary_capacity {
            open.push(
                timeout(Duration::from_secs(2), pending.recv())
                    .await?
                    .context("silent probe did not fill an ordinary slot")?,
            );
        }
        assert!(!round.is_finished());
        round.abort();
        assert!(round.await.unwrap_err().is_cancelled());
        for mut stream in open {
            let mut byte = [0];
            assert_eq!(
                timeout(Duration::from_secs(1), stream.read(&mut byte)).await??,
                0,
                "round cancellation left a queued-peer probe open"
            );
        }
        slow_server.await??;
        failed_server.await??;
        backup_server.await??;
        Ok(())
    }

    #[tokio::test]
    async fn health_round_failback_requires_current_success_but_not_unrelated_completions(
    ) -> Result<()> {
        for recovered in [true, false] {
            let mut config = concurrent_probe_config("", 3);
            config.active_proxy = Some(config.proxies[0].id.clone());
            config.settings.failback_delay_secs = 0;
            config.settings.consecutive_failures_threshold = 3;
            let mut pending = Vec::new();
            let mut servers = Vec::new();
            for proxy in &mut config.proxies {
                let (url, receiver, server) = pending_probe_server(1).await?;
                proxy.url = url;
                pending.push(receiver);
                servers.push(server);
            }
            let state = Arc::new(StateStore::new_for_testing());
            state
                .record_health_check(&config.proxies[0].id, true, Some(1.0), None, 3)
                .await;
            let runtime = RuntimeState::new(config.active_proxy.clone());
            runtime.failover_to(&config.proxies[1].id).await;
            runtime.record_recovery_detected().await;
            let config = Arc::new(config);
            let (_config_tx, config_rx) = watch::channel(config.clone());
            let round_config = config.clone();
            let round_state = state.clone();
            let round_runtime = runtime.clone();
            let round = tokio::spawn(async move {
                run_health_checks(&round_config, &config_rx, &round_state, &round_runtime).await
            });
            let mut open = Vec::new();
            for receiver in &mut pending {
                open.push(
                    timeout(Duration::from_secs(2), receiver.recv())
                        .await?
                        .context("probe was not admitted")?,
                );
            }
            open[1]
                .write_all(b"HTTP/1.1 200 Established\r\n\r\n")
                .await?;
            timeout(Duration::from_secs(2), async {
                while state.get_health_status(&config.proxies[1].id).await != HealthStatus::Healthy
                {
                    tokio::task::yield_now().await;
                }
            })
            .await?;
            assert_eq!(
                runtime.get_effective_proxy().await.as_deref(),
                Some(config.proxies[1].id.as_str()),
                "an old primary success must not satisfy its pending current probe"
            );

            let response: &[u8] = if recovered {
                b"HTTP/1.1 200 Established\r\n\r\n"
            } else {
                b"HTTP/1.1 502 Bad Gateway\r\n\r\n"
            };
            open[0].write_all(response).await?;
            timeout(Duration::from_secs(2), async {
                if recovered {
                    while runtime.is_failed_over().await {
                        tokio::task::yield_now().await;
                    }
                } else {
                    while runtime.failback_delay_passed(0).await {
                        tokio::task::yield_now().await;
                    }
                }
            })
            .await?;
            let expected = &config.proxies[usize::from(!recovered)].id;
            assert_eq!(runtime.get_effective_proxy().await.as_ref(), Some(expected));
            assert!(!round.is_finished());
            open[2]
                .write_all(b"HTTP/1.1 200 Established\r\n\r\n")
                .await?;
            assert!(timeout(Duration::from_secs(2), round).await??);
            assert_eq!(runtime.get_effective_proxy().await.as_ref(), Some(expected));
            for server in servers {
                server.await??;
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn failback_deadline_wakes_between_probes_and_rechecks_generation() -> Result<()> {
        for reload_while_waiting in [false, true] {
            let (primary_url, mut primary, primary_server) = pending_probe_server(1).await?;
            let (backup, backup_server) =
                response_server(b"HTTP/1.1 200 OK\r\n\r\n".to_vec()).await?;
            let mut config = concurrent_probe_config(&primary_url, 2);
            config.proxies[1].url = backup.url;
            config.active_proxy = Some(config.proxies[0].id.clone());
            config.settings.failback_delay_secs = 1;
            let config = Arc::new(config);
            let runtime = RuntimeState::new(config.active_proxy.clone());
            runtime.failover_to(&config.proxies[1].id).await;
            let (config_tx, config_rx) = watch::channel(config.clone());
            let state = StateStore::new_for_testing();
            let mut scheduler = HealthScheduler::new(&config, &config_rx, &state, &runtime).await;
            assert_eq!(
                timeout(Duration::from_secs(3), scheduler.step()).await?,
                Some(1)
            );
            let recovered = tokio::spawn(async move {
                let mut socket = primary.recv().await.context("original probe must start")?;
                socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
                Ok::<_, anyhow::Error>(())
            });
            assert_eq!(
                timeout(Duration::from_secs(3), scheduler.step()).await?,
                Some(0)
            );
            recovered.await??;
            primary_server.await??;
            backup_server.await??;
            let deadline = runtime
                .failback_deadline(1)
                .await
                .context("a successful original probe must arm recovery")?;

            // Neither endpoint will be probed for another hour. Hold the
            // gate across expiry to exercise the same wait as a real reload.
            let gate = runtime.configuration_gate().write_owned().await;
            let mut waiting = Box::pin(scheduler.step());
            tokio::select! {
                _ = &mut waiting => anyhow::bail!("unexpected probe before failback"),
                _ = tokio::time::sleep_until(deadline + Duration::from_millis(20)) => {}
            }
            assert!(runtime.is_failed_over().await);
            if reload_while_waiting {
                config_tx.send_replace(Arc::new(config.as_ref().clone()));
            }
            drop(gate);
            if reload_while_waiting {
                assert_eq!(timeout(Duration::from_secs(2), waiting).await?, None);
                assert!(runtime.is_failed_over().await);
            } else {
                tokio::select! {
                    _ = waiting => anyhow::bail!("failback fabricated a probe result"),
                    result = timeout(Duration::from_secs(2), async {
                        while runtime.is_failed_over().await {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    }) => result.context("failback waited for the hourly probe")?,
                }
                assert_eq!(runtime.get_effective_proxy().await, config.active_proxy);
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn failed_probe_clears_recovery_before_an_incomplete_round_is_cancelled() -> Result<()> {
        let (url, mut pending, slow_server) = pending_probe_server(1).await?;
        let (failed, failed_server) =
            response_server(b"HTTP/1.1 502 Bad Gateway\r\n\r\n".to_vec()).await?;
        let mut config = concurrent_probe_config(&url, 2);
        config.proxies[0].url = failed.url;
        config.settings.consecutive_failures_threshold = 3;
        let config = Arc::new(config);
        let (_config_tx, config_rx) = watch::channel(config.clone());
        let state = Arc::new(StateStore::new_for_testing());
        state
            .record_health_check("concurrent-probe-0", true, Some(1.0), None, 3)
            .await;
        let runtime = RuntimeState::new(Some("concurrent-probe-0".into()));
        runtime.failover_to("concurrent-probe-1").await;
        runtime.record_recovery_detected().await;
        assert!(runtime.failback_delay_passed(0).await);
        let state_task = state.clone();
        let runtime_task = runtime.clone();
        let round = tokio::spawn(async move {
            run_health_checks(&config, &config_rx, &state_task, &runtime_task).await
        });
        let mut slow = timeout(Duration::from_secs(2), pending.recv())
            .await?
            .context("silent proxy did not receive its probe")?;
        timeout(Duration::from_secs(2), async {
            while runtime.failback_delay_passed(0).await {
                tokio::task::yield_now().await;
            }
        })
        .await
        .context("failed probe left the prior recovery window active")?;
        assert_eq!(
            state.get_health_status("concurrent-probe-0").await,
            HealthStatus::Healthy,
            "this failure must remain below the exclusion threshold"
        );
        assert!(
            !state
                .latest_health_check_succeeded("concurrent-probe-0")
                .await
        );
        assert!(
            !round.is_finished(),
            "the other probe should still be pending"
        );
        round.abort();
        assert!(round.await.unwrap_err().is_cancelled());
        let mut byte = [0];
        assert_eq!(
            timeout(Duration::from_secs(1), slow.read(&mut byte)).await??,
            0
        );
        slow_server.await??;
        failed_server.await??;
        Ok(())
    }

    #[tokio::test]
    async fn health_round_caps_open_probes_and_refills_completed_slots() -> Result<()> {
        let count = MAX_CONCURRENT_HEALTH_CHECKS + 2;
        let (url, mut pending, server) = pending_probe_server(count).await?;
        let config = Arc::new(concurrent_probe_config(&url, count));
        let (_config_tx, config_rx) = watch::channel(config.clone());
        let state = Arc::new(StateStore::new_for_testing());
        let state_task = state.clone();
        let round = tokio::spawn(async move {
            run_health_checks(&config, &config_rx, &state_task, &RuntimeState::new(None)).await
        });

        let mut open = Vec::new();
        for _ in 0..MAX_CONCURRENT_HEALTH_CHECKS {
            open.push(
                timeout(Duration::from_secs(2), pending.recv())
                    .await?
                    .context("concurrent probe was never admitted")?,
            );
        }
        assert!(
            timeout(Duration::from_millis(100), pending.recv())
                .await
                .is_err(),
            "probe admission exceeded the socket cap"
        );
        for _ in 0..2 {
            let mut completed = open.pop().context("no pending probe to release")?;
            completed
                .write_all(b"HTTP/1.1 200 Established\r\n\r\n")
                .await?;
            open.push(
                timeout(Duration::from_secs(2), pending.recv())
                    .await?
                    .context("completion did not admit a queued probe")?,
            );
        }
        for mut stream in open {
            stream
                .write_all(b"HTTP/1.1 200 Established\r\n\r\n")
                .await?;
        }
        assert!(timeout(Duration::from_secs(2), round).await??);
        server.await??;
        assert_eq!(state.get_healthy_proxies().await.len(), count);
        Ok(())
    }

    async fn next_pending_probe(
        receiver: &mut tokio::sync::mpsc::UnboundedReceiver<TcpStream>,
    ) -> Result<TcpStream> {
        timeout(Duration::from_secs(2), receiver.recv())
            .await
            .context("health probe missed its independent deadline")?
            .context("probe listener ended before admission")
    }

    #[tokio::test]
    async fn all_failed_proxies_reserve_capacity_for_backup_recovery() -> Result<()> {
        let count = MAX_CONCURRENT_HEALTH_CHECKS + 4;
        let mut config = concurrent_probe_config("", count);
        config.settings.health_check_interval_secs = 1;
        config.settings.health_check_timeout_ms = 10_000;
        config.settings.degradation_delay_secs = 0;
        config.active_proxy = Some(config.proxies[0].id.clone());
        let mut receivers = Vec::new();
        let mut servers = Vec::new();
        for (index, proxy) in config.proxies.iter_mut().enumerate() {
            let (url, receiver, server) = pending_probe_server(4).await?;
            proxy.url = url;
            proxy.priority = Some(index as u32);
            receivers.push(receiver);
            servers.push(server);
        }
        let config = Arc::new(config);
        let state = Arc::new(StateStore::new_for_testing());
        let runtime = RuntimeState::new(config.active_proxy.clone());
        let (_config_tx, config_rx) = watch::channel(config.clone());
        let (stop_tx, stop_rx) = watch::channel(false);
        let mut task = tokio::spawn(health_check_loop(
            config_rx,
            state.clone(),
            runtime.clone(),
            stop_rx,
        ));
        let mut open = Vec::new();
        let outcome = timeout(Duration::from_secs(8), async {
            // Every endpoint has a real negative observation. Recovery must
            // not rely on an untested peer still counting as available.
            for receiver in &mut receivers {
                next_pending_probe(receiver)
                    .await?
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                    .await?;
            }
            timeout(Duration::from_secs(2), async {
                while !available_proxy_ids(&config, &state).await.is_empty()
                    || !runtime.is_degraded().await
                {
                    tokio::task::yield_now().await;
                }
            })
            .await?;

            // Fill ordinary retry capacity with silent known-failed peers.
            // The backup fails quickly once more, then is ready to recover
            // before any of those ten-second probes can finish.
            open.push(next_pending_probe(&mut receivers[0]).await?);
            next_pending_probe(&mut receivers[1])
                .await?
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                .await?;
            for receiver in receivers
                .iter_mut()
                .take(MAX_CONCURRENT_HEALTH_CHECKS - 1)
                .skip(2)
            {
                open.push(next_pending_probe(receiver).await?);
            }
            timeout(Duration::from_secs(2), async {
                while state.get_all_stats().await[&config.proxies[1].id].consecutive_failures < 2 {
                    tokio::task::yield_now().await;
                }
            })
            .await?;
            anyhow::ensure!(
                state.get_health_status(&config.proxies[1].id).await == HealthStatus::Unhealthy,
                "a failed backup became eligible without a successful probe"
            );

            let mut recovered = next_pending_probe(&mut receivers[1]).await.context(
                "recovered backup was starved behind silent failed peers despite reserved capacity",
            )?;
            recovered
                .write_all(b"HTTP/1.1 200 Established\r\n\r\n")
                .await?;
            timeout(Duration::from_secs(2), async {
                while runtime.get_effective_proxy().await.as_deref()
                    != Some(config.proxies[1].id.as_str())
                    || state.get_health_status(&config.proxies[1].id).await != HealthStatus::Healthy
                    || runtime.is_degraded().await
                {
                    tokio::task::yield_now().await;
                }
            })
            .await?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .context("all-failed recovery scenario exceeded its bounded window")
        .and_then(|result| result);

        // Reap the health loop and every listener even when the regression
        // fails, rather than leaving the silent cohort alive until its timeout.
        let _ = stop_tx.send(true);
        let stopped = timeout(Duration::from_secs(1), &mut task).await;
        if stopped.is_err() {
            task.abort();
            let _ = task.await;
        }
        for server in servers {
            server.abort();
            let _ = server.await;
        }
        outcome?;
        stopped.context("health loop did not stop after recovery test")??;
        for mut probe in open {
            anyhow::ensure!(
                timeout(Duration::from_secs(1), probe.read(&mut [0])).await?? == 0,
                "shutdown left a known-failed probe open"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn ongoing_health_checks_preserve_active_capacity_across_priority_changes() -> Result<()>
    {
        use std::collections::HashMap;

        let count = MAX_CONCURRENT_HEALTH_CHECKS + 4;
        let mut config = concurrent_probe_config("", count);
        config.settings.health_check_interval_secs = 1;
        config.settings.health_check_timeout_ms = 10_000;
        config.settings.auto_failback = false;
        config.active_proxy = Some(config.proxies[0].id.clone());
        let mut receivers = Vec::new();
        let mut servers = Vec::new();
        for (index, proxy) in config.proxies.iter_mut().enumerate() {
            let (url, receiver, server) = pending_probe_server(4).await?;
            proxy.url = url;
            proxy.priority = Some(index as u32);
            receivers.push(receiver);
            servers.push(server);
        }
        let config = Arc::new(config);
        let state = Arc::new(StateStore::new_for_testing());
        let runtime = RuntimeState::new(config.active_proxy.clone());
        runtime.failover_to(&config.proxies[1].id).await;
        let (_config_tx, config_rx) = watch::channel(config.clone());
        let (stop_tx, stop_rx) = watch::channel(false);
        let task = tokio::spawn(health_check_loop(
            config_rx,
            state.clone(),
            runtime.clone(),
            stop_rx,
        ));
        let mut open = HashMap::new();
        // Two current roles plus 29 ordinary probes. The spare priority slot
        // is needed when the original becomes an excluded alternative.
        for (index, receiver) in receivers.iter_mut().enumerate().take(31) {
            open.insert(index, next_pending_probe(receiver).await?);
        }
        for (index, response) in [
            (0, b"HTTP/1.1 502 Bad Gateway\r\n\r\n".as_slice()),
            (1, b"HTTP/1.1 200 Established\r\n\r\n".as_slice()),
            (2, b"HTTP/1.1 200 Established\r\n\r\n".as_slice()),
            (3, b"HTTP/1.1 200 Established\r\n\r\n".as_slice()),
        ] {
            open.remove(&index)
                .context("initial priority probe missing")?
                .write_all(response)
                .await?;
        }
        // Original=0, effective=1, candidate=2 now have separate reservations.
        for index in [31, 32] {
            open.insert(index, next_pending_probe(&mut receivers[index]).await?);
        }
        for index in [0, 1, 2] {
            open.insert(index, next_pending_probe(&mut receivers[index]).await?);
        }
        assert_eq!(open.len(), MAX_CONCURRENT_HEALTH_CHECKS);
        assert!(receivers[3].try_recv().is_err());
        assert!(receivers[33].try_recv().is_err());

        open.remove(&1)
            .context("effective retry missing")?
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            .await?;
        // Keep its following negative retry in flight while candidate 2 wins.
        open.insert(1, next_pending_probe(&mut receivers[1]).await?);
        open.remove(&2)
            .context("candidate retry missing")?
            .write_all(b"HTTP/1.1 200 Established\r\n\r\n")
            .await?;
        timeout(Duration::from_secs(2), async {
            while runtime.get_effective_proxy().await.as_deref()
                != Some(config.proxies[2].id.as_str())
            {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        // The old effective and original are both silent, and 29 unrelated
        // sockets are still open. New candidate 3 must not steal active 2's
        // cooling slot even though it is already due.
        open.insert(2, next_pending_probe(&mut receivers[2]).await?);
        assert!(receivers[3].try_recv().is_err());
        assert_eq!(open.len(), MAX_CONCURRENT_HEALTH_CHECKS);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        for index in [0, 1, 2] {
            assert!(
                receivers[index].try_recv().is_err(),
                "a second probe overlapped an unfinished probe for {index}"
            );
        }

        // Releasing capacity admits the new candidate and the oldest queued
        // ordinary peers, rather than repeatedly rechecking completed peers.
        for index in 4..8 {
            open.remove(&index)
                .context("ordinary probe missing")?
                .write_all(b"HTTP/1.1 200 Established\r\n\r\n")
                .await?;
        }
        for index in [3, 33, 34, 35] {
            open.insert(index, next_pending_probe(&mut receivers[index]).await?);
        }
        assert_eq!(open.len(), MAX_CONCURRENT_HEALTH_CHECKS);
        stop_tx.send(true)?;
        timeout(Duration::from_secs(1), task).await??;
        for (_, mut probe) in open {
            assert_eq!(
                timeout(Duration::from_secs(1), probe.read(&mut [0])).await??,
                0,
                "shutdown left a scheduled probe open"
            );
        }
        for server in servers {
            server.abort();
        }
        Ok(())
    }

    #[tokio::test]
    async fn reload_only_carries_failed_live_checks_into_candidate_selection() {
        let mut config = concurrent_probe_config("http://127.0.0.1:9", 3);
        config.active_proxy = Some(config.proxies[0].id.clone());
        config.settings.consecutive_failures_threshold = 3;
        let config = Arc::new(config);
        let (_tx, rx) = watch::channel(config.clone());
        let state = StateStore::new_for_testing();
        let runtime = RuntimeState::new(config.active_proxy.clone());
        let preferred = &config.proxies[1].id;
        let fallback = &config.proxies[2].id;
        for proxy in &config.proxies {
            state
                .record_health_check(&proxy.id, true, Some(1.0), None, 3)
                .await;
        }
        state
            .record_health_check(preferred, false, None, None, 3)
            .await;
        let mut scheduler = HealthScheduler::new(&config, &rx, &state, &runtime).await;
        assert!(
            scheduler.available.contains(preferred),
            "a tolerated failure must not withdraw an active route"
        );
        scheduler.schedules[1].in_flight = true;
        assert_eq!(
            scheduler.observations(Instant::now()),
            vec![None, Some(false), None],
            "successes need rechecking, but a failed candidate stays excluded"
        );
        let success = || HealthCheckResult {
            outcome: ProbeOutcome::Success,
            latency_ms: 1.0,
            failure_reason: None,
        };
        assert!(scheduler.publish(2, success()).await);
        let winner = |scheduler: &HealthScheduler<'_>| {
            find_best_healthy_proxy(
                &config,
                &scheduler.observations(Instant::now()),
                &config.proxies[0].id,
            )
        };
        assert_eq!(winner(&scheduler).as_ref(), Some(fallback));
        assert!(scheduler.publish(1, success()).await);
        assert_eq!(winner(&scheduler).as_ref(), Some(preferred));

        // Changed endpoints keep historical counters, but their live failures
        // have been invalidated before the new scheduler starts.
        state
            .record_health_check(preferred, false, None, None, 3)
            .await;
        state
            .invalidate_observations(std::slice::from_ref(preferred))
            .await;
        let mut replaced = HealthScheduler::new(&config, &rx, &state, &runtime).await;
        assert!(replaced.publish(2, success()).await);
        assert!(winner(&replaced).is_none());
    }

    #[tokio::test]
    async fn ongoing_failover_waits_for_expired_success_but_not_a_known_failed_retry() -> Result<()>
    {
        for preferred_was_healthy in [true, false] {
            let mut config = concurrent_probe_config("", 3);
            config.settings.health_check_interval_secs = 1;
            config.settings.auto_failback = false;
            config.active_proxy = Some(config.proxies[0].id.clone());
            let mut receivers = Vec::new();
            let mut servers = Vec::new();
            for (index, proxy) in config.proxies.iter_mut().enumerate() {
                let (url, receiver, server) = pending_probe_server(2).await?;
                proxy.url = url;
                proxy.priority = Some(index as u32);
                receivers.push(receiver);
                servers.push(server);
            }
            let config = Arc::new(config);
            let state = Arc::new(StateStore::new_for_testing());
            let runtime = RuntimeState::new(config.active_proxy.clone());
            let (_config_tx, config_rx) = watch::channel(config.clone());
            let (stop_tx, stop_rx) = watch::channel(false);
            let task = tokio::spawn(health_check_loop(
                config_rx,
                state.clone(),
                runtime.clone(),
                stop_rx,
            ));
            for (index, receiver) in receivers.iter_mut().enumerate() {
                let response: &[u8] = if index == 1 && !preferred_was_healthy {
                    b"HTTP/1.1 502 Bad Gateway\r\n\r\n"
                } else {
                    b"HTTP/1.1 200 Established\r\n\r\n"
                };
                next_pending_probe(receiver)
                    .await?
                    .write_all(response)
                    .await?;
            }
            let mut second = Vec::new();
            for receiver in &mut receivers {
                second.push(next_pending_probe(receiver).await?);
            }
            let previous = state.get_all_stats().await[&config.proxies[2].id].last_health_check;
            second[0]
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                .await?;
            second[2]
                .write_all(b"HTTP/1.1 200 Established\r\n\r\n")
                .await?;
            timeout(Duration::from_secs(2), async {
                while state.get_health_status(&config.proxies[0].id).await
                    != HealthStatus::Unhealthy
                    || state.get_all_stats().await[&config.proxies[2].id].last_health_check
                        == previous
                {
                    tokio::task::yield_now().await;
                }
            })
            .await?;
            // Read across the same gate as admissions to observe the complete
            // health/routing publication rather than a half-finished update.
            let generation = runtime.configuration_gate().read_owned().await;
            let expected = if preferred_was_healthy { 0 } else { 2 };
            assert_eq!(
                runtime.get_effective_proxy().await.as_deref(),
                Some(config.proxies[expected].id.as_str()),
                "preferred probe pending after prior success={preferred_was_healthy}"
            );
            drop(generation);

            second[1]
                .write_all(if preferred_was_healthy {
                    b"HTTP/1.1 502 Bad Gateway\r\n\r\n"
                } else {
                    b"HTTP/1.1 200 Established\r\n\r\n"
                })
                .await?;
            timeout(Duration::from_secs(2), async {
                while runtime.get_effective_proxy().await.as_deref()
                    != Some(config.proxies[2].id.as_str())
                {
                    tokio::task::yield_now().await;
                }
            })
            .await?;
            stop_tx.send(true)?;
            timeout(Duration::from_secs(1), task).await??;
            for server in servers {
                server.await??;
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn maximum_health_interval_remains_interruptible_by_reload() -> Result<()> {
        let (url, mut pending, server) = pending_probe_server(2).await?;
        let mut config = concurrent_probe_config(&url, 1);
        config.settings.health_check_interval_secs = u64::MAX;
        let (config_tx, config_rx) = watch::channel(Arc::new(config.clone()));
        let (stop_tx, stop_rx) = watch::channel(false);
        let state = Arc::new(StateStore::new_for_testing());
        let task = tokio::spawn(health_check_loop(
            config_rx,
            state.clone(),
            RuntimeState::new(None),
            stop_rx,
        ));
        next_pending_probe(&mut pending)
            .await?
            .write_all(b"HTTP/1.1 200 Established\r\n\r\n")
            .await?;
        timeout(Duration::from_secs(2), async {
            while state.get_health_status(&config.proxies[0].id).await != HealthStatus::Healthy {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        assert!(timeout(Duration::from_millis(100), pending.recv())
            .await
            .is_err());
        assert!(
            !task.is_finished(),
            "maximum interval panicked the health task"
        );
        config.settings.health_check_interval_secs = 1;
        config_tx.send_replace(Arc::new(config));
        let mut reloaded = next_pending_probe(&mut pending).await?;
        stop_tx.send(true)?;
        timeout(Duration::from_secs(1), task).await??;
        assert_eq!(
            timeout(Duration::from_secs(1), reloaded.read(&mut [0])).await??,
            0
        );
        server.await??;
        Ok(())
    }

    #[tokio::test]
    async fn health_loop_reload_and_shutdown_close_every_pending_probe() -> Result<()> {
        let count = 4;
        let (url, mut pending, server) = pending_probe_server(count * 2).await?;
        let mut config = concurrent_probe_config(&url, count);
        let (config_tx, config_rx) = watch::channel(Arc::new(config.clone()));
        let (stop_tx, stop_rx) = watch::channel(false);
        let state = Arc::new(StateStore::new_for_testing());
        let runtime = RuntimeState::new(None);
        let task = tokio::spawn(health_check_loop(
            config_rx,
            state.clone(),
            runtime.clone(),
            stop_rx,
        ));

        for shutdown in [false, true] {
            let mut open = Vec::new();
            for _ in 0..count {
                open.push(
                    timeout(Duration::from_secs(2), pending.recv())
                        .await?
                        .context("expected all probes to start together")?,
                );
            }
            if shutdown {
                stop_tx.send(true)?;
            } else {
                let generation = runtime.configuration_gate().write_owned().await;
                config.settings.health_check_enabled = false;
                state
                    .invalidate_observations(
                        &config
                            .proxies
                            .iter()
                            .map(|proxy| proxy.id.clone())
                            .collect::<Vec<_>>(),
                    )
                    .await;
                config_tx.send_replace(Arc::new(config.clone()));
                drop(generation);
            }
            for mut stream in open {
                let mut byte = [0];
                assert_eq!(
                    timeout(Duration::from_secs(1), stream.read(&mut byte)).await??,
                    0,
                    "cancellation left a probe socket open"
                );
            }
            assert!(
                state.get_all_stats().await.is_empty(),
                "canceled observations must not publish health or failures"
            );
            if !shutdown {
                config.settings.health_check_enabled = true;
                config_tx.send_replace(Arc::new(config.clone()));
            }
        }
        timeout(Duration::from_secs(1), task).await??;
        server.await??;
        Ok(())
    }

    #[tokio::test]
    async fn health_round_rejects_completed_results_after_generation_changes() -> Result<()> {
        let (url, mut pending, server) = pending_probe_server(2).await?;
        let mut config = concurrent_probe_config(&url, 2);
        config.active_proxy = Some(config.proxies[0].id.clone());
        config.settings.failback_delay_secs = 0;
        let config = Arc::new(config);
        let (config_tx, config_rx) = watch::channel(config.clone());
        let state = Arc::new(StateStore::new_for_testing());
        let state_task = state.clone();
        let runtime = RuntimeState::new(config.active_proxy.clone());
        runtime.failover_to(&config.proxies[1].id).await;
        let runtime_task = runtime.clone();
        let old_config = config.clone();
        let round = tokio::spawn(async move {
            run_health_checks(&old_config, &config_rx, &state_task, &runtime_task).await
        });
        let mut open = Vec::new();
        for _ in 0..2 {
            open.push(
                timeout(Duration::from_secs(2), pending.recv())
                    .await?
                    .context("probe did not reach upstream")?,
            );
        }
        let generation = runtime.configuration_gate().write_owned().await;
        for stream in &mut open {
            stream
                .write_all(b"HTTP/1.1 200 Established\r\n\r\n")
                .await?;
        }
        config_tx.send_replace(Arc::new(config.as_ref().clone()));
        drop(generation);
        assert!(!timeout(Duration::from_secs(2), round).await??);
        assert!(state.get_all_stats().await.is_empty());
        assert!(runtime.is_failed_over().await);
        assert_eq!(
            runtime.get_effective_proxy().await.as_deref(),
            Some(config.proxies[1].id.as_str()),
            "an obsolete successful primary probe must not publish failback"
        );
        server.await??;
        Ok(())
    }

    #[tokio::test]
    async fn health_loop_live_enable_cancel_disable_and_interval_follow_config() -> Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let started = Arc::new(tokio::sync::Notify::new());
        let closed = Arc::new(tokio::sync::Notify::new());
        let requests = Arc::new(AtomicUsize::new(0));
        let server_started = started.clone();
        let server_closed = closed.clone();
        let count = requests.clone();
        let server: tokio::task::JoinHandle<Result<()>> = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await?;
                let request = read_request(&mut stream).await?;
                anyhow::ensure!(request.starts_with("CONNECT live.health.invalid:443 HTTP/1.1"));
                if count.fetch_add(1, Ordering::SeqCst) == 0 {
                    server_started.notify_one();
                    // No server deadline/response: config cancellation must
                    // release this socket and prevent an obsolete result.
                    let mut byte = [0];
                    anyhow::ensure!(stream.read(&mut byte).await? == 0);
                    server_closed.notify_one();
                } else {
                    stream
                        .write_all(b"HTTP/1.1 200 Established\r\n\r\n")
                        .await?;
                }
            }
        });
        let mut config = AppConfig {
            proxies: vec![ProxyConfig {
                id: "live-health-cancellation".into(),
                url: format!("http://{address}"),
                auth: ProxyAuth::default(),
                priority: None,
                health_check_url: None,
                weight: 100,
            }],
            ..AppConfig::default()
        };
        config.settings.health_check_enabled = false;
        config.settings.health_check_interval_secs = 3600;
        config.settings.health_check_timeout_ms = 5000;
        config.settings.health_check_target = HealthCheckTarget::Connect {
            host: "live.health.invalid".into(),
            port: 443,
        };
        let (config_tx, config_rx) = watch::channel(Arc::new(config.clone()));
        let (stop_tx, stop_rx) = watch::channel(false);
        let state = Arc::new(StateStore::new_for_testing());
        let runtime = RuntimeState::new(None);
        let task = tokio::spawn(health_check_loop(
            config_rx,
            state.clone(),
            runtime.clone(),
            stop_rx,
        ));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(requests.load(Ordering::SeqCst), 0);
        config.settings.health_check_enabled = true;
        config_tx.send_replace(Arc::new(config.clone()));
        timeout(Duration::from_secs(1), started.notified()).await?;
        config.settings.health_check_enabled = false;
        {
            let generation = runtime.configuration_gate().write_owned().await;
            state
                .invalidate_observations(&["live-health-cancellation".into()])
                .await;
            config_tx.send_replace(Arc::new(config.clone()));
            drop(generation);
        }
        timeout(Duration::from_secs(1), closed.notified()).await?;
        assert_eq!(
            state.get_health_status("live-health-cancellation").await,
            HealthStatus::Unknown
        );
        config.settings.health_check_enabled = true;
        config.settings.health_check_interval_secs = 1;
        config_tx.send_replace(Arc::new(config.clone()));
        timeout(Duration::from_secs(3), async {
            while requests.load(Ordering::SeqCst) < 3
                || state.get_health_status("live-health-cancellation").await
                    != HealthStatus::Healthy
            {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await?;
        config.settings.health_check_enabled = false;
        config_tx.send_replace(Arc::new(config));
        tokio::time::sleep(Duration::from_millis(100)).await;
        let stable = requests.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(2100)).await;
        assert_eq!(requests.load(Ordering::SeqCst), stable);
        stop_tx.send(true)?;
        timeout(Duration::from_secs(1), task).await??;
        server.abort();
        let _ = server.await;
        Ok(())
    }

    #[tokio::test]
    async fn authenticated_probe_sources_and_precedence() -> Result<()> {
        let env_user = "RUST_PROXY_HEALTH_SOURCE_TEST_USER";
        let env_pass = "RUST_PROXY_HEALTH_SOURCE_TEST_PASS";
        let old_user = std::env::var_os(env_user);
        let old_pass = std::env::var_os(env_pass);
        let _user_guard = RestoreEnv(env_user, old_user);
        let _pass_guard = RestoreEnv(env_pass, old_pass);
        std::env::set_var(env_user, "env-user");
        std::env::set_var(env_pass, "env-pass");
        for (source, expected) in [
            ("url", "url-user:url+p:ass"),
            ("config", "config-user:config-pass"),
            ("env", "env-user:env-pass"),
            ("mixed", "env-user:config-pass"),
        ] {
            let (mut proxy, task) =
                response_server(b"HTTP/1.1 200 Established\r\n\r\n".to_vec()).await?;
            proxy.url = proxy
                .url
                .replacen("http://", "http://url-user:url%2Bp%3Aass@", 1);
            if source != "url" {
                proxy.auth.username = Some("config-user".into());
                proxy.auth.password = Some("config-pass".into());
            }
            if source == "env" || source == "mixed" {
                proxy.auth.username_env = Some(env_user.into());
            }
            if source == "env" {
                proxy.auth.password_env = Some(env_pass.into());
            }
            let result = check_proxy_health(&proxy, 1000, &HealthCheckTarget::default()).await;
            assert!(
                result.success(),
                "source {source}: {:?}",
                result.failure_reason
            );
            let request = task.await??;
            let token = base64::engine::general_purpose::STANDARD.encode(expected);
            assert!(
                request.contains(&format!("Proxy-Authorization: Basic {token}\r\n")),
                "credential precedence did not reach the endpoint for {source}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn connect_health_targets_send_unambiguous_authorities() -> Result<()> {
        for (configured, authority) in [
            ("CONNECT 2001:db8::1:443", "[2001:db8::1]:443"),
            ("CONNECT [2001:db8::1]:443", "[2001:db8::1]:443"),
            ("CONNECT ::ffff:192.0.2.1:8443", "[::ffff:192.0.2.1]:8443"),
            ("CONNECT [::ffff:192.0.2.1]:8443", "[::ffff:192.0.2.1]:8443"),
            ("CONNECT 192.0.2.1:8443", "192.0.2.1:8443"),
            ("CONNECT health.example:443", "health.example:443"),
        ] {
            let target = HealthCheckTarget::parse(configured)?;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let proxy = ProxyConfig {
                id: "health-connect-authority".into(),
                url: format!("http://{}", listener.local_addr()?),
                auth: ProxyAuth::default(),
                priority: None,
                health_check_url: None,
                weight: 100,
            };
            let server = async {
                let (mut stream, _) = listener.accept().await?;
                let request = read_request(&mut stream).await?;
                // Reject ambiguous authorities like a strict HTTP proxy. A
                // syntactically accepted target must not false-fail health.
                let accepted = request.starts_with(&format!("CONNECT {authority} HTTP/1.1\r\n"))
                    && request
                        .lines()
                        .any(|line| line == format!("Host: {authority}"));
                let response: &[u8] = if accepted {
                    b"HTTP/1.1 200 Established\r\n\r\n"
                } else {
                    b"HTTP/1.1 400 Bad Request\r\n\r\n"
                };
                stream.write_all(response).await?;
                Ok::<_, anyhow::Error>(request)
            };
            let (result, request) = timeout(Duration::from_secs(2), async {
                tokio::join!(check_proxy_health(&proxy, 1000, &target), server)
            })
            .await?;
            let request = request?;
            assert!(
                result.success(),
                "target {configured}: {:?}; received {request:?}",
                result.failure_reason
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn probes_reject_auth_failures_incidental_status_digits_and_large_heads() -> Result<()> {
        let mut oversize = b"HTTP/1.1 200 OK\r\nX-Large: ".to_vec();
        oversize.extend(std::iter::repeat_n(b'x', 16 * 1024));
        oversize.extend_from_slice(b"\r\n\r\n");
        let cases = [
            (b"HTTP/1.1 204 Ready\r\n\r\n".to_vec(), true),
            (b"HTTP/1.1 407 Need auth 200\r\n\r\n".to_vec(), false),
            (b"HTTP/1.1 502 token-200-secret\r\n\r\n".to_vec(), false),
            (b"HTTP/9.9 200 token-200-secret\r\n\r\n".to_vec(), false),
            (b"HTTP/1.1 2000 token-200-secret\r\n\r\n".to_vec(), false),
            (b"HTTP/1.1 200 OK\r\nX: truncated".to_vec(), false),
            (oversize, false),
        ];
        for (response, expected) in cases {
            let (proxy, task) = response_server(response).await?;
            let result = check_proxy_health(&proxy, 2000, &HealthCheckTarget::default()).await;
            assert_eq!(result.success(), expected, "exact status/header decision");
            assert!(!result.deferred(), "admitted CONNECT result was deferred");
            assert!(
                !result
                    .failure_reason
                    .as_deref()
                    .unwrap_or_default()
                    .contains("token-200-secret"),
                "untrusted reason phrase leaked"
            );
            task.await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn silent_probe_uses_its_own_shorter_deadline_and_closes_socket() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let mut proxy = ProxyConfig {
            id: "silent".into(),
            url: format!("http://{}", listener.local_addr()?),
            auth: ProxyAuth::default(),
            priority: None,
            health_check_url: None,
            weight: 100,
        };
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            read_request(&mut stream).await?;
            let mut byte = [0];
            // No fixture deadline: the client must cancel and release its socket.
            Ok::<_, anyhow::Error>(stream.read(&mut byte).await?)
        });
        let started = Instant::now();
        let result = check_proxy_health(&proxy, 200, &HealthCheckTarget::default()).await;
        assert!(!result.success());
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(timeout(Duration::from_secs(1), server).await???, 0);
        proxy.auth.username = Some("only-one".into());
        assert!(UpstreamProxy::from_config(&proxy).is_err());
        proxy.auth.password = Some("unused".into());
        proxy.auth.password_env =
            Some("RUST_PROXY_DEFINITELY_MISSING_HEALTH_CREDENTIAL_20261013".into());
        assert!(
            UpstreamProxy::from_config(&proxy).is_err(),
            "missing explicit environment must not fall back"
        );
        Ok(())
    }

    #[tokio::test]
    async fn http_get_is_absolute_authenticated_and_honors_per_proxy_override() -> Result<()> {
        for target in [
            "http://first.invalid:8080/health?probe=1",
            "http://second.invalid/ready",
        ] {
            let (mut proxy, task) = response_server(b"HTTP/1.1 204 Ready\r\n\r\n".to_vec()).await?;
            proxy.auth.username = Some("get-user".into());
            proxy.auth.password = Some("get-pass".into());
            proxy.health_check_url = Some(target.into());
            let result = check_proxy_health(&proxy, 1000, &HealthCheckTarget::default()).await;
            assert!(result.success(), "{:?}", result.failure_reason);
            let request = task.await??;
            assert!(
                request.starts_with(&format!("GET {target} HTTP/1.1\r\n")),
                "GET override/absolute form was not sent"
            );
            assert!(request.contains("Proxy-Authorization: Basic "));
        }
        let (mut proxy, task) = response_server(b"HTTP/1.1 407 Auth 200\r\n\r\n".to_vec()).await?;
        proxy.health_check_url = Some("http://first.invalid/health".into());
        assert!(
            !check_proxy_health(&proxy, 1000, &HealthCheckTarget::default())
                .await
                .success()
        );
        task.await??;
        Ok(())
    }

    #[tokio::test]
    async fn http_get_requires_complete_framed_responses() -> Result<()> {
        for response in [
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 5, 05\r\nContent-Length: 5\r\n\r\nhello",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.0 200 OK\r\n\r\nclose-delimited body",
            b"HTTP/1.1 205 Reset Content\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nsun",
            b"HTTP/1.1 200 OK\r\ntRaNsFeR-EnCoDiNg: cHuNkEd\r\n\r\n5;ignored=\"semi;comma,quote\\\"\"\r\nhello\r\n0;finished\r\nX-Probe: complete\r\n\r\n",
            b"HTTP/1.1 205 Reset Content\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Probe: empty\r\n\r\n",
            b"HTTP/1.1 205 Reset Content\r\n\r\n",
        ] {
            let (mut proxy, server) = response_server(response.to_vec()).await?;
            proxy.health_check_url = Some("http://body.invalid/health".into());
            let result = check_proxy_health(&proxy, 2000, &HealthCheckTarget::default()).await;
            assert!(result.success(), "{:?}", result.failure_reason);
            assert!(server.await??.starts_with("GET http://body.invalid/health HTTP/1.1"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn http_get_rejects_truncation_ambiguous_lengths_and_malformed_chunks() -> Result<()> {
        for response in [
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhi".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\nhi",
            b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\nhi",
            b"HTTP/1.1 200 OK\r\nContent-Length: \r\n\r\nhi",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2, 3\r\n\r\nhi",
            b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551616\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nencoded bytes",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\nencoded bytes",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: redaction-body-token\r\n\r\n",
            b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            b"HTTP/1.1 205 Reset Content\r\nContent-Length: 1\r\n\r\nx",
            b"HTTP/1.1 205 Reset Content\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n",
            b"HTTP/1.1 205 Reset Content\r\n\r\nx",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: \r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked;name=value\r\n\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nz\r\nredaction-body-token\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nheyXX0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhi",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Probe: redaction-body-token",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX Invalid: redaction-body-token\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;name=\"redaction-body-token\r\nhello\r\n0\r\n\r\n",
        ] {
            let (mut proxy, server) = response_server(response.to_vec()).await?;
            proxy.health_check_url = Some("http://body.invalid/health".into());
            let result = check_proxy_health(&proxy, 2000, &HealthCheckTarget::default()).await;
            assert!(!result.success(), "incomplete/malformed GET was reported healthy");
            assert!(!result.failure_reason.unwrap_or_default().contains("redaction-body-token"));
            server.await??;
        }
        Ok(())
    }

    async fn get_body_server(
        response: Vec<u8>,
        hold_open: bool,
        allow_early_rejection: bool,
    ) -> Result<(ProxyConfig, tokio::task::JoinHandle<Result<()>>)> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let proxy = ProxyConfig {
            id: "get-body".into(),
            url: format!("http://{}", listener.local_addr()?),
            auth: ProxyAuth::default(),
            priority: None,
            health_check_url: Some("http://body.invalid/health".into()),
            weight: 100,
        };
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            anyhow::ensure!(read_request(&mut stream).await?.starts_with("GET "));
            if let Err(error) = stream.write_all(&response).await {
                if allow_early_rejection
                    && matches!(
                        error.kind(),
                        std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                    )
                {
                    return Ok(());
                }
                return Err(error).context("Failed writing health body fixture");
            }
            if hold_open {
                // No fixture timeout/EOF can complete the response for the
                // client. It must finish the framing or enforce its own budget.
                let mut byte = [0];
                anyhow::ensure!(
                    stream.read(&mut byte).await? == 0,
                    "probe socket stayed open"
                );
            }
            Ok(())
        });
        Ok((proxy, server))
    }

    #[tokio::test]
    async fn http_get_completes_fixed_chunked_and_bodyless_responses_without_eof() -> Result<()> {
        for (response, expected) in [
            (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".as_slice(), true),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", true),
            (b"HTTP/1.1 204 No Content\r\n\r\n", true),
            (b"HTTP/1.1 205 Reset Content\r\nContent-Length: 0\r\n\r\n", true),
            (b"HTTP/1.1 205 Reset Content\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Probe: empty\r\n\r\n", true),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Probe: done\r\n\r\n", true),
            // Status policy remains 2xx-only, even for a bodyless 304.
            (b"HTTP/1.1 304 Not Modified\r\nContent-Length: 100\r\n\r\n", false),
        ] {
            let (proxy, server) = get_body_server(response.to_vec(), true, false).await?;
            let result = check_proxy_health(&proxy, 1000, &HealthCheckTarget::default()).await;
            assert_eq!(result.success(), expected, "{:?}", result.failure_reason);
            assert_ne!(result.failure_reason.as_deref(), Some("Connection timeout"));
            timeout(Duration::from_secs(1), server).await???;
        }
        Ok(())
    }

    #[tokio::test]
    async fn stalled_get_bodies_use_the_existing_probe_deadline_and_release_sockets() -> Result<()>
    {
        for response in [
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhi".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhi",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Probe: unfinished",
            b"HTTP/1.1 200 OK\r\n\r\nclose-delimited without close",
            b"HTTP/1.1 205 Reset Content\r\n\r\n",
            b"HTTP/1.1 205 Reset Content\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n",
        ] {
            let (proxy, server) = get_body_server(response.to_vec(), true, false).await?;
            let start = Instant::now();
            let result = check_proxy_health(&proxy, 200, &HealthCheckTarget::default()).await;
            assert!(!result.success(), "headers alone passed a stalled GET");
            assert!(
                !result.deferred(),
                "remote I/O deadline was treated as local contention"
            );
            assert_eq!(result.failure_reason.as_deref(), Some("Connection timeout"));
            assert!(start.elapsed() < Duration::from_secs(2));
            timeout(Duration::from_secs(1), server).await???;
        }
        Ok(())
    }

    #[tokio::test]
    async fn http_get_bounds_body_bytes_and_chunk_metadata() -> Result<()> {
        let mut complete =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {MAX_HEALTH_BODY_BYTES}\r\n\r\n")
                .into_bytes();
        complete.extend(std::iter::repeat_n(b'x', MAX_HEALTH_BODY_BYTES as usize));
        let (proxy, server) = get_body_server(complete, true, false).await?;
        let result = check_proxy_health(&proxy, 2000, &HealthCheckTarget::default()).await;
        assert!(result.success(), "body at the exact byte limit must pass");
        timeout(Duration::from_secs(1), server).await???;

        let mut excessive_close = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        excessive_close.extend(std::iter::repeat_n(
            b'x',
            MAX_HEALTH_BODY_BYTES as usize + 1,
        ));
        for response in [
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                MAX_HEALTH_BODY_BYTES + 1
            )
            .into_bytes(),
            format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
                MAX_HEALTH_BODY_BYTES + 1
            )
            .into_bytes(),
            format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;name={}\r\nx\r\n0\r\n\r\n",
                "x".repeat(MAX_HEALTH_BODY_LINE_BYTES as usize)
            )
            .into_bytes(),
            excessive_close,
        ] {
            let (proxy, server) = get_body_server(response, false, true).await?;
            let result = check_proxy_health(&proxy, 2000, &HealthCheckTarget::default()).await;
            assert!(!result.success());
            assert!(result
                .failure_reason
                .as_deref()
                .is_some_and(|reason| reason.contains("limit") || reason.contains("too large")));
            server.await??;
        }
        Ok(())
    }

    async fn health_address_pool(
        count: u8,
    ) -> Result<(Vec<tokio::net::TcpListener>, Vec<std::net::SocketAddr>)> {
        let first = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = first.local_addr()?.port();
        let mut listeners = vec![first];
        for octet in 2..=count {
            listeners.push(
                tokio::net::TcpListener::bind((std::net::Ipv4Addr::new(127, 0, 0, octet), port))
                    .await?,
            );
        }
        let addresses = listeners
            .iter()
            .map(tokio::net::TcpListener::local_addr)
            .collect::<std::io::Result<Vec<_>>>()?;
        Ok((listeners, addresses))
    }

    fn health_address_upstream(port: u16) -> UpstreamProxy {
        UpstreamProxy {
            id: "health-address-pool".into(),
            host: "pool.invalid".into(),
            port,
            tls: false,
            username: Some("user".into()),
            password: Some("pass".into()),
        }
    }

    async fn read_absolute_health_get<S: AsyncRead + Unpin>(socket: &mut S) -> Result<()> {
        let request = read_request(socket).await?;
        assert!(request.starts_with("GET http://origin.invalid/health?pool=1 HTTP/1.1\r\n"));
        assert!(request.contains("Host: origin.invalid\r\n"));
        assert!(request.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"));
        Ok(())
    }

    async fn health_get_on_addresses(
        addresses: Vec<std::net::SocketAddr>,
        upstream: &UpstreamProxy,
        url: &url::Url,
        deadline: Instant,
    ) -> Result<()> {
        crate::proxy::probe_resolved_upstream_addresses(addresses, deadline, |stream| {
            check_proxy_get_on_socket(stream, upstream, url, std::future::pending())
        })
        .await
    }

    #[tokio::test]
    async fn http_get_retries_rejected_silent_and_truncated_first_addresses() -> Result<()> {
        for mode in ["rejected", "silent", "truncated"] {
            let (listeners, addresses) = health_address_pool(2).await?;
            let upstream = health_address_upstream(addresses[0].port());
            let url = url::Url::parse("http://origin.invalid/health?pool=1")?;
            let deadline = Instant::now() + Duration::from_secs(2);
            timeout(Duration::from_secs(3), async {
                let probe = health_get_on_addresses(addresses, &upstream, &url, deadline);
                let first = async {
                    let (mut socket, _) = listeners[0].accept().await?;
                    read_absolute_health_get(&mut socket).await?;
                    match mode {
                        "rejected" => {
                            socket
                                .write_all(b"HTTP/1.1 502 Unavailable\r\nContent-Length: 0\r\n\r\n")
                                .await?;
                        }
                        "truncated" => {
                            socket
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhi")
                                .await?;
                            socket.shutdown().await?;
                        }
                        "silent" => {}
                        _ => unreachable!(),
                    }
                    let mut extra = Vec::new();
                    socket.read_to_end(&mut extra).await?;
                    assert!(
                        extra.is_empty(),
                        "health attempt sent unexpected extra bytes"
                    );
                    Ok::<_, anyhow::Error>(())
                };
                let usable = async {
                    let (mut socket, _) = listeners[1].accept().await?;
                    read_absolute_health_get(&mut socket).await?;
                    socket
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nready")
                        .await?;
                    let mut extra = Vec::new();
                    // The complete fixed-length body elects this address;
                    // keeping TCP open must not delay the health result.
                    socket.read_to_end(&mut extra).await?;
                    assert!(extra.is_empty());
                    Ok::<_, anyhow::Error>(())
                };
                tokio::try_join!(probe, first, usable)?;
                Ok::<_, anyhow::Error>(())
            })
            .await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn http_get_slow_fallback_body_keeps_its_deadline_when_the_pool_fits() -> Result<()> {
        let (listeners, addresses) = health_address_pool(3).await?;
        let upstream = health_address_upstream(addresses[0].port());
        let url = url::Url::parse("http://origin.invalid/health?pool=1")?;
        let mut servers = tokio::task::JoinSet::new();
        for (index, listener) in listeners.into_iter().enumerate() {
            servers.spawn(async move {
                let (mut socket, _) = listener.accept().await?;
                read_absolute_health_get(&mut socket).await?;
                socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nre")
                    .await?;
                if index == 1 {
                    // This complete GET fits the caller's three-second budget,
                    // including address staggering. The final unusable address
                    // must not force it to finish within a single second.
                    tokio::time::sleep(Duration::from_millis(1250)).await;
                    socket.write_all(b"ady").await?;
                }
                let mut extra = Vec::new();
                match socket.read_to_end(&mut extra).await {
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
                    Err(error) => return Err(error.into()),
                }
                assert!(
                    extra.is_empty(),
                    "health attempt sent unexpected extra bytes"
                );
                Ok::<_, anyhow::Error>(())
            });
        }
        timeout(Duration::from_secs(4), async {
            health_get_on_addresses(
                addresses,
                &upstream,
                &url,
                Instant::now() + Duration::from_secs(3),
            )
            .await?;
            while let Some(result) = servers.join_next().await {
                result??;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        Ok(())
    }

    #[tokio::test]
    async fn http_get_proxy_auth_rejection_is_terminal_and_redacted() -> Result<()> {
        let (listeners, addresses) = health_address_pool(2).await?;
        let upstream = health_address_upstream(addresses[0].port());
        let url = url::Url::parse("http://origin.invalid/health?pool=1")?;
        timeout(Duration::from_secs(2), async {
            let probe = async {
                let error = health_get_on_addresses(
                    addresses,
                    &upstream,
                    &url,
                    Instant::now() + Duration::from_secs(1),
                )
                .await
                .expect_err("407 must reject this configured proxy");
                assert!(error.is::<ProxyAuthenticationRejected>());
                assert!(!format!("{error:#}").contains("reflected-secret"));
                Ok::<_, anyhow::Error>(())
            };
            let server = async {
                let (mut socket, _) = listeners[0].accept().await?;
                read_absolute_health_get(&mut socket).await?;
                socket
                    .write_all(
                        b"HTTP/1.1 407 reflected-secret\r\nProxy-Authenticate: Negotiate\r\n\r\n",
                    )
                    .await?;
                Ok::<_, anyhow::Error>(())
            };
            tokio::try_join!(probe, server)?;
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        assert!(timeout(Duration::from_millis(50), listeners[1].accept())
            .await
            .is_err());
        Ok(())
    }

    #[tokio::test]
    async fn http_get_deadline_and_cancellation_close_all_incomplete_bodies() -> Result<()> {
        for cancel in [false, true] {
            let (listeners, addresses) = health_address_pool(3).await?;
            let upstream = health_address_upstream(addresses[0].port());
            let url = url::Url::parse("http://origin.invalid/health?pool=1")?;
            let (started, mut observed) = tokio::sync::mpsc::unbounded_channel();
            let mut servers = tokio::task::JoinSet::new();
            for listener in listeners {
                let started = started.clone();
                servers.spawn(async move {
                    let (mut socket, _) = listener.accept().await?;
                    read_absolute_health_get(&mut socket).await?;
                    socket
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhi")
                        .await?;
                    started.send(())?;
                    let mut extra = Vec::new();
                    // The write/notification does not mean the client has read
                    // these bytes. Cancellation may drop that socket with an
                    // unread response, which TCP reports as reset rather than
                    // EOF. Both prove closure; other errors or bytes do not.
                    match socket.read_to_end(&mut extra).await {
                        Ok(_) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
                        Err(error) => {
                            return Err(error)
                                .context("Failed waiting for incomplete probe closure");
                        }
                    }
                    assert!(extra.is_empty(), "incomplete probe sent unexpected bytes");
                    Ok::<_, anyhow::Error>(())
                });
            }
            drop(started);
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut task = tokio::spawn(async move {
                health_get_on_addresses(addresses, &upstream, &url, deadline).await
            });
            for _ in 0..3 {
                assert!(timeout(Duration::from_secs(1), observed.recv())
                    .await?
                    .is_some());
            }
            if cancel {
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
            } else {
                let error = timeout(Duration::from_secs(3), &mut task)
                    .await??
                    .expect_err("partial response bodies must not pass a health probe");
                assert!(error.is::<tokio::time::error::Elapsed>());
            }
            timeout(Duration::from_secs(1), async {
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
    async fn http_get_incomplete_body_cohort_cannot_hide_a_usable_fifth_address() -> Result<()> {
        let (listeners, addresses) = health_address_pool(5).await?;
        let upstream = health_address_upstream(addresses[0].port());
        let url = url::Url::parse("http://origin.invalid/health?pool=1")?;
        let mut servers = tokio::task::JoinSet::new();
        for (index, listener) in listeners.into_iter().enumerate() {
            servers.spawn(async move {
                let (mut socket, _) = listener.accept().await?;
                read_absolute_health_get(&mut socket).await?;
                if index == 4 {
                    socket.write_all(b"HTTP/1.1 204 Healthy\r\n\r\n").await?;
                } else {
                    socket
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhi")
                        .await?;
                }
                let mut extra = Vec::new();
                socket.read_to_end(&mut extra).await?;
                assert!(extra.is_empty());
                Ok::<_, anyhow::Error>(())
            });
        }
        timeout(
            Duration::from_secs(3),
            health_get_on_addresses(
                addresses,
                &upstream,
                &url,
                Instant::now() + Duration::from_secs(2),
            ),
        )
        .await??;
        timeout(Duration::from_secs(1), async {
            while let Some(result) = servers.join_next().await {
                result??;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        Ok(())
    }

    const LOCALHOST_CERTIFICATE: &str = "MIIBUDCCAQKgAwIBAgIULmnM1+XLhtNukcbaA14gGFGiG5EwBQYDK2VwMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDAeFw0yNjEwMTMyMzEzMDRaFw0zNjEwMTAyMzEzMDRaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDAqMAUGAytlcAMhALYa962bMj17JGFmOxgZH9kXD0ttqdAMMiVNIc6wo7TIo2YwZDAdBgNVHQ4EFgQUH2t/rhROpYaECVM8h2lBBM0uZocwHwYDVR0jBBgwFoAUH2t/rhROpYaECVM8h2lBBM0uZocwFAYDVR0RBA0wC4IJbG9jYWxob3N0MAwGA1UdEwEB/wQCMAAwBQYDK2VwA0EAauAETyQzW6rUFYIv7C9jIZzLq4F9DBsE7tjU2tNt/PLOhOs89yRvf4XuvEsoFng+j4M9kxz3DAzoFmoosk5aBQ==";

    fn tls_health_fixture() -> Result<(
        Arc<tokio_rustls::rustls::ServerConfig>,
        tokio_rustls::rustls::RootCertStore,
    )> {
        use tokio_rustls::rustls::{
            pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
            RootCertStore, ServerConfig,
        };
        // Public test-only key/certificate for localhost, valid through 2036-10-10.
        // This root is passed only to the fixture helper, never installed in production trust.
        let cert = CertificateDer::from(
            base64::engine::general_purpose::STANDARD.decode(LOCALHOST_CERTIFICATE)?,
        );
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            base64::engine::general_purpose::STANDARD
                .decode("MC4CAQAwBQYDK2VwBCIEIFiwy4LYMtUWxMvfd8cYBG+nlCvuEXsIyOq3MJSZGwLa")?,
        ));
        let config = Arc::new(
            ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert.clone()], key)?,
        );
        let mut roots = RootCertStore::empty();
        roots.add(cert)?;
        Ok((config, roots))
    }

    /// Isolate the native loader's process-wide cache and environment.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn native_trust_recovers_after_canceled_loads_without_restart() -> Result<()> {
        use std::fs;
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        const CHILD: &str = "RUST_PROXY_TEST_NATIVE_TRUST_REPAIR";
        let Some(bundle) = std::env::var_os(CHILD) else {
            let directory = tempfile::tempdir()?;
            let bundle = directory.path().join("roots.pem");
            let empty = directory.path().join("empty");
            fs::create_dir(&empty)?;
            let path = std::ffi::CString::new(bundle.as_os_str().as_encoded_bytes())?;
            // SAFETY: mkfifo only reads this live, NUL-terminated pathname.
            if unsafe { libc::mkfifo(path.as_ptr(), 0o600) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }

            let status = timeout(
                Duration::from_secs(30),
                tokio::process::Command::new(std::env::current_exe()?)
                    .args([
                        "--exact",
                        "health::tests::native_trust_recovers_after_canceled_loads_without_restart",
                        "--nocapture",
                    ])
                    .env(CHILD, &bundle)
                    .env("SSL_CERT_FILE", &bundle)
                    .env("SSL_CERT_DIR", empty)
                    .kill_on_drop(true)
                    .status(),
            )
            .await??;
            anyhow::ensure!(
                status.success(),
                "isolated native trust test failed: {status}"
            );
            return Ok(());
        };

        let bundle = std::path::PathBuf::from(bundle);
        let first = tokio::spawn(native_tls_config());
        let mut writer = timeout(Duration::from_secs(4), async {
            loop {
                match fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&bundle)
                {
                    Err(error) if error.raw_os_error() == Some(libc::ENXIO) => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    result => return result,
                }
            }
        })
        .await??;
        let attempt = HEALTH_TLS_CONFIG.lock().as_ref().unwrap().clone();
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        let waiters = futures::future::join_all((0..16).map(|_| native_tls_config()));
        tokio::pin!(waiters);
        assert!(futures::poll!(&mut waiters).is_pending());
        assert!(attempt.ptr_eq(HEALTH_TLS_CONFIG.lock().as_ref().unwrap()));

        writer.write_all(b"-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n")?;
        drop(writer);
        for result in waiters.await {
            assert!(result
                .unwrap_err()
                .to_string()
                .contains("No usable native TLS certificates"));
        }

        let replacement = bundle.with_extension("new");
        fs::write(
            &replacement,
            format!(
                "-----BEGIN CERTIFICATE-----\n{LOCALHOST_CERTIFICATE}\n-----END CERTIFICATE-----\n"
            ),
        )?;
        fs::rename(replacement, &bundle)?;
        assert!(
            native_tls_config().await.is_err(),
            "repaired bundle was reread during cooldown"
        );
        tokio::time::sleep(NATIVE_TRUST_RETRY).await;

        let (server_config, _) = tls_health_fixture()?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let mut upstream = health_address_upstream(address.port());
        upstream.host = "localhost".into();
        upstream.tls = true;
        let server = async {
            let (socket, _) = listener.accept().await?;
            let mut tls = tokio_rustls::TlsAcceptor::from(server_config)
                .accept(socket)
                .await?;
            prepare_tls_health_socket(&mut tls).await
        };
        let client = async {
            let socket = TcpStream::connect(address).await?;
            let (_, early) = connect_proxy_on_socket(socket, &upstream, "localhost", 443).await?;
            assert!(early.is_empty());
            Ok::<_, anyhow::Error>(())
        };
        timeout(Duration::from_secs(4), async {
            tokio::try_join!(client, server)
        })
        .await??;

        let trusted = native_tls_config().await?;
        fs::write(&bundle, "")?;
        tokio::time::sleep(NATIVE_TRUST_RETRY).await;
        assert!(Arc::ptr_eq(&trusted, &native_tls_config().await?));
        Ok(())
    }

    async fn prepare_tls_health_socket<S: AsyncRead + tokio::io::AsyncWrite + Unpin>(
        socket: &mut S,
    ) -> Result<()> {
        let request = read_request(socket).await?;
        assert!(request.starts_with("CONNECT localhost:443 HTTP/1.1\r\n"));
        assert!(request.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"));
        socket
            .write_all(b"HTTP/1.1 200 Established\r\n\r\n")
            .await?;
        socket.flush().await?;
        Ok(())
    }

    async fn read_origin_health_get<S: AsyncRead + Unpin>(stream: &mut S) -> Result<()> {
        let request = read_request(stream).await?;
        assert!(request.starts_with("GET /health?pool=1 HTTP/1.1\r\n"));
        assert!(request.contains("Host: localhost\r\n"));
        assert!(
            !request.contains("Proxy-Authorization"),
            "proxy credentials reached the TLS origin"
        );
        Ok(())
    }

    #[tokio::test]
    async fn https_upstream_http_get_requires_a_complete_authenticated_response() -> Result<()> {
        let (server_config, roots) = tls_health_fixture()?;
        let client_config = Arc::new(
            tokio_rustls::rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        for mode in ["complete", "truncated", "auth_rejected", "stalled"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            let mut upstream = health_address_upstream(address.port());
            upstream.host = "localhost".into();
            upstream.tls = true;
            let url = url::Url::parse("http://origin.invalid/health?pool=1")?;
            timeout(Duration::from_secs(4), async {
                let probe = async {
                    let socket = TcpStream::connect(address).await?;
                    let result = timeout(
                        Duration::from_secs(2),
                        check_proxy_get_on_socket(
                            socket,
                            &upstream,
                            &url,
                            std::future::ready(Ok(client_config.clone())),
                        ),
                    )
                    .await;
                    match mode {
                        "complete" => result??,
                        "truncated" => assert!(result?.is_err()),
                        "auth_rejected" => {
                            assert!(result?.unwrap_err().is::<ProxyAuthenticationRejected>());
                        }
                        "stalled" => assert!(result.is_err(), "partial TLS body was accepted"),
                        _ => unreachable!(),
                    }
                    Ok::<_, anyhow::Error>(())
                };
                let server = async {
                    let (socket, _) = listener.accept().await?;
                    let mut first = [0];
                    assert_eq!(socket.peek(&mut first).await?, 1);
                    assert_eq!(first[0], 0x16, "proxy received plaintext before TLS");
                    let mut tls = tokio_rustls::TlsAcceptor::from(server_config.clone())
                        .accept(socket)
                        .await?;
                    read_absolute_health_get(&mut tls).await?;
                    let response = match mode {
                        "complete" => {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nready".as_slice()
                        }
                        "auth_rejected" => b"HTTP/1.1 407 Denied\r\nContent-Length: 0\r\n\r\n",
                        _ => b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhi",
                    };
                    tls.write_all(response).await?;
                    tls.flush().await?;
                    if mode == "stalled" {
                        let mut extra = [0];
                        let closed = tls.read(&mut extra).await;
                        assert!(
                            matches!(closed, Ok(0) | Err(_)),
                            "health timeout did not close the encrypted transport"
                        );
                    } else {
                        tls.shutdown().await?;
                    }
                    Ok::<_, anyhow::Error>(())
                };
                tokio::try_join!(probe, server)?;
                Ok::<_, anyhow::Error>(())
            })
            .await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn https_upstream_health_rejects_proxy_identity_before_credentials() -> Result<()> {
        let (server_config, roots) = tls_health_fixture()?;
        for (host, trusted) in [("wrong.invalid", true), ("localhost", false)] {
            for scheme in ["http", "https"] {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
                let address = listener.local_addr()?;
                let mut upstream = health_address_upstream(address.port());
                upstream.host = host.into();
                upstream.tls = true;
                let url = url::Url::parse(&format!("{scheme}://localhost/health?pool=1"))?;
                let config = Arc::new(
                    tokio_rustls::rustls::ClientConfig::builder()
                        .with_root_certificates(if trusted {
                            roots.clone()
                        } else {
                            tokio_rustls::rustls::RootCertStore::empty()
                        })
                        .with_no_client_auth(),
                );
                timeout(Duration::from_secs(3), async {
                    let probe = async {
                        let socket = TcpStream::connect(address).await?;
                        let error = check_proxy_get_on_socket(
                            socket,
                            &upstream,
                            &url,
                            std::future::ready(Ok(config)),
                        )
                        .await
                        .unwrap_err();
                        assert!(format!("{error:#}").contains("TLS"));
                        Ok::<_, anyhow::Error>(())
                    };
                    let server = async {
                        let (socket, _) = listener.accept().await?;
                        let mut first = [0];
                        assert_eq!(socket.peek(&mut first).await?, 1);
                        assert_eq!(first[0], 0x16, "credentials were sent before proxy TLS");
                        if let Ok(mut tls) = tokio_rustls::TlsAcceptor::from(server_config.clone())
                            .accept(socket)
                            .await
                        {
                            let mut application = Vec::new();
                            let _ = tls.read_to_end(&mut application).await;
                            assert!(
                                application.is_empty(),
                                "unverified proxy received HTTP/auth"
                            );
                        }
                        Ok::<_, anyhow::Error>(())
                    };
                    tokio::try_join!(probe, server)?;
                    Ok::<_, anyhow::Error>(())
                })
                .await??;
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn https_upstream_nested_origin_tls_validates_identity_and_separates_credentials(
    ) -> Result<()> {
        let (server_config, roots) = tls_health_fixture()?;
        let client_config = Arc::new(
            tokio_rustls::rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        for mode in ["complete", "proxy_407", "origin_407", "wrong_origin"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            let mut upstream = health_address_upstream(address.port());
            upstream.host = "localhost".into();
            upstream.tls = true;
            let origin = if mode == "wrong_origin" {
                "wrong.invalid"
            } else {
                "localhost"
            };
            let url = url::Url::parse(&format!("https://{origin}/health?pool=1"))?;
            timeout(Duration::from_secs(3), async {
                let probe = async {
                    let socket = TcpStream::connect(address).await?;
                    let result = check_proxy_get_on_socket(
                        socket,
                        &upstream,
                        &url,
                        std::future::ready(Ok(client_config.clone())),
                    )
                    .await;
                    match mode {
                        "complete" => result?,
                        "proxy_407" | "origin_407" => {
                            let error = result.unwrap_err();
                            assert_eq!(
                                error.is::<ProxyAuthenticationRejected>(),
                                mode == "proxy_407"
                            );
                            assert!(error.to_string().contains("407"));
                            let report = crate::ConnectivityResult::from_probe(
                                "upstream",
                                HealthCheckResult::proxy_error(error, 1.0),
                            );
                            let json = serde_json::to_value(&report)?;
                            let doctor = crate::doctor_proxy_result(&report, 500);
                            if mode == "proxy_407" {
                                assert_eq!(json["status"], "auth_required");
                                assert_eq!(doctor.status, crate::DoctorStatus::Error);
                                assert!(doctor.message.contains("Authentication required"));
                                assert!(doctor
                                    .suggestion
                                    .unwrap_or_default()
                                    .contains("credentials"));
                            } else {
                                assert_eq!(json["status"], "connect_failure");
                                assert_eq!(doctor.status, crate::DoctorStatus::Error);
                                assert!(doctor.message.contains("Health GET failed"));
                                let advice = doctor.suggestion.unwrap_or_default();
                                assert!(advice.contains("health target"));
                                assert!(!advice.contains("credentials"));
                            }
                        }
                        "wrong_origin" => assert!(result.unwrap_err().to_string().contains("TLS")),
                        _ => unreachable!(),
                    }
                    Ok::<_, anyhow::Error>(())
                };
                let server = async {
                    let (socket, _) = listener.accept().await?;
                    let mut outer = tokio_rustls::TlsAcceptor::from(server_config.clone())
                        .accept(socket)
                        .await?;
                    let connect = read_request(&mut outer).await?;
                    assert!(connect.starts_with(&format!("CONNECT {origin}:443 HTTP/1.1\r\n")));
                    assert!(connect.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"));
                    if mode == "proxy_407" {
                        outer.write_all(b"HTTP/1.1 407 Denied\r\n\r\n").await?;
                        outer.flush().await?;
                        return Ok::<_, anyhow::Error>(());
                    }
                    outer.write_all(b"HTTP/1.1 200 Established\r\n\r\n").await?;
                    outer.flush().await?;
                    let inner = tokio_rustls::TlsAcceptor::from(server_config.clone())
                        .accept(outer)
                        .await;
                    if mode == "wrong_origin" {
                        if let Ok(mut inner) = inner {
                            let mut application = Vec::new();
                            let _ = inner.read_to_end(&mut application).await;
                            assert!(application.is_empty(), "unverified origin received GET");
                        }
                        return Ok::<_, anyhow::Error>(());
                    }
                    let mut inner = inner?;
                    read_origin_health_get(&mut inner).await?;
                    let response = if mode == "origin_407" {
                        b"HTTP/1.1 407 Origin Failure\r\nContent-Length: 0\r\n\r\n".as_slice()
                    } else {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nready"
                    };
                    inner.write_all(response).await?;
                    inner.flush().await?;
                    Ok::<_, anyhow::Error>(())
                };
                tokio::try_join!(probe, server)?;
                Ok::<_, anyhow::Error>(())
            })
            .await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn https_upstream_health_races_complete_operations_and_closes_losers() -> Result<()> {
        let (server_config, roots) = tls_health_fixture()?;
        let client_config = Arc::new(
            tokio_rustls::rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        for mode in ["tls_silent", "body_silent"] {
            let (listeners, addresses) = health_address_pool(2).await?;
            let mut upstream = health_address_upstream(addresses[0].port());
            upstream.host = "localhost".into();
            upstream.tls = true;
            let url = url::Url::parse("http://origin.invalid/health?pool=1")?;
            timeout(Duration::from_secs(3), async {
                let probe = crate::proxy::probe_resolved_upstream_addresses(
                    addresses,
                    Instant::now() + Duration::from_secs(2),
                    |stream| {
                        check_proxy_get_on_socket(
                            stream,
                            &upstream,
                            &url,
                            std::future::ready(Ok(client_config.clone())),
                        )
                    },
                );
                let first = async {
                    let (mut socket, _) = listeners[0].accept().await?;
                    if mode == "tls_silent" {
                        assert_eq!(socket.read_u8().await?, 0x16);
                        let mut handshake = Vec::new();
                        socket.read_to_end(&mut handshake).await?;
                    } else {
                        let mut tls = tokio_rustls::TlsAcceptor::from(server_config.clone())
                            .accept(socket)
                            .await?;
                        read_absolute_health_get(&mut tls).await?;
                        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhi")
                            .await?;
                        tls.flush().await?;
                        let mut extra = [0];
                        assert!(matches!(tls.read(&mut extra).await, Ok(0) | Err(_)));
                    }
                    Ok::<_, anyhow::Error>(())
                };
                let usable = async {
                    let (socket, _) = listeners[1].accept().await?;
                    let mut tls = tokio_rustls::TlsAcceptor::from(server_config.clone())
                        .accept(socket)
                        .await?;
                    read_absolute_health_get(&mut tls).await?;
                    tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nready")
                        .await?;
                    tls.flush().await?;
                    Ok::<_, anyhow::Error>(())
                };
                tokio::try_join!(probe, first, usable)?;
                Ok::<_, anyhow::Error>(())
            })
            .await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn https_get_selects_only_after_tls_and_complete_origin_response() -> Result<()> {
        let (server_config, roots) = tls_health_fixture()?;
        let client_config = Arc::new(
            tokio_rustls::rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        for mode in [
            "tls_closed",
            "tls_silent",
            "get_rejected",
            "truncated",
            "origin_407",
        ] {
            let (listeners, addresses) = health_address_pool(2).await?;
            let upstream = health_address_upstream(addresses[0].port());
            let url = url::Url::parse("https://localhost/health?pool=1")?;
            let deadline = Instant::now() + Duration::from_secs(2);
            timeout(Duration::from_secs(3), async {
                let probe = crate::proxy::probe_resolved_upstream_addresses(
                    addresses,
                    deadline,
                    |stream| {
                        check_proxy_get_on_socket(
                            stream,
                            &upstream,
                            &url,
                            std::future::ready(Ok(client_config.clone())),
                        )
                    },
                );
                let first = async {
                    let (mut socket, _) = listeners[0].accept().await?;
                    prepare_tls_health_socket(&mut socket).await?;
                    if matches!(mode, "tls_closed" | "tls_silent") {
                        if mode == "tls_closed" {
                            socket.shutdown().await?;
                        }
                        let mut handshake = Vec::new();
                        // A successful CONNECT cannot commit this address.
                        // Once another address completes TLS and GET, its
                        // losing TLS handshake must be canceled and closed.
                        socket.read_to_end(&mut handshake).await?;
                        return Ok::<_, anyhow::Error>(());
                    }
                    let mut tls = tokio_rustls::TlsAcceptor::from(server_config.clone())
                        .accept(socket)
                        .await?;
                    read_origin_health_get(&mut tls).await?;
                    let response = match mode {
                        "get_rejected" => {
                            b"HTTP/1.1 502 Unavailable\r\nContent-Length: 0\r\n\r\n".as_slice()
                        }
                        "truncated" => b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhi",
                        "origin_407" => b"HTTP/1.1 407 Origin Failure\r\nContent-Length: 0\r\n\r\n",
                        _ => unreachable!(),
                    };
                    tls.write_all(response).await?;
                    tls.flush().await?;
                    if mode == "truncated" {
                        tls.shutdown().await?;
                    }
                    Ok::<_, anyhow::Error>(())
                };
                let usable = async {
                    let (mut socket, _) = listeners[1].accept().await?;
                    prepare_tls_health_socket(&mut socket).await?;
                    let mut tls = tokio_rustls::TlsAcceptor::from(server_config.clone())
                        .accept(socket)
                        .await?;
                    read_origin_health_get(&mut tls).await?;
                    tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nready")
                        .await?;
                    tls.flush().await?;
                    Ok::<_, anyhow::Error>(())
                };
                tokio::try_join!(probe, first, usable)?;
                Ok::<_, anyhow::Error>(())
            })
            .await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn https_get_cancellation_closes_every_pending_tls_socket() -> Result<()> {
        let (_, roots) = tls_health_fixture()?;
        let client_config = Arc::new(
            tokio_rustls::rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let (listeners, addresses) = health_address_pool(2).await?;
        let upstream = health_address_upstream(addresses[0].port());
        let url = url::Url::parse("https://localhost/health?pool=1")?;
        let (started, mut observed) = tokio::sync::mpsc::unbounded_channel();
        let mut servers = tokio::task::JoinSet::new();
        for listener in listeners {
            let started = started.clone();
            servers.spawn(async move {
                let (mut socket, _) = listener.accept().await?;
                prepare_tls_health_socket(&mut socket).await?;
                assert_eq!(socket.read_u8().await?, 0x16, "TLS ClientHello missing");
                started.send(())?;
                let mut handshake = Vec::new();
                socket.read_to_end(&mut handshake).await?;
                Ok::<_, anyhow::Error>(())
            });
        }
        drop(started);
        let deadline = Instant::now() + Duration::from_secs(5);
        let task = tokio::spawn(async move {
            crate::proxy::probe_resolved_upstream_addresses(addresses, deadline, |stream| {
                check_proxy_get_on_socket(
                    stream,
                    &upstream,
                    &url,
                    std::future::ready(Ok(client_config.clone())),
                )
            })
            .await
        });
        for _ in 0..2 {
            assert!(timeout(Duration::from_secs(1), observed.recv())
                .await?
                .is_some());
        }
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        timeout(Duration::from_secs(1), async {
            while let Some(result) = servers.join_next().await {
                result??;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        Ok(())
    }

    #[tokio::test]
    async fn https_get_requires_validated_tls_and_origin_get_without_proxy_auth() -> Result<()> {
        use tokio_rustls::rustls::RootCertStore;

        let (config, roots) = tls_health_fixture()?;
        for (host, trust, response, expected, get_observed) in [
            (
                "localhost",
                true,
                b"HTTP/1.1 204 Healthy\r\n\r\n".as_slice(),
                true,
                true,
            ),
            (
                "localhost",
                true,
                b"HTTP/1.1 200 Healthy\r\nContent-Length: 5\r\n\r\nhello",
                true,
                true,
            ),
            (
                "localhost",
                true,
                b"HTTP/1.1 200 Truncated\r\nContent-Length: 5\r\n\r\nhi",
                false,
                true,
            ),
            (
                "wrong.invalid",
                true,
                b"HTTP/1.1 204 Healthy\r\n\r\n",
                false,
                false,
            ),
            (
                "localhost",
                false,
                b"HTTP/1.1 204 Healthy\r\n\r\n",
                false,
                false,
            ),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let port = listener.local_addr()?.port();
            let server_config = config.clone();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await?;
                let request = read_request(&mut stream).await?;
                anyhow::ensure!(
                    request.starts_with("CONNECT "),
                    "missing TLS tunnel request"
                );
                anyhow::ensure!(
                    request.contains("Proxy-Authorization: Basic "),
                    "missing CONNECT authentication"
                );
                stream
                    .write_all(b"HTTP/1.1 200 Established\r\n\r\n")
                    .await?;
                let Ok(mut tls) = tokio_rustls::TlsAcceptor::from(server_config)
                    .accept(stream)
                    .await
                else {
                    return Ok(false);
                };
                let request = read_request(&mut tls).await?;
                anyhow::ensure!(
                    request.starts_with("GET /health?tls=1 HTTP/1.1\r\n"),
                    "origin GET missing"
                );
                anyhow::ensure!(
                    !request.contains("Proxy-Authorization"),
                    "proxy auth leaked to origin"
                );
                tls.write_all(response).await?;
                Ok::<_, anyhow::Error>(true)
            });
            let proxy = ProxyConfig {
                id: "tls".into(),
                url: format!("http://127.0.0.1:{port}"),
                auth: ProxyAuth {
                    username: Some("tls-user".into()),
                    password: Some("tls-pass".into()),
                    ..ProxyAuth::default()
                },
                priority: None,
                health_check_url: None,
                weight: 100,
            };
            let upstream = UpstreamProxy::from_config(&proxy)?;
            let (stream, early) =
                crate::proxy::try_proxy_probe_connect(&upstream, host, 443).await?;
            assert!(early.is_empty());
            let url = url::Url::parse(&format!("https://{host}/health?tls=1"))?;
            let result = timeout(
                Duration::from_secs(2),
                check_https_get(
                    stream,
                    &url,
                    Arc::new(
                        tokio_rustls::rustls::ClientConfig::builder()
                            .with_root_certificates(if trust {
                                roots.clone()
                            } else {
                                RootCertStore::empty()
                            })
                            .with_no_client_auth(),
                    ),
                ),
            )
            .await?;
            assert_eq!(result.is_ok(), expected, "TLS trust/name outcome");
            assert_eq!(
                timeout(Duration::from_secs(2), server).await???,
                get_observed,
                "GET observed only on validated TLS"
            );
        }
        Ok(())
    }

    #[test]
    fn test_probe_endpoint_for_url_defaults_port_by_scheme() {
        assert_eq!(
            probe_endpoint_for_url("https://example.com/health").unwrap(),
            ("example.com".to_string(), 443)
        );
        assert_eq!(
            probe_endpoint_for_url("http://example.com:8080/health").unwrap(),
            ("example.com".to_string(), 8080)
        );
        assert_eq!(
            probe_endpoint_for_url("https://[::1]/health").unwrap(),
            ("[::1]".to_string(), 443)
        );
    }

    #[tokio::test]
    async fn test_check_target_reachable_succeeds_against_local_listener() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let target = HealthCheckTarget::Connect {
            host: "127.0.0.1".to_string(),
            port,
        };
        let result = check_target_reachable(1000, &target).await;
        assert!(
            result.success(),
            "expected success, got {:?}",
            result.failure_reason
        );
    }

    #[tokio::test]
    async fn direct_health_probes_normalize_ipv6_authorities_and_release_sockets() -> Result<()> {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        let targets = [
            HealthCheckTarget::Connect {
                host: "::1".into(),
                port,
            },
            HealthCheckTarget::parse(&format!("CONNECT [::1]:{port}"))?,
            HealthCheckTarget::parse(&format!("GET http://[::1]:{port}/health"))?,
            HealthCheckTarget::parse(&format!("GET https://[::1]:{port}/health"))?,
        ];
        for target in targets {
            let result = check_target_reachable(1000, &target).await;
            assert!(
                result.success(),
                "direct IPv6 target {target:?}: {:?}",
                result.failure_reason
            );
            let (mut accepted, peer) = timeout(Duration::from_secs(1), listener.accept()).await??;
            assert!(peer.ip().is_ipv6());
            let mut byte = [0];
            assert_eq!(
                timeout(Duration::from_secs(1), accepted.read(&mut byte)).await??,
                0,
                "the supplemental direct probe must close without sending CONNECT, GET or TLS"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn direct_health_probe_resolves_hostname_and_reports_closed_target() -> Result<()> {
        // Only the IPv4 endpoint listens. A resolver returning IPv6 localhost
        // first must still reach this socket rather than failing that address.
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let target = HealthCheckTarget::Connect {
            host: "localhost".into(),
            port: address.port(),
        };
        let result = check_target_reachable(1000, &target).await;
        assert!(result.success(), "{:?}", result.failure_reason);
        let (mut accepted, _) = timeout(Duration::from_secs(1), listener.accept()).await??;
        let mut byte = [0];
        assert_eq!(
            timeout(Duration::from_secs(1), accepted.read(&mut byte)).await??,
            0
        );
        drop(listener);

        let target = HealthCheckTarget::Connect {
            host: address.ip().to_string(),
            port: address.port(),
        };
        let result = check_target_reachable(1000, &target).await;
        assert!(
            !result.success(),
            "a closed target cannot be reported reachable"
        );
        assert!(result
            .failure_reason
            .as_deref()
            .is_some_and(|reason| reason.contains(&address.to_string())));
        Ok(())
    }

    #[test]
    fn test_parse_proxy_address_with_scheme() {
        let endpoint = crate::util::parse_proxy_url("http://proxy.example.com:8080").unwrap();
        assert_eq!(endpoint.host, "proxy.example.com");
        assert_eq!(endpoint.port, 8080);
    }

    #[test]
    fn test_parse_proxy_address_without_scheme() {
        let endpoint = crate::util::parse_proxy_url("proxy.example.com:8080").unwrap();
        assert_eq!(endpoint.port, 8080);
    }

    #[test]
    fn test_parse_proxy_address_default_port() {
        let endpoint = crate::util::parse_proxy_url("http://proxy.example.com").unwrap();
        assert_eq!(endpoint.port, 80);
    }

    #[test]
    fn test_parse_proxy_address_https() {
        let endpoint = crate::util::parse_proxy_url("https://proxy.example.com").unwrap();
        assert_eq!(endpoint.port, 443);
        assert!(endpoint.tls);
    }
}
