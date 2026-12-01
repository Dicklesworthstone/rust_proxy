//! HTTP server for Prometheus metrics endpoint.
//!
//! Endpoint configuration and socket binding are completed before the daemon
//! admits proxy traffic or installs firewall rules.

use anyhow::{Context, Result};
use axum::{routing::get, serve::Listener, Router};
use futures::future::BoxFuture;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};

use crate::metrics;

// Scraping must not exhaust descriptors needed for transparent forwarding or
// state publication. Idle/partial requests and keep-alive connections share
// this cap and a finite lifetime; clients can open a new connection afterwards.
const MAX_METRICS_CONNECTIONS: usize = 64;
const METRICS_CONNECTION_LIFETIME: Duration = Duration::from_secs(10);

struct MetricsListener {
    listener: TcpListener,
    capacity: Arc<Semaphore>,
    stopped: watch::Sender<()>,
}

impl MetricsListener {
    fn new(listener: TcpListener) -> Self {
        let (stopped, _) = watch::channel(());
        Self {
            listener,
            capacity: Arc::new(Semaphore::new(MAX_METRICS_CONNECTIONS)),
            stopped,
        }
    }
}

impl Listener for MetricsListener {
    type Io = MetricsStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        // Acquire before accepting: queued clients stay in the kernel backlog
        // rather than consuming an unbounded number of daemon descriptors.
        let permit = self
            .capacity
            .clone()
            .acquire_owned()
            .await
            .expect("the metrics admission semaphore is never closed");
        let (stream, address) = Listener::accept(&mut self.listener).await;
        let mut stopped = self.stopped.subscribe();
        let deadline = tokio::time::Instant::now() + METRICS_CONNECTION_LIFETIME;
        let expires = Box::pin(async move {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => {}
                _ = stopped.changed() => {}
            }
        });
        (
            MetricsStream {
                stream,
                _permit: permit,
                expires,
                closed: false,
            },
            address,
        )
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.listener.local_addr()
    }
}

/// Axum owns its connection tasks independently of the accept task. Each IO
/// therefore also observes the listener's lifetime: aborting the supervised
/// server closes accepted sockets, including incomplete requests, and releases
/// their permits without waiting for a client or runtime destruction.
struct MetricsStream {
    stream: TcpStream,
    _permit: OwnedSemaphorePermit,
    expires: BoxFuture<'static, ()>,
    closed: bool,
}

impl MetricsStream {
    fn check_lifetime(&mut self, cx: &mut TaskContext<'_>) -> io::Result<()> {
        if !self.closed && self.expires.as_mut().poll(cx).is_ready() {
            self.closed = true;
        }
        if self.closed {
            Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "metrics connection expired or server stopped",
            ))
        } else {
            Ok(())
        }
    }
}

impl AsyncRead for MetricsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.check_lifetime(cx)?;
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for MetricsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.check_lifetime(cx)?;
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.check_lifetime(cx)?;
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.check_lifetime(cx)?;
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.check_lifetime(cx)?;
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }
}

/// Validate the literal HTTP path accepted by both configuration checks and
/// server preparation. Router patterns are not metrics endpoint paths.
pub(crate) fn validate_metrics_path(path: &str) -> Result<()> {
    anyhow::ensure!(!path.trim().is_empty(), "metrics_path cannot be empty");
    anyhow::ensure!(path.starts_with('/'), "metrics_path must start with '/'");
    anyhow::ensure!(
        path != "/health",
        "metrics_path '/health' is reserved for the liveness endpoint"
    );
    anyhow::ensure!(
        !path
            .chars()
            .any(|character| character.is_whitespace() || character.is_control()),
        "metrics_path must not contain whitespace or control characters"
    );
    anyhow::ensure!(
        !path.contains(['?', '#', '\\']),
        "metrics_path must be an HTTP path without a query, fragment, or backslash"
    );
    anyhow::ensure!(
        !path.contains(['{', '}', '*']) && !path.split('/').any(|segment| segment.starts_with(':')),
        "metrics_path must be a static path without captures or wildcards"
    );
    let parsed = path
        .parse::<axum::http::uri::PathAndQuery>()
        .map_err(|_| anyhow::anyhow!("metrics_path must be a valid absolute HTTP path"))?;
    anyhow::ensure!(
        parsed.path() == path && parsed.query().is_none(),
        "metrics_path must be a literal absolute HTTP path"
    );
    Ok(())
}

/// Handler for the metrics endpoint - returns Prometheus text format.
async fn metrics_handler() -> String {
    metrics::encode_metrics()
}

/// Handler for the /health endpoint - simple liveness check.
async fn health_handler() -> &'static str {
    "OK"
}

/// A validated router and the socket it already owns. Dropping a prepared
/// server after another startup failure releases its socket without a task.
#[derive(Debug)]
pub struct PreparedMetricsServer {
    listener: TcpListener,
    router: Router,
}

/// Prepare the complete endpoint before any proxy/firewall admission.
///
/// Invalid paths and bind failures return their original error context to
/// daemon startup instead of panicking or failing in a detached worker.
pub async fn prepare_metrics_server(bind: SocketAddr, path: &str) -> Result<PreparedMetricsServer> {
    validate_metrics_path(path)?;
    let router = Router::new()
        .route(path, get(metrics_handler))
        .route("/health", get(health_handler));
    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("Failed to bind metrics endpoint to {bind}"))?;
    let bound = listener
        .local_addr()
        .context("Failed to read metrics listener address")?;
    tracing::info!(bind = %bound, path, "Metrics endpoint bound");
    Ok(PreparedMetricsServer { listener, router })
}

/// Serve a prepared endpoint until shutdown is true or its sender closes.
///
/// Errors propagate to the daemon's task supervisor. Unexpected completion
/// remains fatal there, just as for the other supervised workers.
pub async fn run_metrics_server(
    server: PreparedMetricsServer,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    tracing::info!("Starting metrics server");
    axum::serve(MetricsListener::new(server.listener), server.router)
        .with_graceful_shutdown(async move {
            loop {
                if *shutdown.borrow_and_update() {
                    break;
                }
                if shutdown.changed().await.is_err() {
                    break;
                }
            }
            tracing::info!("Metrics server shutting down");
        })
        .await
        .context("Metrics HTTP server failed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn test_metrics_handler_returns_string() {
        let result = metrics_handler().await;
        assert!(result.is_empty() || result.contains("rust_proxy"));
    }

    #[tokio::test]
    async fn test_health_handler_returns_ok() {
        assert_eq!(health_handler().await, "OK");
    }

    #[tokio::test]
    async fn preparation_reports_occupied_port_and_preserves_io_cause() -> Result<()> {
        let occupied = TcpListener::bind("127.0.0.1:0").await?;
        let addr = occupied.local_addr()?;
        let error = prepare_metrics_server(addr, "/metrics")
            .await
            .expect_err("an occupied metrics port must fail preparation");
        assert!(error.to_string().contains(&addr.to_string()), "{error:#}");
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .map(std::io::Error::kind),
            Some(std::io::ErrorKind::AddrInUse)
        );
        // The occupied socket belongs to someone else and remains untouched.
        assert!(tokio::net::TcpStream::connect(addr).await.is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn preparation_rejects_reserved_path_without_binding() -> Result<()> {
        let occupied = TcpListener::bind("127.0.0.1:0").await?;
        let error = prepare_metrics_server(occupied.local_addr()?, "/health")
            .await
            .expect_err("reserved metrics path must be rejected before bind");
        assert!(error.to_string().contains("reserved"), "{error:#}");
        assert!(error.downcast_ref::<std::io::Error>().is_none());
        Ok(())
    }

    #[tokio::test]
    async fn prepared_endpoint_serves_custom_path_and_shuts_down() -> Result<()> {
        metrics::init_metrics()?;
        let server =
            prepare_metrics_server("127.0.0.1:0".parse()?, "/observability/custom-metrics").await?;
        let addr = server.listener.local_addr()?;
        let (shutdown, receiver) = watch::channel(false);
        let task = tokio::spawn(run_metrics_server(server, receiver));
        let requests = async {
            let client = reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(2))
                .build()?;
            let response = client
                .get(format!("http://{addr}/observability/custom-metrics"))
                .send()
                .await?;
            assert_eq!(response.status(), reqwest::StatusCode::OK);
            let body = response.text().await?;
            assert!(body.contains("# HELP rust_proxy_"), "{body}");
            assert!(body.contains("# TYPE rust_proxy_"), "{body}");
            let health = client.get(format!("http://{addr}/health")).send().await?;
            assert_eq!(health.status(), reqwest::StatusCode::OK);
            assert_eq!(health.text().await?, "OK");
            let missing = client.get(format!("http://{addr}/metrics")).send().await?;
            assert_eq!(missing.status(), reqwest::StatusCode::NOT_FOUND);
            Ok::<(), anyhow::Error>(())
        }
        .await;
        let _ = shutdown.send(true);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .context("metrics server did not shut down")???;
        requests?;
        assert!(tokio::net::TcpStream::connect(addr).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn metrics_shutdown_already_signalled_is_observed() -> Result<()> {
        let server = prepare_metrics_server("127.0.0.1:0".parse()?, "/metrics").await?;
        let addr = server.listener.local_addr()?;
        let (_shutdown, receiver) = watch::channel(true);
        tokio::time::timeout(Duration::from_secs(1), run_metrics_server(server, receiver))
            .await
            .context("initial shutdown value was ignored")??;
        assert!(tokio::net::TcpStream::connect(addr).await.is_err());
        Ok(())
    }
}
