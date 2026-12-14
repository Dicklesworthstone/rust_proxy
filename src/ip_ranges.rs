use anyhow::{Context, Result};
use futures::FutureExt;
use serde::Deserialize;
use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use tokio::time::Instant;

const MAX_FEED_BYTES: usize = 16 * 1024 * 1024;
const FEED_CLIENT_RETRY: Duration = Duration::from_secs(5);
type FeedClient = futures::future::Shared<
    futures::future::BoxFuture<'static, std::result::Result<reqwest::Client, (Instant, String)>>,
>;
/// Provider feeds use the background DNS quota before the global worker pool.
/// Cancelling a request retains both permits while native resolution runs,
/// so repeated feed timeouts cannot consume the capacity reserved from bulk
/// discovery for proxy traffic and health probes.
struct FeedResolver;

impl reqwest::dns::Resolve for FeedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let addresses = crate::dns::lookup_background_socket_addrs(name.as_str(), 0)
                .await
                .map_err(anyhow::Error::into_boxed_dyn_error)?;
            Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

fn feed_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .user_agent(crate::USER_AGENT)
        .dns_resolver(std::sync::Arc::new(FeedResolver))
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
}

static FEED_CLIENT: parking_lot::Mutex<Option<FeedClient>> = parking_lot::Mutex::new(None);

fn start_feed_client() -> FeedClient {
    // Native TLS trust discovery can perform blocking filesystem I/O. Its one
    // owned constructor survives a timed-out caller; later probes adopt its
    // result instead of spawning another stalled trust reader.
    let task = tokio::task::spawn_blocking(|| {
        feed_client_builder().build().map_err(|error| {
            (
                Instant::now(),
                format!("Failed building provider-feed HTTP client: {error}"),
            )
        })
    });
    async move {
        task.await.map_err(|error| {
            (
                Instant::now(),
                format!("Provider-feed client constructor failed: {error}"),
            )
        })?
    }
    .boxed()
    .shared()
}

/// Retain one native trust reader even if every current request times out.
/// Failed initialization may be transient (for example while repairing the
/// system CA bundle); retry it on demand after a cooldown. A successful client
/// remains shared, preserving its connection pool and verified trust store.
async fn feed_client() -> Result<reqwest::Client> {
    loop {
        let attempt = {
            let mut cached = FEED_CLIENT.lock();
            if matches!(
                cached.as_ref().and_then(FeedClient::peek),
                Some(Err((failed, _))) if failed.elapsed() >= FEED_CLIENT_RETRY
            ) {
                *cached = None;
            }
            cached.get_or_insert_with(start_feed_client).clone()
        };
        match attempt.await {
            Ok(client) => return Ok(client),
            Err((failed, reason)) if failed.elapsed() < FEED_CLIENT_RETRY => {
                return Err(anyhow::Error::msg(reason));
            }
            // A canceled observer can leave a completed error unpolled until
            // after its cooldown. Adopt a fresh attempt in this same request.
            Err(_) => continue,
        }
    }
}

async fn fetch_body(url: &str) -> Result<Vec<u8>> {
    tokio::time::timeout(Duration::from_secs(10), fetch_body_with_client(url))
        .await
        .context("Provider-feed total request/body budget exceeded (ten seconds)")?
}

async fn fetch_body_with_client(url: &str) -> Result<Vec<u8>> {
    let client = feed_client().await?;
    let mut response = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("Failed fetching {url}"))?;
    // A feed replaces an entire route source. A 206 ending on a complete
    // CIDR line can parse successfully while silently withdrawing other routes.
    anyhow::ensure!(
        response.status() == reqwest::StatusCode::OK,
        "Expected a complete provider feed from {url}, received HTTP {}",
        response.status()
    );
    anyhow::ensure!(
        !response
            .headers()
            .contains_key(reqwest::header::CONTENT_RANGE),
        "Provider feed from {url} contains a partial representation"
    );
    if response
        .content_length()
        .is_some_and(|size| size > MAX_FEED_BYTES as u64)
    {
        anyhow::bail!("Provider feed exceeds {MAX_FEED_BYTES} bytes");
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > MAX_FEED_BYTES - body.len() {
            anyhow::bail!("Provider feed exceeds {MAX_FEED_BYTES} bytes");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn validated_ranges(prefixes: impl IntoIterator<Item = String>) -> Result<HashSet<String>> {
    let mut out = HashSet::new();
    for prefix in prefixes {
        let (ip, bits) = prefix
            .split_once('/')
            .context("Provider range must be an IPv4 CIDR")?;
        let ip: Ipv4Addr = ip
            .parse()
            .with_context(|| format!("Invalid IPv4 range: {prefix}"))?;
        if bits.is_empty() || !bits.bytes().all(|b| b.is_ascii_digit()) {
            anyhow::bail!("Invalid IPv4 prefix length: {prefix}");
        }
        let bits: u32 = bits.parse().context("Invalid IPv4 prefix length")?;
        anyhow::ensure!(
            (1..=32).contains(&bits),
            "IPv4 range cannot be installed in hash:net: {prefix}"
        );
        let mask = u32::MAX << (32 - bits);
        out.insert(format!("{}/{}", Ipv4Addr::from(u32::from(ip) & mask), bits));
    }
    if out.is_empty() {
        anyhow::bail!("Provider feed contained no usable IPv4 ranges");
    }
    Ok(out)
}

#[derive(Debug, Deserialize)]
struct AwsRanges {
    prefixes: Vec<AwsPrefix>,
}

#[derive(Debug, Deserialize)]
struct AwsPrefix {
    ip_prefix: String,
}

#[derive(Debug, Deserialize)]
struct GoogleRanges {
    prefixes: Vec<GooglePrefix>,
}

#[derive(Debug, Deserialize)]
struct GooglePrefix {
    #[serde(rename = "ipv4Prefix")]
    ipv4_prefix: Option<String>,
    #[serde(rename = "ipv6Prefix")]
    ipv6_prefix: Option<String>,
}

pub async fn fetch_google_ipv4() -> Result<HashSet<String>> {
    let url = "https://www.gstatic.com/ipranges/goog.json";
    parse_google_ranges(&fetch_body(url).await?)
}

fn parse_google_ranges(body: &[u8]) -> Result<HashSet<String>> {
    let ranges: GoogleRanges =
        serde_json::from_slice(body).context("Failed parsing Google IP ranges")?;
    for prefix in &ranges.prefixes {
        if let Some(network) = &prefix.ipv6_prefix {
            let (ip, bits) = network
                .split_once('/')
                .context("Google IPv6 range must be a CIDR")?;
            anyhow::ensure!(
                ip.parse::<Ipv6Addr>().is_ok()
                    && bits.bytes().all(|b| b.is_ascii_digit())
                    && bits.parse::<u8>().is_ok_and(|bits| bits <= 128),
                "Invalid Google IPv6 range"
            );
        } else {
            anyhow::ensure!(
                prefix.ipv4_prefix.is_some(),
                "Google prefix contains neither an IPv4 nor an IPv6 range"
            );
        }
    }
    validated_ranges(ranges.prefixes.into_iter().filter_map(|p| p.ipv4_prefix))
}

pub async fn fetch_aws_ipv4() -> Result<HashSet<String>> {
    let url = "https://ip-ranges.amazonaws.com/ip-ranges.json";
    let ranges: AwsRanges = serde_json::from_slice(&fetch_body(url).await?)
        .with_context(|| format!("Failed parsing AWS ip ranges {url}"))?;
    validated_ranges(ranges.prefixes.into_iter().map(|p| p.ip_prefix))
}

pub async fn fetch_cloudflare_ipv4() -> Result<HashSet<String>> {
    let url = "https://www.cloudflare.com/ips-v4";
    let body = String::from_utf8(fetch_body(url).await?)
        .with_context(|| format!("Failed reading {url}"))?;
    validated_ranges(
        body.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_string),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn ranges_are_validated_as_a_whole_and_canonicalized() {
        let ranges = validated_ranges([
            "203.0.113.7/24".into(),
            "203.0.113.0/24".into(),
            "198.51.100.1/32".into(),
        ])
        .unwrap();
        assert_eq!(ranges.len(), 2);
        assert!(ranges.contains("203.0.113.0/24"));
        for bad in [
            "2001:db8::/32",
            "0.0.0.0/0",
            "203.0.113.1/0",
            "203.0.113.0/33",
            "203.0.113.0",
            "garbage/24",
            "1.2.3.4/-1",
        ] {
            assert!(
                validated_ranges(["198.51.100.0/24".into(), bad.into()]).is_err(),
                "accepted {bad}"
            );
        }
        assert!(validated_ranges(Vec::new()).is_err());
    }

    #[test]
    fn unusable_feed_retains_applied_hosts_while_dns_changes() -> Result<()> {
        use crate::{stage_target_outcomes, AppConfig, RouteInventory, RouteSource, TargetSpec};

        let domain = "api.example.invalid";
        let config = AppConfig {
            targets: vec![TargetSpec::Simple(domain.into())],
            ..AppConfig::default()
        };
        let dns = |ip: &str| {
            (
                RouteSource::Domain(domain.into()),
                Ok(HashSet::from([ip.to_owned()])),
            )
        };
        let provider = RouteSource::Provider("google");
        let good = parse_google_ranges(br#"{"prefixes":[{"ipv4Prefix":"192.0.2.7/32"}]}"#);
        let (applied, entries) = stage_target_outcomes(
            &config,
            &RouteInventory::default(),
            vec![dns("192.0.2.7"), (provider.clone(), good)],
        )?;
        assert_eq!(entries, HashSet::from(["192.0.2.7".to_owned()]));
        let address = "192.0.2.7".parse()?;
        let observed = applied.snapshot_inventory(&RouteInventory::default());
        assert_eq!(observed.inspect(&[address])[0].matches.len(), 2);
        assert_eq!(observed.summary().distinct_target_entries, entries.len());

        let bad = parse_google_ranges(
            br#"{"prefixes":[{"ipv4Prefix":"198.51.100.0/24"},{"ipv4Prefix":"0.0.0.0/0"}]}"#,
        );
        let (refreshed, entries) = stage_target_outcomes(
            &config,
            &applied,
            vec![dns("192.0.2.8"), (provider.clone(), bad)],
        )?;
        assert_eq!(
            entries,
            HashSet::from(["192.0.2.7".to_owned(), "192.0.2.8".to_owned()])
        );
        assert_eq!(
            refreshed.sources[&provider].last_success_at,
            applied.sources[&provider].last_success_at
        );
        let observed = refreshed.snapshot_inventory(&RouteInventory::default());
        let reports = observed.inspect(&[address, "192.0.2.8".parse()?]);
        assert_eq!(reports[0].matches.len(), 1);
        assert_eq!(reports[0].matches[0].entry, "192.0.2.7/32");
        assert!(reports[0].matches[0].stale);
        assert!(reports[1].would_proxy);
        assert!(!reports[1].matches[0].stale);
        Ok(())
    }

    #[tokio::test]
    async fn feed_http_rejects_non_success_truncation_and_size_before_publication() {
        for (response, accepted) in [
            (
                "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndata".to_string(),
                true,
            ),
            (
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-12/80\r\nConnection: close\r\n\r\n192.0.2.0/24\n".to_string(),
                false,
            ),
            (
                "HTTP/1.1 200 OK\r\nContent-Range: bytes 0-12/80\r\nConnection: close\r\n\r\n192.0.2.0/24\n".to_string(),
                false,
            ),
            (
                "HTTP/1.1 302 Found\r\nConnection: close\r\n\r\n192.0.2.0/24\n".to_string(),
                false,
            ),
            (
                "HTTP/1.1 503 Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndata"
                    .to_string(),
                false,
            ),
            (
                "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\ndata"
                    .to_string(),
                false,
            ),
            (
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    MAX_FEED_BYTES + 1
                ),
                false,
            ),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = vec![0; 4096];
                let size = stream.read(&mut request).await.unwrap();
                let request = String::from_utf8_lossy(&request[..size]);
                assert!(request.contains(crate::USER_AGENT));
                stream.write_all(response.as_bytes()).await.unwrap();
            });
            let result = fetch_body(&format!("http://{addr}/ranges")).await;
            assert_eq!(result.is_ok(), accepted, "{result:?}");
            if let Ok(body) = result {
                assert_eq!(body, b"data");
            }
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn feed_client_resolves_hostnames_and_preserves_the_requested_port() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).await?;
                request.push(byte[0]);
                anyhow::ensure!(request.len() <= 4096, "unexpectedly large request");
            }
            let request = String::from_utf8(request)?;
            assert!(request.starts_with("GET /ranges?source=test HTTP/1.1\r\n"));
            assert!(request
                .to_ascii_lowercase()
                .contains(&format!("\r\nhost: localhost:{port}\r\n")));
            assert!(request.contains(crate::USER_AGENT));
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\n192.0.2.0/24\n",
                )
                .await?;
            Ok::<_, anyhow::Error>(())
        });
        // Exercise the production resolver and request settings through a real
        // HTTP connection. Test isolation must not depend on shell proxy env.
        let client = feed_client_builder().no_proxy().build()?;
        let request = async {
            let response = client
                .get(format!("http://localhost:{port}/ranges?source=test"))
                .send()
                .await?;
            assert_eq!(response.status(), reqwest::StatusCode::OK);
            assert_eq!(response.text().await?, "192.0.2.0/24\n");
            Ok::<_, anyhow::Error>(())
        };
        let result = tokio::time::timeout(Duration::from_secs(5), request).await;
        if !matches!(result, Ok(Ok(()))) {
            server.abort();
        }
        result??;
        tokio::time::timeout(Duration::from_secs(1), server).await???;
        Ok(())
    }

    /// Exercise the real reqwest constructor and platform trust loader without
    /// changing the process-wide cache or environment of neighboring tests.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn feed_client_recovers_after_a_timed_out_native_trust_load() -> Result<()> {
        use base64::Engine;
        use std::fs;
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        use std::sync::Arc;
        use tokio::time::timeout;
        use tokio_rustls::rustls::{
            pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
            ServerConfig,
        };

        const CHILD: &str = "RUST_PROXY_TEST_FEED_TRUST_REPAIR";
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
                Duration::from_secs(35),
                tokio::process::Command::new(std::env::current_exe()?)
                    .args([
                        "--exact",
                        "ip_ranges::tests::feed_client_recovers_after_a_timed_out_native_trust_load",
                        "--nocapture",
                    ])
                    .env(CHILD, &bundle)
                    .env("SSL_CERT_FILE", &bundle)
                    .env("SSL_CERT_DIR", empty)
                    .env("NO_PROXY", "localhost,127.0.0.1")
                    .env("no_proxy", "localhost,127.0.0.1")
                    .kill_on_drop(true)
                    .status(),
            )
            .await??;
            anyhow::ensure!(
                status.success(),
                "isolated feed trust test failed: {status}"
            );
            return Ok(());
        };

        let bundle = std::path::PathBuf::from(bundle);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let url = format!("https://localhost:{port}/ranges");
        let started = std::time::Instant::now();
        let first = tokio::spawn({
            let url = url.clone();
            async move { fetch_body(&url).await }
        });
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
        let attempt = FEED_CLIENT.lock().as_ref().unwrap().clone();
        // No fixture deadline closes the native reader. The ordinary request's
        // ten-second total budget must return while that reader is still stuck.
        let error = timeout(Duration::from_secs(12), first).await??.unwrap_err();
        assert!(error.to_string().contains("total request/body budget"));
        assert!(started.elapsed() < Duration::from_secs(12));
        assert!(attempt.ptr_eq(FEED_CLIENT.lock().as_ref().unwrap()));

        let waiters = futures::future::join_all((0..16).map(|_| feed_client()));
        tokio::pin!(waiters);
        assert!(futures::poll!(&mut waiters).is_pending());
        assert!(attempt.ptr_eq(FEED_CLIENT.lock().as_ref().unwrap()));
        writer.write_all(b"-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n")?;
        drop(writer);
        for result in waiters.await {
            assert!(result
                .unwrap_err()
                .to_string()
                .contains("Failed building provider-feed HTTP client"));
        }
        assert!(timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err());

        // Public test-only localhost key/certificate, valid through 2036-10-10.
        // Only this isolated child trusts it; production verification is intact.
        const CERTIFICATE: &str = "MIIBUDCCAQKgAwIBAgIULmnM1+XLhtNukcbaA14gGFGiG5EwBQYDK2VwMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDAeFw0yNjEwMTMyMzEzMDRaFw0zNjEwMTAyMzEzMDRaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDAqMAUGAytlcAMhALYa962bMj17JGFmOxgZH9kXD0ttqdAMMiVNIc6wo7TIo2YwZDAdBgNVHQ4EFgQUH2t/rhROpYaECVM8h2lBBM0uZocwHwYDVR0jBBgwFoAUH2t/rhROpYaECVM8h2lBBM0uZocwFAYDVR0RBA0wC4IJbG9jYWxob3N0MAwGA1UdEwEB/wQCMAAwBQYDK2VwA0EAauAETyQzW6rUFYIv7C9jIZzLq4F9DBsE7tjU2tNt/PLOhOs89yRvf4XuvEsoFng+j4M9kxz3DAzoFmoosk5aBQ==";
        let replacement = bundle.with_extension("new");
        fs::write(
            &replacement,
            format!("-----BEGIN CERTIFICATE-----\n{CERTIFICATE}\n-----END CERTIFICATE-----\n"),
        )?;
        fs::rename(replacement, &bundle)?;
        assert!(
            feed_client().await.is_err(),
            "ignored failed-reader cooldown"
        );
        assert!(attempt.ptr_eq(FEED_CLIENT.lock().as_ref().unwrap()));
        tokio::time::sleep(FEED_CLIENT_RETRY).await;

        let cert =
            CertificateDer::from(base64::engine::general_purpose::STANDARD.decode(CERTIFICATE)?);
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            base64::engine::general_purpose::STANDARD
                .decode("MC4CAQAwBQYDK2VwBCIEIFiwy4LYMtUWxMvfd8cYBG+nlCvuEXsIyOq3MJSZGwLa")?,
        ));
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(
            ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)?,
        ));
        for _ in 0..2 {
            let server = async {
                let (socket, _) = listener.accept().await?;
                let mut stream = acceptor.accept(socket).await?;
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).await?;
                    request.push(byte[0]);
                    anyhow::ensure!(request.len() <= 4096, "unexpectedly large request");
                }
                let request = String::from_utf8(request)?;
                assert!(request.starts_with("GET /ranges HTTP/1.1\r\n"));
                assert!(request.contains(crate::USER_AGENT));
                let body = r#"{"prefixes":[{"ipv4Prefix":"192.0.2.0/24"}]}"#;
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await?;
                stream.shutdown().await?;
                Ok::<_, anyhow::Error>(())
            };
            let (body, ()) = timeout(Duration::from_secs(4), async {
                tokio::try_join!(fetch_body(&url), server)
            })
            .await??;
            assert_eq!(
                parse_google_ranges(&body)?,
                HashSet::from(["192.0.2.0/24".to_owned()])
            );
            assert!(!attempt.ptr_eq(FEED_CLIENT.lock().as_ref().unwrap()));
            // A verified successful client keeps its trust and connection pool.
            // The next fresh TLS connection must not reread this empty bundle.
            fs::write(&bundle, "")?;
        }

        let wrong_host = format!("https://127.0.0.1:{port}/ranges");
        let (client, server) = timeout(Duration::from_secs(4), async {
            tokio::join!(fetch_body(&wrong_host), async {
                let (socket, _) = listener.accept().await?;
                acceptor.accept(socket).await
            })
        })
        .await?;
        assert!(
            client.is_err(),
            "recovery disabled certificate hostname checks"
        );
        assert!(
            server.is_err(),
            "invalid-host client completed its TLS handshake"
        );
        Ok(())
    }

    #[test]
    fn google_feed_rejects_incomplete_records_alongside_usable_ipv4() {
        let good = serde_json::json!({"ipv4Prefix": "192.0.2.0/24"});
        let parse = |peer: serde_json::Value| {
            parse_google_ranges(
                &serde_json::to_vec(&serde_json::json!({
                    "prefixes": [&good, &peer]
                }))
                .unwrap(),
            )
        };
        assert_eq!(
            parse(serde_json::json!({"ipv6Prefix": "2001:db8::/32"})).unwrap(),
            HashSet::from(["192.0.2.0/24".to_owned()])
        );
        for invalid in [
            serde_json::json!({}),
            serde_json::json!({"ipv4Prefix": null}),
            serde_json::json!({"ipv6Prefix": "192.0.2.0/24"}),
            serde_json::json!({"ipv6Prefix": "2001:db8::/129"}),
        ] {
            assert!(parse(invalid).is_err());
        }
    }

    #[tokio::test]
    async fn silent_feed_uses_product_deadline_and_releases_its_socket() -> Result<()> {
        silent_feed_deadline(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n").await
    }

    #[tokio::test]
    async fn stalled_feed_body_uses_product_deadline_and_releases_its_socket() -> Result<()> {
        silent_feed_deadline(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nd").await
    }

    async fn silent_feed_deadline(response: &'static [u8]) -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).await?;
                request.push(byte[0]);
            }
            // Leave either the head or body incomplete. No fixture timeout can
            // produce the failure: the client's own budget must close the socket.
            stream.write_all(response).await?;
            let mut byte = [0];
            Ok::<_, anyhow::Error>(stream.read(&mut byte).await?)
        });
        let start = std::time::Instant::now();
        let result = fetch_body(&format!("http://{addr}/silent-ranges")).await;
        assert!(result.is_err());
        assert!(start.elapsed() < Duration::from_secs(12));
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), server).await???,
            0
        );
        Ok(())
    }
}
