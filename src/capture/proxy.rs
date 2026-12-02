use crate::capture::ca::CleanRoomCA;
use crate::capture::process_map::ProcessAttributor;
use crate::types::{CaptureOutcome, CaptureRecord, ProcessAttribution};
use anyhow::{Context, Result};
use base64::Engine as _;
use bytes::Bytes;
use chrono::Utc;
use http::header::{self, HeaderName, HeaderValue};
use http::uri::Authority;
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri, Version};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::client::conn::{http1 as client_http1, http2 as client_http2};
use hyper::server::conn::{http1 as server_http1, http2 as server_http2};
use hyper::service::service_fn;
use hyper::upgrade::{self, OnUpgrade};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::future::Future;
use std::io::{BufWriter, ErrorKind, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use uuid::Uuid;

static CRYPTO_INIT: OnceLock<()> = OnceLock::new();
const MAX_FORWARD_REQUEST_BYTES: usize = 16 * 1024 * 1024;
const MAX_CAPTURE_PREFIX_BYTES: usize = 4 * 1024 * 1024;
const MAX_RECORDS_IN_MEMORY: usize = 10_000;
const DEFAULT_MAX_CAPTURE_BYTES: usize = 32 * 1024 * 1024;
const MAX_CONCURRENT_CONNS: usize = 128;
const MAX_HTTP2_STREAMS: u32 = 16;
const MAX_SHARED_BODY_KIB: usize = 32 * 1024; // 32 MiB budget strictly for in-flight request-body forwarding
const MAX_CAPTURE_PREFIX_BUDGET_KIB: usize = 16 * 1024; // 16 MiB separate non-blocking budget for retained Base64 capture prefixes
const UPSTREAM_POOL_IDLE_TTL: Duration = Duration::from_secs(15);
const UPSTREAM_POOL_MAX_TOTAL: usize = 64;

fn base64_encoded_len(raw_len: usize) -> usize {
    raw_len.div_ceil(3).saturating_mul(4)
}

pub fn ensure_crypto_provider() {
    CRYPTO_INIT.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

pub type OnRecordCallback = Arc<dyn Fn(&CaptureRecord) + Send + Sync>;

/// Carries a connection concurrency permit inside the accepted socket so it survives
/// HTTP `CONNECT` upgrades and is only released when the underlying TCP socket closes.
struct PermittedStream {
    inner: TcpStream,
    _permit: OwnedSemaphorePermit,
}

impl tokio::io::AsyncRead for PermittedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for PermittedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

type TerminalErrSlot = Arc<Mutex<Option<(ErrorKind, String)>>>;

/// Owns a request-body buffer together with its memory-budget permit so the permit stays held
/// for the entire lifetime of any `Bytes` slice or clone (including inside Hyper write buffers).
struct PermittedBytesOwner {
    buf: Vec<u8>,
    _permit: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for PermittedBytesOwner {
    fn as_ref(&self) -> &[u8] {
        &self.buf
    }
}

/// Enforces an idle write-progress timeout on downstream HTTP/TLS transports so a slow client
/// stalling the final socket flush after upstream EOF cannot pin a worker indefinitely.
struct WriteTimeoutStream<S> {
    inner: S,
    timeout: Duration,
    write_deadline: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<S: Unpin> WriteTimeoutStream<S> {
    fn new(inner: S, timeout: Duration) -> Self {
        Self {
            inner,
            timeout,
            write_deadline: None,
        }
    }

    fn poll_write_timeout(&mut self, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        let sleep = self
            .write_deadline
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(self.timeout)));
        match sleep.as_mut().poll(cx) {
            Poll::Ready(()) => {
                self.write_deadline = None;
                Poll::Ready(Err(std::io::Error::new(
                    ErrorKind::TimedOut,
                    "Downstream socket write timed out",
                )))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for WriteTimeoutStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for WriteTimeoutStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(res) => {
                self.write_deadline = None;
                Poll::Ready(res)
            }
            Poll::Pending => match self.poll_write_timeout(cx) {
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                _ => Poll::Pending,
            },
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Ready(res) => {
                self.write_deadline = None;
                Poll::Ready(res)
            }
            Poll::Pending => self.poll_write_timeout(cx),
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        match Pin::new(&mut self.inner).poll_shutdown(cx) {
            Poll::Ready(res) => {
                self.write_deadline = None;
                Poll::Ready(res)
            }
            Poll::Pending => self.poll_write_timeout(cx),
        }
    }
}

struct ChannelBody {
    rx: mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>,
    terminal_err: Option<TerminalErrSlot>,
}

impl ChannelBody {
    fn from_bytes(bytes: Bytes) -> Self {
        let (tx, rx) = mpsc::channel(1);
        if !bytes.is_empty() {
            let _ = tx.try_send(Ok(Frame::data(bytes)));
        }
        Self {
            rx,
            terminal_err: None,
        }
    }

    fn empty() -> Self {
        let (_tx, rx) = mpsc::channel(1);
        Self {
            rx,
            terminal_err: None,
        }
    }
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(None) => {
                // If the producer ended with an error/timeout while the channel was full,
                // deliver it after all buffered frames drain instead of yielding clean EOF.
                if let Some(slot) = self.terminal_err.take() {
                    if let Ok(mut guard) = slot.lock() {
                        if let Some((kind, msg)) = guard.take() {
                            return Poll::Ready(Some(Err(std::io::Error::new(kind, msg))));
                        }
                    }
                }
                Poll::Ready(None)
            }
            other => other,
        }
    }
}

fn plain_response(status: StatusCode, body: impl Into<Bytes>) -> Response<ChannelBody> {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(ChannelBody::from_bytes(body.into()))
        .unwrap_or_else(|_| Response::new(ChannelBody::empty()))
}

#[derive(Default)]
pub struct MitmProxyOptions {
    pub ca: Option<Arc<CleanRoomCA>>,
    pub attributor: Option<Arc<ProcessAttributor>>,
    pub max_body_bytes: Option<usize>,
    /// Optional extra upstream CA DER cert (useful for local HTTPS integration tests).
    pub upstream_ca_der: Option<Vec<u8>>,
    /// Optional live hook invoked whenever a request or TLS handshake failure is recorded.
    pub on_record: Option<OnRecordCallback>,
    /// Optional JSONL spool file path to stream records to disk with a byte budget.
    pub spool_path: Option<PathBuf>,
    pub max_spool_bytes: Option<usize>,
    /// Optional bind address override (defaults to `127.0.0.1:0`; container sandbox mode may bind `0.0.0.0:0`).
    pub bind_addr: Option<SocketAddr>,
    /// Optional required `Proxy-Authorization` header value (e.g. `Basic <base64>`), enforced
    /// with constant-time comparison when the proxy binds non-loopback in container mode.
    pub required_proxy_auth: Option<String>,
    /// Block upstream connections to loopback, link-local/metadata, RFC1918, and IPv6 ULA targets
    /// (enabled automatically in container sandbox mode to prevent host/LAN SSRF).
    pub block_private_upstreams: bool,
}

/// Unified byte-bounded record sink: in-memory records and optional JSONL spool stay 1:1
/// under a single byte/count budget, each omission is counted once, and I/O errors fail publish.
struct RecordSink {
    records: Vec<CaptureRecord>,
    bytes_used: usize,
    max_bytes: usize,
    spool: Option<BufWriter<File>>,
    spool_error: Option<String>,
    truncated_records: usize,
}

type UpstreamPoolKey = (String, String, String, u16);
type Http1Sender = client_http1::SendRequest<Full<Bytes>>;

struct PooledSender {
    sender: Http1Sender,
    returned_at: Instant,
}

#[derive(Clone)]
struct TunnelTarget {
    connect_host: String,
    sni_host: String,
    port: u16,
}

struct ProxyState {
    ca: Arc<CleanRoomCA>,
    attributor: Arc<ProcessAttributor>,
    upstream_tls: TlsConnector,
    upstream_http1_tls: TlsConnector,
    upstream_pool: Mutex<HashMap<UpstreamPoolKey, Vec<PooledSender>>>,
    max_body_bytes: usize,
    proxy_port: u16,
    started_at: Instant,
    scenario: RwLock<String>,
    sink: Mutex<RecordSink>,
    in_flight: AtomicUsize,
    conn_permits: Arc<Semaphore>,
    body_budget_kib: Arc<Semaphore>,
    capture_prefix_budget_kib: Arc<Semaphore>,
    workers: Mutex<Vec<JoinHandle<()>>>,
    on_record: Option<OnRecordCallback>,
    shutdown_rx: watch::Receiver<bool>,
    required_proxy_auth: Option<String>,
    block_private_upstreams: bool,
}

impl ProxyState {
    fn take_pooled_sender(&self, key: &UpstreamPoolKey) -> Option<Http1Sender> {
        let mut pool = self.upstream_pool.lock().ok()?;
        let list = pool.get_mut(key)?;
        while let Some(item) = list.pop() {
            if item.returned_at.elapsed() <= UPSTREAM_POOL_IDLE_TTL && item.sender.is_ready() {
                return Some(item.sender);
            }
        }
        None
    }

    fn return_pooled_sender(&self, key: UpstreamPoolKey, sender: Http1Sender) {
        if !sender.is_ready() {
            return;
        }
        if let Ok(mut pool) = self.upstream_pool.lock() {
            let now = Instant::now();
            // Prune expired idle sockets before checking global capacity.
            pool.retain(|_, list| {
                list.retain(|item| {
                    now.saturating_duration_since(item.returned_at) <= UPSTREAM_POOL_IDLE_TTL
                        && item.sender.is_ready()
                });
                !list.is_empty()
            });
            let total: usize = pool.values().map(Vec::len).sum();
            if total >= UPSTREAM_POOL_MAX_TOTAL {
                return;
            }
            let entry = pool.entry(key).or_default();
            if entry.len() < 4 {
                entry.push(PooledSender {
                    sender,
                    returned_at: now,
                });
            }
        }
    }

    fn track_worker(&self, handle: JoinHandle<()>) {
        if let Ok(mut list) = self.workers.lock() {
            list.retain(|h| !h.is_finished());
            list.push(handle);
        }
    }

    fn spawn_worker<F>(&self, future: F)
    where
        F: Future + Send + 'static,
    {
        let mut shutdown = self.shutdown_rx.clone();
        self.track_worker(tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = shutdown.wait_for(|stopped| *stopped) => {}
                _ = future => {}
            }
        }));
    }
}

// Hyper drives each HTTP/2 stream in its own task. Include those tasks in the
// shutdown drain so request guards finish recording before the spool is closed.
#[derive(Clone)]
struct ProxyExecutor(Arc<ProxyState>);

impl<F: Future + Send + 'static> hyper::rt::Executor<F> for ProxyExecutor {
    fn execute(&self, future: F) {
        self.0.spawn_worker(future);
    }
}

pub struct GlassboxMitmProxy {
    pub ca: Arc<CleanRoomCA>,
    pub attributor: Arc<ProcessAttributor>,
    state: Arc<ProxyState>,
    accept_stop_tx: Option<watch::Sender<bool>>,
    shutdown_tx: Option<watch::Sender<bool>>,
    server_task: Option<JoinHandle<()>>,
    pub port: u16,
}

impl GlassboxMitmProxy {
    pub async fn start(options: MitmProxyOptions) -> Result<Self> {
        ensure_crypto_provider();

        let ca = match options.ca {
            Some(c) => c,
            None => Arc::new(CleanRoomCA::generate()?),
        };
        let attributor = options
            .attributor
            .unwrap_or_else(|| Arc::new(ProcessAttributor::new()));

        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(der) = options.upstream_ca_der {
            root_store
                .add(CertificateDer::from(der))
                .context("Failed to add custom upstream CA DER")?;
        }
        let mut client_cfg = ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let upstream_http1_tls = TlsConnector::from(Arc::new(client_cfg.clone()));
        client_cfg.alpn_protocols.insert(0, b"h2".to_vec());
        let upstream_tls = TlsConnector::from(Arc::new(client_cfg));

        let spool = if let Some(path) = options.spool_path {
            let file = File::create(&path)
                .with_context(|| format!("Failed to create capture spool {}", path.display()))?;
            Some(BufWriter::new(file))
        } else {
            None
        };

        let bind_addr = options
            .bind_addr
            .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0)));
        let listener = TcpListener::bind(bind_addr)
            .await
            .with_context(|| format!("Failed to bind Glassbox MITM proxy on {bind_addr}"))?;
        let port = listener.local_addr()?.port();

        let (accept_stop_tx, mut accept_stop_rx) = watch::channel(false);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let max_body_bytes = options
            .max_body_bytes
            .unwrap_or(2 * 1024 * 1024)
            .min(MAX_CAPTURE_PREFIX_BYTES);

        let state = Arc::new(ProxyState {
            ca: Arc::clone(&ca),
            attributor: Arc::clone(&attributor),
            upstream_tls,
            upstream_http1_tls,
            upstream_pool: Mutex::new(HashMap::new()),
            max_body_bytes,
            proxy_port: port,
            started_at: Instant::now(),
            scenario: RwLock::new("default".to_string()),
            sink: Mutex::new(RecordSink {
                records: Vec::new(),
                bytes_used: 0,
                max_bytes: options.max_spool_bytes.unwrap_or(DEFAULT_MAX_CAPTURE_BYTES),
                spool,
                spool_error: None,
                truncated_records: 0,
            }),
            in_flight: AtomicUsize::new(0),
            conn_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS)),
            body_budget_kib: Arc::new(Semaphore::new(MAX_SHARED_BODY_KIB)),
            capture_prefix_budget_kib: Arc::new(Semaphore::new(MAX_CAPTURE_PREFIX_BUDGET_KIB)),
            workers: Mutex::new(Vec::new()),
            on_record: options.on_record,
            shutdown_rx,
            required_proxy_auth: options.required_proxy_auth,
            block_private_upstreams: options.block_private_upstreams,
        });

        let accept_state = Arc::clone(&state);

        let server_task = tokio::spawn(async move {
            loop {
                let permit = tokio::select! {
                    _ = accept_stop_rx.changed() => break,
                    p = Arc::clone(&accept_state.conn_permits).acquire_owned() => match p {
                        Ok(p) => p,
                        Err(_) => break,
                    },
                };
                let accepted = tokio::select! {
                    _ = accept_stop_rx.changed() => break,
                    a = listener.accept() => a,
                };
                let Ok((stream, peer_addr)) = accepted else {
                    break;
                };
                let conn_state = Arc::clone(&accept_state);
                let mut conn_shutdown = conn_state.shutdown_rx.clone();
                let handle = tokio::spawn(async move {
                    let conn_proc = Arc::new(
                        conn_state
                            .attributor
                            .resolve_client_port(peer_addr.port(), conn_state.proxy_port)
                            .await,
                    );
                    let io = TokioIo::new(WriteTimeoutStream::new(
                        PermittedStream {
                            inner: stream,
                            _permit: permit,
                        },
                        Duration::from_secs(30),
                    ));
                    let svc = service_fn(move |req| {
                        handle_outer_request(
                            req,
                            Arc::clone(&conn_proc),
                            Arc::clone(&conn_state),
                        )
                    });
                    let conn = server_http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(10))
                        .preserve_header_case(true)
                        .serve_connection(io, svc)
                        .with_upgrades();
                    tokio::select! {
                        _ = conn => {}
                        _ = conn_shutdown.changed() => {}
                    }
                });
                accept_state.track_worker(handle);
            }
        });

        Ok(Self {
            ca,
            attributor,
            state,
            accept_stop_tx: Some(accept_stop_tx),
            shutdown_tx: Some(shutdown_tx),
            server_task: Some(server_task),
            port,
        })
    }

    pub fn proxy_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub fn set_scenario(&self, name: impl Into<String>) {
        if let Ok(mut guard) = self.state.scenario.write() {
            *guard = name.into();
        }
    }

    pub fn records(&self) -> Vec<CaptureRecord> {
        self.state
            .sink
            .lock()
            .map(|g| g.records.clone())
            .unwrap_or_default()
    }

    pub fn truncated_count(&self) -> usize {
        self.state
            .sink
            .lock()
            .map(|g| g.truncated_records)
            .unwrap_or(0)
    }

    pub async fn stop(self) -> Vec<CaptureRecord> {
        self.stop_with_stats()
            .await
            .map(|(recs, _)| recs)
            .unwrap_or_default()
    }

    /// Deterministic shutdown:
    /// 1. Stop accepting new connections and await accept loop exit.
    /// 2. Wait briefly for active in-flight requests to finish naturally.
    /// 3. Signal cancellation to all active connections, tunnels, and response stream finalizers.
    /// 4. Drain (and abort after timeout) every producer task until none remain.
    /// 5. Flush & close the spool, failing if any write/flush I/O error occurred.
    pub async fn stop_with_stats(mut self) -> Result<(Vec<CaptureRecord>, usize)> {
        if let Some(tx) = self.accept_stop_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(mut handle) = self.server_task.take() {
            if tokio::time::timeout(Duration::from_millis(500), &mut handle)
                .await
                .is_err()
            {
                handle.abort();
                let _ = handle.await;
            }
        }

        // Brief grace window for active requests (not idle CONNECT tunnels) to finish cleanly.
        let deadline = Instant::now() + Duration::from_millis(1200);
        while self.state.in_flight.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // Signal all connections, tunnels, and response stream workers to cancel cleanly.
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }

        // Drain all producer workers in a loop (since a connection task may register a finalizer
        // right before noticing shutdown); abort any stragglers after the grace deadline.
        let drain_deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let workers: Vec<JoinHandle<()>> = self
                .state
                .workers
                .lock()
                .map(|mut l| std::mem::take(&mut *l))
                .unwrap_or_default();
            if workers.is_empty() {
                break;
            }
            for mut h in workers {
                let rem = drain_deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() || tokio::time::timeout(rem, &mut h).await.is_err() {
                    h.abort();
                    let _ = h.await;
                }
            }
        }

        if let Ok(mut pool) = self.state.upstream_pool.lock() {
            pool.clear();
        }

        let mut sink = self
            .state
            .sink
            .lock()
            .map_err(|_| anyhow::anyhow!("Capture record sink lock poisoned"))?;
        if let Some(mut spool) = sink.spool.take() {
            if let Err(e) = spool.flush().and_then(|_| spool.get_ref().sync_all()) {
                sink.spool_error
                    .get_or_insert_with(|| format!("Spool flush/sync failed: {e}"));
            }
        }
        if let Some(ref err) = sink.spool_error {
            anyhow::bail!("Capture spool I/O failure: {err}");
        }
        Ok((sink.records.clone(), sink.truncated_records))
    }
}

fn is_loopback_or_unspecified_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6
                    .to_ipv4_mapped()
                    .map(|v4| v4.is_loopback() || v4.is_unspecified())
                    .unwrap_or(false)
        }
    }
}

fn is_self_proxy_loop(host: &str, port: u16, proxy_port: u16) -> bool {
    if port != proxy_port {
        return false;
    }
    let clean = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if clean.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return is_loopback_or_unspecified_ip(ip);
    }
    false
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn check_proxy_auth(headers: &HeaderMap, required: Option<&str>) -> bool {
    let Some(expected) = required else {
        return true;
    };
    headers
        .get(header::PROXY_AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|actual| constant_time_eq(actual.as_bytes(), expected.as_bytes()))
        .unwrap_or(false)
}

pub(crate) fn is_private_or_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 0 // 0.0.0.0/8 ("this network", routes to loopback on Linux)
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || (a == 100 && (64..=127).contains(&b)) // RFC 6598 CGNAT
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_or_metadata_ip(IpAddr::V4(mapped));
            }
            let seg = v6.segments();
            let is_nat64 = seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0;
            let is_v4_compat = seg[0..6].iter().all(|&s| s == 0);
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_nat64
                || is_v4_compat
                || (seg[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (seg[0] & 0xffc0) == 0xfe80 // Link-local fe80::/10
        }
    }
}

async fn resolve_and_validate_upstream(
    host: &str,
    port: u16,
    proxy_port: u16,
    block_private: bool,
) -> std::result::Result<Vec<SocketAddr>, UpstreamDialError> {
    if is_self_proxy_loop(host, port, proxy_port) {
        return Err(UpstreamDialError::SelfLoop);
    }
    let clean_host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if block_private && clean_host.eq_ignore_ascii_case("localhost") {
        return Err(UpstreamDialError::PrivateBlocked(format!(
            "Blocked private/host upstream {host}:{port} in container sandbox mode"
        )));
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| UpstreamDialError::Other(format!("DNS resolution failed for {host}:{port}: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(UpstreamDialError::Other(format!(
            "DNS returned no addresses for {host}:{port}"
        )));
    }
    if port == proxy_port
        && addrs
            .iter()
            .any(|a| is_loopback_or_unspecified_ip(a.ip()))
    {
        return Err(UpstreamDialError::SelfLoop);
    }
    if block_private && addrs.iter().any(|a| is_private_or_metadata_ip(a.ip())) {
        return Err(UpstreamDialError::PrivateBlocked(format!(
            "Blocked private/loopback/metadata upstream {host}:{port} in container sandbox mode"
        )));
    }
    Ok(addrs)
}

enum UpstreamDialError {
    SelfLoop,
    PrivateBlocked(String),
    Other(String),
}

fn format_host_port(host: &str, port: u16, default_port: u16) -> String {
    let bracketed = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == default_port {
        bracketed
    } else {
        format!("{bracketed}:{port}")
    }
}

fn parse_authority(authority: &str, default_port: u16) -> (String, u16) {
    if authority.starts_with('[') {
        if let Some(close) = authority.find(']') {
            let host = authority[1..close].to_ascii_lowercase();
            let port = authority[close + 1..]
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            return (host, port);
        }
    }
    if let Some((h, p)) = authority.rsplit_once(':') {
        if !h.contains(':') {
            if let Ok(port) = p.parse::<u16>() {
                // Preserve any trailing dot so upstream DNS resolution keeps absolute FQDN semantics;
                // certificate SANs, SNI, and captured display hosts normalize trailing dots separately.
                return (h.to_ascii_lowercase(), port);
            }
        }
    }
    (authority.to_ascii_lowercase(), default_port)
}

fn normalize_host_identity(host: &str) -> String {
    host.trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn headers_to_map(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in headers {
        let key = k.as_str().to_ascii_lowercase();
        if key == "proxy-authorization" {
            continue;
        }
        if let Ok(val) = v.to_str() {
            out.entry(key)
                .and_modify(|existing: &mut String| {
                    existing.push_str(", ");
                    existing.push_str(val);
                })
                .or_insert_with(|| val.to_string());
        }
    }
    out
}

fn connection_options(headers: &HeaderMap) -> impl Iterator<Item = &[u8]> {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|value| value.as_bytes().split(|&byte| byte == b','))
        .map(<[u8]>::trim_ascii)
}

fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    connection_options(headers).any(|option| option.eq_ignore_ascii_case(b"upgrade"))
        && headers
            .get_all(header::UPGRADE)
            .iter()
            .flat_map(|value| value.as_bytes().split(|&byte| byte == b','))
            .map(<[u8]>::trim_ascii)
            .any(|token| token.eq_ignore_ascii_case(b"websocket"))
}

fn strip_hop_headers(headers: &mut HeaderMap) {
    let options: Vec<_> = connection_options(headers)
        .filter_map(|option| HeaderName::from_bytes(option).ok())
        .collect();
    for name in options {
        headers.remove(name);
    }
    for name in [
        header::CONNECTION,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-connection"),
        header::PROXY_AUTHENTICATE,
        header::PROXY_AUTHORIZATION,
        header::TE,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
    ] {
        headers.remove(name);
    }
}

const MAX_WS_MSG_BYTES: usize = 256 * 1024;
const MAX_WS_MSGS_PER_CONN: usize = 100;

struct WsRelayContext {
    state: Arc<ProxyState>,
    scenario: String,
    protocol: String,
    url: String,
    host: String,
    port: u16,
    path: String,
    query: String,
    process: ProcessAttribution,
}

enum WsParseStep {
    Header,
    Payload {
        fin: bool,
        mask: Option<[u8; 4]>,
        remaining: u64,
        pos: usize,
        is_control: bool,
    },
}

struct WsClientInspector {
    step: WsParseStep,
    hdr_buf: Vec<u8>,
    msg_opcode: Option<u8>,
    msg_buf: Vec<u8>,
    msg_overflowed: bool,
    emitted: usize,
    corrupted: bool,
}

impl WsClientInspector {
    fn new() -> Self {
        Self {
            step: WsParseStep::Header,
            hdr_buf: Vec::with_capacity(14),
            msg_opcode: None,
            msg_buf: Vec::new(),
            msg_overflowed: false,
            emitted: 0,
            corrupted: false,
        }
    }

    fn feed(&mut self, mut data: &[u8], ctx: &WsRelayContext) {
        if self.corrupted || self.emitted >= MAX_WS_MSGS_PER_CONN {
            return;
        }
        while !data.is_empty() && !self.corrupted && self.emitted < MAX_WS_MSGS_PER_CONN {
            match &mut self.step {
                WsParseStep::Header => {
                    self.hdr_buf.push(data[0]);
                    data = &data[1..];
                    if self.hdr_buf.len() < 2 {
                        continue;
                    }
                    let b0 = self.hdr_buf[0];
                    let b1 = self.hdr_buf[1];
                    // Reject reserved extension bits (e.g. permessage-deflate RSV1) so compressed
                    // or unknown extension frames are never misreported as plaintext UTF-8.
                    if (b0 & 0x70) != 0 {
                        self.corrupted = true;
                        return;
                    }
                    let fin = (b0 & 0x80) != 0;
                    let opcode = b0 & 0x0f;
                    let masked = (b1 & 0x80) != 0;
                    // RFC 6455 §5.1: every client-to-server WebSocket frame must be masked.
                    if !masked {
                        self.corrupted = true;
                        return;
                    }
                    let len7 = b1 & 0x7f;
                    let is_control = (opcode & 0x08) != 0;
                    if is_control && (!fin || len7 >= 126 || !matches!(opcode, 8..=10)) {
                        self.corrupted = true;
                        return;
                    }
                    let ext_len_bytes = match len7 {
                        126 => 2usize,
                        127 => 8usize,
                        _ => 0usize,
                    };
                    let mask_bytes = if masked { 4usize } else { 0usize };
                    let needed = 2 + ext_len_bytes + mask_bytes;
                    if self.hdr_buf.len() < needed {
                        continue;
                    }

                    let payload_len: u64 = match len7 {
                        126 => u16::from_be_bytes([self.hdr_buf[2], self.hdr_buf[3]]) as u64,
                        127 => {
                            let raw = u64::from_be_bytes([
                                self.hdr_buf[2],
                                self.hdr_buf[3],
                                self.hdr_buf[4],
                                self.hdr_buf[5],
                                self.hdr_buf[6],
                                self.hdr_buf[7],
                                self.hdr_buf[8],
                                self.hdr_buf[9],
                            ]);
                            if (raw >> 63) != 0 {
                                self.corrupted = true;
                                return;
                            }
                            raw
                        }
                        n => n as u64,
                    };
                    let mask = if masked {
                        let m = &self.hdr_buf[2 + ext_len_bytes..needed];
                        Some([m[0], m[1], m[2], m[3]])
                    } else {
                        None
                    };
                    self.hdr_buf.clear();

                    if !is_control {
                        match opcode {
                            1 | 2 => {
                                // RFC 6455 §5.4: a new data frame cannot start mid-fragmentation.
                                if self.msg_opcode.is_some() {
                                    self.corrupted = true;
                                    return;
                                }
                                self.msg_opcode = Some(opcode);
                                self.msg_buf.clear();
                                self.msg_overflowed = false;
                            }
                            0 => {
                                if self.msg_opcode.is_none() {
                                    self.corrupted = true;
                                    return;
                                }
                            }
                            _ => {
                                self.corrupted = true;
                                return;
                            }
                        }
                    }

                    if payload_len == 0 {
                        if !is_control && fin {
                            self.finish_message(ctx);
                        }
                        self.step = WsParseStep::Header;
                    } else {
                        self.step = WsParseStep::Payload {
                            fin,
                            mask,
                            remaining: payload_len,
                            pos: 0,
                            is_control,
                        };
                    }
                }
                WsParseStep::Payload {
                    fin,
                    mask,
                    remaining,
                    pos,
                    is_control,
                } => {
                    let take = (*remaining).min(data.len() as u64) as usize;
                    let chunk = &data[..take];
                    data = &data[take..];

                    if !*is_control && !self.msg_overflowed {
                        if self.msg_buf.len().saturating_add(take) <= MAX_WS_MSG_BYTES {
                            if let Some(m) = mask {
                                for (i, &b) in chunk.iter().enumerate() {
                                    self.msg_buf.push(b ^ m[(*pos + i) & 3]);
                                }
                            } else {
                                self.msg_buf.extend_from_slice(chunk);
                            }
                        } else {
                            self.msg_overflowed = true;
                            self.msg_buf.clear();
                        }
                    }
                    *pos = pos.saturating_add(take);
                    *remaining -= take as u64;

                    if *remaining == 0 {
                        let done_data = !*is_control && *fin;
                        self.step = WsParseStep::Header;
                        if done_data {
                            self.finish_message(ctx);
                        }
                    }
                }
            }
        }
    }

    fn finish_message(&mut self, ctx: &WsRelayContext) {
        let Some(opcode) = self.msg_opcode.take() else {
            return;
        };
        if self.msg_overflowed || self.msg_buf.is_empty() {
            self.msg_buf.clear();
            self.msg_overflowed = false;
            return;
        }
        let payload = std::mem::take(&mut self.msg_buf);
        self.emitted += 1;

        let mut headers = BTreeMap::new();
        let (opcode_label, content_type) = if opcode == 1 {
            // RFC 6455 §5.6: text frames must contain valid UTF-8; abort inspection if invalid.
            let Ok(text) = std::str::from_utf8(&payload) else {
                self.corrupted = true;
                return;
            };
            let trimmed = text.trim();
            let ct = if (trimmed.starts_with('{') && trimmed.ends_with('}'))
                || (trimmed.starts_with('[') && trimmed.ends_with(']'))
            {
                "application/json"
            } else {
                "text/plain; charset=utf-8"
            };
            ("text", ct)
        } else {
            ("binary", "application/octet-stream")
        };
        headers.insert("content-type".to_string(), content_type.to_string());
        headers.insert("x-glassbox-ws-opcode".to_string(), opcode_label.to_string());

        let b64 = base64::engine::general_purpose::STANDARD.encode(&payload);
        let rec = CaptureRecord {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now().to_rfc3339(),
            elapsed_ms: ctx.state.started_at.elapsed().as_millis() as u64,
            scenario: ctx.scenario.clone(),
            protocol: ctx.protocol.clone(),
            method: "WS_SEND".to_string(),
            url: ctx.url.clone(),
            host: ctx.host.clone(),
            port: ctx.port,
            path: ctx.path.clone(),
            query: ctx.query.clone(),
            request_headers: headers,
            request_body_base64: b64,
            request_body_bytes: payload.len(),
            response_status: Some(101),
            response_headers: None,
            response_body_bytes: Some(0),
            duration_ms: 0,
            process: ctx.process.clone(),
            outcome: Some(CaptureOutcome::Inspected),
            error: None,
        };
        push_record(&ctx.state, rec);
    }
}

async fn relay_upgrade(downstream: OnUpgrade, upstream: OnUpgrade, ctx: WsRelayContext) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
    const WS_HALF_CLOSE_DRAIN: Duration = Duration::from_secs(1);

    let Ok((downstream, upstream)) = tokio::try_join!(downstream, upstream) else {
        return;
    };
    let (mut down_read, mut down_write) = tokio::io::split(TokioIo::new(downstream));
    let (mut up_read, mut up_write) = tokio::io::split(TokioIo::new(upstream));

    let c2s = async {
        let mut inspector = WsClientInspector::new();
        let mut buf = [0u8; 8192];
        loop {
            match tokio::time::timeout(WS_IDLE_TIMEOUT, down_read.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    inspector.feed(&buf[..n], &ctx);
                    if tokio::time::timeout(Duration::from_secs(15), up_write.write_all(&buf[..n]))
                        .await
                        .map(|r| r.is_err())
                        .unwrap_or(true)
                    {
                        break;
                    }
                }
                Ok(Err(_)) | Err(_) => break,
            }
        }
        let _ = tokio::time::timeout(WS_HALF_CLOSE_DRAIN, up_write.shutdown()).await;
    };

    let s2c = async {
        let mut buf = [0u8; 8192];
        loop {
            match tokio::time::timeout(WS_IDLE_TIMEOUT, up_read.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    if tokio::time::timeout(
                        Duration::from_secs(15),
                        down_write.write_all(&buf[..n]),
                    )
                    .await
                    .map(|r| r.is_err())
                    .unwrap_or(true)
                    {
                        break;
                    }
                }
                Ok(Err(_)) | Err(_) => break,
            }
        }
        let _ = tokio::time::timeout(WS_HALF_CLOSE_DRAIN, down_write.shutdown()).await;
    };

    tokio::pin!(c2s);
    tokio::pin!(s2c);
    tokio::select! {
        _ = &mut c2s => {
            let _ = tokio::time::timeout(WS_HALF_CLOSE_DRAIN, s2c).await;
        }
        _ = &mut s2c => {
            let _ = tokio::time::timeout(WS_HALF_CLOSE_DRAIN, c2s).await;
        }
    }
}

async fn handle_outer_request(
    req: Request<Incoming>,
    conn_proc: Arc<ProcessAttribution>,
    state: Arc<ProxyState>,
) -> std::result::Result<Response<ChannelBody>, hyper::Error> {
    if !check_proxy_auth(req.headers(), state.required_proxy_auth.as_deref()) {
        let resp = Response::builder()
            .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
            .header("proxy-authenticate", "Basic realm=\"Glassbox\"")
            .header("content-type", "text/plain; charset=utf-8")
            .body(ChannelBody::from_bytes(Bytes::from_static(
                b"Proxy authentication required",
            )))
            .unwrap_or_else(|_| Response::new(ChannelBody::empty()));
        return Ok(resp);
    }

    if req.method() == Method::CONNECT {
        let authority = req
            .uri()
            .authority()
            .map(|a| a.as_str().to_string())
            .unwrap_or_else(|| req.uri().to_string());
        let (host, port) = parse_authority(&authority, 443);

        if is_self_proxy_loop(&host, port, state.proxy_port) {
            return Ok(plain_response(
                StatusCode::LOOP_DETECTED,
                "Refusing proxy self-loop connection",
            ));
        }
        if state.block_private_upstreams {
            if let Err(UpstreamDialError::PrivateBlocked(msg)) =
                resolve_and_validate_upstream(&host, port, state.proxy_port, true).await
            {
                return Ok(plain_response(StatusCode::FORBIDDEN, msg));
            }
        }

        let tunnel_state = Arc::clone(&state);
        let worker = tokio::spawn(async move {
            let mut shutdown_rx = tunnel_state.shutdown_rx.clone();
            tokio::select! {
                _ = shutdown_rx.changed() => {}
                res = hyper::upgrade::on(req) => {
                    if let Ok(upgraded) = res {
                        let _ = serve_https_tunnel(upgraded, host, port, conn_proc, Arc::clone(&tunnel_state)).await;
                    }
                }
            }
        });
        state.track_worker(worker);

        let resp = Response::builder()
            .status(StatusCode::OK)
            .header("proxy-agent", "Glassbox-MITM-Rust")
            .body(ChannelBody::empty())
            .unwrap_or_else(|_| Response::new(ChannelBody::empty()));
        return Ok(resp);
    }

    Ok(forward_and_capture(req, "http", None, conn_proc, state).await)
}

fn record_tunnel_error(
    state: &ProxyState,
    host: String,
    port: u16,
    conn_proc: &ProcessAttribution,
    start: Instant,
    outcome: CaptureOutcome,
    err_msg: String,
) {
    let scenario = state
        .scenario
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| "default".to_string());
    let norm_host = normalize_host_identity(&host);
    let authority = format_host_port(&norm_host, port, 443);
    push_record(
        state,
        CaptureRecord {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now().to_rfc3339(),
            elapsed_ms: start.duration_since(state.started_at).as_millis() as u64,
            scenario,
            protocol: "https".to_string(),
            method: "CONNECT".to_string(),
            url: format!("https://{authority}/"),
            host: norm_host,
            port,
            path: "/".to_string(),
            query: String::new(),
            request_headers: BTreeMap::new(),
            request_body_base64: String::new(),
            request_body_bytes: 0,
            response_status: None,
            response_headers: None,
            response_body_bytes: None,
            duration_ms: start.elapsed().as_millis() as u64,
            process: conn_proc.clone(),
            outcome: Some(outcome),
            error: Some(err_msg),
        },
    );
}

/// Drop guard ensuring an active TLS handshake cancelled or aborted on shutdown still
/// records a distinct shutdown interruption and decrements `in_flight`.
struct TunnelHandshakeGuard {
    state: Arc<ProxyState>,
    connect_host: String,
    captured_sni: Arc<Mutex<Option<String>>>,
    port: u16,
    conn_proc: Arc<ProcessAttribution>,
    start: Instant,
    armed: bool,
}

impl TunnelHandshakeGuard {
    fn new(
        state: Arc<ProxyState>,
        connect_host: String,
        captured_sni: Arc<Mutex<Option<String>>>,
        port: u16,
        conn_proc: Arc<ProcessAttribution>,
        start: Instant,
    ) -> Self {
        state.in_flight.fetch_add(1, Ordering::SeqCst);
        Self {
            state,
            connect_host,
            captured_sni,
            port,
            conn_proc,
            start,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        if self.armed {
            self.armed = false;
            self.state.in_flight.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

impl Drop for TunnelHandshakeGuard {
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            let host = self
                .captured_sni
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .unwrap_or_else(|| self.connect_host.clone());
            record_tunnel_error(
                &self.state,
                host,
                self.port,
                &self.conn_proc,
                self.start,
                CaptureOutcome::InterruptedConnect,
                "TLS handshake interrupted during proxy shutdown".to_string(),
            );
            self.state.in_flight.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

async fn serve_https_tunnel(
    upgraded: hyper::upgrade::Upgraded,
    connect_host: String,
    port: u16,
    conn_proc: Arc<ProcessAttribution>,
    state: Arc<ProxyState>,
) -> Result<()> {
    let start = Instant::now();
    let cert_host = normalize_host_identity(&connect_host);
    let captured_sni: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let server_cfg = state
        .ca
        .server_config(cert_host.clone(), Arc::clone(&captured_sni));
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    // Only count active TLS handshake in `in_flight` (never idle keep-alive tunnel time).
    // Guard records shutdown interruption distinctly from TLS pinning rejection if aborted.
    let mut hs_guard = TunnelHandshakeGuard::new(
        Arc::clone(&state),
        cert_host.clone(),
        Arc::clone(&captured_sni),
        port,
        Arc::clone(&conn_proc),
        start,
    );
    let mut hs_shutdown = state.shutdown_rx.clone();
    let accept_res = tokio::select! {
        _ = hs_shutdown.changed() => {
            // Let `hs_guard` record shutdown interruption on drop.
            return Ok(());
        }
        r = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(TokioIo::new(upgraded))) => r,
    };
    hs_guard.disarm();

    let tls_stream = match accept_res {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            let sni_or_host = captured_sni
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .unwrap_or(cert_host);
            record_tunnel_error(
                &state,
                sni_or_host,
                port,
                &conn_proc,
                start,
                CaptureOutcome::TlsBlocked,
                format!("TLS handshake failed (likely TLS pinning or untrusted CA): {err}"),
            );
            return Err(err.into());
        }
        Err(_) => {
            let sni_or_host = captured_sni
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .unwrap_or(cert_host);
            record_tunnel_error(
                &state,
                sni_or_host,
                port,
                &conn_proc,
                start,
                CaptureOutcome::TlsBlocked,
                "TLS handshake failed (timed out after 10s)".to_string(),
            );
            return Ok(());
        }
    };

    let sni_host = normalize_host_identity(
        &captured_sni
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or(cert_host),
    );
    let target = TunnelTarget {
        connect_host,
        sni_host: sni_host.clone(),
        port,
    };

    let is_http2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
    let negotiated_protocol = if is_http2 { "HTTP/2" } else { "HTTP/1.1" };
    let io = TokioIo::new(WriteTimeoutStream::new(tls_stream, Duration::from_secs(30)));
    let (handled_tx, mut handled_rx) = watch::channel(false);
    let h_for_err = sni_host;
    let proc_for_err = Arc::clone(&conn_proc);
    let st_for_err = Arc::clone(&state);

    let svc = service_fn(move |req| {
        handled_tx.send_if_modified(|handled| !std::mem::replace(handled, true));
        let tgt = target.clone();
        let proc_ref = Arc::clone(&conn_proc);
        let st = Arc::clone(&state);
        async move {
            Ok::<_, hyper::Error>(forward_and_capture(req, "https", Some(tgt), proc_ref, st).await)
        }
    });

    let mut shutdown_rx = st_for_err.shutdown_rx.clone();
    let conn_error = if is_http2 {
        let conn = server_http2::Builder::new(ProxyExecutor(Arc::clone(&st_for_err)))
            .timer(TokioTimer::new())
            .max_concurrent_streams(MAX_HTTP2_STREAMS)
            .keep_alive_interval(Duration::from_secs(30))
            .keep_alive_timeout(Duration::from_secs(10))
            .serve_connection(io, svc);
        tokio::select! {
            r = conn => r.err().map(|err| err.to_string()),
            Err(_) = tokio::time::timeout(
                Duration::from_secs(10),
                handled_rx.wait_for(|handled| *handled),
            ) => None, // Idle HTTP/2 preconnect (e.g. Chromium) closed quietly without poisoning tlsBlockedHosts
            _ = shutdown_rx.changed() => None,
        }
    } else {
        let conn = server_http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(Duration::from_secs(10))
            .preserve_header_case(true)
            .serve_connection(io, svc)
            .with_upgrades();
        tokio::select! {
            r = conn => r.err().map(|err| err.to_string()),
            _ = shutdown_rx.changed() => None,
        }
    };

    if let Some(err) = conn_error.filter(|_| !*handled_rx.borrow()) {
        record_tunnel_error(
            &st_for_err,
            h_for_err,
            port,
            &proc_for_err,
            start,
            CaptureOutcome::TlsBlocked,
            format!("Post-TLS protocol error ({negotiated_protocol}): {err}"),
        );
    }
    Ok(())
}

/// Drop guard ensuring any in-flight request cancelled mid-upload, mid-dispatch, or
/// mid-stream still records an interrupted CaptureRecord and decrements `in_flight`.
struct RequestRecordGuard {
    state: Arc<ProxyState>,
    record: Option<CaptureRecord>,
    prefix_omitted: bool,
    request_body_captured: bool,
    req_start: Instant,
    in_flight_active: bool,
}

impl RequestRecordGuard {
    fn new(state: Arc<ProxyState>, req_start: Instant) -> Self {
        state.in_flight.fetch_add(1, Ordering::SeqCst);
        Self {
            state,
            record: None,
            prefix_omitted: false,
            request_body_captured: false,
            req_start,
            in_flight_active: true,
        }
    }

    fn arm(&mut self, record: CaptureRecord) {
        self.record = Some(record);
    }

    fn mark_prefix_omitted(&mut self) {
        self.prefix_omitted = true;
    }

    fn mark_request_body_captured(&mut self) {
        self.request_body_captured = true;
    }

    fn record_mut(&mut self) -> Option<&mut CaptureRecord> {
        self.record.as_mut()
    }

    fn finish_now(&mut self) {
        if let Some(mut rec) = self.record.take() {
            rec.duration_ms = self.req_start.elapsed().as_millis() as u64;
            if rec.outcome.is_none() {
                rec.outcome = Some(if self.request_body_captured && !self.prefix_omitted {
                    CaptureOutcome::Inspected
                } else {
                    CaptureOutcome::UploadFailed
                });
            }
            push_record_with_omission(&self.state, rec, self.prefix_omitted);
        }
    }

    fn transfer_to_worker(self) -> Self {
        self
    }
}

impl Drop for RequestRecordGuard {
    fn drop(&mut self) {
        if let Some(mut rec) = self.record.take() {
            rec.duration_ms = self.req_start.elapsed().as_millis() as u64;
            if rec.error.is_none() {
                let error = if *self.state.shutdown_rx.borrow() {
                    "Interrupted during proxy shutdown"
                } else {
                    "Downstream client disconnected during request"
                };
                rec.error = Some(error.to_string());
            }
            if rec.outcome.is_none() {
                rec.outcome = Some(if self.request_body_captured && !self.prefix_omitted {
                    CaptureOutcome::Inspected
                } else {
                    CaptureOutcome::UploadFailed
                });
            }
            push_record_with_omission(&self.state, rec, self.prefix_omitted);
        }
        if self.in_flight_active {
            self.in_flight_active = false;
            self.state.in_flight.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// Upfront deadlock-free request-body reservation against `body_budget_kib` (strictly for
/// forwarding, released as soon as Hyper finishes writing the upstream request), paired with a
/// separate non-blocking `capture_prefix_budget_kib` for retained Base64 prefixes so long-lived
/// streaming responses can never starve unrelated uploads.
async fn read_bounded_request_body(
    mut body: Incoming,
    content_length: Option<usize>,
    max_capture: usize,
    body_budget_kib: &Arc<Semaphore>,
    capture_prefix_budget_kib: &Arc<Semaphore>,
) -> Result<(Bytes, String, usize, Option<OwnedSemaphorePermit>, bool), String> {
    let hint_exact = body
        .size_hint()
        .exact()
        .and_then(|n| usize::try_from(n).ok());
    let known_len = content_length.or(hint_exact);
    if body.is_end_stream() || known_len == Some(0) {
        return Ok((Bytes::new(), String::new(), 0, None, false));
    }
    if let Some(cl) = known_len {
        if cl > MAX_FORWARD_REQUEST_BYTES {
            return Err(format!(
                "Request body exceeded {MAX_FORWARD_REQUEST_BYTES} byte proxy limit"
            ));
        }
    }

    let read_fut = async {
        // Reserve forwarding buffer allowance from `body_budget_kib`. Known-length bodies acquire
        // their exact budget upfront; unknown-length bodies (common on HTTP/2 END_STREAM) start
        // with a 256 KiB slice so concurrent streams don't starve at 2 uploads, growing on demand.
        const UNKNOWN_INITIAL_RESERVE_BYTES: usize = 256 * 1024;
        let cap_limit = known_len.unwrap_or(MAX_FORWARD_REQUEST_BYTES);
        let initial_bytes = known_len.unwrap_or(UNKNOWN_INITIAL_RESERVE_BYTES).min(cap_limit);
        let mut reserved_kib = initial_bytes
            .div_ceil(1024)
            .clamp(1, MAX_SHARED_BODY_KIB) as u32;

        let mut permit = Arc::clone(body_budget_kib)
            .acquire_many_owned(reserved_kib)
            .await
            .map_err(|_| "Proxy request body memory budget closed".to_string())?;

        // Bound Vec capacity strictly within the reserved ceiling at every instant (never allow
        // geometric doubling past `cap_limit`).
        let mut forward_vec: Vec<u8> = if let Some(cl) = known_len {
            Vec::with_capacity(cl)
        } else {
            Vec::new()
        };
        let mut total = 0usize;

        while let Some(frame_res) = body.frame().await {
            let frame = frame_res.map_err(|e| format!("Failed to read request body: {e}"))?;
            if let Some(chunk) = frame.data_ref() {
                total = total.saturating_add(chunk.len());
                if total > cap_limit {
                    return Err(format!(
                        "Request body exceeded {cap_limit} byte proxy reservation limit"
                    ));
                }
                let needed_kib = total.div_ceil(1024).clamp(1, MAX_SHARED_BODY_KIB) as u32;
                if needed_kib > reserved_kib {
                    let extra = needed_kib - reserved_kib;
                    // Acquire growth permits non-blockingly so concurrent unknown-length uploads
                    // holding partial reservations can never deadlock each other.
                    let extra_permit = Arc::clone(body_budget_kib)
                        .try_acquire_many_owned(extra)
                        .map_err(|_| "Proxy request body memory budget exhausted".to_string())?;
                    permit.merge(extra_permit);
                    reserved_kib = needed_kib;
                }
                if total > forward_vec.capacity() {
                    let held_cap = (reserved_kib as usize).saturating_mul(1024).min(cap_limit);
                    let target = forward_vec
                        .capacity()
                        .max(8192)
                        .saturating_mul(2)
                        .min(held_cap)
                        .max(total);
                    forward_vec.reserve_exact(target - forward_vec.len());
                }
                forward_vec.extend_from_slice(chunk);
            }
        }

        // Tighten Vec capacity and acquire retained Base64 prefix memory non-blockingly from
        // its own independent semaphore so slow response streams never starve uploads.
        forward_vec.shrink_to_fit();
        let prefix_len = forward_vec.len().min(max_capture);
        let (b64_body, retained_permit, prefix_omitted) = if prefix_len == 0 {
            (String::new(), None, false)
        } else {
            let b64_len = base64_encoded_len(prefix_len);
            let b64_kib = b64_len
                .div_ceil(1024)
                .clamp(1, MAX_CAPTURE_PREFIX_BUDGET_KIB) as u32;
            match Arc::clone(capture_prefix_budget_kib).try_acquire_many_owned(b64_kib) {
                Ok(ret_permit) => {
                    let mut encoded = String::with_capacity(b64_len);
                    base64::engine::general_purpose::STANDARD
                        .encode_string(&forward_vec[..prefix_len], &mut encoded);
                    encoded.shrink_to_fit();
                    (encoded, Some(ret_permit), false)
                }
                Err(_) => (String::new(), None, true),
            }
        };

        let fwd_kib = forward_vec.capacity().div_ceil(1024);

        // Attach the forward permit directly to the `Bytes` owner (fail closed if split fails)
        // and drop any unused reservation immediately so other uploads can proceed right away.
        let forward_body = if forward_vec.is_empty() {
            drop(permit);
            Bytes::new()
        } else {
            let fwd_permit = permit
                .split(fwd_kib)
                .ok_or_else(|| "Request body capacity exceeded reserved forward permit".to_string())?;
            drop(permit);
            Bytes::from_owner(PermittedBytesOwner {
                buf: forward_vec,
                _permit: fwd_permit,
            })
        };

        Ok((forward_body, b64_body, total, retained_permit, prefix_omitted))
    };

    tokio::time::timeout(Duration::from_secs(20), read_fut)
        .await
        .map_err(|_| "Request body read timed out after 20s".to_string())?
}

async fn forward_and_capture(
    mut req: Request<Incoming>,
    protocol: &str,
    tunnel_target: Option<TunnelTarget>,
    conn_proc: Arc<ProcessAttribution>,
    state: Arc<ProxyState>,
) -> Response<ChannelBody> {
    let req_start = Instant::now();
    let mut guard = RequestRecordGuard::new(Arc::clone(&state), req_start);

    let scenario = state
        .scenario
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| "default".to_string());

    let method = req.method().clone();
    let default_port = if protocol == "https" { 443 } else { 80 };
    if method == Method::CONNECT {
        return plain_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "Nested CONNECT is unsupported",
        );
    }
    let authority = if let Some(authority) = req.uri().authority() {
        Some(authority.clone())
    } else if let Some(host) = req.headers().get(header::HOST) {
        host.to_str().ok().and_then(|value| value.parse().ok())
    } else {
        tunnel_target.as_ref().and_then(|target| {
            format_host_port(&target.sni_host, target.port, default_port)
                .parse::<Authority>()
                .ok()
        })
    };
    let Some(authority) = authority.filter(|authority| {
        !authority.host().is_empty()
            && !authority.as_str().contains('@')
            && (authority.as_str() == authority.host() || authority.port().is_some())
    }) else {
        return plain_response(StatusCode::BAD_REQUEST, "Invalid request authority");
    };
    let raw_authority_host = authority
        .host()
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    let display_host = normalize_host_identity(&raw_authority_host);
    let port = authority.port_u16().unwrap_or(default_port);
    // The request authority describes the HTTP target, while CONNECT and SNI
    // still determine where the established tunnel dials and verifies TLS.
    let target = tunnel_target.unwrap_or_else(|| TunnelTarget {
        connect_host: raw_authority_host,
        sni_host: display_host.clone(),
        port,
    });

    if is_self_proxy_loop(&target.connect_host, target.port, state.proxy_port)
        || is_self_proxy_loop(&display_host, port, state.proxy_port)
    {
        return plain_response(
            StatusCode::LOOP_DETECTED,
            "Refusing proxy self-loop request",
        );
    }

    let path_and_query = req.uri().path_and_query().map_or("/", |path| path.as_str());
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let upstream_uri = match Uri::builder()
        .scheme(protocol)
        .authority(authority)
        .path_and_query(path_and_query)
        .build()
    {
        Ok(uri) => uri,
        Err(_) => return plain_response(StatusCode::BAD_REQUEST, "Invalid request target"),
    };
    let orig_headers = req.headers().clone();
    let downstream_upgrade = (req.version() == Version::HTTP_11
        && is_websocket_upgrade(&orig_headers))
    .then(|| upgrade::on(&mut req));
    let content_length = orig_headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok());

    guard.arm(CaptureRecord {
        id: Uuid::new_v4().to_string(),
        timestamp: Utc::now().to_rfc3339(),
        elapsed_ms: req_start.duration_since(state.started_at).as_millis() as u64,
        scenario,
        protocol: protocol.to_string(),
        method: method.to_string(),
        url: upstream_uri.to_string(),
        host: display_host,
        port,
        path,
        query,
        request_headers: headers_to_map(&orig_headers),
        request_body_base64: String::new(),
        request_body_bytes: 0,
        response_status: None,
        response_headers: None,
        response_body_bytes: None,
        duration_ms: 0,
        process: (*conn_proc).clone(),
        outcome: None,
        error: None,
    });

    let (forward_body, b64_body, total_req_bytes, retained_permit, prefix_omitted) =
        match read_bounded_request_body(
            req.into_body(),
            content_length,
            state.max_body_bytes,
            &state.body_budget_kib,
            &state.capture_prefix_budget_kib,
        )
        .await
        {
            Ok(v) => v,
            Err(err_msg) => {
                if let Some(rec) = guard.record_mut() {
                    rec.outcome = Some(CaptureOutcome::UploadFailed);
                    rec.error = Some(err_msg.clone());
                }
                guard.finish_now();
                let code = if err_msg.contains("limit") {
                    StatusCode::PAYLOAD_TOO_LARGE
                } else if err_msg.contains("timed out") {
                    StatusCode::REQUEST_TIMEOUT
                } else {
                    StatusCode::BAD_REQUEST
                };
                return plain_response(code, err_msg);
            }
        };

    if prefix_omitted {
        guard.mark_prefix_omitted();
    } else {
        guard.mark_request_body_captured();
    }
    if let Some(rec) = guard.record_mut() {
        rec.request_body_bytes = total_req_bytes;
        rec.request_body_base64 = b64_body;
        if prefix_omitted {
            rec.outcome = Some(CaptureOutcome::UploadFailed);
            rec.error = Some("Capture prefix memory budget exhausted; request payload omitted".to_string());
        } else {
            rec.outcome = Some(CaptureOutcome::Inspected);
        }
    }

    let upstream_res = tokio::time::timeout(
        Duration::from_secs(20),
        send_upstream_headers(
            &state,
            &target,
            &method,
            upstream_uri,
            &orig_headers,
            forward_body,
            downstream_upgrade.is_some(),
        ),
    )
    .await;

    match upstream_res {
        Ok(Ok((mut resp, upstream_connection))) => {
            let status = resp.status();
            let websocket_accepted = is_websocket_upgrade(resp.headers());
            let mut resp_headers = resp.headers().clone();
            if let Some(rec) = guard.record_mut() {
                rec.response_status = Some(status.as_u16());
                rec.response_headers = Some(headers_to_map(&resp_headers));
            }
            strip_hop_headers(&mut resp_headers);
            let mut response = Response::new(ChannelBody::empty());
            *response.status_mut() = status;
            *response.headers_mut() = resp_headers;

            if status == StatusCode::SWITCHING_PROTOCOLS {
                if let Some(downstream) = downstream_upgrade.filter(|_| websocket_accepted) {
                    let ws_ctx = guard.record.as_ref().map(|rec| {
                        let ws_proto = if rec.protocol == "https" { "wss" } else { "ws" };
                        let ws_url = rec
                            .url
                            .replacen("https://", "wss://", 1)
                            .replacen("http://", "ws://", 1);
                        WsRelayContext {
                            state: Arc::clone(&state),
                            scenario: rec.scenario.clone(),
                            protocol: ws_proto.to_string(),
                            url: ws_url,
                            host: rec.host.clone(),
                            port: rec.port,
                            path: rec.path.clone(),
                            query: rec.query.clone(),
                            process: rec.process.clone(),
                        }
                    });
                    if let Some(rec) = guard.record_mut() {
                        rec.response_body_bytes = Some(0);
                    }
                    guard.finish_now();
                    if let Some(ctx) = ws_ctx {
                        state.spawn_worker(relay_upgrade(downstream, upgrade::on(&mut resp), ctx));
                    }
                    let headers = response.headers_mut();
                    headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
                    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
                    headers.remove(HeaderName::from_static("sec-websocket-extensions"));
                    return response;
                }
                if let Some(rec) = guard.record_mut() {
                    rec.response_body_bytes = Some(0);
                    rec.outcome = Some(CaptureOutcome::UnexpectedUpgrade);
                    rec.error = Some("Unexpected 101 Switching Protocols from upstream".to_string());
                }
                guard.finish_now();
                return plain_response(StatusCode::BAD_GATEWAY, "Unexpected upstream upgrade");
            }

            // Finalize known-empty responses immediately without spawning a producer task
            // (avoids racing Hyper dropping `rx` on HEAD / 204 / 304 / Content-Length: 0).
            let is_empty_resp = method == Method::HEAD
                || matches!(status.as_u16(), 204 | 304)
                || resp.body().is_end_stream();
            if is_empty_resp {
                upstream_connection.recycle(&state);
                if let Some(rec) = guard.record_mut() {
                    rec.response_body_bytes = Some(0);
                }
                guard.finish_now();
                drop(retained_permit);
                return response;
            }

            let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(16);
            let terminal_err: TerminalErrSlot = Arc::new(Mutex::new(None));
            let producer_err = Arc::clone(&terminal_err);
            let stream_state = Arc::clone(&state);
            let mut incoming_body = resp.into_body();
            let mut shutdown_rx = state.shutdown_rx.clone();
            let mut worker_guard = guard.transfer_to_worker();

            let worker = tokio::spawn(async move {
                let _retained_permit = retained_permit;
                let mut total_resp_bytes = 0usize;
                let mut stream_err: Option<String> = None;

                let set_terminal = |kind: ErrorKind, msg: String| {
                    if let Ok(mut slot) = producer_err.lock() {
                        *slot = Some((kind, msg));
                    }
                };

                loop {
                    let next_frame = tokio::select! {
                        _ = shutdown_rx.changed() => {
                            stream_err = Some("Interrupted during proxy shutdown".to_string());
                            set_terminal(ErrorKind::ConnectionAborted, "Proxy shutting down".into());
                            break;
                        }
                        _ = tx.closed() => {
                            stream_err = Some("Downstream client disconnected during response".to_string());
                            break;
                        }
                        f = tokio::time::timeout(Duration::from_secs(30), incoming_body.frame()) => f,
                    };
                    match next_frame {
                        Ok(Some(Ok(mut frame))) => {
                            if let Some(data) = frame.data_ref() {
                                total_resp_bytes += data.len();
                            } else if let Some(trailers) = frame.trailers_mut() {
                                strip_hop_headers(trailers);
                            }
                            let send_res = tokio::select! {
                                _ = shutdown_rx.changed() => {
                                    stream_err = Some("Interrupted during proxy shutdown".to_string());
                                    set_terminal(ErrorKind::ConnectionAborted, "Proxy shutting down".into());
                                    break;
                                }
                                r = tokio::time::timeout(Duration::from_secs(30), tx.send(Ok(frame))) => r,
                            };
                            match send_res {
                                Ok(Ok(())) => {}
                                Ok(Err(_)) => {
                                    stream_err = Some("Downstream client disconnected during response".to_string());
                                    break;
                                }
                                Err(_) => {
                                    let msg = "Downstream response delivery timed out".to_string();
                                    stream_err = Some(msg.clone());
                                    set_terminal(ErrorKind::TimedOut, msg);
                                    break;
                                }
                            }
                        }
                        Ok(Some(Err(e))) => {
                            let msg = format!("Upstream body stream error: {e}");
                            stream_err = Some(msg.clone());
                            set_terminal(ErrorKind::Other, msg);
                            break;
                        }
                        Ok(None) => {
                            upstream_connection.recycle(&stream_state);
                            break;
                        }
                        Err(_) => {
                            let msg = "Upstream response stream idle timeout".to_string();
                            stream_err = Some(msg.clone());
                            set_terminal(ErrorKind::TimedOut, msg);
                            break;
                        }
                    }
                }

                if let Some(rec) = worker_guard.record_mut() {
                    rec.response_body_bytes = Some(total_resp_bytes);
                    if stream_err.is_some() {
                        rec.error = stream_err;
                    }
                }
                worker_guard.finish_now();
            });
            state.track_worker(worker);

            response.map(|_| ChannelBody {
                rx,
                terminal_err: Some(terminal_err),
            })
        }
        Ok(Err(UpstreamDialError::SelfLoop)) => {
            // Do not record refused self-loop probes as captured app telemetry.
            guard.record = None;
            plain_response(
                StatusCode::LOOP_DETECTED,
                "Refusing proxy self-loop request (resolved to proxy loopback)",
            )
        }
        Ok(Err(UpstreamDialError::PrivateBlocked(err))) => {
            if let Some(rec) = guard.record_mut() {
                rec.error = Some(err.clone());
            }
            guard.finish_now();
            plain_response(StatusCode::FORBIDDEN, err)
        }
        Ok(Err(UpstreamDialError::Other(err))) => {
            if let Some(rec) = guard.record_mut() {
                rec.error = Some(err.clone());
            }
            guard.finish_now();
            plain_response(
                StatusCode::BAD_GATEWAY,
                format!("Glassbox upstream error: {err}"),
            )
        }
        Err(_) => {
            if let Some(rec) = guard.record_mut() {
                rec.error = Some("Upstream request timed out".to_string());
            }
            guard.finish_now();
            plain_response(StatusCode::GATEWAY_TIMEOUT, "Glassbox upstream timeout")
        }
    }
}

enum UpstreamConnection {
    Http1(UpstreamPoolKey, Http1Sender),
    Http2 {
        // Keep the sender alive until the response body has been drained.
        _sender: client_http2::SendRequest<Full<Bytes>>,
    },
}

impl UpstreamConnection {
    fn recycle(self, state: &ProxyState) {
        if let Self::Http1(key, sender) = self {
            state.return_pooled_sender(key, sender);
        }
    }
}

async fn send_upstream_headers(
    state: &Arc<ProxyState>,
    target: &TunnelTarget,
    method: &Method,
    uri: Uri,
    orig_headers: &HeaderMap,
    body: Bytes,
    websocket_upgrade: bool,
) -> std::result::Result<(Response<Incoming>, UpstreamConnection), UpstreamDialError> {
    let protocol = uri.scheme_str().expect("upstream URI has a scheme");
    let pool_key = (
        protocol.to_string(),
        target.connect_host.clone(),
        target.sni_host.clone(),
        target.port,
    );
    let preserve_te_trailers = orig_headers.get_all(header::TE).iter().any(|v| {
        v.to_str()
            .map(|s| s.split(',').any(|part| part.trim().eq_ignore_ascii_case("trailers")))
            .unwrap_or(false)
    });
    let mut req = Request::new(Full::new(body));
    *req.method_mut() = method.clone();
    *req.headers_mut() = orig_headers.clone();
    strip_hop_headers(req.headers_mut());
    req.headers_mut().remove(header::HOST);
    req.headers_mut().remove(header::TRAILER);

    let build_http1 = |mut req: Request<Full<Bytes>>| {
        let authority = uri.authority().expect("upstream URI has an authority");
        let path = uri.path_and_query().expect("upstream URI has a path");
        *req.uri_mut() = Uri::from(path.clone());
        let host = HeaderValue::from_str(authority.as_str())
            .map_err(|e| UpstreamDialError::Other(e.to_string()))?;
        req.headers_mut().insert(header::HOST, host);
        // HTTP/2 can split Cookie into multiple fields. HTTP/1.1 requires one.
        let cookies = req.headers().get_all(header::COOKIE);
        if cookies.iter().count() > 1 {
            let joined = cookies
                .iter()
                .map(HeaderValue::as_bytes)
                .collect::<Vec<_>>()
                .join(&b"; "[..]);
            let mut value = HeaderValue::from_bytes(&joined)
                .map_err(|e| UpstreamDialError::Other(e.to_string()))?;
            value.set_sensitive(true);
            req.headers_mut().insert(header::COOKIE, value);
        }
        if websocket_upgrade {
            req.headers_mut()
                .insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
            req.headers_mut()
                .insert(header::UPGRADE, HeaderValue::from_static("websocket"));
            // Strip permessage-deflate negotiation so frames stay inspectable plaintext/binary.
            req.headers_mut()
                .remove(HeaderName::from_static("sec-websocket-extensions"));
        }
        Ok(req)
    };

    let is_idempotent = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);

    // Only reuse pooled keep-alive connections for idempotent methods (prevents sporadic
    // 502s on POST/PUT/PATCH if upstream closed an idle socket just before dispatch).
    if is_idempotent && !websocket_upgrade {
        if let Some(mut pooled) = state.take_pooled_sender(&pool_key) {
            if pooled.ready().await.is_ok() {
                if let Ok(resp) = pooled.send_request(build_http1(req.clone())?).await {
                    return Ok((resp, UpstreamConnection::Http1(pool_key, pooled)));
                }
            }
        }
    }

    let TunnelTarget {
        connect_host,
        sni_host,
        port,
    } = target;
    let port = *port;
    let addrs = resolve_and_validate_upstream(
        connect_host,
        port,
        state.proxy_port,
        state.block_private_upstreams,
    )
    .await?;
    let tcp = TcpStream::connect(addrs.as_slice()).await.map_err(|e| {
        UpstreamDialError::Other(format!("TCP connect failed to {connect_host}:{port}: {e}"))
    })?;

    let mut sender = if protocol == "https" {
        let server_name = ServerName::try_from(sni_host.clone()).map_err(|_| {
            UpstreamDialError::Other(format!("Invalid TLS server name: {sni_host}"))
        })?;
        let connector = if websocket_upgrade {
            &state.upstream_http1_tls
        } else {
            &state.upstream_tls
        };
        let tls_stream = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| UpstreamDialError::Other(e.to_string()))?;
        let is_http2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
        let io = TokioIo::new(WriteTimeoutStream::new(tls_stream, Duration::from_secs(20)));
        if is_http2 {
            let (mut sender, conn) = client_http2::Builder::new(ProxyExecutor(Arc::clone(state)))
                .handshake(io)
                .await
                .map_err(|e| UpstreamDialError::Other(e.to_string()))?;
            state.spawn_worker(conn);
            *req.version_mut() = Version::HTTP_2;
            *req.uri_mut() = uri;
            // RFC 9113 §8.2.2 permits `te: trailers` in HTTP/2 (required by gRPC / OTLP-gRPC).
            if preserve_te_trailers {
                req.headers_mut()
                    .insert(header::TE, HeaderValue::from_static("trailers"));
            }
            let resp = sender
                .send_request(req)
                .await
                .map_err(|e| UpstreamDialError::Other(e.to_string()))?;
            return Ok((resp, UpstreamConnection::Http2 { _sender: sender }));
        }
        connect_http1(state, io).await?
    } else {
        let io = TokioIo::new(WriteTimeoutStream::new(tcp, Duration::from_secs(20)));
        connect_http1(state, io).await?
    };

    let resp = sender
        .send_request(build_http1(req)?)
        .await
        .map_err(|e| UpstreamDialError::Other(e.to_string()))?;
    Ok((resp, UpstreamConnection::Http1(pool_key, sender)))
}

async fn connect_http1(
    state: &ProxyState,
    io: impl hyper::rt::Read + hyper::rt::Write + Send + Unpin + 'static,
) -> Result<Http1Sender, UpstreamDialError> {
    let (sender, conn) = client_http1::handshake(io)
        .await
        .map_err(|e| UpstreamDialError::Other(e.to_string()))?;
    state.spawn_worker(conn.with_upgrades());
    Ok(sender)
}

fn push_record(state: &ProxyState, record: CaptureRecord) {
    push_record_with_omission(state, record, false);
}

fn push_record_with_omission(state: &ProxyState, record: CaptureRecord, prefix_omitted: bool) {
    if let Some(ref cb) = state.on_record {
        cb(&record);
    }

    let Ok(line) = serde_json::to_vec(&record) else {
        return;
    };
    let needed = line.len() + 1;

    if let Ok(mut sink) = state.sink.lock() {
        if sink.records.len() >= MAX_RECORDS_IN_MEMORY
            || sink.bytes_used.saturating_add(needed) > sink.max_bytes
        {
            sink.truncated_records += 1;
            return;
        }
        if let Some(ref mut spool) = sink.spool {
            if let Err(e) = spool.write_all(&line).and_then(|_| spool.write_all(b"\n")) {
                sink.spool_error
                    .get_or_insert_with(|| format!("Spool write failed: {e}"));
                sink.truncated_records += 1;
                return;
            }
        }
        if prefix_omitted {
            sink.truncated_records += 1;
        }
        sink.bytes_used += needed;
        sink.records.push(record);
    }
}
