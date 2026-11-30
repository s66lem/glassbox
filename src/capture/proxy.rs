use crate::capture::ca::CleanRoomCA;
use crate::capture::process_map::ProcessAttributor;
use crate::types::{CaptureRecord, ProcessAttribution};
use anyhow::{Context, Result};
use base64::Engine as _;
use bytes::Bytes;
use chrono::Utc;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::client::conn::http1 as client_http1;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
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

struct PooledSender {
    sender: client_http1::SendRequest<Full<Bytes>>,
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
}

impl ProxyState {
    fn take_pooled_sender(
        &self,
        key: &UpstreamPoolKey,
    ) -> Option<client_http1::SendRequest<Full<Bytes>>> {
        let mut pool = self.upstream_pool.lock().ok()?;
        let list = pool.get_mut(key)?;
        while let Some(item) = list.pop() {
            if item.returned_at.elapsed() <= UPSTREAM_POOL_IDLE_TTL && item.sender.is_ready() {
                return Some(item.sender);
            }
        }
        None
    }

    fn return_pooled_sender(
        &self,
        key: UpstreamPoolKey,
        sender: client_http1::SendRequest<Full<Bytes>>,
    ) {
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
        let client_cfg = ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let upstream_tls = TlsConnector::from(Arc::new(client_cfg));

        let spool = if let Some(path) = options.spool_path {
            let file = File::create(&path)
                .with_context(|| format!("Failed to create capture spool {}", path.display()))?;
            Some(BufWriter::new(file))
        } else {
            None
        };

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .context("Failed to bind Glassbox MITM proxy on 127.0.0.1:0")?;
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

async fn resolve_and_validate_upstream(
    host: &str,
    port: u16,
    proxy_port: u16,
) -> std::result::Result<Vec<SocketAddr>, UpstreamDialError> {
    if is_self_proxy_loop(host, port, proxy_port) {
        return Err(UpstreamDialError::SelfLoop);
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
    Ok(addrs)
}

enum UpstreamDialError {
    SelfLoop,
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
                return (h.to_ascii_lowercase(), port);
            }
        }
    }
    (authority.to_ascii_lowercase(), default_port)
}

fn headers_to_map(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in headers {
        let key = k.as_str().to_ascii_lowercase();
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

async fn handle_outer_request(
    req: Request<Incoming>,
    conn_proc: Arc<ProcessAttribution>,
    state: Arc<ProxyState>,
) -> std::result::Result<Response<ChannelBody>, hyper::Error> {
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
    err_msg: String,
) {
    let scenario = state
        .scenario
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| "default".to_string());
    let authority = format_host_port(&host, port, 443);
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
            host,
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
    let captured_sni: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let resolver = state
        .ca
        .resolver_for_host(connect_host.clone(), Some(Arc::clone(&captured_sni)));
    let server_cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    // Only count active TLS handshake in `in_flight` (never idle keep-alive tunnel time).
    // Guard records shutdown interruption distinctly from TLS pinning rejection if aborted.
    let mut hs_guard = TunnelHandshakeGuard::new(
        Arc::clone(&state),
        connect_host.clone(),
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
                .unwrap_or(connect_host);
            record_tunnel_error(
                &state,
                sni_or_host,
                port,
                &conn_proc,
                start,
                format!("TLS handshake failed (likely TLS pinning or untrusted CA): {err}"),
            );
            return Err(err.into());
        }
        Err(_) => {
            let sni_or_host = captured_sni
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .unwrap_or(connect_host);
            record_tunnel_error(
                &state,
                sni_or_host,
                port,
                &conn_proc,
                start,
                "TLS handshake failed (timed out after 10s)".to_string(),
            );
            return Ok(());
        }
    };

    let sni_host = captured_sni
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .unwrap_or_else(|| connect_host.clone());
    let target = TunnelTarget {
        connect_host,
        sni_host: sni_host.clone(),
        port,
    };

    let io = TokioIo::new(WriteTimeoutStream::new(tls_stream, Duration::from_secs(30)));
    let handled_any = Arc::new(AtomicUsize::new(0));
    let handled_flag = Arc::clone(&handled_any);
    let h_for_err = sni_host;
    let proc_for_err = Arc::clone(&conn_proc);
    let st_for_err = Arc::clone(&state);

    let svc = service_fn(move |req| {
        handled_flag.fetch_add(1, Ordering::Relaxed);
        let tgt = target.clone();
        let proc_ref = Arc::clone(&conn_proc);
        let st = Arc::clone(&state);
        async move {
            Ok::<_, hyper::Error>(
                forward_and_capture(req, "https", Some(tgt), proc_ref, st).await,
            )
        }
    });

    let mut shutdown_rx = st_for_err.shutdown_rx.clone();
    let conn = server_http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .preserve_header_case(true)
        .serve_connection(io, svc);
    let res = tokio::select! {
        r = conn => Some(r),
        _ = shutdown_rx.changed() => None,
    };

    if let Some(Err(err)) = res {
        if handled_any.load(Ordering::Relaxed) == 0 {
            record_tunnel_error(
                &st_for_err,
                h_for_err,
                port,
                &proc_for_err,
                start,
                format!("Post-TLS protocol error (non-HTTP/1.1 or HTTP/2/gRPC): {err}"),
            );
        }
    }
    Ok(())
}

/// Drop guard ensuring any in-flight request cancelled mid-upload, mid-dispatch, or
/// mid-stream still records an interrupted CaptureRecord and decrements `in_flight`.
struct RequestRecordGuard {
    state: Arc<ProxyState>,
    record: Option<CaptureRecord>,
    prefix_omitted: bool,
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

    fn record_mut(&mut self) -> Option<&mut CaptureRecord> {
        self.record.as_mut()
    }

    fn finish_now(&mut self) {
        if let Some(mut rec) = self.record.take() {
            rec.duration_ms = self.req_start.elapsed().as_millis() as u64;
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
                rec.error = Some("Interrupted during proxy shutdown".to_string());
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
        // Reserve only the forwarding buffer allowance from `body_budget_kib` in ONE atomic
        // acquisition so uploads never deadlock with each other or wait on slow responses.
        let est_bytes = known_len.unwrap_or(MAX_FORWARD_REQUEST_BYTES);
        let reserve_kib = est_bytes
            .div_ceil(1024)
            .clamp(1, MAX_SHARED_BODY_KIB) as u32;

        let mut permit = Arc::clone(body_budget_kib)
            .acquire_many_owned(reserve_kib)
            .await
            .map_err(|_| "Proxy request body memory budget closed".to_string())?;

        // Bound Vec capacity strictly within the reserved ceiling at every instant (never allow
        // geometric doubling past `cap_limit`).
        let cap_limit = est_bytes;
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
                if total > forward_vec.capacity() {
                    let target = forward_vec
                        .capacity()
                        .max(8192)
                        .saturating_mul(2)
                        .min(cap_limit)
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
    req: Request<Incoming>,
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

    let (connect_host, sni_host, port, path, query) = if let Some(tgt) = tunnel_target {
        (
            tgt.connect_host,
            tgt.sni_host,
            tgt.port,
            req.uri().path().to_string(),
            req.uri().query().unwrap_or("").to_string(),
        )
    } else if let Some(auth) = req.uri().authority() {
        let (h, p) = parse_authority(auth.as_str(), default_port);
        (
            h.clone(),
            h,
            p,
            req.uri().path().to_string(),
            req.uri().query().unwrap_or("").to_string(),
        )
    } else {
        let host_hdr = req
            .headers()
            .get("host")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("unknown");
        let (h, p) = parse_authority(host_hdr, default_port);
        (
            h.clone(),
            h,
            p,
            req.uri().path().to_string(),
            req.uri().query().unwrap_or("").to_string(),
        )
    };

    if is_self_proxy_loop(&connect_host, port, state.proxy_port) {
        return plain_response(
            StatusCode::LOOP_DETECTED,
            "Refusing proxy self-loop request",
        );
    }

    let display_host = sni_host.clone();
    let authority_str = format_host_port(&display_host, port, default_port);
    let path_and_query = if query.is_empty() {
        path.clone()
    } else {
        format!("{path}?{query}")
    };
    let full_url = format!("{protocol}://{authority_str}{path_and_query}");
    let orig_headers = req.headers().clone();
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
        url: full_url,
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
    }
    if let Some(rec) = guard.record_mut() {
        rec.request_body_bytes = total_req_bytes;
        rec.request_body_base64 = b64_body;
        if prefix_omitted {
            rec.error = Some("Capture prefix memory budget exhausted; request payload omitted".to_string());
        }
    }

    let upstream_res = tokio::time::timeout(
        Duration::from_secs(20),
        send_upstream_headers(
            &state,
            protocol,
            &connect_host,
            &sni_host,
            port,
            &method,
            &path_and_query,
            &orig_headers,
            forward_body,
        ),
    )
    .await;

    match upstream_res {
        Ok(Ok((resp, sender, pool_key))) => {
            let status = resp.status();
            let resp_headers = resp.headers().clone();
            if let Some(rec) = guard.record_mut() {
                rec.response_status = Some(status.as_u16());
                rec.response_headers = Some(headers_to_map(&resp_headers));
            }

            // Finalize known-empty responses immediately without spawning a producer task
            // (avoids racing Hyper dropping `rx` on HEAD / 204 / 304 / Content-Length: 0).
            let is_empty_resp = method == Method::HEAD
                || matches!(status.as_u16(), 204 | 304)
                || resp.body().is_end_stream();
            if is_empty_resp {
                state.return_pooled_sender(pool_key, sender);
                if let Some(rec) = guard.record_mut() {
                    rec.response_body_bytes = Some(0);
                }
                guard.finish_now();
                drop(retained_permit);
                let mut builder = Response::builder().status(status);
                for (k, v) in &resp_headers {
                    if k.as_str().eq_ignore_ascii_case("transfer-encoding") {
                        continue;
                    }
                    builder = builder.header(k, v);
                }
                return builder
                    .body(ChannelBody::empty())
                    .unwrap_or_else(|_| Response::new(ChannelBody::empty()));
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
                        Ok(Some(Ok(frame))) => {
                            if let Some(d) = frame.data_ref() {
                                total_resp_bytes += d.len();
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
                            stream_state.return_pooled_sender(pool_key, sender);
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

            let mut builder = Response::builder().status(status);
            for (k, v) in &resp_headers {
                if k.as_str().eq_ignore_ascii_case("transfer-encoding") {
                    continue;
                }
                builder = builder.header(k, v);
            }
            builder
                .body(ChannelBody {
                    rx,
                    terminal_err: Some(terminal_err),
                })
                .unwrap_or_else(|_| Response::new(ChannelBody::empty()))
        }
        Ok(Err(UpstreamDialError::SelfLoop)) => {
            // Do not record refused self-loop probes as captured app telemetry.
            guard.record = None;
            plain_response(
                StatusCode::LOOP_DETECTED,
                "Refusing proxy self-loop request (resolved to proxy loopback)",
            )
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

#[allow(clippy::too_many_arguments)]
async fn send_upstream_headers(
    state: &ProxyState,
    protocol: &str,
    connect_host: &str,
    sni_host: &str,
    port: u16,
    method: &Method,
    path_and_query: &str,
    orig_headers: &HeaderMap,
    body: Bytes,
) -> std::result::Result<
    (
        Response<Incoming>,
        client_http1::SendRequest<Full<Bytes>>,
        UpstreamPoolKey,
    ),
    UpstreamDialError,
> {
    let default_port = if protocol == "https" { 443 } else { 80 };
    let build_req = |b: Bytes| -> std::result::Result<Request<Full<Bytes>>, UpstreamDialError> {
        let mut req_builder = Request::builder().method(method.clone()).uri(
            path_and_query
                .parse::<Uri>()
                .unwrap_or_else(|_| Uri::from_static("/")),
        );
        let mut has_host = false;
        for (k, v) in orig_headers {
            let lower = k.as_str().to_ascii_lowercase();
            if lower == "proxy-connection"
                || lower == "proxy-authorization"
                || lower == "proxy-authenticate"
                || lower == "transfer-encoding"
            {
                continue;
            }
            if lower == "host" {
                has_host = true;
            }
            req_builder = req_builder.header(k, v);
        }
        if !has_host {
            let host_val = format_host_port(sni_host, port, default_port);
            if let Ok(hv) = HeaderValue::from_str(&host_val) {
                req_builder = req_builder.header(HeaderName::from_static("host"), hv);
            }
        }
        req_builder
            .body(Full::new(b))
            .map_err(|e| UpstreamDialError::Other(e.to_string()))
    };

    let pool_key: UpstreamPoolKey = (
        protocol.to_string(),
        connect_host.to_string(),
        sni_host.to_string(),
        port,
    );
    let is_idempotent = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);

    // Only reuse pooled keep-alive connections for idempotent methods (prevents sporadic
    // 502s on POST/PUT/PATCH if upstream closed an idle socket just before dispatch).
    if is_idempotent {
        if let Some(mut pooled) = state.take_pooled_sender(&pool_key) {
            if pooled.ready().await.is_ok() {
                if let Ok(resp) = pooled.send_request(build_req(body.clone())?).await {
                    return Ok((resp, pooled, pool_key));
                }
            }
        }
    }

    let addrs = resolve_and_validate_upstream(connect_host, port, state.proxy_port).await?;
    let tcp = TcpStream::connect(addrs.as_slice())
        .await
        .map_err(|e| UpstreamDialError::Other(format!("TCP connect failed to {connect_host}:{port}: {e}")))?;

    let mut driver_shutdown = state.shutdown_rx.clone();
    let mut sender = if protocol == "https" {
        let server_name = ServerName::try_from(sni_host.to_string())
            .map_err(|_| UpstreamDialError::Other(format!("Invalid TLS server name: {sni_host}")))?;
        let tls_stream = state
            .upstream_tls
            .connect(server_name, tcp)
            .await
            .map_err(|e| UpstreamDialError::Other(e.to_string()))?;
        let timed_tls = WriteTimeoutStream::new(tls_stream, Duration::from_secs(20));
        let (sender, conn) = client_http1::handshake(TokioIo::new(timed_tls))
            .await
            .map_err(|e| UpstreamDialError::Other(e.to_string()))?;
        let driver = tokio::spawn(async move {
            tokio::select! {
                _ = conn => {}
                _ = driver_shutdown.changed() => {}
            }
        });
        state.track_worker(driver);
        sender
    } else {
        let timed_tcp = WriteTimeoutStream::new(tcp, Duration::from_secs(20));
        let (sender, conn) = client_http1::handshake(TokioIo::new(timed_tcp))
            .await
            .map_err(|e| UpstreamDialError::Other(e.to_string()))?;
        let driver = tokio::spawn(async move {
            tokio::select! {
                _ = conn => {}
                _ = driver_shutdown.changed() => {}
            }
        });
        state.track_worker(driver);
        sender
    };

    let resp = sender
        .send_request(build_req(body)?)
        .await
        .map_err(|e| UpstreamDialError::Other(e.to_string()))?;
    Ok((resp, sender, pool_key))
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
