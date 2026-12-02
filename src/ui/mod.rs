use crate::capture::harness::{
    run_clean_room_capture_with_options, safe_path_segment, CaptureOptions,
};
use crate::capture::proxy::OnRecordCallback;
use crate::classifier::disclosure::build_telemetry_report;
use crate::decoder::payload::{decode_query_string, decode_request_body_for_path};
use crate::diff::engine::diff_telemetry_reports;
use crate::har::build_har_log_with_note;
use crate::opt_out::{build_opt_out_env, evaluate_opt_out, inconclusive_opt_out};
use crate::site::{
    deduplicate_diffs, deduplicate_reports, delete_report_and_rebuild, publish_diff,
    publish_profile_diffs_and_site, publish_report,
};
use crate::types::{
    CaptureManifest, CaptureRecord, TargetKind, TargetProfile, TargetScenarioSpec,
    TargetVersionSpec, TelemetryReport, VersionDiff,
};
use anyhow::{Context, Result};
use base64::Engine as _;
use bytes::{Bytes, BytesMut};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::watch;
use uuid::Uuid;

const APP_HTML_TEMPLATE: &str = include_str!("app.html");
const ICON_SVG: &str = include_str!("../../assets/icon.svg");
const MAX_API_BODY_BYTES: usize = 64 * 1024;
const CSP_HEADER: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'";

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct LivePacket {
    method: String,
    host: String,
    path: String,
    bytes: usize,
    process: String,
    elapsed_ms: u64,
    error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct UiJob {
    id: String,
    label: String,
    status: String, // "running" | "done" | "error"
    message: String,
    started_at_ms: u64,
    request_count: usize,
    live_packets: Vec<LivePacket>,
    #[serde(default)]
    interactive: bool,
    #[serde(default)]
    stopping: bool,
    result_slug: Option<String>,
    result_version: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProfileListing {
    file: String,
    slug: String,
    name: String,
    description: String,
    versions: Vec<TargetVersionSpec>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuditRequest {
    command: String,
    #[serde(default)]
    args: Vec<String>,
    name: Option<String>,
    version: Option<String>,
    #[serde(default)]
    electron: bool,
    hold_ms: Option<u64>,
    #[serde(default)]
    interactive: bool,
    #[serde(default)]
    verify_opt_out: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RunProfileRequest {
    file: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DiffRequest {
    from_slug: String,
    from_version: String,
    to_slug: String,
    to_version: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct InspectedRecord {
    timestamp: String,
    elapsed_ms: u64,
    scenario: String,
    protocol: String,
    method: String,
    url: String,
    host: String,
    path: String,
    status: Option<u16>,
    duration_ms: u64,
    request_bytes: usize,
    process: String,
    format: String,
    encodings: Vec<String>,
    headers: BTreeMap<String, String>,
    decoded_query: Option<serde_json::Value>,
    decoded_body: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_body_base64: Option<String>,
    error: Option<String>,
}

struct LifecycleState {
    shutting_down: bool,
    active_cancels: HashMap<String, watch::Sender<bool>>,
    active_stops: HashMap<String, watch::Sender<bool>>,
    active_jobs: Vec<tokio::task::JoinHandle<()>>,
    /// Tracks in-flight `spawn_blocking` report/diff/site publication tasks so GUI exit awaits
    /// atomic completion even if an outer async job is aborted.
    active_publishes: Vec<tokio::task::JoinHandle<()>>,
}

struct UiState {
    root: PathBuf,
    port: u16,
    token: String,
    desktop_mode: bool,
    rendered_html: String,
    shutting_down_flag: Arc<AtomicBool>,
    jobs: Mutex<HashMap<String, UiJob>>,
    lifecycle: Mutex<LifecycleState>,
}

pub struct UiServerHandle {
    pub url: String,
    /// Browser launch URL carrying the session token in the URL fragment (never embedded in HTML).
    pub launch_url: String,
    pub port: u16,
    pub token: String,
    state: Arc<UiState>,
    shutdown_tx: Option<watch::Sender<bool>>,
    task: tokio::task::JoinHandle<()>,
}

impl UiServerHandle {
    pub fn signal_stop(&mut self) {
        self.state.shutting_down_flag.store(true, Ordering::SeqCst);
        if let Ok(mut lc) = self.state.lifecycle.lock() {
            lc.shutting_down = true;
            for (_, tx) in lc.active_cancels.drain() {
                let _ = tx.send(true);
            }
            lc.active_stops.clear();
        }
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
    }

    pub async fn wait_until_ctrl_c(mut self) -> Result<()> {
        tokio::signal::ctrl_c().await?;
        self.stop().await;
        Ok(())
    }

    pub async fn stop(&mut self) {
        self.signal_stop();
        let _ = tokio::time::timeout(Duration::from_millis(500), &mut self.task).await;

        // Wait for cancelled capture tasks to reap their Job Objects; abort and await any stragglers
        // so their ProcessContainment drop guards always execute before process exit.
        let deadline = Instant::now() + Duration::from_millis(2500);
        loop {
            let handles: Vec<tokio::task::JoinHandle<()>> = self
                .state
                .lifecycle
                .lock()
                .map(|mut lc| {
                    for (_, tx) in lc.active_cancels.drain() {
                        let _ = tx.send(true);
                    }
                    std::mem::take(&mut lc.active_jobs)
                })
                .unwrap_or_default();
            if handles.is_empty() {
                break;
            }
            for mut h in handles {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() || tokio::time::timeout(rem, &mut h).await.is_err() {
                    h.abort();
                    let _ = h.await;
                }
            }
        }

        // Await EVERY admitted blocking publication writer to completion before process exit
        // (no premature timeout cutoff that could leave a site or report swap half-finished).
        loop {
            let publishes: Vec<tokio::task::JoinHandle<()>> = self
                .state
                .lifecycle
                .lock()
                .map(|mut lc| std::mem::take(&mut lc.active_publishes))
                .unwrap_or_default();
            if publishes.is_empty() {
                break;
            }
            for h in publishes {
                let _ = h.await;
            }
        }
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub async fn start_ui_server(root: PathBuf, port: u16) -> Result<UiServerHandle> {
    start_ui_server_with_mode(root, port, false).await
}

/// Starts the local UI server in desktop mode: `glassbox-gui.exe` injects the session token
/// privately via WebView2's `with_initialization_script`.
pub async fn start_ui_server_desktop(root: PathBuf, port: u16) -> Result<UiServerHandle> {
    start_ui_server_with_mode(root, port, true).await
}

async fn start_ui_server_with_mode(
    root: PathBuf,
    port: u16,
    desktop_mode: bool,
) -> Result<UiServerHandle> {
    if let Err(err) = crate::site::resume_pending_deletions(&root) {
        eprintln!("[warn] Pending deletion cleanup failed on startup: {err:#}");
    }
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    // Never embed the session token in `GET /` HTML in either desktop or browser mode:
    // desktop injects via WebView2 init script; browser receives it via `#token=` URL fragment.
    let rendered_html = APP_HTML_TEMPLATE.replace("__GLASSBOX_TOKEN__", "");

    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .with_context(|| format!("Failed to bind Glassbox UI on 127.0.0.1:{port}"))?;
    let actual_port = listener.local_addr()?.port();
    let url = format!("http://127.0.0.1:{actual_port}");
    let launch_url = format!("{url}/#token={token}");

    let state = Arc::new(UiState {
        root,
        port: actual_port,
        token: token.clone(),
        desktop_mode,
        rendered_html,
        shutting_down_flag: Arc::new(AtomicBool::new(false)),
        jobs: Mutex::new(HashMap::new()),
        lifecycle: Mutex::new(LifecycleState {
            shutting_down: false,
            active_cancels: HashMap::new(),
            active_stops: HashMap::new(),
            active_jobs: Vec::new(),
            active_publishes: Vec::new(),
        }),
    });

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let accept_state = Arc::clone(&state);

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    let st = Arc::clone(&accept_state);
                    let mut conn_shutdown = shutdown_rx.clone();
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req| handle_http(req, Arc::clone(&st)));
                        let conn = http1::Builder::new()
                            .timer(TokioTimer::new())
                            .header_read_timeout(Duration::from_secs(10))
                            .serve_connection(io, svc);
                        tokio::select! {
                            _ = conn => {}
                            _ = conn_shutdown.changed() => {}
                        }
                    });
                }
            }
        }
    });

    Ok(UiServerHandle {
        url,
        launch_url,
        port: actual_port,
        token,
        state,
        shutdown_tx: Some(shutdown_tx),
        task,
    })
}

pub fn open_in_browser(url: &str) {
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(url).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
}

fn with_security_headers(builder: http::response::Builder) -> http::response::Builder {
    builder
        .header("cache-control", "no-store")
        .header("x-frame-options", "DENY")
        .header("x-content-type-options", "nosniff")
        .header("referrer-policy", "no-referrer")
        .header("content-security-policy", CSP_HEADER)
}

fn json_resp<T: Serialize>(status: StatusCode, body: &T) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    with_security_headers(Response::builder().status(status))
        .header("content-type", "application/json; charset=utf-8")
        .body(Full::new(Bytes::from(bytes)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

fn text_resp(
    status: StatusCode,
    content_type: &'static str,
    body: impl Into<Bytes>,
) -> Response<Full<Bytes>> {
    with_security_headers(Response::builder().status(status))
        .header("content-type", content_type)
        .body(Full::new(body.into()))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

/// Validates Host on every route to prevent DNS rebinding from untrusted browser tabs.
fn verify_host(req: &Request<Incoming>, state: &UiState) -> bool {
    let Some(host) = req.headers().get("host").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let valid_ip = format!("127.0.0.1:{}", state.port);
    let valid_lh = format!("localhost:{}", state.port);
    host == valid_ip || host == valid_lh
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

fn verify_token_header(req: &Request<Incoming>, state: &UiState) -> bool {
    req.headers()
        .get("x-glassbox-token")
        .and_then(|v| v.to_str().ok())
        .map(|t| !t.is_empty() && constant_time_eq(t.as_bytes(), state.token.as_bytes()))
        .unwrap_or(false)
}

/// Strict CSRF + token validation on API mutations.
fn verify_mutation_auth(req: &Request<Incoming>, state: &UiState) -> bool {
    if !verify_host(req, state) || !verify_token_header(req, state) {
        return false;
    }
    if let Some(fetch_site) = req.headers().get("sec-fetch-site") {
        if fetch_site != "same-origin" {
            return false;
        }
    }
    let Some(origin) = req.headers().get("origin").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let valid_ip = format!("http://127.0.0.1:{}", state.port);
    let valid_lh = format!("http://localhost:{}", state.port);
    origin == valid_ip || origin == valid_lh
}

async fn read_bounded_api_body(mut body: Incoming) -> Result<Bytes, StatusCode> {
    let read_fut = async {
        let mut buf = BytesMut::new();
        while let Some(frame_res) = body.frame().await {
            let frame = frame_res.map_err(|_| StatusCode::BAD_REQUEST)?;
            if let Some(chunk) = frame.data_ref() {
                if buf.len() + chunk.len() > MAX_API_BODY_BYTES {
                    return Err(StatusCode::PAYLOAD_TOO_LARGE);
                }
                buf.extend_from_slice(chunk);
            }
        }
        Ok(buf.freeze())
    };
    tokio::time::timeout(Duration::from_secs(10), read_fut)
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
}

fn collect_json<T: DeserializeOwned>(dir: &Path) -> Vec<T> {
    let mut out = Vec::new();
    if !dir.exists() {
        return out;
    }
    let mut stack = vec![dir.to_path_buf()];
    while let Some(curr) = stack.pop() {
        let Ok(entries) = fs::read_dir(&curr) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                stack.push(p);
            } else if kind.is_file() && p.extension().and_then(|e| e.to_str()) == Some("json") {
                if let Ok(file) = File::open(&p) {
                    if let Ok(val) = serde_json::from_reader(BufReader::new(file)) {
                        out.push(val);
                    }
                }
            }
        }
    }
    out
}

fn load_profiles(root: &Path) -> Vec<ProfileListing> {
    let dir = root.join("profiles");
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(&dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(file) = File::open(&p) else {
            continue;
        };
        if let Ok(prof) = serde_json::from_reader::<_, TargetProfile>(BufReader::new(file)) {
            out.push(ProfileListing {
                file: p
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_default(),
                slug: prof.slug,
                name: prof.name,
                description: prof.description,
                versions: prof.versions,
            });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn percent_decode_segment(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Resolves the exact same report `/api/state` displays by deduplicating across both canonical
/// and legacy report paths and selecting the chronologically newest entry for `(slug, version)`.
fn find_report_by_identity(
    reports_dir: &Path,
    slug: &str,
    version: &str,
) -> Option<TelemetryReport> {
    deduplicate_reports(collect_json::<TelemetryReport>(reports_dir))
        .into_iter()
        .find(|r| r.app_slug == slug && r.version == version)
}

/// Resolves the exact capture records file belonging to the report rendered on screen:
/// - If the caller supplies `expected_run_id` or `expected_captured_at` (sent by the GUI for the
///   currently displayed report), pins strictly to that exact run so a newer CLI recapture cannot
///   substitute different packets underneath an already-loaded report view.
/// - Otherwise resolves the canonical report via `find_report_by_identity` and pins to its run.
fn find_capture_records_path(
    root: &Path,
    slug: &str,
    version: &str,
    expected_run_id: Option<&str>,
    expected_captured_at: Option<&str>,
) -> Option<PathBuf> {
    let (pinned_slug, pinned_version, pinned_run_id, pinned_captured_at) =
        if expected_run_id.is_some() || expected_captured_at.is_some() {
            (
                slug.to_string(),
                version.to_string(),
                expected_run_id.map(str::to_string),
                expected_captured_at.map(str::to_string),
            )
        } else {
            let report =
                find_report_by_identity(&root.join("data").join("reports"), slug, version)?;
            (
                report.app_slug,
                report.version,
                report.run_id,
                Some(report.captured_at),
            )
        };
    let captures_root = root.join("data").join("captures");

    let target_run_file = pinned_run_id
        .as_deref()
        .map(|rid| format!("records-{rid}.jsonl"));

    let mut manifest_match: Option<PathBuf> = None;
    let mut run_file_match: Option<PathBuf> = None;

    let mut stack = vec![captures_root.clone()];
    while let Some(curr) = stack.pop() {
        let Ok(entries) = fs::read_dir(&curr) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if let Some(ref target_name) = target_run_file {
                if fname == target_name {
                    run_file_match = Some(p.clone());
                }
            }
            let is_manifest = fname == "manifest.json"
                || (fname.starts_with("manifest-") && fname.ends_with(".json"));
            if !is_manifest {
                continue;
            }
            let Some(mf) = File::open(&p)
                .ok()
                .and_then(|f| serde_json::from_reader::<_, CaptureManifest>(BufReader::new(f)).ok())
            else {
                continue;
            };
            let matches_report = if let Some(ref rid) = pinned_run_id {
                mf.run_id == *rid
            } else if let Some(ref cap_at) = pinned_captured_at {
                mf.app_slug == pinned_slug
                    && mf.version == pinned_version
                    && mf.captured_at == *cap_at
            } else {
                false
            };
            if !matches_report {
                continue;
            }
            if let Some(parent) = p.parent() {
                let rec_name = Path::new(&mf.records_file)
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| "records.jsonl".to_string());
                let rec_path = parent.join(rec_name);
                if rec_path.exists() {
                    manifest_match = Some(rec_path);
                }
            }
        }
    }

    if let Some(p) = manifest_match.or(run_file_match) {
        return Some(p);
    }

    // Legacy manifest-less fixture fallback ONLY when no `manifest.json` exists in that directory
    // (never leaks packets from a directory whose manifest names a different version or run).
    if pinned_run_id.is_none() {
        let direct_dir = captures_root
            .join(safe_path_segment(&pinned_slug))
            .join(safe_path_segment(&pinned_version));
        let fallback_direct = direct_dir.join("records.jsonl");
        if !direct_dir.join("manifest.json").exists() && fallback_direct.exists() {
            return Some(fallback_direct);
        }
    }
    None
}

fn load_inspected_records(
    root: &Path,
    slug: &str,
    version: &str,
    expected_run_id: Option<&str>,
    expected_captured_at: Option<&str>,
) -> Vec<InspectedRecord> {
    let Some(path) =
        find_capture_records_path(root, slug, version, expected_run_id, expected_captured_at)
    else {
        return Vec::new();
    };
    let Ok(file) = File::open(path) else {
        return Vec::new();
    };
    let reader = BufReader::new(file);
    let mut out = Vec::new();
    for line in reader.lines().take(200) {
        let Ok(line) = line else {
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(rec) = serde_json::from_str::<CaptureRecord>(trimmed) else {
            continue;
        };
        let raw_body = if rec.request_body_base64.is_empty() {
            Vec::new()
        } else {
            base64::engine::general_purpose::STANDARD
                .decode(&rec.request_body_base64)
                .unwrap_or_default()
        };
        let dec = decode_request_body_for_path(&raw_body, &rec.request_headers, Some(&rec.path));
        let q = decode_query_string(&rec.query);
        let proc_label = match (&rec.process.name, rec.process.pid) {
            (Some(n), Some(p)) => format!("{n} (pid {p})"),
            (Some(n), None) => n.clone(),
            _ => "unknown".to_string(),
        };
        out.push(InspectedRecord {
            timestamp: rec.timestamp,
            elapsed_ms: rec.elapsed_ms,
            scenario: rec.scenario,
            protocol: rec.protocol,
            method: rec.method,
            url: rec.url,
            host: rec.host,
            path: rec.path,
            status: rec.response_status,
            duration_ms: rec.duration_ms,
            request_bytes: rec.request_body_bytes,
            process: proc_label,
            format: format!("{:?}", dec.format).to_ascii_lowercase(),
            encodings: dec
                .encodings
                .iter()
                .map(|e| format!("{e:?}").to_ascii_lowercase())
                .collect(),
            headers: rec.request_headers,
            decoded_query: q,
            decoded_body: dec.structured,
            request_body_base64: (!raw_body.is_empty() && raw_body.len() == rec.request_body_bytes)
                .then_some(rec.request_body_base64),
            error: rec.error,
        });
    }
    out
}

fn persist_report_and_site(
    root: &Path,
    report: &TelemetryReport,
    cancel: &AtomicBool,
) -> Result<()> {
    publish_report(root, report, true, Some(cancel))
        .context("Failed to publish report and static site")?;
    Ok(())
}

fn persist_report_only(root: &Path, report: &TelemetryReport, cancel: &AtomicBool) -> Result<()> {
    publish_report(root, report, false, Some(cancel)).context("Failed to publish report")?;
    Ok(())
}

fn persist_diff(root: &Path, diff: &VersionDiff, cancel: &AtomicBool) -> Result<()> {
    publish_diff(root, diff, true, Some(cancel))
        .context("Failed to publish diff and static site")?;
    Ok(())
}

fn update_job(state: &UiState, id: &str, f: impl FnOnce(&mut UiJob)) {
    if let Ok(mut map) = state.jobs.lock() {
        if let Some(job) = map.get_mut(id) {
            f(job);
        }
    }
}

/// Atomically verifies shutdown state, registers job metadata & cancel/stop channels, spawns the
/// background capture task, and records its JoinHandle under one lifecycle lock.
fn admit_and_spawn_job<F, Fut>(state: &UiState, job: &UiJob, spawn_fn: F) -> bool
where
    F: FnOnce(watch::Receiver<bool>, watch::Receiver<bool>) -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let Ok(mut lc) = state.lifecycle.lock() else {
        return false;
    };
    if lc.shutting_down {
        return false;
    }
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let (stop_tx, stop_rx) = watch::channel(false);
    lc.active_cancels.insert(job.id.clone(), cancel_tx);
    lc.active_stops.insert(job.id.clone(), stop_tx);
    if let Ok(mut map) = state.jobs.lock() {
        map.insert(job.id.clone(), job.clone());
    }
    let handle = tokio::spawn(spawn_fn(cancel_rx, stop_rx));
    lc.active_jobs.retain(|h| !h.is_finished());
    lc.active_jobs.push(handle);
    true
}

fn clear_job_cancel(state: &UiState, job_id: &str) {
    if let Ok(mut lc) = state.lifecycle.lock() {
        lc.active_cancels.remove(job_id);
        lc.active_stops.remove(job_id);
    }
}

fn load_har_for_snapshot(
    root: &Path,
    slug: &str,
    version: &str,
    expected_run_id: Option<&str>,
    expected_captured_at: Option<&str>,
) -> Option<serde_json::Value> {
    const MAX_UI_HAR_BYTES: usize = 32 * 1024 * 1024;
    let path =
        find_capture_records_path(root, slug, version, expected_run_id, expected_captured_at)?;
    let file = File::open(&path).ok()?;
    let reader = BufReader::new(file);
    let mut records = Vec::new();
    let mut bytes_read = 0usize;
    let mut truncated_count = 0usize;
    for line in reader.lines() {
        let Ok(line) = line else {
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        bytes_read = bytes_read.saturating_add(trimmed.len());
        if bytes_read > MAX_UI_HAR_BYTES {
            truncated_count += 1;
            continue;
        }
        if let Ok(rec) = serde_json::from_str::<CaptureRecord>(trimmed) {
            records.push(rec);
        }
    }
    let pinned_manifest = path.parent().and_then(|dir| {
        if let Some(rid) = expected_run_id {
            let safe_rid = safe_path_segment(rid);
            if let Ok(f) = File::open(dir.join(format!("manifest-{safe_rid}.json"))) {
                if let Ok(mf) = serde_json::from_reader::<_, CaptureManifest>(BufReader::new(f)) {
                    return Some(mf);
                }
            }
        }
        File::open(dir.join("manifest.json"))
            .ok()
            .and_then(|f| serde_json::from_reader::<_, CaptureManifest>(BufReader::new(f)).ok())
    });
    let note = (truncated_count > 0).then(|| {
        format!(
            "Truncated in UI export at 32 MiB budget ({truncated_count} additional record(s) omitted; use `glassbox export` CLI for full file)"
        )
    });
    Some(build_har_log_with_note(
        pinned_manifest.as_ref(),
        &records,
        note.as_deref(),
    ))
}

/// Runs a blocking report/diff/site publication on Tokio's blocking pool while tracking the
/// task under `lifecycle.active_publishes`. Refuses to start new publications once shutting down,
/// and lets `UiServerHandle::stop()` await completion even if the outer async job is aborted.
async fn run_tracked_publish<T, F>(state: &UiState, work: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    let (tx, rx) = tokio::sync::oneshot::channel();
    {
        let Ok(mut lc) = state.lifecycle.lock() else {
            anyhow::bail!("Lifecycle lock poisoned");
        };
        if lc.shutting_down {
            anyhow::bail!("Glassbox is shutting down; publication skipped");
        }
        let handle = tokio::task::spawn_blocking(move || {
            let res = work();
            let _ = tx.send(res);
        });
        lc.active_publishes.retain(|h| !h.is_finished());
        lc.active_publishes.push(handle);
    }
    rx.await
        .map_err(|_| anyhow::anyhow!("Publication worker terminated unexpectedly"))?
}

fn make_live_hook(state: Arc<UiState>, job_id: String) -> OnRecordCallback {
    Arc::new(move |rec: &CaptureRecord| {
        let proc_label = match (&rec.process.name, rec.process.pid) {
            (Some(n), Some(p)) => format!("{n} ({p})"),
            (Some(n), None) => n.clone(),
            _ => "process".to_string(),
        };
        let pkt = LivePacket {
            method: rec.method.clone(),
            host: rec.host.clone(),
            path: rec.path.clone(),
            bytes: rec.request_body_bytes,
            process: proc_label,
            elapsed_ms: rec.elapsed_ms,
            error: rec.error.clone(),
        };
        update_job(&state, &job_id, |j| {
            j.request_count += 1;
            j.live_packets.push(pkt);
            if j.live_packets.len() > 40 {
                let excess = j.live_packets.len() - 40;
                j.live_packets.drain(0..excess);
            }
        });
    })
}

async fn handle_http(
    req: Request<Incoming>,
    state: Arc<UiState>,
) -> std::result::Result<Response<Full<Bytes>>, hyper::Error> {
    // Reject DNS rebinding attempts on EVERY route.
    if !verify_host(&req, &state) {
        return Ok(text_resp(
            StatusCode::FORBIDDEN,
            "text/plain",
            "Forbidden Host header",
        ));
    }

    let method = req.method().clone();
    let path = req.uri().path().to_string();

    if method == Method::GET && (path == "/" || path == "/index.html") {
        return Ok(text_resp(
            StatusCode::OK,
            "text/html; charset=utf-8",
            state.rendered_html.clone(),
        ));
    }
    if method == Method::GET && path == "/icon.svg" {
        return Ok(text_resp(StatusCode::OK, "image/svg+xml", ICON_SVG));
    }

    // Require the private session token on ALL /api/* routes (both desktop and browser modes)
    // so an audited local process cannot scrape reports, packets, or start jobs on 127.0.0.1.
    if path.starts_with("/api/") && !verify_token_header(&req, &state) {
        return Ok(text_resp(
            StatusCode::FORBIDDEN,
            "text/plain",
            "Missing or invalid Glassbox session token",
        ));
    }

    if method == Method::GET && path == "/api/state" {
        let root = state.root.clone();
        let (reports, diffs, profiles, capture_keys) = tokio::task::spawn_blocking(move || {
            let reports: Vec<TelemetryReport> =
                deduplicate_reports(collect_json(&root.join("data").join("reports")));
            let capture_keys: Vec<String> = reports
                .iter()
                .filter(|r| {
                    find_capture_records_path(
                        &root,
                        &r.app_slug,
                        &r.version,
                        r.run_id.as_deref(),
                        Some(&r.captured_at),
                    )
                    .is_some()
                })
                .map(|r| format!("{}\0{}", r.app_slug, r.version))
                .collect();
            let diffs: Vec<VersionDiff> =
                deduplicate_diffs(collect_json(&root.join("data").join("diffs")));
            let profiles = load_profiles(&root);
            (reports, diffs, profiles, capture_keys)
        })
        .await
        .unwrap_or_default();

        let jobs: Vec<UiJob> = state
            .jobs
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();

        return Ok(json_resp(
            StatusCode::OK,
            &serde_json::json!({
                "reports": reports,
                "diffs": diffs,
                "profiles": profiles,
                "jobs": jobs,
                "captureKeys": capture_keys,
                "nativePicker": state.desktop_mode && cfg!(target_os = "windows"),
            }),
        ));
    }

    if method == Method::GET {
        if let Some(job_id) = path.strip_prefix("/api/jobs/") {
            let job = state.jobs.lock().ok().and_then(|m| m.get(job_id).cloned());
            return match job {
                Some(j) => Ok(json_resp(StatusCode::OK, &j)),
                None => Ok(text_resp(StatusCode::NOT_FOUND, "text/plain", "Job not found")),
            };
        }

        if path == "/api/records" {
            let mut slug_param: Option<String> = None;
            let mut version_param: Option<String> = None;
            let mut run_id_param: Option<String> = None;
            let mut captured_at_param: Option<String> = None;
            if let Some(q) = req.uri().query() {
                for pair in q.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        let decoded = percent_decode_segment(v);
                        match k {
                            "slug" => slug_param = Some(decoded),
                            "version" => version_param = Some(decoded),
                            "runId" if !decoded.is_empty() => run_id_param = Some(decoded),
                            "capturedAt" if !decoded.is_empty() => captured_at_param = Some(decoded),
                            _ => {}
                        }
                    }
                }
            }
            if let (Some(s), Some(v)) = (slug_param, version_param) {
                let root = state.root.clone();
                let records = tokio::task::spawn_blocking(move || {
                    load_inspected_records(
                        &root,
                        &s,
                        &v,
                        run_id_param.as_deref(),
                        captured_at_param.as_deref(),
                    )
                })
                .await
                .unwrap_or_default();
                return Ok(json_resp(StatusCode::OK, &records));
            }
            return Ok(text_resp(
                StatusCode::BAD_REQUEST,
                "text/plain",
                "Missing slug or version query parameter",
            ));
        }

        if path == "/api/har" {
            let mut slug_param: Option<String> = None;
            let mut version_param: Option<String> = None;
            let mut run_id_param: Option<String> = None;
            let mut captured_at_param: Option<String> = None;
            if let Some(q) = req.uri().query() {
                for pair in q.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        let decoded = percent_decode_segment(v);
                        match k {
                            "slug" => slug_param = Some(decoded),
                            "version" => version_param = Some(decoded),
                            "runId" if !decoded.is_empty() => run_id_param = Some(decoded),
                            "capturedAt" if !decoded.is_empty() => captured_at_param = Some(decoded),
                            _ => {}
                        }
                    }
                }
            }
            if let (Some(s), Some(v)) = (slug_param, version_param) {
                let root = state.root.clone();
                let har_opt = tokio::task::spawn_blocking(move || {
                    load_har_for_snapshot(
                        &root,
                        &s,
                        &v,
                        run_id_param.as_deref(),
                        captured_at_param.as_deref(),
                    )
                })
                .await
                .ok()
                .flatten();
                return match har_opt {
                    Some(har) => Ok(json_resp(StatusCode::OK, &har)),
                    None => Ok(text_resp(
                        StatusCode::NOT_FOUND,
                        "text/plain",
                        "Raw capture not found for this snapshot",
                    )),
                };
            }
            return Ok(text_resp(
                StatusCode::BAD_REQUEST,
                "text/plain",
                "Missing slug or version query parameter",
            ));
        }

        if let Some(rest) = path.strip_prefix("/api/records/") {
            if let Some((slug, version)) = rest.split_once('/') {
                let root = state.root.clone();
                let s = percent_decode_segment(slug);
                let v = percent_decode_segment(version);
                let records = tokio::task::spawn_blocking(move || {
                    load_inspected_records(&root, &s, &v, None, None)
                })
                .await
                .unwrap_or_default();
                return Ok(json_resp(StatusCode::OK, &records));
            }
        }
    }

    let delete_report_path = (method == Method::DELETE)
        .then(|| path.strip_prefix("/api/reports/"))
        .flatten();
    if ((method == Method::POST && path.starts_with("/api/")) || delete_report_path.is_some())
        && !verify_mutation_auth(&req, &state)
    {
        return Ok(text_resp(
            StatusCode::FORBIDDEN,
            "text/plain",
            "Missing or invalid Glassbox session token or Origin",
        ));
    }

    if let Some(rest) = delete_report_path {
        let identity = rest.split_once('/').and_then(|(slug, version)| {
            if slug.is_empty() || version.is_empty() || version.contains('/') {
                return None;
            }
            // A prefix lets browsers send literal dot segments without URL normalization.
            let (slug, version) = if req.uri().query() == Some("prefixed=1") {
                (slug.strip_prefix('~')?, version.strip_prefix('~')?)
            } else {
                (slug, version)
            };
            Some((
                percent_decode_segment(slug),
                percent_decode_segment(version),
            ))
        });
        let Some((slug, version)) = identity else {
            return Ok(text_resp(
                StatusCode::NOT_FOUND,
                "text/plain",
                "Snapshot not found",
            ));
        };
        let root = state.root.clone();
        let cancel = Arc::clone(&state.shutting_down_flag);
        let result = run_tracked_publish(&state, move || {
            delete_report_and_rebuild(&root, &slug, &version, &cancel)
        })
        .await;
        return Ok(match result {
            Ok(true) => text_resp(StatusCode::NO_CONTENT, "text/plain", ""),
            Ok(false) => text_resp(StatusCode::NOT_FOUND, "text/plain", "Snapshot not found"),
            Err(_) if state.shutting_down_flag.load(Ordering::SeqCst) => text_resp(
                StatusCode::SERVICE_UNAVAILABLE,
                "text/plain",
                "Glassbox is shutting down",
            ),
            Err(err) => text_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "text/plain",
                format!("Failed to delete snapshot: {err:#}"),
            ),
        });
    }

    if method == Method::POST && path.starts_with("/api/") {
        if let Some(rest) = path.strip_prefix("/api/jobs/") {
            if let Some(job_id) = rest.strip_suffix("/stop") {
                let signaled = state
                    .lifecycle
                    .lock()
                    .ok()
                    .and_then(|lc| lc.active_stops.get(job_id).cloned())
                    .map(|tx| tx.send(true).is_ok())
                    .unwrap_or(false);
                return if signaled {
                    update_job(&state, job_id, |j| {
                        j.interactive = false;
                        j.stopping = true;
                        j.message = "Stopping recording and building report...".to_string();
                    });
                    Ok(json_resp(StatusCode::OK, &serde_json::json!({ "stopped": true })))
                } else {
                    Ok(text_resp(
                        StatusCode::NOT_FOUND,
                        "text/plain",
                        "No active recording found for job",
                    ))
                };
            }
        }

        let body_bytes = match read_bounded_api_body(req.into_body()).await {
            Ok(b) => b,
            Err(StatusCode::PAYLOAD_TOO_LARGE) => {
                return Ok(text_resp(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "text/plain",
                    "Request payload exceeds 64 KiB limit",
                ))
            }
            Err(StatusCode::REQUEST_TIMEOUT) => {
                return Ok(text_resp(
                    StatusCode::REQUEST_TIMEOUT,
                    "text/plain",
                    "Request body read timed out",
                ))
            }
            Err(_) => {
                return Ok(text_resp(
                    StatusCode::BAD_REQUEST,
                    "text/plain",
                    "Failed to read request body",
                ))
            }
        };

        if path == "/api/audit" {
            let payload: AuditRequest = match serde_json::from_slice(&body_bytes) {
                Ok(p) => p,
                Err(e) => {
                    return Ok(text_resp(
                        StatusCode::BAD_REQUEST,
                        "text/plain",
                        format!("Invalid audit request: {e}"),
                    ))
                }
            };
            if payload.command.trim().is_empty() {
                return Ok(text_resp(
                    StatusCode::BAD_REQUEST,
                    "text/plain",
                    "Command cannot be empty",
                ));
            }
            if payload.interactive && payload.verify_opt_out {
                return Ok(text_resp(
                    StatusCode::BAD_REQUEST,
                    "text/plain",
                    "Interactive recording cannot be combined with automated opt-out verification",
                ));
            }
            let capped_hold_ms = payload.hold_ms.map(|h| h.min(300_000));
            let inferred_name = Path::new(&payload.command)
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| payload.command.clone());
            let app_name = payload
                .name
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or(inferred_name);
            let version = payload
                .version
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "local".to_string());
            if version == "." || version == ".." {
                return Ok(text_resp(
                    StatusCode::BAD_REQUEST,
                    "text/plain",
                    "Version label cannot be '.' or '..'",
                ));
            }
            let slug = safe_path_segment(&app_name.to_ascii_lowercase().replace(' ', "-"));

            let job_id = Uuid::new_v4().to_string();
            let is_interactive = payload.interactive;
            let verify_opt_out = payload.verify_opt_out;
            let job = UiJob {
                id: job_id.clone(),
                label: format!("Checking {app_name} {}", crate::version_label(&version)),
                status: "running".to_string(),
                message: if is_interactive {
                    "Interactive recording active — use the app, then click Stop & Analyze."
                        .to_string()
                } else {
                    "Running in an environment-isolated sandbox (temp profile/home; not an OS container)."
                        .to_string()
                },
                started_at_ms: now_epoch_ms(),
                request_count: 0,
                live_packets: Vec::new(),
                interactive: is_interactive,
                stopping: false,
                result_slug: None,
                result_version: None,
            };

            let bg_state = Arc::clone(&state);
            let bg_job_id = job_id.clone();
            let admitted = admit_and_spawn_job(&state, &job, move |cancel_rx, stop_rx| async move {
                let profile = TargetProfile {
                    slug: slug.clone(),
                    name: app_name.clone(),
                    kind: if payload.electron {
                        TargetKind::Electron
                    } else {
                        TargetKind::Cli
                    },
                    description: format!("GUI clean-room audit of {}", payload.command),
                    homepage: None,
                    versions: vec![TargetVersionSpec {
                        version: version.clone(),
                        npm_package: None,
                        bin: None,
                        command: Some(payload.command),
                        electron: payload.electron,
                        env: BTreeMap::new(),
                    }],
                    scenarios: vec![TargetScenarioSpec {
                        name: if is_interactive {
                            "interactive".into()
                        } else if capped_hold_ms.is_some() {
                            "idle-hold".into()
                        } else {
                            "audit".into()
                        },
                        command: None,
                        args: payload.args,
                        timeout_ms: Some(
                            capped_hold_ms
                                .map(|h| h.saturating_add(10_000))
                                .unwrap_or(30_000),
                        ),
                        idle_hold_ms: if is_interactive { None } else { capped_hold_ms },
                        interactive: is_interactive,
                        fixture_files: BTreeMap::new(),
                    }],
                };

                let hook = make_live_hook(Arc::clone(&bg_state), bg_job_id.clone());
                let cap_dir = bg_state.root.join("data").join("captures");
                match run_clean_room_capture_with_options(
                    &profile,
                    &profile.versions[0],
                    &cap_dir,
                    CaptureOptions {
                        on_record: Some(hook),
                        cancel_rx: Some(cancel_rx.clone()),
                        stop_rx: if is_interactive { Some(stop_rx) } else { None },
                        ..Default::default()
                    },
                )
                .await
                {
                    Ok(cap) => {
                        let mut report = build_telemetry_report(&cap.manifest, &cap.records);
                        let mut opt_out_cancelled_by_user = false;
                        if verify_opt_out {
                            update_job(&bg_state, &bg_job_id, |j| {
                                j.interactive = false;
                                j.stopping = false;
                                j.message = "Verifying telemetry opt-out (re-running with DO_NOT_TRACK=1 and standard disable vars)...".to_string();
                            });
                            let opt_env = build_opt_out_env(&[]);
                            let applied_keys: Vec<String> = opt_env.keys().cloned().collect();
                            let mut opt_version = profile.versions[0].clone();
                            opt_version.version = format!("{}-opt-out", opt_version.version);
                            opt_version.env.extend(opt_env);
                            let mut opt_profile = profile.clone();
                            for sc in &mut opt_profile.scenarios {
                                sc.interactive = false;
                            }
                            match tempfile::TempDir::new() {
                                Ok(opt_temp) => {
                                    let opt_res = run_clean_room_capture_with_options(
                                        &opt_profile,
                                        &opt_version,
                                        opt_temp.path(),
                                        CaptureOptions {
                                            on_record: None,
                                            cancel_rx: Some(cancel_rx.clone()),
                                            ..Default::default()
                                        },
                                    )
                                    .await;
                                    let _ = opt_temp.close();
                                    if bg_state.shutting_down_flag.load(Ordering::SeqCst) {
                                        update_job(&bg_state, &bg_job_id, |j| {
                                            j.status = "error".into();
                                            j.interactive = false;
                                            j.stopping = false;
                                            j.message = "Glassbox shutting down; opt-out verification aborted".into();
                                        });
                                        clear_job_cancel(&bg_state, &bg_job_id);
                                        return;
                                    }
                                    if *cancel_rx.borrow() {
                                        opt_out_cancelled_by_user = true;
                                        report.opt_out_verification = Some(inconclusive_opt_out(
                                            &report,
                                            applied_keys,
                                            "Opt-out verification cancelled by user.".to_string(),
                                        ));
                                    } else {
                                        match opt_res {
                                            Ok(opt_cap) => {
                                                let opt_rep = build_telemetry_report(
                                                    &opt_cap.manifest,
                                                    &opt_cap.records,
                                                );
                                                report.opt_out_verification = Some(evaluate_opt_out(
                                                    &report,
                                                    &opt_rep,
                                                    applied_keys,
                                                ));
                                            }
                                            Err(err) => {
                                                report.opt_out_verification = Some(inconclusive_opt_out(
                                                    &report,
                                                    applied_keys,
                                                    format!("Opt-out re-run failed: {err}"),
                                                ));
                                            }
                                        }
                                    }
                                }
                                Err(err) => {
                                    report.opt_out_verification = Some(inconclusive_opt_out(
                                        &report,
                                        applied_keys,
                                        format!("Opt-out verification setup failed: {err}"),
                                    ));
                                }
                            }
                        }
                        let root_for_save = bg_state.root.clone();
                        let publish_cancel = Arc::new(AtomicBool::new(
                            bg_state.shutting_down_flag.load(Ordering::SeqCst)
                                || (!opt_out_cancelled_by_user && *cancel_rx.borrow()),
                        ));
                        let publish_cancel_bg = Arc::clone(&publish_cancel);
                        let mut cancel_watch = cancel_rx.clone();
                        if opt_out_cancelled_by_user {
                            let _ = cancel_watch.borrow_and_update();
                        }
                        let watch_task = tokio::spawn(async move {
                            if opt_out_cancelled_by_user {
                                // Only cancel baseline publication if a new cancel/shutdown arrives.
                                if cancel_watch.changed().await.is_ok() && *cancel_watch.borrow() {
                                    publish_cancel_bg.store(true, Ordering::SeqCst);
                                }
                            } else if cancel_watch.wait_for(|v| *v).await.is_ok() {
                                publish_cancel_bg.store(true, Ordering::SeqCst);
                            }
                        });
                        let cancel_rx_for_pub = cancel_rx.clone();
                        let shutting_down_for_pub = Arc::clone(&bg_state.shutting_down_flag);
                        let save_res = run_tracked_publish(&bg_state, move || {
                            if shutting_down_for_pub.load(Ordering::SeqCst)
                                || (!opt_out_cancelled_by_user && *cancel_rx_for_pub.borrow())
                            {
                                publish_cancel.store(true, Ordering::SeqCst);
                                anyhow::bail!("Publication cancelled");
                            }
                            persist_report_and_site(&root_for_save, &report, &publish_cancel)?;
                            Ok(report)
                        })
                        .await;
                        watch_task.abort();
                        match save_res {
                            Ok(report) => {
                                update_job(&bg_state, &bg_job_id, |j| {
                                    j.status = "done".into();
                                    j.interactive = false;
                                    j.stopping = false;
                                    j.message = report.normal_summary.caught_line.clone();
                                    j.result_slug = Some(report.app_slug.clone());
                                    j.result_version = Some(report.version.clone());
                                });
                            }
                            Err(err) => {
                                update_job(&bg_state, &bg_job_id, |j| {
                                    j.status = "error".into();
                                    j.interactive = false;
                                    j.stopping = false;
                                    j.message = format!("Failed to save report: {err}");
                                });
                            }
                        }
                    }
                    Err(err) => {
                        update_job(&bg_state, &bg_job_id, |j| {
                            j.status = "error".into();
                            j.interactive = false;
                            j.stopping = false;
                            j.message = format!("Capture failed: {err}");
                        });
                    }
                }
                clear_job_cancel(&bg_state, &bg_job_id);
            });
            if !admitted {
                return Ok(text_resp(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "text/plain",
                    "Glassbox is shutting down",
                ));
            }

            return Ok(json_resp(StatusCode::ACCEPTED, &job));
        }

        if path == "/api/run-profile" {
            let payload: RunProfileRequest = match serde_json::from_slice(&body_bytes) {
                Ok(p) => p,
                Err(e) => {
                    return Ok(text_resp(
                        StatusCode::BAD_REQUEST,
                        "text/plain",
                        format!("Invalid profile request: {e}"),
                    ))
                }
            };
            let safe_name = Path::new(&payload.file)
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            let profile_path = state.root.join("profiles").join(&safe_name);
            let spec: TargetProfile = match tokio::task::spawn_blocking(move || {
                File::open(&profile_path)
                    .ok()
                    .and_then(|f| serde_json::from_reader::<_, TargetProfile>(BufReader::new(f)).ok())
            })
            .await
            .ok()
            .flatten()
            {
                Some(s) => s,
                None => {
                    return Ok(text_resp(
                        StatusCode::NOT_FOUND,
                        "text/plain",
                        "Profile not found",
                    ))
                }
            };

            let job_id = Uuid::new_v4().to_string();
            let n_ver = spec.versions.len();
            let v_word = if n_ver == 1 { "version" } else { "versions" };
            let job = UiJob {
                id: job_id.clone(),
                label: format!("Checking {}", spec.name),
                status: "running".to_string(),
                message: format!(
                    "Running {n_ver} {v_word} in environment-isolated sandboxes (temp profile/home)."
                ),
                started_at_ms: now_epoch_ms(),
                request_count: 0,
                live_packets: Vec::new(),
                interactive: false,
                stopping: false,
                result_slug: None,
                result_version: None,
            };

            let bg_state = Arc::clone(&state);
            let bg_job_id = job_id.clone();
            let admitted = admit_and_spawn_job(&state, &job, move |cancel_rx, _stop_rx| async move {
                let cap_dir = bg_state.root.join("data").join("captures");
                let mut reports = Vec::new();
                for vs in &spec.versions {
                    update_job(&bg_state, &bg_job_id, |j| {
                        j.message = format!(
                            "Checking {} {} in clean-room capture...",
                            spec.name,
                            crate::version_label(&vs.version)
                        );
                    });
                    let hook = make_live_hook(Arc::clone(&bg_state), bg_job_id.clone());
                    match run_clean_room_capture_with_options(
                        &spec,
                        vs,
                        &cap_dir,
                        CaptureOptions {
                            on_record: Some(hook),
                            cancel_rx: Some(cancel_rx.clone()),
                            ..Default::default()
                        },
                    )
                    .await
                    {
                        Ok(cap) => {
                            let root_for_save = bg_state.root.clone();
                            let publish_cancel = Arc::new(AtomicBool::new(
                                bg_state.shutting_down_flag.load(Ordering::SeqCst)
                                    || *cancel_rx.borrow(),
                            ));
                            let publish_cancel_bg = Arc::clone(&publish_cancel);
                            let mut cancel_watch = cancel_rx.clone();
                            let watch_task = tokio::spawn(async move {
                                if cancel_watch.wait_for(|v| *v).await.is_ok() {
                                    publish_cancel_bg.store(true, Ordering::SeqCst);
                                }
                            });
                            let cancel_rx_for_pub = cancel_rx.clone();
                            // Save each version report without rebuilding the site; rebuild once after the batch.
                            let save_res = run_tracked_publish(&bg_state, move || {
                                if *cancel_rx_for_pub.borrow() {
                                    publish_cancel.store(true, Ordering::SeqCst);
                                    anyhow::bail!("Publication cancelled");
                                }
                                let rep = build_telemetry_report(&cap.manifest, &cap.records);
                                persist_report_only(&root_for_save, &rep, &publish_cancel)?;
                                Ok(rep)
                            })
                            .await;
                            watch_task.abort();
                            match save_res {
                                Ok(rep) => reports.push(rep),
                                Err(err) => {
                                    update_job(&bg_state, &bg_job_id, |j| {
                                        j.status = "error".into();
                                        j.message = format!("Save failed: {err}");
                                    });
                                    clear_job_cancel(&bg_state, &bg_job_id);
                                    return;
                                }
                            }
                        }
                        Err(err) => {
                            update_job(&bg_state, &bg_job_id, |j| {
                                j.status = "error".into();
                                j.message = format!(
                                    "{} failed: {err}",
                                    crate::version_label(&vs.version)
                                );
                            });
                            clear_job_cancel(&bg_state, &bg_job_id);
                            return;
                        }
                    }
                }
                let root_for_diffs = bg_state.root.clone();
                let reports_for_diffs = reports.clone();
                let publish_cancel = Arc::new(AtomicBool::new(
                    bg_state.shutting_down_flag.load(Ordering::SeqCst) || *cancel_rx.borrow(),
                ));
                let publish_cancel_bg = Arc::clone(&publish_cancel);
                let mut cancel_watch = cancel_rx.clone();
                let watch_task = tokio::spawn(async move {
                    if cancel_watch.wait_for(|v| *v).await.is_ok() {
                        publish_cancel_bg.store(true, Ordering::SeqCst);
                    }
                });
                let cancel_rx_for_pub = cancel_rx.clone();
                let diff_res = run_tracked_publish(&bg_state, move || {
                    if *cancel_rx_for_pub.borrow() {
                        publish_cancel.store(true, Ordering::SeqCst);
                        anyhow::bail!("Publication cancelled");
                    }
                    let diffs: Vec<VersionDiff> = reports_for_diffs
                        .windows(2)
                        .map(|pair| diff_telemetry_reports(&pair[0], &pair[1]))
                        .collect();
                    publish_profile_diffs_and_site(&root_for_diffs, &diffs, Some(&publish_cancel))?;
                    Ok(())
                })
                .await;
                watch_task.abort();
                if let Err(err) = diff_res {
                    update_job(&bg_state, &bg_job_id, |j| {
                        j.status = "error".into();
                        j.message = format!("Diff/site save failed: {err}");
                    });
                    clear_job_cancel(&bg_state, &bg_job_id);
                    return;
                }
                let last = reports.last();
                let count = reports.len();
                let vw = if count == 1 { "version" } else { "versions" };
                update_job(&bg_state, &bg_job_id, |j| {
                    j.status = "done".into();
                    j.message = format!("Completed {count} {vw}.");
                    j.result_slug = last.map(|r| r.app_slug.clone());
                    j.result_version = last.map(|r| r.version.clone());
                });
                clear_job_cancel(&bg_state, &bg_job_id);
            });
            if !admitted {
                return Ok(text_resp(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "text/plain",
                    "Glassbox is shutting down",
                ));
            }

            return Ok(json_resp(StatusCode::ACCEPTED, &job));
        }

        if path == "/api/diff" {
            let payload: DiffRequest = match serde_json::from_slice(&body_bytes) {
                Ok(p) => p,
                Err(e) => {
                    return Ok(text_resp(
                        StatusCode::BAD_REQUEST,
                        "text/plain",
                        format!("Invalid diff request: {e}"),
                    ))
                }
            };
            if payload.from_slug == payload.to_slug && payload.from_version == payload.to_version {
                return Ok(text_resp(
                    StatusCode::BAD_REQUEST,
                    "text/plain",
                    "Pick two different snapshots to compare.",
                ));
            }
            let root_for_diff = state.root.clone();
            let cancel_flag = Arc::clone(&state.shutting_down_flag);
            let diff_res = run_tracked_publish(&state, move || {
                let reports_dir = root_for_diff.join("data").join("reports");
                let Some(from_rep) =
                    find_report_by_identity(&reports_dir, &payload.from_slug, &payload.from_version)
                else {
                    return Ok(Err((StatusCode::NOT_FOUND, "Baseline report not found".to_string())));
                };
                let Some(to_rep) =
                    find_report_by_identity(&reports_dir, &payload.to_slug, &payload.to_version)
                else {
                    return Ok(Err((StatusCode::NOT_FOUND, "Target report not found".to_string())));
                };

                let diff = diff_telemetry_reports(&from_rep, &to_rep);
                if let Err(err) = persist_diff(&root_for_diff, &diff, &cancel_flag) {
                    return Ok(Err((
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("Failed to persist diff: {err}"),
                    )));
                }
                Ok(Ok(diff))
            })
            .await;

            return match diff_res {
                Ok(Ok(diff)) => Ok(json_resp(StatusCode::OK, &diff)),
                Ok(Err((code, msg))) => Ok(text_resp(code, "text/plain", msg)),
                Err(err) => Ok(text_resp(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "text/plain",
                    format!("{err}"),
                )),
            };
        }
    }

    Ok(text_resp(StatusCode::NOT_FOUND, "text/plain", "Not found"))
}
