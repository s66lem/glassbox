use crate::capture::bypass_watcher::ProxyBypassWatcher;
use crate::capture::process_map::RootProcessHint;
use crate::capture::proxy::{GlassboxMitmProxy, MitmProxyOptions, OnRecordCallback};
use crate::types::{
    CaptureManifest, CaptureRecord, CleanRoomInfo, ProxyBypassEndpoint, SandboxMode,
    ScenarioRunSummary, TargetProfile, TargetScenarioSpec, TargetVersionSpec, TlsMode,
};
use anyhow::{bail, Context, Result};
use chrono::Utc;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::fs;
use tokio::process::{Child, Command};
use tokio::sync::watch;
use uuid::Uuid;

pub struct CaptureRunResult {
    pub manifest: CaptureManifest,
    pub records: Vec<CaptureRecord>,
    pub manifest_path: PathBuf,
    pub records_path: PathBuf,
}

#[derive(Default)]
pub struct CaptureOptions {
    pub on_record: Option<OnRecordCallback>,
    /// Aborts capture and discards partial results (e.g. app shutdown or cancel).
    pub cancel_rx: Option<watch::Receiver<bool>>,
    /// Gracefully ends an interactive recording and finalizes the report.
    pub stop_rx: Option<watch::Receiver<bool>>,
    /// Isolation backend: `Env` (default clean-room) or `Docker`/`Podman` OS container.
    pub sandbox_mode: SandboxMode,
    /// Container image used when `sandbox_mode` is `Docker` or `Podman` (default: `alpine:3.20`).
    pub sandbox_image: Option<String>,
}

struct LaunchContext<'a> {
    resolved_command: &'a str,
    is_electron: bool,
    work_dir: &'a Path,
    clean_home: &'a Path,
    ca_cert_path: &'a Path,
    proxy_url: &'a str,
    proxy_port: u16,
    spki_pin: &'a str,
    env_map: &'a BTreeMap<String, String>,
    extra_env: &'a BTreeMap<String, String>,
    sandbox_mode: SandboxMode,
    sandbox_image: &'a str,
    proxy_secret: Option<&'a str>,
}

fn is_reserved_proxy_env_key(key: &str) -> bool {
    matches!(
        key.to_ascii_uppercase().as_str(),
        "HTTP_PROXY"
            | "HTTPS_PROXY"
            | "ALL_PROXY"
            | "NO_PROXY"
            | "NPM_CONFIG_PROXY"
            | "NPM_CONFIG_HTTPS_PROXY"
            | "NPM_CONFIG_CAFILE"
            | "NODE_USE_ENV_PROXY"
            | "NODE_EXTRA_CA_CERTS"
            | "SSL_CERT_FILE"
            | "REQUESTS_CA_BUNDLE"
            | "CURL_CA_BUNDLE"
    )
}

fn validate_mount_source(path: &Path) -> Result<String> {
    let s = path.to_string_lossy().to_string();
    if s.is_empty() || s.contains(',') || s.chars().any(char::is_control) {
        bail!("Container bind-mount source path contains disallowed characters: {s}");
    }
    Ok(s)
}

/// Validates and builds hardened `docker run` / `podman run` arguments for optional OS container
/// sandboxing. Keeps the container non-root, read-only with dropped Linux capabilities, no
/// privilege escalation, bounded PIDs/memory, authenticated proxy ingress, and read-only CA mount.
#[allow(clippy::too_many_arguments)]
pub fn build_container_run_args(
    mode: SandboxMode,
    image: &str,
    ca_cert_path: &Path,
    work_dir: &Path,
    proxy_port: u16,
    container_name: &str,
    proxy_secret: Option<&str>,
    extra_env: &BTreeMap<String, String>,
    command: &str,
    args: &[String],
) -> Result<Vec<String>> {
    if mode == SandboxMode::Env {
        bail!("build_container_run_args called with SandboxMode::Env");
    }
    let trimmed_img = image.trim();
    if trimmed_img.is_empty()
        || trimmed_img.starts_with('-')
        || trimmed_img.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        bail!("Invalid container sandbox image name: {image}");
    }
    if container_name.is_empty()
        || !container_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        bail!("Invalid container name: {container_name}");
    }
    if command.trim().is_empty() || command.contains('\0') {
        bail!("Invalid container command");
    }

    let container_proxy = match proxy_secret {
        Some(secret) if !secret.is_empty() => {
            format!("http://glassbox:{secret}@host.docker.internal:{proxy_port}")
        }
        _ => format!("http://host.docker.internal:{proxy_port}"),
    };
    let ca_src = validate_mount_source(ca_cert_path)?;
    let work_src = validate_mount_source(work_dir)?;
    let ca_mount = format!("type=bind,src={ca_src},dst=/etc/glassbox/ca.pem,readonly");
    let work_mount = format!("type=bind,src={work_src},dst=/work");

    let mut out = vec![
        "run".to_string(),
        "--rm".to_string(),
        "--name".to_string(),
        container_name.to_string(),
        "--user".to_string(),
        "65532:65532".to_string(),
        "--cap-drop=ALL".to_string(),
        "--security-opt=no-new-privileges:true".to_string(),
        "--pids-limit=256".to_string(),
        "--memory=1g".to_string(),
        "--read-only".to_string(),
        "--tmpfs=/tmp:rw,noexec,nosuid,size=128m".to_string(),
        "--tmpfs=/home/sandbox:rw,nosuid,size=128m".to_string(),
        "--add-host=host.docker.internal:host-gateway".to_string(),
        "--mount".to_string(),
        ca_mount,
        "--mount".to_string(),
        work_mount,
        "-w".to_string(),
        "/work".to_string(),
        "-e".to_string(),
        "HOME=/home/sandbox".to_string(),
    ];

    for (k, v) in extra_env {
        if k.is_empty()
            || k.contains('=')
            || k.contains('\0')
            || v.contains('\0')
            || is_reserved_proxy_env_key(k)
        {
            continue;
        }
        out.push("-e".to_string());
        out.push(format!("{k}={v}"));
    }

    // Always place Glassbox proxy/CA overrides last so extra_env cannot bypass inspection.
    for kv in [
        format!("HTTP_PROXY={container_proxy}"),
        format!("HTTPS_PROXY={container_proxy}"),
        format!("ALL_PROXY={container_proxy}"),
        format!("http_proxy={container_proxy}"),
        format!("https_proxy={container_proxy}"),
        format!("all_proxy={container_proxy}"),
        "NO_PROXY=".to_string(),
        "no_proxy=".to_string(),
        "NODE_USE_ENV_PROXY=1".to_string(),
        "SSL_CERT_FILE=/etc/glassbox/ca.pem".to_string(),
        "NODE_EXTRA_CA_CERTS=/etc/glassbox/ca.pem".to_string(),
        "REQUESTS_CA_BUNDLE=/etc/glassbox/ca.pem".to_string(),
        "CURL_CA_BUNDLE=/etc/glassbox/ca.pem".to_string(),
    ] {
        out.push("-e".to_string());
        out.push(kv);
    }

    out.push(trimmed_img.to_string());
    out.push(command.to_string());
    out.extend(args.iter().cloned());
    Ok(out)
}

/// OS-level subprocess tree containment:
/// - Windows: spawns suspended, assigns to a Job Object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
///   BEFORE any child code executes (failing closed on error), then resumes the process.
/// - Unix: places child in its own process group and signals `-pgid` via native `kill(2)`.
struct ProcessContainment {
    #[cfg(target_os = "windows")]
    job_handle: *mut core::ffi::c_void,
    #[cfg(not(target_os = "windows"))]
    pgid: Option<i32>,
}

// SAFETY: Win32 Job Object handles are thread-safe kernel handles.
unsafe impl Send for ProcessContainment {}

impl ProcessContainment {
    #[cfg(target_os = "windows")]
    fn spawn_contained(cmd: &mut Command) -> Result<(Child, Self)> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
            SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };
        use windows_sys::Win32::System::Threading::{
            OpenProcess, TerminateProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
        };

        #[link(name = "ntdll")]
        extern "system" {
            fn NtResumeProcess(process_handle: *mut core::ffi::c_void) -> i32;
        }

        const CREATE_SUSPENDED: u32 = 0x0000_0004;
        const PROCESS_SUSPEND_RESUME: u32 = 0x0800;

        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if job.is_null() {
            bail!("Failed to create Windows Job Object for process containment");
        }

        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const core::ffi::c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            unsafe { CloseHandle(job) };
            bail!("Failed to configure JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE");
        }

        cmd.creation_flags(CREATE_SUSPENDED);
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                unsafe { CloseHandle(job) };
                return Err(e.into());
            }
        };

        let Some(pid) = child.id() else {
            let _ = child.start_kill();
            unsafe { CloseHandle(job) };
            bail!("Spawned child exited before Job Object assignment");
        };

        let proc_handle = unsafe {
            OpenProcess(
                PROCESS_SET_QUOTA | PROCESS_TERMINATE | PROCESS_SUSPEND_RESUME,
                0,
                pid,
            )
        };
        if proc_handle.is_null() {
            let _ = child.start_kill();
            unsafe { CloseHandle(job) };
            bail!("Failed to open suspended child process (pid {pid}) for Job Object assignment");
        }

        let assigned = unsafe { AssignProcessToJobObject(job, proc_handle) };
        if assigned == 0 {
            unsafe {
                let _ = TerminateProcess(proc_handle, 1);
                CloseHandle(proc_handle);
                CloseHandle(job);
            }
            bail!("Failed to assign child process (pid {pid}) to Job Object");
        }

        let resume_status = unsafe { NtResumeProcess(proc_handle) };
        unsafe { CloseHandle(proc_handle) };
        if resume_status != 0 {
            unsafe {
                let _ = TerminateJobObject(job, 1);
                CloseHandle(job);
            }
            bail!("Failed to resume contained child process (NTSTATUS 0x{resume_status:08x})");
        }

        Ok((child, Self { job_handle: job }))
    }

    #[cfg(not(target_os = "windows"))]
    fn spawn_contained(cmd: &mut Command) -> Result<(Child, Self)> {
        cmd.process_group(0);
        let child = cmd.spawn()?;
        let pgid = child.id().map(|id| id as i32);
        Ok((child, Self { pgid }))
    }

    fn kill_all(&mut self) {
        #[cfg(target_os = "windows")]
        {
            use windows_sys::Win32::Foundation::CloseHandle;
            use windows_sys::Win32::System::JobObjects::TerminateJobObject;
            if !self.job_handle.is_null() {
                unsafe {
                    let _ = TerminateJobObject(self.job_handle, 1);
                    CloseHandle(self.job_handle);
                }
                self.job_handle = std::ptr::null_mut();
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            extern "C" {
                fn kill(pid: i32, sig: i32) -> i32;
            }
            if let Some(pgid) = self.pgid.take() {
                if pgid > 0 {
                    unsafe {
                        let _ = kill(-pgid, 9);
                    }
                }
            }
        }
    }
}

impl Drop for ProcessContainment {
    fn drop(&mut self) {
        self.kill_all();
    }
}

fn insert_env_dedup(
    env: &mut BTreeMap<String, String>,
    seen_upper: &mut HashSet<String>,
    key: &str,
    val: String,
) {
    if cfg!(target_os = "windows") {
        let upper = key.to_ascii_uppercase();
        if !seen_upper.insert(upper.clone()) {
            // Remove existing casing variant before inserting canonical override.
            let old_key = env
                .keys()
                .find(|k| k.to_ascii_uppercase() == upper)
                .cloned();
            if let Some(k) = old_key {
                env.remove(&k);
            }
        }
    }
    env.insert(key.to_string(), val);
}

fn build_minimal_install_env(clean_home: &Path, clean_temp: &Path) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    let mut seen = HashSet::new();
    for key in [
        "PATH",
        "SYSTEMROOT",
        "COMSPEC",
        "PATHEXT",
        "WINDIR",
        "OS",
        "LANG",
        "LC_ALL",
    ] {
        if let Ok(val) = std::env::var(key) {
            insert_env_dedup(&mut env, &mut seen, key, val);
        }
    }
    let home = clean_home.to_string_lossy().to_string();
    let temp = clean_temp.to_string_lossy().to_string();
    insert_env_dedup(&mut env, &mut seen, "HOME", home.clone());
    insert_env_dedup(&mut env, &mut seen, "USERPROFILE", home);
    insert_env_dedup(
        &mut env,
        &mut seen,
        "APPDATA",
        clean_home.join("AppData").join("Roaming").to_string_lossy().to_string(),
    );
    insert_env_dedup(
        &mut env,
        &mut seen,
        "LOCALAPPDATA",
        clean_home.join("AppData").join("Local").to_string_lossy().to_string(),
    );
    insert_env_dedup(&mut env, &mut seen, "TEMP", temp.clone());
    insert_env_dedup(&mut env, &mut seen, "TMP", temp.clone());
    insert_env_dedup(&mut env, &mut seen, "TMPDIR", temp);
    env
}

fn build_clean_room_env(
    clean_home: &Path,
    clean_temp: &Path,
    proxy_url: &str,
    ca_cert_path: &Path,
    extra_env: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    let mut seen = HashSet::new();
    let safe_keys = [
        "PATH",
        "SYSTEMROOT",
        "COMSPEC",
        "PATHEXT",
        "WINDIR",
        "OS",
        "NUMBER_OF_PROCESSORS",
        "PROCESSOR_ARCHITECTURE",
        "LANG",
        "LC_ALL",
        "TERM",
        "DISPLAY",
    ];
    for key in safe_keys {
        if let Ok(val) = std::env::var(key) {
            insert_env_dedup(&mut env, &mut seen, key, val);
        }
    }

    let home_str = clean_home.to_string_lossy().to_string();
    let temp_str = clean_temp.to_string_lossy().to_string();
    let ca_str = ca_cert_path.to_string_lossy().to_string();

    insert_env_dedup(&mut env, &mut seen, "HOME", home_str.clone());
    insert_env_dedup(&mut env, &mut seen, "USERPROFILE", home_str);
    insert_env_dedup(
        &mut env,
        &mut seen,
        "APPDATA",
        clean_home.join("AppData").join("Roaming").to_string_lossy().to_string(),
    );
    insert_env_dedup(
        &mut env,
        &mut seen,
        "LOCALAPPDATA",
        clean_home.join("AppData").join("Local").to_string_lossy().to_string(),
    );
    insert_env_dedup(
        &mut env,
        &mut seen,
        "XDG_CONFIG_HOME",
        clean_home.join(".config").to_string_lossy().to_string(),
    );
    insert_env_dedup(
        &mut env,
        &mut seen,
        "XDG_CACHE_HOME",
        clean_home.join(".cache").to_string_lossy().to_string(),
    );
    insert_env_dedup(
        &mut env,
        &mut seen,
        "XDG_DATA_HOME",
        clean_home.join(".local").join("share").to_string_lossy().to_string(),
    );
    insert_env_dedup(&mut env, &mut seen, "TEMP", temp_str.clone());
    insert_env_dedup(&mut env, &mut seen, "TMP", temp_str.clone());
    insert_env_dedup(&mut env, &mut seen, "TMPDIR", temp_str);

    for k in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "npm_config_proxy",
        "npm_config_https_proxy",
    ] {
        insert_env_dedup(&mut env, &mut seen, k, proxy_url.to_string());
    }
    #[cfg(not(target_os = "windows"))]
    for k in ["http_proxy", "https_proxy", "all_proxy", "no_proxy"] {
        let v = if k == "no_proxy" {
            String::new()
        } else {
            proxy_url.to_string()
        };
        insert_env_dedup(&mut env, &mut seen, k, v);
    }
    insert_env_dedup(&mut env, &mut seen, "NO_PROXY", String::new());
    insert_env_dedup(&mut env, &mut seen, "NODE_USE_ENV_PROXY", "1".into());

    for k in [
        "NODE_EXTRA_CA_CERTS",
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "npm_config_cafile",
    ] {
        insert_env_dedup(&mut env, &mut seen, k, ca_str.clone());
    }

    for (k, v) in extra_env {
        if is_reserved_proxy_env_key(k) {
            continue;
        }
        insert_env_dedup(&mut env, &mut seen, k, v.clone());
    }
    env
}

/// Fail-closed BatBadBut defense for Windows `.cmd`/`.bat` invocations via `cmd.exe`:
/// rejects shell metacharacters instead of attempting fragile cmd.exe escaping.
pub fn validate_cmd_batch_arg(arg: &str) -> Result<()> {
    if arg.chars().any(|c| {
        matches!(
            c,
            '\0' | '\r' | '\n' | '"' | '%' | '!' | '&' | '|' | '<' | '>' | '^'
        )
    }) {
        bail!("Batch/cmd.exe argument contains disallowed shell metacharacters");
    }
    Ok(())
}

/// Validates that a binary name inside `node_modules/.bin` is a single normal path segment.
pub fn validate_bin_name(name: &str) -> Result<()> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains(':') {
        bail!("Invalid binary name (path separators disallowed): {name}");
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => bail!("Invalid binary name (must be a single filename): {name}"),
    }
}

#[cfg(target_os = "windows")]
fn format_validated_cmd_token(arg: &str) -> Result<String> {
    validate_cmd_batch_arg(arg)?;
    if arg.is_empty() || arg.chars().any(|c| c.is_whitespace() || matches!(c, '(' | ')')) {
        Ok(format!("\"{arg}\""))
    } else {
        Ok(arg.to_string())
    }
}

fn spawn_command_cross_platform(cmd: &str, args: &[String]) -> Result<Command> {
    if cmd.contains('\0') || cmd.contains('\r') || cmd.contains('\n') {
        bail!("Executable path contains disallowed control characters");
    }
    #[cfg(target_os = "windows")]
    {
        if cmd.eq_ignore_ascii_case("npm")
            || cmd.to_ascii_lowercase().ends_with(".cmd")
            || cmd.to_ascii_lowercase().ends_with(".bat")
        {
            let comspec = std::env::var("ComSpec").unwrap_or_else(|_| "cmd.exe".to_string());
            let mut c = Command::new(comspec);
            let mut line = String::from("\"");
            line.push_str(&format_validated_cmd_token(cmd)?);
            for a in args {
                line.push(' ');
                line.push_str(&format_validated_cmd_token(a)?);
            }
            line.push('"');
            c.raw_arg("/d /s /c ").raw_arg(line);
            return Ok(c);
        }
    }
    let mut c = Command::new(cmd);
    c.args(args);
    Ok(c)
}

fn is_windows_reserved_stem(s: &str) -> bool {
    let stem = s.split('.').next().unwrap_or("");
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Collision-free (injective), case-insensitive-FS-safe path segment encoder.
/// Keeps clean lowercase ASCII `[a-z0-9._-]` readable (except leading/trailing dots and
/// Windows reserved device names) while `~XX`-escaping all other bytes (including `[A-Z]`
/// and `~` itself) so distinct labels like `1|2` vs `1_2`, `v1` vs `V1`, or `.` vs `..`
/// never collide on disk or escape a parent directory.
pub fn safe_path_segment(s: &str) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;

    if s.is_empty() {
        return "~e".to_string();
    }
    let bytes = s.as_bytes();
    let reserved = is_windows_reserved_stem(s);
    let mut out = String::with_capacity(bytes.len());
    for (i, &b) in bytes.iter().enumerate() {
        let is_edge_dot = b == b'.' && (i == 0 || i + 1 == bytes.len());
        let is_reserved_head = reserved && i == 0;
        let safe_literal = (b.is_ascii_lowercase()
            || b.is_ascii_digit()
            || b == b'.'
            || b == b'_'
            || b == b'-')
            && !is_edge_dot
            && !is_reserved_head;
        if safe_literal {
            out.push(b as char);
        } else {
            let _ = write!(out, "~{b:02x}");
        }
    }
    if out.len() > 80 {
        let digest = Sha256::digest(bytes);
        let mut prefix = out[..46].to_string();
        if prefix.ends_with('~') {
            prefix.pop();
        } else if prefix.len() >= 2 && prefix.as_bytes()[prefix.len() - 2] == b'~' {
            prefix.truncate(prefix.len() - 2);
        }
        prefix.push_str("~h");
        for b in &digest[..16] {
            let _ = write!(prefix, "{b:02x}");
        }
        prefix
    } else {
        out
    }
}

/// Validates that a fixture relative path stays strictly inside `work_dir` (no `..` or absolute paths).
fn resolve_contained_fixture(work_dir: &Path, rel_path: &str) -> Result<PathBuf> {
    let rel = Path::new(rel_path);
    if rel.is_absolute() {
        bail!("Fixture path must be relative: {rel_path}");
    }
    let mut out = work_dir.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => out.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("Fixture path escapes sandbox directory: {rel_path}");
            }
        }
    }
    Ok(out)
}

pub async fn run_clean_room_capture(
    profile: &TargetProfile,
    version_spec: &TargetVersionSpec,
    output_dir: &Path,
) -> Result<CaptureRunResult> {
    run_clean_room_capture_with_options(profile, version_spec, output_dir, CaptureOptions::default())
        .await
}

pub async fn run_clean_room_capture_with_hook(
    profile: &TargetProfile,
    version_spec: &TargetVersionSpec,
    output_dir: &Path,
    on_record: Option<OnRecordCallback>,
) -> Result<CaptureRunResult> {
    run_clean_room_capture_with_options(
        profile,
        version_spec,
        output_dir,
        CaptureOptions {
            on_record,
            ..Default::default()
        },
    )
    .await
}

static CAPTURE_DIR_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct CaptureLockGuard {
    _proc_guard: std::sync::MutexGuard<'static, ()>,
    _file: std::fs::File,
}

fn acquire_capture_lock(output_dir: &Path) -> Result<CaptureLockGuard> {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let proc_guard = loop {
        match CAPTURE_DIR_LOCK.try_lock() {
            Ok(g) => break g,
            Err(std::sync::TryLockError::Poisoned(p)) => break p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                if std::time::Instant::now() >= deadline {
                    bail!("Timed out waiting for in-process capture directory lock");
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    };
    crate::site::create_dir_all_durable(output_dir)?;
    let lock_file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(output_dir.join(".capture.lock"))?;
    loop {
        match lock_file.try_lock() {
            Ok(()) => {
                return Ok(CaptureLockGuard {
                    _proc_guard: proc_guard,
                    _file: lock_file,
                });
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                if std::time::Instant::now() >= deadline {
                    bail!("Timed out waiting for cross-process capture directory lock");
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
        }
    }
}

/// Serializes legacy capture relocation + directory creation across threads and processes
/// (`CAPTURE_DIR_LOCK` + `.capture.lock`):
/// - If `output_dir/<slug>/<ver>` is occupied by a legacy capture for a DIFFERENT `(app_slug, version)`
///   (e.g. legacy `1|2` at `1_2`), relocates it atomically before creating the fresh target dir.
/// - Syncs the target dir and all parent directories (`<slug>` and `output_dir`) on Unix.
pub fn prepare_capture_dir(
    output_dir: &Path,
    target_slug: &str,
    target_version: &str,
) -> Result<PathBuf> {
    let _lock = acquire_capture_lock(output_dir)?;
    let slug_safe = safe_path_segment(target_slug);
    let ver_safe = safe_path_segment(target_version);
    let slug_dir = output_dir.join(&slug_safe);
    let final_dir = slug_dir.join(&ver_safe);

    let manifest_path = final_dir.join("manifest.json");
    if let Ok(bytes) = std::fs::read(&manifest_path) {
        if let Ok(occ) = serde_json::from_slice::<CaptureManifest>(&bytes) {
            if occ.app_slug != target_slug || occ.version != target_version {
                let occ_slug = safe_path_segment(&occ.app_slug);
                let occ_ver = safe_path_segment(&occ.version);
                let mut dest = output_dir.join(&occ_slug).join(&occ_ver);
                if dest == final_dir || dest.exists() {
                    dest = output_dir.join(&occ_slug).join(format!(
                        "{occ_ver}~legacy-{}",
                        &Uuid::new_v4().simple().to_string()[..8]
                    ));
                }
                if let Some(parent) = dest.parent() {
                    crate::site::create_dir_all_durable(parent)?;
                }
                crate::site::durable_move_dir(&final_dir, &dest).with_context(|| {
                    format!(
                        "Failed to relocate legacy capture {} -> {}",
                        final_dir.display(),
                        dest.display()
                    )
                })?;
            }
        }
    }

    crate::site::create_dir_all_durable(&final_dir)?;
    crate::site::sync_parent_dir(&final_dir)?;
    crate::site::sync_parent_dir(&slug_dir)?;
    crate::site::sync_parent_dir(output_dir)?;
    Ok(final_dir)
}

/// Durably commits a capture manifest and preserves historical manifests so concurrent or
/// sequential recaptures never strand older reports (including bundled reports keyed only by
/// `capturedAt`):
/// 1. Archives any unarchived legacy `manifest.json` to `manifest-<prev_run_id>.json` (propagating errors).
/// 2. Writes this run's own immutable `manifest-<run_id>.json` durably before updating `manifest.json`.
/// 3. Atomically replaces `manifest.json` using crash-durable `atomic_write_file` and syncs parent dirs.
pub fn commit_capture_manifest(final_dir: &Path, manifest: &CaptureManifest) -> Result<PathBuf> {
    crate::site::create_dir_all_durable(final_dir)?;
    let manifest_path = final_dir.join("manifest.json");
    if manifest_path.exists() {
        let prev_bytes = std::fs::read(&manifest_path)
            .with_context(|| format!("Failed to read prior manifest {}", manifest_path.display()))?;
        if let Ok(prev_mf) = serde_json::from_slice::<CaptureManifest>(&prev_bytes) {
            let prev_id = safe_path_segment(&prev_mf.run_id);
            let archive_path = final_dir.join(format!("manifest-{prev_id}.json"));
            if !archive_path.exists() {
                crate::site::atomic_write_file(&archive_path, &prev_bytes)?;
            }
        }
    }

    let manifest_bytes = serde_json::to_string_pretty(manifest)?;
    let own_id = safe_path_segment(&manifest.run_id);
    let own_archive_path = final_dir.join(format!("manifest-{own_id}.json"));
    crate::site::atomic_write_file(&own_archive_path, manifest_bytes.as_bytes())?;
    crate::site::atomic_write_file(&manifest_path, manifest_bytes.as_bytes())?;

    // Sync the capture directory and its newly created slug/root parent directories on Unix.
    crate::site::sync_parent_dir(final_dir)?;
    if let Some(slug_dir) = final_dir.parent() {
        crate::site::sync_parent_dir(slug_dir)?;
        if let Some(captures_root) = slug_dir.parent() {
            crate::site::sync_parent_dir(captures_root)?;
        }
    }
    Ok(manifest_path)
}

pub async fn run_clean_room_capture_with_options(
    profile: &TargetProfile,
    version_spec: &TargetVersionSpec,
    output_dir: &Path,
    options: CaptureOptions,
) -> Result<CaptureRunResult> {
    let slug_safe = safe_path_segment(&profile.slug);
    let ver_safe = safe_path_segment(&version_spec.version);
    let run_id = format!("{slug_safe}-{ver_safe}-{}", &Uuid::new_v4().to_string()[..8]);

    let sandbox = TempDir::new().context("Failed to create clean-room sandbox directory")?;
    let root = sandbox.path();
    let install_dir = root.join("pkg");
    let clean_home = root.join("home");
    let clean_temp = root.join("tmp");
    let work_dir = root.join("work");
    let ca_cert_path = root.join("glassbox-ca.pem");

    for dir in [
        install_dir.clone(),
        clean_home.join("AppData").join("Roaming"),
        clean_home.join("AppData").join("Local"),
        clean_home.join(".config"),
        clean_home.join(".cache"),
        clean_home.join(".local").join("share"),
        clean_temp.clone(),
        work_dir.clone(),
    ] {
        fs::create_dir_all(&dir).await?;
    }

    let mut cancel_rx = options.cancel_rx;
    let mut stop_rx = options.stop_rx;
    let sandbox_mode = options.sandbox_mode;
    let sandbox_image = options
        .sandbox_image
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "alpine:3.20".to_string());

    // On Unix container mode, ensure UID 65532 inside the container can write to /work.
    #[cfg(unix)]
    if sandbox_mode != SandboxMode::Env {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&work_dir, std::fs::Permissions::from_mode(0o777))
            .with_context(|| format!("Failed to chmod container work dir {}", work_dir.display()))?;
    }

    // 1. Pre-install pinned npm package OUTSIDE the proxy in a clean env with --ignore-scripts.
    let mut resolved_command = version_spec.command.clone().unwrap_or_default();
    if let Some(ref pkg) = version_spec.npm_package {
        if pkg.trim().is_empty() || pkg.starts_with('-') {
            bail!("Invalid npm package specification: {pkg}");
        }
        println!("  Installing {pkg} into isolated sandbox...");
        fs::write(
            install_dir.join("package.json"),
            r#"{"name":"glassbox-target-sandbox","private":true}"#,
        )
        .await?;

        let install_args = vec![
            "install".into(),
            "--no-audit".into(),
            "--no-fund".into(),
            "--ignore-scripts".into(),
            "--".into(),
            pkg.clone(),
        ];
        let install_env = build_minimal_install_env(&clean_home, &clean_temp);
        let mut cmd = spawn_command_cross_platform("npm", &install_args)?;
        cmd.current_dir(&install_dir)
            .env_clear()
            .envs(&install_env)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());

        let (mut child, mut containment) =
            ProcessContainment::spawn_contained(&mut cmd).context("Failed to spawn npm install")?;

        // Drain npm stderr all the way to EOF (retaining only the last 16 KiB) so verbose
        // installs never hit EPIPE / ERROR_BROKEN_PIPE on a closed pipe.
        let mut stderr_task = child.stderr.take().map(|mut pipe| {
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt;
                const CAP: usize = 16 * 1024;
                let mut ring = std::collections::VecDeque::with_capacity(CAP);
                let mut chunk = [0u8; 4096];
                while let Ok(n) = pipe.read(&mut chunk).await {
                    if n == 0 {
                        break;
                    }
                    for &b in &chunk[..n] {
                        if ring.len() == CAP {
                            ring.pop_front();
                        }
                        ring.push_back(b);
                    }
                }
                ring.into_iter().collect::<Vec<u8>>()
            })
        });

        let install_status = if let Some(ref mut crx) = cancel_rx {
            if *crx.borrow() {
                containment.kill_all();
                let _ = child.kill().await;
                if let Some(t) = stderr_task.take() {
                    let _ = tokio::time::timeout(Duration::from_secs(1), t).await;
                }
                bail!("Capture cancelled during package installation");
            }
            tokio::select! {
                _ = crx.changed() => {
                    containment.kill_all();
                    let _ = child.kill().await;
                    if let Some(t) = stderr_task.take() {
                        let _ = tokio::time::timeout(Duration::from_secs(1), t).await;
                    }
                    bail!("Capture cancelled during package installation");
                }
                res = tokio::time::timeout(Duration::from_secs(180), child.wait()) => res
            }
        } else {
            tokio::time::timeout(Duration::from_secs(180), child.wait()).await
        };

        let status = match install_status {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                containment.kill_all();
                if let Some(t) = stderr_task.take() {
                    let _ = tokio::time::timeout(Duration::from_secs(1), t).await;
                }
                return Err(e.into());
            }
            Err(_) => {
                containment.kill_all();
                let _ = child.kill().await;
                if let Some(t) = stderr_task.take() {
                    let _ = tokio::time::timeout(Duration::from_secs(1), t).await;
                }
                bail!("npm install timed out after 180s");
            }
        };
        containment.kill_all();

        let err_bytes = if let Some(task) = stderr_task.take() {
            tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        if !status.success() {
            let stderr = String::from_utf8_lossy(&err_bytes);
            bail!(
                "Failed to install {pkg} (exit {:?}): {}",
                status.code(),
                stderr
                    .chars()
                    .rev()
                    .take(500)
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect::<String>()
            );
        }

        let default_bin = pkg
            .split('/')
            .next_back()
            .unwrap_or(pkg)
            .split('@')
            .next()
            .unwrap_or(pkg);
        let bin_name = version_spec.bin.as_deref().unwrap_or(default_bin);
        validate_bin_name(bin_name)?;
        let bin_ext = if cfg!(target_os = "windows") {
            ".cmd"
        } else {
            ""
        };
        resolved_command = install_dir
            .join("node_modules")
            .join(".bin")
            .join(format!("{bin_name}{bin_ext}"))
            .to_string_lossy()
            .to_string();
    }

    if resolved_command.is_empty() {
        bail!(
            "Version spec {} must specify either npmPackage or command",
            version_spec.version
        );
    }

    // 2. Prepare immutable generation spool file inside output_dir/<slug>/<ver>/ under the
    //    serialized capture directory lock (relocating any legacy capture for a different identity).
    let output_dir_owned = output_dir.to_path_buf();
    let slug_for_dir = profile.slug.clone();
    let ver_for_dir = version_spec.version.clone();
    let final_dir = tokio::task::spawn_blocking(move || {
        prepare_capture_dir(&output_dir_owned, &slug_for_dir, &ver_for_dir)
    })
    .await
    .context("Prepare capture directory task panicked")??;
    let records_file = format!("records-{run_id}.jsonl");
    let records_path = final_dir.join(&records_file);

    // Start high-speed Rust MITM proxy spooling directly to the immutable generation file.
    // Container mode binds non-loopback with per-run Proxy-Authorization and private-IP SSRF blocking.
    let (bind_addr, proxy_secret, required_proxy_auth, block_private_upstreams) =
        if sandbox_mode == SandboxMode::Env {
            (None, None, None, false)
        } else {
            use base64::Engine as _;
            let secret = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
            let auth = format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!("glassbox:{secret}"))
            );
            (
                Some(SocketAddr::from(([0, 0, 0, 0], 0))),
                Some(secret),
                Some(auth),
                true,
            )
        };
    let proxy = GlassboxMitmProxy::start(MitmProxyOptions {
        on_record: options.on_record,
        spool_path: Some(records_path.clone()),
        bind_addr,
        required_proxy_auth,
        block_private_upstreams,
        ..Default::default()
    })
    .await?;
    fs::write(&ca_cert_path, &proxy.ca.cert_pem).await?;
    let proxy_url = proxy.proxy_url();
    println!("  Clean-room MITM proxy listening on {proxy_url}");

    let tls_mode = if version_spec.electron {
        TlsMode::SpkiPinned
    } else {
        TlsMode::CaVerified
    };

    let env_map = build_clean_room_env(
        &clean_home,
        &clean_temp,
        &proxy_url,
        &ca_cert_path,
        &version_spec.env,
    );

    let ca_fp = proxy.ca.fingerprint_sha256.clone();
    let spki_pin = proxy.ca.chromium_spki_pin_list();
    let ctx = LaunchContext {
        resolved_command: &resolved_command,
        is_electron: version_spec.electron,
        work_dir: &work_dir,
        clean_home: &clean_home,
        ca_cert_path: &ca_cert_path,
        proxy_url: &proxy_url,
        proxy_port: proxy.port,
        spki_pin: &spki_pin,
        env_map: &env_map,
        extra_env: &version_spec.env,
        sandbox_mode,
        sandbox_image: &sandbox_image,
        proxy_secret: proxy_secret.as_deref(),
    };

    let mut scenario_results = Vec::with_capacity(profile.scenarios.len());
    let mut bypassed_set: BTreeSet<ProxyBypassEndpoint> = BTreeSet::new();
    for scenario in &profile.scenarios {
        if let Some(ref crx) = cancel_rx {
            if *crx.borrow() {
                let _ = proxy.stop().await;
                let _ = fs::remove_file(&records_path).await;
                bail!("Capture cancelled");
            }
        }
        match run_scenario(
            scenario,
            &ctx,
            &proxy,
            cancel_rx.as_mut(),
            stop_rx.as_mut(),
        )
        .await
        {
            Ok((summary, bypassed)) => {
                scenario_results.push(summary);
                for ep in bypassed {
                    bypassed_set.insert(ep);
                }
            }
            Err(e) => {
                let _ = proxy.stop().await;
                let _ = fs::remove_file(&records_path).await;
                return Err(e);
            }
        }
        if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            let _ = proxy.stop().await;
            let _ = fs::remove_file(&records_path).await;
            bail!("Capture cancelled");
        }
        if stop_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(750)).await;
    }

    let (records, truncated_records) = match proxy.stop_with_stats().await {
        Ok(res) => res,
        Err(e) => {
            let _ = fs::remove_file(&records_path).await;
            return Err(e);
        }
    };

    // Check cancellation directly via the watch receiver synchronously inside `spawn_blocking`
    // right before committing `manifest.json` (zero async watcher scheduling lag).
    if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
        let _ = fs::remove_file(&records_path).await;
        bail!("Capture cancelled");
    }

    // 3. Publish atomically by swapping manifest.json to point at the immutable generation file.
    // Prior manifests and record generations remain intact until the atomic rename commits.
    let total_request_bytes = records.iter().map(|r| r.request_body_bytes).sum();
    let (isolation_level, os_container) = match sandbox_mode {
        SandboxMode::Env => ("env_sandbox".to_string(), false),
        SandboxMode::Docker => ("docker_container".to_string(), true),
        SandboxMode::Podman => ("podman_container".to_string(), true),
    };
    let manifest = CaptureManifest {
        schema_version: "1.0".to_string(),
        run_id: run_id.clone(),
        app_slug: profile.slug.clone(),
        app_name: profile.name.clone(),
        app_kind: profile.kind,
        version: version_spec.version.clone(),
        captured_at: Utc::now().to_rfc3339(),
        platform: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        runtime: format!("rust-{}", env!("CARGO_PKG_VERSION")),
        proxy_backend: "builtin-rust-mitm".to_string(),
        tls_mode,
        clean_room: CleanRoomInfo {
            isolated_home: true,
            isolation_level,
            os_container,
            ca_fingerprint_sha256: ca_fp,
        },
        scenarios: scenario_results,
        total_requests: records.len(),
        total_request_bytes,
        records_file: records_file.clone(),
        truncated_records,
        bypassed_proxy_endpoints: bypassed_set.into_iter().collect(),
    };

    let final_dir_for_commit = final_dir.clone();
    let manifest_for_commit = manifest.clone();
    let cancel_for_commit = cancel_rx.clone();
    let commit_res = tokio::task::spawn_blocking(move || {
        if cancel_for_commit.as_ref().is_some_and(|rx| *rx.borrow()) {
            bail!("Capture cancelled");
        }
        commit_capture_manifest(&final_dir_for_commit, &manifest_for_commit)
    })
    .await
    .context("Manifest commit task panicked")?;
    let manifest_path = match commit_res {
        Ok(p) => p,
        Err(e) => {
            let _ = fs::remove_file(&records_path).await;
            return Err(e);
        }
    };

    Ok(CaptureRunResult {
        manifest,
        records,
        manifest_path,
        records_path,
    })
}

async fn wait_flag_true(rx: Option<&mut watch::Receiver<bool>>) {
    match rx {
        Some(r) => {
            if *r.borrow() {
                return;
            }
            // Only wake when the flag transitions to `true`; if the sender is dropped while
            // still `false`, pend forever instead of falsely signalling Stop/Cancel.
            if r.wait_for(|v| *v).await.is_err() {
                std::future::pending::<()>().await;
            }
        }
        None => std::future::pending::<()>().await,
    }
}

/// Drop guard ensuring daemon-managed Docker/Podman containers are force-removed even if the
/// scenario future is aborted or cancelled before reaching its async teardown block.
struct ContainerCleanupGuard {
    mode: SandboxMode,
    container_name: Option<String>,
}

impl ContainerCleanupGuard {
    fn new(mode: SandboxMode, container_name: Option<String>) -> Self {
        Self {
            mode,
            container_name,
        }
    }

    fn disarm(&mut self) {
        self.container_name = None;
    }
}

impl Drop for ContainerCleanupGuard {
    fn drop(&mut self) {
        if self.mode == SandboxMode::Env {
            return;
        }
        let Some(name) = self.container_name.take() else {
            return;
        };
        if let Ok(mut child) = std::process::Command::new(self.mode.as_str())
            .args(["rm", "-f", &name])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if let Ok(Some(_)) = child.try_wait() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Force-removes a daemon-managed container with a bounded timeout while concurrently draining
/// stderr so the pipe cannot fill. Returns `true` only when removal succeeded or the container
/// was already gone; returns `false` on real failures so the fallback Drop guard stays armed.
async fn force_remove_container(mode: SandboxMode, container_name: &str) -> bool {
    if mode == SandboxMode::Env {
        return true;
    }
    let mut rm = Command::new(mode.as_str());
    rm.args(["rm", "-f", container_name])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = match rm.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!(
                "[sandbox] warning: failed to spawn `{} rm -f {container_name}`: {e}",
                mode.as_str()
            );
            return false;
        }
    };
    let stderr_task = child.stderr.take().map(|mut pipe| {
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            const MAX_STDERR_BYTES: usize = 16 * 1024;
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                match pipe.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let remaining = MAX_STDERR_BYTES.saturating_sub(buf.len());
                        if remaining > 0 {
                            buf.extend_from_slice(&chunk[..n.min(remaining)]);
                        }
                    }
                }
            }
            String::from_utf8_lossy(&buf).trim().to_string()
        })
    });

    match tokio::time::timeout(Duration::from_secs(5), child.wait()).await {
        Ok(Ok(status)) => {
            let stderr = match stderr_task {
                Some(t) => tokio::time::timeout(Duration::from_millis(500), t)
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or_default(),
                None => String::new(),
            };
            if status.success() {
                return true;
            }
            let lower = stderr.to_ascii_lowercase();
            let name_lower = container_name.to_ascii_lowercase();
            let missing_container = lower.contains("no such container")
                || lower.contains("no container with name or id")
                || (lower.contains(&name_lower) && lower.contains("not found"));
            if missing_container {
                return true;
            }
            eprintln!(
                "[sandbox] warning: `{} rm -f {container_name}` failed (exit {:?}): {stderr}",
                mode.as_str(),
                status.code()
            );
            false
        }
        Ok(Err(e)) => {
            if let Some(t) = stderr_task {
                t.abort();
            }
            eprintln!(
                "[sandbox] warning: failed waiting on `{} rm -f {container_name}`: {e}",
                mode.as_str()
            );
            false
        }
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            if let Some(t) = stderr_task {
                t.abort();
            }
            eprintln!(
                "[sandbox] warning: `{} rm -f {container_name}` timed out after 5s",
                mode.as_str()
            );
            false
        }
    }
}

async fn run_scenario(
    scenario: &TargetScenarioSpec,
    ctx: &LaunchContext<'_>,
    proxy: &GlassboxMitmProxy,
    cancel_rx: Option<&mut watch::Receiver<bool>>,
    stop_rx: Option<&mut watch::Receiver<bool>>,
) -> Result<(ScenarioRunSummary, Vec<ProxyBypassEndpoint>)> {
    for (rel_path, content) in &scenario.fixture_files {
        let full = resolve_contained_fixture(ctx.work_dir, rel_path)?;
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).await?;
        }
        fs::write(&full, content).await?;
    }

    let cmd_str = scenario.command.as_deref().unwrap_or(ctx.resolved_command);
    let mut args = Vec::new();
    if ctx.is_electron && ctx.sandbox_mode == SandboxMode::Env {
        args.push(format!("--proxy-server={}", ctx.proxy_url));
        args.push("--proxy-bypass-list=<-loopback>".to_string());
        args.push("--disable-quic".to_string());
        args.push(format!("--ignore-certificate-errors-spki-list={}", ctx.spki_pin));
        args.push(format!(
            "--user-data-dir={}",
            ctx.clean_home.join("electron-profile").to_string_lossy()
        ));
    }
    args.extend(scenario.args.clone());

    let display_bin = Path::new(cmd_str)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| cmd_str.to_string());
    let display_cmd = format!("{display_bin} {}", args.join(" ")).trim().to_string();

    proxy.set_scenario(scenario.name.clone());
    println!("  Running scenario \"{}\": {display_cmd}", scenario.name);

    let started_at = Utc::now().to_rfc3339();
    let start_instant = Instant::now();
    let timeout = Duration::from_millis(scenario.timeout_ms.unwrap_or(30_000));
    let container_name = (ctx.sandbox_mode != SandboxMode::Env)
        .then(|| format!("glassbox-{}", &Uuid::new_v4().simple().to_string()[..16]));

    let mut cmd = if ctx.sandbox_mode == SandboxMode::Env {
        let mut c = spawn_command_cross_platform(cmd_str, &args)?;
        c.current_dir(ctx.work_dir)
            .env_clear()
            .envs(ctx.env_map)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        c
    } else {
        let runtime_bin = ctx.sandbox_mode.as_str();
        let container_args = build_container_run_args(
            ctx.sandbox_mode,
            ctx.sandbox_image,
            ctx.ca_cert_path,
            ctx.work_dir,
            ctx.proxy_port,
            container_name.as_deref().unwrap_or("glassbox-run"),
            ctx.proxy_secret,
            ctx.extra_env,
            cmd_str,
            &args,
        )?;
        let mut c = Command::new(runtime_bin);
        c.args(&container_args)
            .current_dir(ctx.work_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        c
    };

    let (mut child, mut containment) = ProcessContainment::spawn_contained(&mut cmd)
        .with_context(|| format!("Failed to spawn scenario command: {cmd_str}"))?;
    let mut container_guard = ContainerCleanupGuard::new(ctx.sandbox_mode, container_name.clone());

    let root_pid = child.id();
    proxy.attributor.set_root_hint(RootProcessHint {
        pid: root_pid,
        name: Some(display_bin),
    });

    // Observe direct non-proxy TCP/UDP connections made by the target process tree in env mode.
    let bypass_watcher = if ctx.sandbox_mode == SandboxMode::Env {
        root_pid.map(|pid| ProxyBypassWatcher::start(pid, ctx.proxy_port))
    } else {
        None
    };

    let mut timed_out = false;
    let mut cancelled = false;
    let mut user_stopped = false;
    let exit_code = if scenario.interactive {
        tokio::select! {
            biased;
            _ = wait_flag_true(cancel_rx) => {
                cancelled = true;
                None
            }
            _ = wait_flag_true(stop_rx) => {
                user_stopped = true;
                None
            }
            res = child.wait() => {
                match res {
                    Ok(status) => status.code(),
                    Err(_) => Some(-1),
                }
            }
        }
    } else if let Some(hold_ms) = scenario.idle_hold_ms {
        let hold_dur = Duration::from_millis(hold_ms);
        let wait_fut = async {
            // Even if the launcher exits early after spawning a detached GUI child,
            // keep the Job Object alive for the full hold duration so traffic is captured.
            let res = tokio::time::timeout(hold_dur, child.wait()).await;
            match res {
                Ok(Ok(status)) => {
                    let remaining = hold_dur.saturating_sub(start_instant.elapsed());
                    if !remaining.is_zero() {
                        tokio::time::sleep(remaining).await;
                    }
                    status.code()
                }
                Ok(Err(_)) => Some(-1),
                Err(_) => Some(0),
            }
        };
        tokio::select! {
            biased;
            _ = wait_flag_true(cancel_rx) => {
                cancelled = true;
                None
            }
            _ = wait_flag_true(stop_rx) => {
                user_stopped = true;
                None
            }
            code = wait_fut => code
        }
    } else {
        tokio::select! {
            biased;
            _ = wait_flag_true(cancel_rx) => {
                cancelled = true;
                None
            }
            _ = wait_flag_true(stop_rx) => {
                user_stopped = true;
                None
            }
            res = tokio::time::timeout(timeout, child.wait()) => {
                match res {
                    Ok(Ok(status)) => status.code(),
                    Ok(Err(_)) => Some(-1),
                    Err(_) => {
                        timed_out = true;
                        None
                    }
                }
            }
        }
    };

    let bypassed = if let Some(watcher) = bypass_watcher {
        watcher.stop().await
    } else {
        Vec::new()
    };

    // Always reap the entire local process tree AND force-remove any daemon-managed container.
    containment.kill_all();
    let _ = child.kill().await;
    let _ = child.wait().await;
    let container_cleaned = if let Some(ref cname) = container_name {
        force_remove_container(ctx.sandbox_mode, cname).await
    } else {
        true
    };
    if container_cleaned {
        container_guard.disarm();
    }

    if cancelled {
        bail!("Capture cancelled");
    }

    Ok((
        ScenarioRunSummary {
            name: scenario.name.clone(),
            command: display_cmd,
            started_at,
            duration_ms: start_instant.elapsed().as_millis() as u64,
            exit_code,
            timed_out,
            user_stopped,
        },
        bypassed,
    ))
}
