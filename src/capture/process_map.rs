use crate::types::ProcessAttribution;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

#[derive(Debug, Clone, Default)]
pub struct RootProcessHint {
    pub pid: Option<u32>,
    pub name: Option<String>,
}

struct SocketSnapshot {
    captured_at: Instant,
    /// Maps (local_client_port, remote_proxy_port) -> owning PID for loopback IPv4 TCP sockets.
    entries: HashMap<(u16, u16), u32>,
}

/// Resolves the local OS process owning a loopback TCP client port connected to our proxy.
/// Coalesces concurrent refreshes under a single snapshot mutex (150ms TTL) and caps blocking
/// workers via a semaphore so bursts never starve the Tokio pool or stall socket acceptance.
pub struct ProcessAttributor {
    root_hint: RwLock<RootProcessHint>,
    pid_name_cache: RwLock<HashMap<u32, String>>,
    snapshot: Mutex<Option<SocketSnapshot>>,
    lookup_permits: Arc<Semaphore>,
}

impl Default for ProcessAttributor {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessAttributor {
    pub fn new() -> Self {
        Self {
            root_hint: RwLock::new(RootProcessHint::default()),
            pid_name_cache: RwLock::new(HashMap::new()),
            snapshot: Mutex::new(None),
            lookup_permits: Arc::new(Semaphore::new(4)),
        }
    }

    pub fn set_root_hint(&self, hint: RootProcessHint) {
        if let Ok(mut guard) = self.root_hint.write() {
            *guard = hint;
        }
    }

    /// Bounded async attribution offloaded to Tokio's blocking pool.
    /// Moves the owned permit into `spawn_blocking` so cancelling the outer future cannot release
    /// a permit while the OS blocking scan is still running.
    pub async fn resolve_client_port(
        self: &Arc<Self>,
        client_port: u16,
        proxy_port: u16,
    ) -> ProcessAttribution {
        let permit = match Arc::clone(&self.lookup_permits).acquire_owned().await {
            Ok(p) => p,
            Err(_) => {
                return ProcessAttribution {
                    pid: None,
                    name: None,
                    source: "unknown".to_string(),
                }
            }
        };
        let this = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            this.resolve_client_port_sync(client_port, proxy_port)
        })
        .await
        .unwrap_or_else(|_| ProcessAttribution {
            pid: None,
            name: None,
            source: "unknown".to_string(),
        })
    }

    pub fn resolve_client_port_sync(
        &self,
        client_port: u16,
        proxy_port: u16,
    ) -> ProcessAttribution {
        let hint = self
            .root_hint
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();

        if let Some(pid) = self.lookup_pid_coalesced(client_port, proxy_port) {
            let name = self.lookup_process_name(pid).or(hint.name);
            return ProcessAttribution {
                pid: Some(pid),
                name,
                source: "socket_table".to_string(),
            };
        }

        if hint.pid.is_some() || hint.name.is_some() {
            return ProcessAttribution {
                pid: hint.pid,
                name: hint.name,
                source: "spawned_root".to_string(),
            };
        }

        ProcessAttribution {
            pid: None,
            name: None,
            source: "unknown".to_string(),
        }
    }

    /// Holds the snapshot mutex across refresh so concurrent misses coalesce into one OS scan.
    fn lookup_pid_coalesced(&self, client_port: u16, proxy_port: u16) -> Option<u32> {
        let key = (client_port, proxy_port);
        let Ok(mut guard) = self.snapshot.lock() else {
            return None;
        };

        if let Some(ref snap) = *guard {
            if snap.captured_at.elapsed() < Duration::from_millis(150) {
                if let Some(&pid) = snap.entries.get(&key) {
                    return Some(pid);
                }
                // Snapshot is fresh (<30ms): port likely belongs to a very short-lived socket
                // or non-IPv4 client; avoid rescanning immediately on bursts.
                if snap.captured_at.elapsed() < Duration::from_millis(30) {
                    return None;
                }
            }
        }

        let fresh = build_loopback_socket_index(proxy_port);
        let found = fresh.get(&key).copied();
        *guard = Some(SocketSnapshot {
            captured_at: Instant::now(),
            entries: fresh,
        });
        found
    }

    fn lookup_process_name(&self, pid: u32) -> Option<String> {
        if let Ok(cache) = self.pid_name_cache.read() {
            if let Some(name) = cache.get(&pid) {
                return Some(name.clone());
            }
        }
        let name = query_process_name_native(pid)?;
        if let Ok(mut cache) = self.pid_name_cache.write() {
            cache.insert(pid, name.clone());
        }
        Some(name)
    }
}

#[cfg(target_os = "windows")]
fn build_loopback_socket_index(proxy_port: u16) -> HashMap<(u16, u16), u32> {
    use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let mut map = HashMap::new();
    let self_pid = std::process::id();
    let loopback_ipv4 = u32::from_ne_bytes([127, 0, 0, 1]);
    let want_remote_be = proxy_port.to_be() as u32;

    let mut size: u32 = 0;
    let status = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if status != ERROR_INSUFFICIENT_BUFFER || size == 0 {
        return map;
    }

    let mut buf = vec![0u8; (size as usize) + 4096];
    let mut buf_len = buf.len() as u32;
    let status = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut _,
            &mut buf_len,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if status != 0 {
        return map;
    }

    let table = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
    let count = unsafe { (*table).dwNumEntries as usize };
    let rows_ptr = unsafe { (*table).table.as_ptr() };
    let max_rows = (buf_len as usize).saturating_sub(std::mem::size_of::<u32>())
        / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
    let safe_count = count.min(max_rows);

    for i in 0..safe_count {
        let row = unsafe { &*rows_ptr.add(i) };
        let remote_be = row.dwRemotePort & 0xffff;
        if row.dwLocalAddr == loopback_ipv4
            && row.dwRemoteAddr == loopback_ipv4
            && remote_be == want_remote_be
            && row.dwOwningPid > 0
            && row.dwOwningPid != self_pid
        {
            let local_port = u16::from_be((row.dwLocalPort & 0xffff) as u16);
            map.insert((local_port, proxy_port), row.dwOwningPid);
        }
    }
    map
}

#[cfg(target_os = "windows")]
fn query_process_name_native(pid: u32) -> Option<String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }

    let mut buf = [0u16; 512];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
    unsafe { CloseHandle(handle) };
    if ok == 0 || len == 0 {
        return None;
    }

    let full = String::from_utf16_lossy(&buf[..len as usize]);
    let base = std::path::Path::new(&full)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or(full);
    Some(base)
}

#[cfg(not(target_os = "windows"))]
fn build_loopback_socket_index(proxy_port: u16) -> HashMap<(u16, u16), u32> {
    let mut map = HashMap::new();
    let self_pid = std::process::id();

    #[cfg(target_os = "linux")]
    {
        if let Ok(content) = std::fs::read_to_string("/proc/net/tcp") {
            let remote_hex = format!("0100007F:{proxy_port:04X}");
            let mut inode_to_port = HashMap::new();
            for line in content.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 10 && cols[2] == remote_hex && cols[1].starts_with("0100007F:") {
                    if let Ok(port) = u16::from_str_radix(&cols[1][9..], 16) {
                        inode_to_port.insert(format!("socket:[{}]", cols[9]), port);
                    }
                }
            }
            if !inode_to_port.is_empty() {
                if let Ok(entries) = std::fs::read_dir("/proc") {
                    for entry in entries.flatten() {
                        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                            continue;
                        };
                        if pid == self_pid {
                            continue;
                        }
                        if let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) {
                            for fd in fds.flatten() {
                                if let Ok(link) = std::fs::read_link(fd.path()) {
                                    if let Some(&port) =
                                        inode_to_port.get(link.to_string_lossy().as_ref())
                                    {
                                        map.insert((port, proxy_port), pid);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (proxy_port, self_pid);
    }

    map
}

#[cfg(not(target_os = "windows"))]
fn query_process_name_native(pid: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(comm) = std::fs::read_to_string(format!("/proc/{pid}/comm")) {
            let trimmed = comm.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    let out = std::process::Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "comm="])
        .output()
        .ok()?;
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}
