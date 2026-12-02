use crate::types::ProxyBypassEndpoint;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Determines whether a remote socket endpoint represents direct outbound traffic that bypassed
/// the local Glassbox MITM proxy.
///
/// - Ignores port 0 (unbound/listening sockets).
/// - Ignores loopback and unspecified addresses (including the Glassbox proxy itself and local IPC).
/// - Ignores standard UDP port 53 (OS DNS stub resolver) to avoid false positives; catches UDP/443
///   (QUIC/HTTP3), DoT (TCP/853), raw TCP/TLS, and non-DNS UDP endpoints.
pub fn is_bypass_destination(
    ip: IpAddr,
    remote_port: u16,
    protocol: &str,
    _proxy_port: u16,
) -> bool {
    if remote_port == 0 {
        return false;
    }
    let is_local = match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified() || v4.is_multicast(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6
                    .to_ipv4_mapped()
                    .map(|v4| v4.is_loopback() || v4.is_unspecified() || v4.is_multicast())
                    .unwrap_or(false)
        }
    };
    if is_local {
        return false;
    }
    if protocol.eq_ignore_ascii_case("udp") && remote_port == 53 {
        return false;
    }
    true
}

fn format_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                mapped.to_string()
            } else {
                v6.to_string()
            }
        }
    }
}

/// Passive OS socket-table observer scoped strictly to the target process tree (`root_pid` and
/// its descendants). Detects outbound TCP/UDP connections made directly to external hosts without
/// going through Glassbox's loopback MITM proxy.
pub struct ProxyBypassWatcher {
    stop_tx: Option<watch::Sender<bool>>,
    task: Option<JoinHandle<()>>,
    found: Arc<Mutex<BTreeSet<ProxyBypassEndpoint>>>,
}

impl ProxyBypassWatcher {
    pub fn start(root_pid: u32, proxy_port: u16) -> Self {
        let found: Arc<Mutex<BTreeSet<ProxyBypassEndpoint>>> =
            Arc::new(Mutex::new(BTreeSet::new()));
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let found_bg = Arc::clone(&found);

        let task = tokio::spawn(async move {
            let mut tracked_pids: HashSet<u32> = HashSet::new();
            tracked_pids.insert(root_pid);
            let mut name_cache: HashMap<u32, String> = HashMap::new();

            loop {
                let mut pids_snapshot = tracked_pids.clone();
                let mut cache_snapshot = name_cache.clone();
                let scan = tokio::task::spawn_blocking(move || {
                    expand_pid_tree(root_pid, &mut pids_snapshot);
                    let hits = scan_bypassed_sockets(&pids_snapshot, proxy_port, &mut cache_snapshot);
                    (pids_snapshot, cache_snapshot, hits)
                })
                .await;

                if let Ok((next_pids, next_cache, hits)) = scan {
                    tracked_pids = next_pids;
                    name_cache = next_cache;
                    if !hits.is_empty() {
                        if let Ok(mut guard) = found_bg.lock() {
                            for ep in hits {
                                if guard.len() < 256 {
                                    guard.insert(ep);
                                }
                            }
                        }
                    }
                }

                if *stop_rx.borrow() {
                    break;
                }
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                }
            }
        });

        Self {
            stop_tx: Some(stop_tx),
            task: Some(task),
            found,
        }
    }

    pub async fn stop(mut self) -> Vec<ProxyBypassEndpoint> {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(mut handle) = self.task.take() {
            if tokio::time::timeout(Duration::from_millis(500), &mut handle)
                .await
                .is_err()
            {
                handle.abort();
                let _ = handle.await;
            }
        }
        self.found
            .lock()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default()
    }
}

#[cfg(target_os = "windows")]
fn expand_pid_tree(root_pid: u32, tracked: &mut HashSet<u32>) {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    tracked.insert(root_pid);
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return;
    }

    let mut pairs: Vec<(u32, u32)> = Vec::new();
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            pairs.push((entry.th32ProcessID, entry.th32ParentProcessID));
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };

    let mut changed = true;
    while changed {
        changed = false;
        for &(pid, ppid) in &pairs {
            if pid > 0 && tracked.contains(&ppid) && tracked.insert(pid) {
                changed = true;
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn query_proc_name_cached(pid: u32, cache: &mut HashMap<u32, String>) -> Option<String> {
    if let Some(name) = cache.get(&pid) {
        return Some(name.clone());
    }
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
    cache.insert(pid, base.clone());
    Some(base)
}

#[cfg(target_os = "windows")]
fn scan_bypassed_sockets(
    tracked: &HashSet<u32>,
    proxy_port: u16,
    name_cache: &mut HashMap<u32, String>,
) -> Vec<ProxyBypassEndpoint> {
    use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    let mut out = Vec::new();
    let self_pid = std::process::id();

    // 1. IPv4 TCP connections owned by tracked PIDs
    let mut size: u32 = 0;
    let st = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_CONNECTIONS,
            0,
        )
    };
    if st == ERROR_INSUFFICIENT_BUFFER && size > 0 {
        let mut buf = vec![0u8; (size as usize) + 4096];
        let mut buf_len = buf.len() as u32;
        let st2 = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut _,
                &mut buf_len,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        };
        if st2 == 0 {
            let table = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
            let count = unsafe { (*table).dwNumEntries as usize };
            let rows_ptr = unsafe { (*table).table.as_ptr() };
            let max_rows = (buf_len as usize).saturating_sub(std::mem::size_of::<u32>())
                / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
            for i in 0..count.min(max_rows) {
                let row = unsafe { &*rows_ptr.add(i) };
                let pid = row.dwOwningPid;
                if pid == 0 || pid == self_pid || !tracked.contains(&pid) {
                    continue;
                }
                let remote_ip = IpAddr::V4(Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()));
                let remote_port = u16::from_be((row.dwRemotePort & 0xffff) as u16);
                if is_bypass_destination(remote_ip, remote_port, "tcp", proxy_port) {
                    out.push(ProxyBypassEndpoint {
                        protocol: "tcp".to_string(),
                        remote_addr: format_ip(remote_ip),
                        remote_port,
                        process_name: query_proc_name_cached(pid, name_cache),
                        pid: Some(pid),
                    });
                }
            }
        }
    }

    // 2. IPv6 TCP connections owned by tracked PIDs
    let mut size6: u32 = 0;
    let st6 = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size6,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_CONNECTIONS,
            0,
        )
    };
    if st6 == ERROR_INSUFFICIENT_BUFFER && size6 > 0 {
        let mut buf = vec![0u8; (size6 as usize) + 4096];
        let mut buf_len = buf.len() as u32;
        let st6_2 = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut _,
                &mut buf_len,
                0,
                AF_INET6 as u32,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        };
        if st6_2 == 0 {
            let table = buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID;
            let count = unsafe { (*table).dwNumEntries as usize };
            let rows_ptr = unsafe { (*table).table.as_ptr() };
            let max_rows = (buf_len as usize).saturating_sub(std::mem::size_of::<u32>())
                / std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
            for i in 0..count.min(max_rows) {
                let row = unsafe { &*rows_ptr.add(i) };
                let pid = row.dwOwningPid;
                if pid == 0 || pid == self_pid || !tracked.contains(&pid) {
                    continue;
                }
                let remote_ip = IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr));
                let remote_port = u16::from_be((row.dwRemotePort & 0xffff) as u16);
                if is_bypass_destination(remote_ip, remote_port, "tcp", proxy_port) {
                    out.push(ProxyBypassEndpoint {
                        protocol: "tcp".to_string(),
                        remote_addr: format_ip(remote_ip),
                        remote_port,
                        process_name: query_proc_name_cached(pid, name_cache),
                        pid: Some(pid),
                    });
                }
            }
        }
    }

    out
}

#[cfg(target_os = "linux")]
fn expand_pid_tree(root_pid: u32, tracked: &mut HashSet<u32>) {
    tracked.insert(root_pid);
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return;
    };
    let mut pairs = Vec::new();
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) {
            if let Some(rparen) = stat.rfind(')') {
                let after = stat[rparen + 1..].split_whitespace().collect::<Vec<_>>();
                if let Some(ppid) = after.get(1).and_then(|s| s.parse::<u32>().ok()) {
                    pairs.push((pid, ppid));
                }
            }
        }
    }
    let mut changed = true;
    while changed {
        changed = false;
        for &(pid, ppid) in &pairs {
            if pid > 0 && tracked.contains(&ppid) && tracked.insert(pid) {
                changed = true;
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn parse_proc_ipv4(hex_addr: &str) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = hex_addr.split_once(':')?;
    let raw_ip = u32::from_str_radix(ip_hex, 16).ok()?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    // /proc/net/{tcp,udp} stores IPv4 in host-endian hex of network-order u32.
    let ip = IpAddr::V4(Ipv4Addr::from(raw_ip.to_le_bytes()));
    Some((ip, port))
}

#[cfg(target_os = "linux")]
fn parse_proc_ipv6(hex_addr: &str) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = hex_addr.split_once(':')?;
    if ip_hex.len() != 32 {
        return None;
    }
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let mut bytes = [0u8; 16];
    for word in 0..4 {
        let chunk = u32::from_str_radix(&ip_hex[word * 8..(word + 1) * 8], 16).ok()?;
        bytes[word * 4..(word + 1) * 4].copy_from_slice(&chunk.to_le_bytes());
    }
    Some((IpAddr::V6(Ipv6Addr::from(bytes)), port))
}

#[cfg(target_os = "linux")]
fn scan_bypassed_sockets(
    tracked: &HashSet<u32>,
    proxy_port: u16,
    name_cache: &mut HashMap<u32, String>,
) -> Vec<ProxyBypassEndpoint> {
    let self_pid = std::process::id();
    let mut inode_to_pid: HashMap<String, u32> = HashMap::new();
    for &pid in tracked {
        if pid == 0 || pid == self_pid {
            continue;
        }
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(link) = std::fs::read_link(fd.path()) {
                let s = link.to_string_lossy();
                if let Some(inode) = s.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']')) {
                    inode_to_pid.insert(inode.to_string(), pid);
                }
            }
        }
    }
    if inode_to_pid.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::new();
    let tables: [(&str, &str, bool); 4] = [
        ("/proc/net/tcp", "tcp", false),
        ("/proc/net/tcp6", "tcp", true),
        ("/proc/net/udp", "udp", false),
        ("/proc/net/udp6", "udp", true),
    ];
    for (path, proto, is_v6) in tables {
        let Ok(content) = std::fs::read_to_string(path) else {
            continue;
        };
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 {
                continue;
            }
            let Some(&pid) = inode_to_pid.get(cols[9]) else {
                continue;
            };
            // For TCP, ignore LISTEN (0A).
            if proto == "tcp" && cols[3] == "0A" {
                continue;
            }
            let parsed = if is_v6 {
                parse_proc_ipv6(cols[2])
            } else {
                parse_proc_ipv4(cols[2])
            };
            if let Some((ip, port)) = parsed {
                if is_bypass_destination(ip, port, proto, proxy_port) {
                    let pname = name_cache.get(&pid).cloned().or_else(|| {
                        let c = std::fs::read_to_string(format!("/proc/{pid}/comm"))
                            .ok()
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())?;
                        name_cache.insert(pid, c.clone());
                        Some(c)
                    });
                    out.push(ProxyBypassEndpoint {
                        protocol: proto.to_string(),
                        remote_addr: format_ip(ip),
                        remote_port: port,
                        process_name: pname,
                        pid: Some(pid),
                    });
                }
            }
        }
    }
    out
}

#[cfg(all(not(target_os = "windows"), not(target_os = "linux")))]
fn expand_pid_tree(root_pid: u32, tracked: &mut HashSet<u32>) {
    tracked.insert(root_pid);
    let Ok(out) = std::process::Command::new("ps")
        .args(["-eo", "pid=,ppid="])
        .output()
    else {
        return;
    };
    let mut pairs = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.split_whitespace();
        if let (Some(p), Some(pp)) = (
            parts.next().and_then(|s| s.parse::<u32>().ok()),
            parts.next().and_then(|s| s.parse::<u32>().ok()),
        ) {
            pairs.push((p, pp));
        }
    }
    let mut changed = true;
    while changed {
        changed = false;
        for &(pid, ppid) in &pairs {
            if pid > 0 && tracked.contains(&ppid) && tracked.insert(pid) {
                changed = true;
            }
        }
    }
}

#[cfg(all(not(target_os = "windows"), not(target_os = "linux")))]
fn scan_bypassed_sockets(
    tracked: &HashSet<u32>,
    proxy_port: u16,
    name_cache: &mut HashMap<u32, String>,
) -> Vec<ProxyBypassEndpoint> {
    let self_pid = std::process::id();
    let pid_list: Vec<String> = tracked
        .iter()
        .copied()
        .filter(|&p| p > 0 && p != self_pid)
        .map(|p| p.to_string())
        .collect();
    if pid_list.is_empty() {
        return Vec::new();
    }
    let Ok(output) = std::process::Command::new("lsof")
        .args(["-nP", "-a", "-p", &pid_list.join(","), "-i", "TCP", "-i", "UDP"])
        .output()
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 9 {
            continue;
        }
        let Ok(pid) = cols[1].parse::<u32>() else {
            continue;
        };
        let proto = cols[7].to_ascii_lowercase();
        if proto != "tcp" && proto != "udp" {
            continue;
        }
        let name_field = cols[8];
        let Some((_, remote)) = name_field.split_once("->") else {
            continue;
        };
        let (addr_str, port_str) = if let Some(rest) = remote.strip_prefix('[') {
            let Some((h, p)) = rest.split_once("]:") else {
                continue;
            };
            (h, p)
        } else {
            let Some((h, p)) = remote.rsplit_once(':') else {
                continue;
            };
            (h, p)
        };
        let Ok(ip) = addr_str.parse::<IpAddr>() else {
            continue;
        };
        let Ok(port) = port_str.parse::<u16>() else {
            continue;
        };
        if is_bypass_destination(ip, port, &proto, proxy_port) {
            let pname = cols[0].to_string();
            name_cache.insert(pid, pname.clone());
            out.push(ProxyBypassEndpoint {
                protocol: proto,
                remote_addr: format_ip(ip),
                remote_port: port,
                process_name: Some(pname),
                pid: Some(pid),
            });
        }
    }
    out
}
