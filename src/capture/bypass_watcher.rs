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
/// - Ignores loopback, unspecified, and multicast addresses (including the Glassbox proxy itself).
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

/// Tracks active target processes keyed by `pid -> birth_token` so recycled PIDs from unrelated
/// processes are never confused with exited target processes.
#[derive(Default, Clone)]
struct TrackedTree {
    /// Active PIDs currently belonging to the target process tree and their creation timestamp token.
    pids: HashMap<u32, u64>,
    /// Cached executable names keyed by `(pid, birth_token)` so PID reuse never returns stale names.
    names: HashMap<(u32, u64), String>,
}

/// Passive OS socket-table observer scoped strictly to the live target process tree (`root_pid`
/// and its descendants, verified by process birth timestamp to prevent PID-reuse misattribution).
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
            let mut tree = TrackedTree::default();
            let root_birth = tokio::task::spawn_blocking(move || query_pid_birth(root_pid))
                .await
                .ok()
                .flatten();
            if let Some(birth) = root_birth {
                tree.pids.insert(root_pid, birth);
            }

            loop {
                let mut tree_snap = tree.clone();
                let scan = tokio::task::spawn_blocking(move || {
                    refresh_pid_tree(root_pid, root_birth, &mut tree_snap);
                    let hits = scan_bypassed_sockets(&mut tree_snap, proxy_port);
                    (tree_snap, hits)
                })
                .await;

                if let Ok((next_tree, hits)) = scan {
                    tree = next_tree;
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
fn query_pid_birth(pid: u32) -> Option<u64> {
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut create: FILETIME = unsafe { std::mem::zeroed() };
    let mut exit: FILETIME = unsafe { std::mem::zeroed() };
    let mut kernel: FILETIME = unsafe { std::mem::zeroed() };
    let mut user: FILETIME = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetProcessTimes(handle, &mut create, &mut exit, &mut kernel, &mut user) };
    unsafe { CloseHandle(handle) };
    if ok == 0 {
        return None;
    }
    Some(((create.dwHighDateTime as u64) << 32) | (create.dwLowDateTime as u64))
}

#[cfg(target_os = "windows")]
fn refresh_pid_tree(root_pid: u32, root_birth: Option<u64>, tree: &mut TrackedTree) {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return;
    }

    let mut live_pairs: Vec<(u32, u32)> = Vec::new();
    let mut live_set: HashSet<u32> = HashSet::new();
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            live_pairs.push((entry.th32ProcessID, entry.th32ParentProcessID));
            live_set.insert(entry.th32ProcessID);
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };

    // Retire dead or PID-reused entries before expanding new children.
    tree.pids.retain(|&pid, &mut expected_birth| {
        if !live_set.contains(&pid) {
            return false;
        }
        query_pid_birth(pid) == Some(expected_birth)
    });
    if let Some(rb) = root_birth {
        if live_set.contains(&root_pid) && query_pid_birth(root_pid) == Some(rb) {
            tree.pids.insert(root_pid, rb);
        }
    }

    let mut changed = true;
    while changed {
        changed = false;
        for &(pid, ppid) in &live_pairs {
            if pid == 0 || tree.pids.contains_key(&pid) {
                continue;
            }
            if let Some(&parent_birth) = tree.pids.get(&ppid) {
                if let Some(child_birth) = query_pid_birth(pid) {
                    // Guard against PID reuse: child cannot predate its tracked parent.
                    if child_birth >= parent_birth {
                        tree.pids.insert(pid, child_birth);
                        changed = true;
                    }
                }
            }
        }
    }

    tree.names
        .retain(|&(pid, birth), _| tree.pids.get(&pid) == Some(&birth));
}

#[cfg(target_os = "windows")]
fn query_proc_name_cached(pid: u32, birth: u64, tree: &mut TrackedTree) -> Option<String> {
    if let Some(name) = tree.names.get(&(pid, birth)) {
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
    tree.names.insert((pid, birth), base.clone());
    Some(base)
}

#[cfg(target_os = "windows")]
fn scan_bypassed_sockets(tree: &mut TrackedTree, proxy_port: u16) -> Vec<ProxyBypassEndpoint> {
    use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_LISTEN, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    if tree.pids.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let self_pid = std::process::id();
    let mut listening_ports: HashSet<(u32, u16)> = HashSet::new();
    let mut candidates: Vec<(u32, u64, u16, IpAddr, u16)> = Vec::new();

    // 1. IPv4 TCP table (aligned u64 backing buffer avoids unaligned pointer cast UB).
    let mut size: u32 = 0;
    let st = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if st == ERROR_INSUFFICIENT_BUFFER && size > 0 {
        let words = ((size as usize) + 4096).div_ceil(8);
        let mut buf = vec![0u64; words];
        let mut buf_len = (buf.len() * 8) as u32;
        let st2 = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut _,
                &mut buf_len,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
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
                if pid == 0 || pid == self_pid {
                    continue;
                }
                let Some(&birth) = tree.pids.get(&pid) else {
                    continue;
                };
                let local_port = u16::from_be((row.dwLocalPort & 0xffff) as u16);
                if row.dwState == MIB_TCP_STATE_LISTEN as u32 {
                    listening_ports.insert((pid, local_port));
                    continue;
                }
                let remote_ip = IpAddr::V4(Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()));
                let remote_port = u16::from_be((row.dwRemotePort & 0xffff) as u16);
                if is_bypass_destination(remote_ip, remote_port, "tcp", proxy_port) {
                    candidates.push((pid, birth, local_port, remote_ip, remote_port));
                }
            }
        }
    }

    // 2. IPv6 TCP table (aligned u64 backing buffer).
    let mut size6: u32 = 0;
    let st6 = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size6,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if st6 == ERROR_INSUFFICIENT_BUFFER && size6 > 0 {
        let words = ((size6 as usize) + 4096).div_ceil(8);
        let mut buf = vec![0u64; words];
        let mut buf_len = (buf.len() * 8) as u32;
        let st6_2 = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut _,
                &mut buf_len,
                0,
                AF_INET6 as u32,
                TCP_TABLE_OWNER_PID_ALL,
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
                if pid == 0 || pid == self_pid {
                    continue;
                }
                let Some(&birth) = tree.pids.get(&pid) else {
                    continue;
                };
                let local_port = u16::from_be((row.dwLocalPort & 0xffff) as u16);
                if row.dwState == MIB_TCP_STATE_LISTEN as u32 {
                    listening_ports.insert((pid, local_port));
                    continue;
                }
                let remote_ip = IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr));
                let remote_port = u16::from_be((row.dwRemotePort & 0xffff) as u16);
                if is_bypass_destination(remote_ip, remote_port, "tcp", proxy_port) {
                    candidates.push((pid, birth, local_port, remote_ip, remote_port));
                }
            }
        }
    }

    for (pid, birth, local_port, remote_ip, remote_port) in candidates {
        // Ignore inbound connections accepted on a listening port owned by the same process.
        if listening_ports.contains(&(pid, local_port)) {
            continue;
        }
        out.push(ProxyBypassEndpoint {
            protocol: "tcp".to_string(),
            remote_addr: format_ip(remote_ip),
            remote_port,
            process_name: query_proc_name_cached(pid, birth, tree),
            pid: Some(pid),
        });
    }
    out
}

#[cfg(target_os = "linux")]
fn parse_proc_stat(pid: u32) -> Option<(u32, u64)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat.rfind(')')?;
    let after: Vec<&str> = stat[rparen + 1..].split_whitespace().collect();
    let ppid = after.get(1)?.parse::<u32>().ok()?;
    // Field 22 (starttime) is index 19 after the closing ')' (state=0, ppid=1, ..., starttime=19).
    let starttime = after.get(19)?.parse::<u64>().ok()?;
    Some((ppid, starttime))
}

#[cfg(target_os = "linux")]
fn query_pid_birth(pid: u32) -> Option<u64> {
    parse_proc_stat(pid).map(|(_, st)| st)
}

#[cfg(target_os = "linux")]
fn refresh_pid_tree(root_pid: u32, root_birth: Option<u64>, tree: &mut TrackedTree) {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return;
    };
    let mut live: HashMap<u32, (u32, u64)> = HashMap::new();
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if let Some((ppid, st)) = parse_proc_stat(pid) {
            live.insert(pid, (ppid, st));
        }
    }

    tree.pids
        .retain(|pid, expected| live.get(pid).map(|(_, st)| st) == Some(expected));
    if let Some(rb) = root_birth {
        if live.get(&root_pid).map(|(_, st)| *st) == Some(rb) {
            tree.pids.insert(root_pid, rb);
        }
    }

    let mut changed = true;
    while changed {
        changed = false;
        for (&pid, &(ppid, st)) in &live {
            if pid == 0 || tree.pids.contains_key(&pid) {
                continue;
            }
            if let Some(&parent_birth) = tree.pids.get(&ppid) {
                if st >= parent_birth {
                    tree.pids.insert(pid, st);
                    changed = true;
                }
            }
        }
    }
    tree.names
        .retain(|&(pid, birth), _| tree.pids.get(&pid) == Some(&birth));
}

#[cfg(target_os = "linux")]
fn parse_proc_ipv4(hex_addr: &str) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = hex_addr.split_once(':')?;
    let raw_ip = u32::from_str_radix(ip_hex, 16).ok()?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    // /proc/net/{tcp,udp} prints the network-byte-order u32 in host endianness.
    let ip = IpAddr::V4(Ipv4Addr::from(raw_ip.to_ne_bytes()));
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
        bytes[word * 4..(word + 1) * 4].copy_from_slice(&chunk.to_ne_bytes());
    }
    Some((IpAddr::V6(Ipv6Addr::from(bytes)), port))
}

#[cfg(target_os = "linux")]
fn scan_bypassed_sockets(tree: &mut TrackedTree, proxy_port: u16) -> Vec<ProxyBypassEndpoint> {
    let self_pid = std::process::id();
    let mut inode_to_pid: HashMap<String, (u32, u64)> = HashMap::new();
    for (&pid, &birth) in &tree.pids {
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
                    inode_to_pid.insert(inode.to_string(), (pid, birth));
                }
            }
        }
    }
    if inode_to_pid.is_empty() {
        return Vec::new();
    }

    let mut listening_ports: HashSet<(u32, u16)> = HashSet::new();
    let mut candidates: Vec<(&str, u32, u64, u16, IpAddr, u16)> = Vec::new();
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
            let Some(&(pid, birth)) = inode_to_pid.get(cols[9]) else {
                continue;
            };
            let local_parsed = if is_v6 {
                parse_proc_ipv6(cols[1])
            } else {
                parse_proc_ipv4(cols[1])
            };
            let local_port = local_parsed.map(|(_, p)| p).unwrap_or(0);
            if proto == "tcp" && cols[3] == "0A" {
                listening_ports.insert((pid, local_port));
                continue;
            }
            let parsed = if is_v6 {
                parse_proc_ipv6(cols[2])
            } else {
                parse_proc_ipv4(cols[2])
            };
            if let Some((ip, port)) = parsed {
                if is_bypass_destination(ip, port, proto, proxy_port) {
                    candidates.push((proto, pid, birth, local_port, ip, port));
                }
            }
        }
    }

    let mut out = Vec::new();
    for (proto, pid, birth, local_port, ip, port) in candidates {
        if proto == "tcp" && listening_ports.contains(&(pid, local_port)) {
            continue;
        }
        let pname = tree.names.get(&(pid, birth)).cloned().or_else(|| {
            let c = std::fs::read_to_string(format!("/proc/{pid}/comm"))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())?;
            tree.names.insert((pid, birth), c.clone());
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
    out
}

#[cfg(all(not(target_os = "windows"), not(target_os = "linux")))]
fn hash_str_token(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

#[cfg(all(not(target_os = "windows"), not(target_os = "linux")))]
fn run_cmd_bounded(bin: &str, args: &[&str], timeout: Duration) -> Option<String> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;

    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let (tx, rx) = mpsc::channel();
    if let Some(mut pipe) = child.stdout.take() {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.by_ref().take(4 * 1024 * 1024).read_to_end(&mut buf);
            let _ = tx.send(buf);
        });
    } else {
        let _ = tx.send(Vec::new());
    }
    let deadline = std::time::Instant::now() + timeout;
    let exited = loop {
        if std::time::Instant::now() >= deadline {
            break false;
        }
        if let Ok(Some(_)) = child.try_wait() {
            break true;
        }
        let rem = deadline.saturating_duration_since(std::time::Instant::now());
        if rem.is_zero() {
            break false;
        }
        std::thread::sleep(rem.min(Duration::from_millis(10)));
    };
    if !exited {
        let _ = child.kill();
        if !matches!(child.try_wait(), Ok(Some(_))) {
            std::thread::spawn(move || {
                let _ = child.wait();
            });
        }
        return None;
    }
    let rem = deadline.saturating_duration_since(std::time::Instant::now());
    let bytes = rx.recv_timeout(rem).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(all(not(target_os = "windows"), not(target_os = "linux")))]
fn query_pid_birth(pid: u32) -> Option<u64> {
    let pid_s = pid.to_string();
    let out = run_cmd_bounded("ps", &["-p", &pid_s, "-o", "lstart="], Duration::from_secs(1))?;
    let trimmed = out.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(hash_str_token(trimmed))
    }
}

#[cfg(all(not(target_os = "windows"), not(target_os = "linux")))]
fn refresh_pid_tree(root_pid: u32, root_birth: Option<u64>, tree: &mut TrackedTree) {
    let Some(out) = run_cmd_bounded("ps", &["-eo", "pid=,ppid=,lstart="], Duration::from_secs(1))
    else {
        return;
    };
    let mut live: HashMap<u32, (u32, u64)> = HashMap::new();
    for line in out.lines() {
        let mut parts = line.split_whitespace();
        let Some(p) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Some(pp) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let lstart = parts.collect::<Vec<_>>().join(" ");
        if !lstart.is_empty() {
            live.insert(p, (pp, hash_str_token(&lstart)));
        }
    }

    tree.pids
        .retain(|pid, expected| live.get(pid).map(|(_, st)| st) == Some(expected));
    if let Some(rb) = root_birth {
        if live.get(&root_pid).map(|(_, st)| *st) == Some(rb) {
            tree.pids.insert(root_pid, rb);
        }
    }

    let mut changed = true;
    while changed {
        changed = false;
        for (&pid, &(ppid, st)) in &live {
            if pid > 0 && !tree.pids.contains_key(&pid) && tree.pids.contains_key(&ppid) {
                tree.pids.insert(pid, st);
                changed = true;
            }
        }
    }
    tree.names
        .retain(|&(pid, birth), _| tree.pids.get(&pid) == Some(&birth));
}

#[cfg(all(not(target_os = "windows"), not(target_os = "linux")))]
fn scan_bypassed_sockets(tree: &mut TrackedTree, proxy_port: u16) -> Vec<ProxyBypassEndpoint> {
    let self_pid = std::process::id();
    let pid_list: Vec<String> = tree
        .pids
        .keys()
        .copied()
        .filter(|&p| p > 0 && p != self_pid)
        .map(|p| p.to_string())
        .collect();
    if pid_list.is_empty() {
        return Vec::new();
    }
    let joined = pid_list.join(",");
    // Machine-readable `-F pcPnT` avoids column-splitting ambiguity on spaces in process names.
    let Some(stdout) = run_cmd_bounded(
        "lsof",
        &["-F", "pcPnT", "-nP", "-a", "-p", &joined, "-i", "TCP", "-i", "UDP"],
        Duration::from_secs(2),
    ) else {
        return Vec::new();
    };

    let mut listening_ports: HashSet<(u32, u16)> = HashSet::new();
    let mut candidates: Vec<(u32, Option<String>, String, u16, IpAddr, u16)> = Vec::new();
    let mut cur_pid: Option<u32> = None;
    let mut cur_cmd: Option<String> = None;
    let mut cur_proto: Option<String> = None;
    let mut cur_name: Option<String> = None;
    let mut cur_state: Option<String> = None;

    let parse_host_port = |endpoint: &str| -> Option<(Option<IpAddr>, u16)> {
        let (addr_str, port_str) = if let Some(rest) = endpoint.strip_prefix('[') {
            rest.split_once("]:")?
        } else {
            endpoint.rsplit_once(':')?
        };
        let port = port_str.parse::<u16>().ok()?;
        let ip = addr_str.parse::<IpAddr>().ok();
        Some((ip, port))
    };

    let flush = |pid_opt: Option<u32>,
                 cmd_opt: &Option<String>,
                 proto_opt: &mut Option<String>,
                 name_opt: &mut Option<String>,
                 state_opt: &mut Option<String>,
                 listening_ports: &mut HashSet<(u32, u16)>,
                 candidates: &mut Vec<(u32, Option<String>, String, u16, IpAddr, u16)>| {
        let (Some(pid), Some(proto), Some(name)) = (pid_opt, proto_opt.take(), name_opt.take())
        else {
            state_opt.take();
            return;
        };
        let state = state_opt.take().unwrap_or_default();
        if state.eq_ignore_ascii_case("LISTEN") {
            if let Some((_, lport)) = parse_host_port(&name) {
                listening_ports.insert((pid, lport));
            }
            return;
        }
        let Some((local, remote)) = name.split_once("->") else {
            return;
        };
        let local_port = parse_host_port(local).map(|(_, p)| p).unwrap_or(0);
        let Some((Some(ip), port)) = parse_host_port(remote) else {
            return;
        };
        if is_bypass_destination(ip, port, &proto, proxy_port) {
            candidates.push((pid, cmd_opt.clone(), proto, local_port, ip, port));
        }
    };

    for line in stdout.lines() {
        let Some((tag, val)) = line.split_at_checked(1) else {
            continue;
        };
        match tag {
            "p" => {
                flush(
                    cur_pid,
                    &cur_cmd,
                    &mut cur_proto,
                    &mut cur_name,
                    &mut cur_state,
                    &mut listening_ports,
                    &mut candidates,
                );
                cur_pid = val.parse::<u32>().ok();
                cur_cmd = None;
            }
            "c" => {
                cur_cmd = Some(val.to_string());
            }
            "P" => {
                flush(
                    cur_pid,
                    &cur_cmd,
                    &mut cur_proto,
                    &mut cur_name,
                    &mut cur_state,
                    &mut listening_ports,
                    &mut candidates,
                );
                let p = val.to_ascii_lowercase();
                if p == "tcp" || p == "udp" {
                    cur_proto = Some(p);
                }
            }
            "n" => {
                cur_name = Some(val.to_string());
            }
            "T" => {
                if let Some(st) = val.strip_prefix("ST=") {
                    cur_state = Some(st.to_string());
                }
            }
            _ => {}
        }
    }
    flush(
        cur_pid,
        &cur_cmd,
        &mut cur_proto,
        &mut cur_name,
        &mut cur_state,
        &mut listening_ports,
        &mut candidates,
    );

    let mut out = Vec::new();
    for (pid, cmd, proto, local_port, ip, port) in candidates {
        if proto == "tcp" && listening_ports.contains(&(pid, local_port)) {
            continue;
        }
        out.push(ProxyBypassEndpoint {
            protocol: proto,
            remote_addr: format_ip(ip),
            remote_port: port,
            process_name: cmd,
            pid: Some(pid),
        });
    }
    out
}
