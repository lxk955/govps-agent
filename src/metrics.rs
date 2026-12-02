use std::collections::HashMap;
use std::ffi::CStr;
use std::fs;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

const VIRTUAL_IFACE_PREFIXES: &[&str] = &[
    "docker",
    "br-",
    "veth",
    "virbr",
    "tun",
    "tap",
    "wg",
    "warp",
    "tailscale",
    "cni",
    "flannel",
    "cali",
    "kube",
    "podman",
    "cilium",
    "ifb",
    "dummy",
    "sit",
    "gre",
    "ip6tnl",
    "erspan",
];

#[derive(Debug, Clone, Default)]
pub struct CpuInfo {
    pub percent: f64,
    pub cores: u32,
    pub load_1: f64,
    pub load_5: f64,
    pub load_15: f64,
}

#[derive(Debug, Clone, Default)]
pub struct MemInfo {
    pub ram_used: u64,
    pub ram_total: u64,
    pub swap_used: u64,
    pub swap_total: u64,
}

#[derive(Debug, Clone, Default)]
pub struct DiskInfo {
    pub used: u64,
    pub total: u64,
}

#[derive(Debug, Clone, Default)]
pub struct NetInfo {
    pub rx_rate: f64,
    pub tx_rate: f64,
    pub rx_total: u64,
    pub tx_total: u64,
}

#[derive(Debug, Clone, Default)]
pub struct OsInfo {
    pub os_type: String,
    pub os_version: String,
    pub kernel_version: String,
    pub arch: String,
}

pub struct MetricsCollector {
    prev_cpu: Option<(u64, u64)>,
    prev_net: Option<(u64, u64)>,
    prev_net_time: Option<Instant>,
}

impl MetricsCollector {
    pub fn new() -> Self {
        Self {
            prev_cpu: None,
            prev_net: None,
            prev_net_time: None,
        }
    }

    pub fn prime(&mut self) {
        let _ = self.read_net();
        let _ = self.read_cpu();
    }

    pub fn read_cpu(&mut self) -> CpuInfo {
        let cores = detect_cpu_cores();
        let (load_1, load_5, load_15) = read_loadavg();

        let mut cpu_pct = 0.0;
        if let Some((mut idle_now, mut total_now)) = read_proc_stat() {
            if let Some((prev_idle, prev_total)) = self.prev_cpu {
                let diff_idle = idle_now.saturating_sub(prev_idle);
                let diff_total = total_now.saturating_sub(prev_total);
                if diff_total > 0 {
                    cpu_pct = round2((1.0 - (diff_idle as f64 / diff_total as f64)) * 100.0)
                        .clamp(0.0, 100.0);
                }
            } else {
                thread::sleep(Duration::from_millis(200));
                if let Some((i2, t2)) = read_proc_stat() {
                    let diff_idle = i2.saturating_sub(idle_now);
                    let diff_total = t2.saturating_sub(total_now);
                    if diff_total > 0 {
                        cpu_pct = round2((1.0 - (diff_idle as f64 / diff_total as f64)) * 100.0)
                            .clamp(0.0, 100.0);
                    }
                    idle_now = i2;
                    total_now = t2;
                }
            }
            self.prev_cpu = Some((idle_now, total_now));
        } else if cores > 0 {
            cpu_pct = round2((load_1 / cores as f64) * 100.0).clamp(0.0, 100.0);
        }

        if cpu_pct <= 0.0 && load_1 > 0.0 && cores > 0 {
            cpu_pct = round2((load_1 / cores as f64) * 100.0).clamp(0.1, 100.0);
        }

        CpuInfo {
            percent: cpu_pct,
            cores,
            load_1,
            load_5,
            load_15,
        }
    }

    pub fn read_net(&mut self) -> NetInfo {
        let (rx_total, tx_total) = read_proc_net_dev();
        let now = Instant::now();
        let mut rx_rate = 0.0;
        let mut tx_rate = 0.0;

        if let (Some((prev_rx, prev_tx)), Some(prev_time)) = (self.prev_net, self.prev_net_time) {
            let dt = now.duration_since(prev_time).as_secs_f64().max(0.1);
            if rx_total >= prev_rx {
                rx_rate = ((rx_total - prev_rx) as f64 / dt).max(0.0);
            }
            if tx_total >= prev_tx {
                tx_rate = ((tx_total - prev_tx) as f64 / dt).max(0.0);
            }
        }

        self.prev_net = Some((rx_total, tx_total));
        self.prev_net_time = Some(now);

        NetInfo {
            rx_rate: round2(rx_rate),
            tx_rate: round2(tx_rate),
            rx_total,
            tx_total,
        }
    }
}

pub fn round2(v: f64) -> f64 {
    if !v.is_finite() {
        return 0.0;
    }
    (v * 100.0).round() / 100.0
}

fn detect_cpu_cores() -> u32 {
    if let Ok(n) = thread::available_parallelism() {
        return (n.get() as u32).clamp(1, 1024);
    }
    let n = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
    if n > 0 {
        (n as u32).clamp(1, 1024)
    } else {
        1
    }
}

fn read_loadavg() -> (f64, f64, f64) {
    let Ok(content) = fs::read_to_string("/proc/loadavg") else {
        return (0.0, 0.0, 0.0);
    };
    parse_loadavg(&content)
}

fn parse_loadavg(content: &str) -> (f64, f64, f64) {
    let mut parts = content.split_whitespace();
    let l1 = parts.next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
    let l5 = parts.next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
    let l15 = parts.next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
    (round2(l1.max(0.0)), round2(l5.max(0.0)), round2(l15.max(0.0)))
}

fn read_proc_stat() -> Option<(u64, u64)> {
    let content = fs::read_to_string("/proc/stat").ok()?;
    parse_proc_stat(&content)
}

fn parse_proc_stat(content: &str) -> Option<(u64, u64)> {
    let first = content.lines().next()?;
    let fields: Vec<u64> = first
        .split_whitespace()
        .skip(1)
        .filter_map(|x| x.parse::<u64>().ok())
        .collect();
    if fields.len() < 4 {
        return None;
    }
    let idle = fields[3].saturating_add(fields.get(4).copied().unwrap_or(0));
    let total: u64 = fields.iter().copied().fold(0u64, |acc, v| acc.saturating_add(v));
    Some((idle, total))
}

pub fn read_mem_info() -> MemInfo {
    let Ok(content) = fs::read_to_string("/proc/meminfo") else {
        return MemInfo::default();
    };
    parse_meminfo(&content)
}

fn parse_meminfo(content: &str) -> MemInfo {
    let mut map: HashMap<&str, u64> = HashMap::new();
    for line in content.lines() {
        if let Some((k, rest)) = line.split_once(':') {
            if let Some(num_str) = rest.split_whitespace().next() {
                if let Ok(kb) = num_str.parse::<u64>() {
                    map.insert(k.trim(), kb.saturating_mul(1024));
                }
            }
        }
    }
    let ram_total = map.get("MemTotal").copied().unwrap_or(0);
    let ram_avail = map.get("MemAvailable").copied().unwrap_or_else(|| {
        map.get("MemFree")
            .copied()
            .unwrap_or(0)
            .saturating_add(map.get("Buffers").copied().unwrap_or(0))
            .saturating_add(map.get("Cached").copied().unwrap_or(0))
    });
    let ram_used = ram_total.saturating_sub(ram_avail);
    let swap_total = map.get("SwapTotal").copied().unwrap_or(0);
    let swap_free = map.get("SwapFree").copied().unwrap_or(0);
    let swap_used = swap_total.saturating_sub(swap_free);
    MemInfo {
        ram_used,
        ram_total,
        swap_used,
        swap_total,
    }
}

pub fn read_disk_info() -> DiskInfo {
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(b"/\0".as_ptr() as *const libc::c_char, &mut st) };
    if rc != 0 {
        return DiskInfo::default();
    }
    let frsize = st.f_frsize as u64;
    let total = (st.f_blocks as u64).saturating_mul(frsize);
    let avail = (st.f_bavail as u64).saturating_mul(frsize);
    let used = total.saturating_sub(avail);
    DiskInfo { used, total }
}

pub fn read_uptime() -> u64 {
    let Ok(content) = fs::read_to_string("/proc/uptime") else {
        return 0;
    };
    content
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .map(|v| v.max(0.0) as u64)
        .unwrap_or(0)
}

fn is_virtual_iface(ifname: &str) -> bool {
    if ifname == "lo" {
        return true;
    }
    if VIRTUAL_IFACE_PREFIXES.iter().any(|p| ifname.starts_with(p)) {
        return true;
    }
    Path::new(&format!("/sys/class/net/{ifname}/bridge")).is_dir()
}

fn read_proc_net_dev() -> (u64, u64) {
    let Ok(content) = fs::read_to_string("/proc/net/dev") else {
        return (0, 0);
    };
    parse_net_dev(&content, is_virtual_iface)
}

fn parse_net_dev<F>(content: &str, skip_iface: F) -> (u64, u64)
where
    F: Fn(&str) -> bool,
{
    let mut rx_bytes = 0u64;
    let mut tx_bytes = 0u64;
    for line in content.lines() {
        let Some((iface, data)) = line.split_once(':') else {
            continue;
        };
        let ifname = iface.trim();
        if skip_iface(ifname) {
            continue;
        }
        let cols: Vec<&str> = data.split_whitespace().collect();
        if cols.len() < 9 {
            continue;
        }
        if let (Ok(rx), Ok(tx)) = (cols[0].parse::<u64>(), cols[8].parse::<u64>()) {
            rx_bytes = rx_bytes.saturating_add(rx);
            tx_bytes = tx_bytes.saturating_add(tx);
        }
    }
    (rx_bytes, tx_bytes)
}

pub fn read_os_info() -> OsInfo {
    let (kernel_version, arch) = read_uname();
    let mut os_name = String::from("linux");
    let mut os_version = String::new();
    let mut found_distro = false;

    for path in ["/etc/os-release", "/usr/lib/os-release"] {
        if let Ok(content) = fs::read_to_string(path) {
            let (id, ver) = parse_os_release(&content);
            if !id.is_empty() {
                os_name = id;
                found_distro = true;
            }
            if !ver.is_empty() {
                os_version = ver;
            }
            break;
        }
    }

    if !found_distro {
        if let Ok(v) = fs::read_to_string("/etc/debian_version") {
            os_name = String::from("debian");
            os_version = v.trim().to_string();
        } else if let Ok(v) = fs::read_to_string("/etc/alpine-release") {
            os_name = String::from("alpine");
            os_version = v.trim().to_string();
        } else if let Ok(v) = fs::read_to_string("/etc/redhat-release") {
            os_name = String::from("centos");
            if let Some(part) = v
                .split_whitespace()
                .find(|p| p.chars().next().is_some_and(|c| c.is_ascii_digit()))
            {
                os_version = part.to_string();
            }
        }
    }

    os_name = normalize_distro_name(&os_name);

    OsInfo {
        os_type: truncate_str(&os_name, 30),
        os_version: truncate_str(&os_version, 50),
        kernel_version: truncate_str(&kernel_version, 80),
        arch: truncate_str(&arch, 20),
    }
}

fn parse_os_release(content: &str) -> (String, String) {
    let mut map: HashMap<&str, String> = HashMap::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
            map.insert(k.trim(), val);
        }
    }
    let id = map.get("ID").map(|s| s.to_lowercase()).unwrap_or_default();
    let mut ver = map.get("VERSION_ID").cloned().unwrap_or_default();
    if ver.is_empty() {
        if let Some(raw_v) = map.get("VERSION") {
            if let Some(first) = raw_v.split_whitespace().next() {
                ver = first.to_string();
            }
        }
    }
    (id, ver)
}

fn normalize_distro_name(raw: &str) -> String {
    let lower = raw.to_lowercase();
    if lower.contains("ubuntu") {
        "ubuntu"
    } else if lower.contains("debian") {
        "debian"
    } else if lower.contains("alma") {
        "almalinux"
    } else if lower.contains("rocky") {
        "rocky"
    } else if lower.contains("rhel") {
        "rhel"
    } else if lower.contains("centos") {
        "centos"
    } else if lower.contains("alpine") {
        "alpine"
    } else if lower.contains("arch") {
        "arch"
    } else if lower.contains("fedora") {
        "fedora"
    } else {
        return lower;
    }
    .to_string()
}

fn read_uname() -> (String, String) {
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::uname(&mut uts) };
    if rc != 0 {
        return (String::new(), std::env::consts::ARCH.to_string());
    }
    let release = unsafe { CStr::from_ptr(uts.release.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    let machine = unsafe { CStr::from_ptr(uts.machine.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    (release, machine)
}

fn truncate_str(s: &str, max_len: usize) -> String {
    s.chars().take(max_len).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_proc_stat() {
        let sample = "cpu  100 20 30 400 50 0 10 0 0 0\ncpu0 50 10 15 200 25 0 5 0 0 0\n";
        let (idle, total) = parse_proc_stat(sample).unwrap();
        assert_eq!(idle, 450);
        assert_eq!(total, 610);
    }

    #[test]
    fn test_parse_meminfo() {
        let sample = "MemTotal:        1024000 kB\nMemFree:          100000 kB\nMemAvailable:     256000 kB\nSwapTotal:        512000 kB\nSwapFree:         500000 kB\n";
        let m = parse_meminfo(sample);
        assert_eq!(m.ram_total, 1024000 * 1024);
        assert_eq!(m.ram_used, (1024000 - 256000) * 1024);
        assert_eq!(m.swap_total, 512000 * 1024);
        assert_eq!(m.swap_used, 12000 * 1024);
    }

    #[test]
    fn test_parse_net_dev_filters_virtual() {
        let sample = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 999999   100 0 0 0 0 0 0 888888 100 0 0 0 0 0 0
  eth0: 100000    10 0 0 0 0 0 0 200000  20 0 0 0 0 0 0
docker0: 55555     5 0 0 0 0 0 0  66666   6 0 0 0 0 0 0
  wg0:   11111     1 0 0 0 0 0 0  22222   2 0 0 0 0 0 0
";
        let (rx, tx) = parse_net_dev(sample, |name| {
            name == "lo" || VIRTUAL_IFACE_PREFIXES.iter().any(|p| name.starts_with(p))
        });
        assert_eq!(rx, 100000);
        assert_eq!(tx, 200000);
    }

    #[test]
    fn test_parse_os_release() {
        let sample = "NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.20.3\n";
        let (id, ver) = parse_os_release(sample);
        assert_eq!(normalize_distro_name(&id), "alpine");
        assert_eq!(ver, "3.20.3");
    }

    #[test]
    fn test_parse_loadavg() {
        assert_eq!(parse_loadavg("0.15 0.23 0.30 1/120 4567\n"), (0.15, 0.23, 0.3));
    }
}
