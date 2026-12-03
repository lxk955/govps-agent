mod ip;
mod metrics;
mod ping;
mod update;

use std::env;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use ip::PublicIpCache;
use metrics::{read_disk_info, read_mem_info, read_os_info, read_uptime, MetricsCollector};
use ping::{PingStat, PingTracker};
use update::{binary_arch_tag, Updater};

pub const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");

static STOP_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    STOP_FLAG.store(true, Ordering::SeqCst);
}

#[derive(Debug, Serialize)]
struct ReportPayload {
    cpu_percent: f64,
    cpu_cores: u32,
    ram_used_bytes: u64,
    ram_total_bytes: u64,
    swap_used_bytes: u64,
    swap_total_bytes: u64,
    disk_used_bytes: u64,
    disk_total_bytes: u64,
    load_1: f64,
    load_5: f64,
    load_15: f64,
    net_rx_rate: f64,
    net_tx_rate: f64,
    net_rx_total: u64,
    net_tx_total: u64,
    uptime_seconds: u64,
    os_type: String,
    os_version: String,
    kernel_version: String,
    arch: String,
    agent_version: String,
    auto_update: bool,
    ping_stats: Vec<PingStat>,
    public_ip: String,
}

#[derive(Debug, Deserialize)]
struct ReportResponse {
    #[serde(default)]
    latest_version: Option<String>,
    #[serde(default)]
    upgrade_available: bool,
}

fn clean_env_value(raw: &str, prefix: &str) -> String {
    let mut s = raw
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim()
        .to_string();
    while let Some(rest) = s.strip_prefix(prefix) {
        s = rest
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .trim()
            .to_string();
    }
    s
}

fn parse_bool_env(name: &str, default: bool) -> bool {
    match env::var(name) {
        Ok(v) => {
            let low = v.trim().to_ascii_lowercase();
            if low.is_empty() {
                default
            } else {
                !matches!(low.as_str(), "0" | "false" | "no" | "off")
            }
        }
        Err(_) => default,
    }
}

fn resolve_server_url() -> String {
    let raw = env::var("GOVPS_SERVER_URL").unwrap_or_else(|_| "https://govps.xyz".to_string());
    let cleaned = clean_env_value(&raw, "GOVPS_SERVER_URL=");
    if cleaned.starts_with("https://") {
        cleaned.trim_end_matches('/').to_string()
    } else {
        "https://govps.xyz".to_string()
    }
}

fn install_signal_handlers() {
    unsafe {
        libc::signal(
            libc::SIGTERM,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            handle_signal as *const () as libc::sighandler_t,
        );
    }
}

fn sleep_interruptible(total: Duration) {
    let step = Duration::from_millis(250);
    let mut remaining = total;
    while remaining > Duration::ZERO && !STOP_FLAG.load(Ordering::SeqCst) {
        let s = remaining.min(step);
        thread::sleep(s);
        remaining = remaining.saturating_sub(s);
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!(
            "govps-agent {} ({})",
            AGENT_VERSION,
            binary_arch_tag().unwrap_or(env::consts::ARCH)
        );
        return;
    }

    let once_mode = args.iter().any(|a| a == "--once");
    let no_ping_arg = args.iter().any(|a| a == "--no-ping");

    let token = clean_env_value(
        &env::var("GOVPS_TOKEN").unwrap_or_default(),
        "GOVPS_TOKEN=",
    );
    if !once_mode && token.is_empty() {
        eprintln!("Error: GOVPS_TOKEN not set");
        std::process::exit(1);
    }

    let server_url = resolve_server_url();
    let auto_update = parse_bool_env("GOVPS_AUTO_UPDATE", true);
    let ping_enabled = !no_ping_arg
        && parse_bool_env("GOVPS_PING_ENABLED", true)
        && !parse_bool_env("GOVPS_NO_PING", false);
    let ping_count: u32 = env::var("GOVPS_PING_COUNT")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(10);
    let ping_window: usize = env::var("GOVPS_PING_WINDOW")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(10);

    let os_info = read_os_info();
    let mut collector = MetricsCollector::new();
    collector.prime();

    let ip_cache = PublicIpCache::new(AGENT_VERSION, &server_url);
    let mut ping_tracker = PingTracker::new(ping_count, ping_window, ping_enabled);
    let mut updater = Updater::new(auto_update);

    if once_mode {
        let cpu = collector.read_cpu();
        let mem = read_mem_info();
        let disk = read_disk_info();
        let net = collector.read_net();
        let uptime = read_uptime();
        let ping_stats = if ping_enabled {
            ping_tracker.probe_all()
        } else {
            Vec::new()
        };
        let payload = ReportPayload {
            cpu_percent: cpu.percent,
            cpu_cores: cpu.cores,
            ram_used_bytes: mem.ram_used,
            ram_total_bytes: mem.ram_total,
            swap_used_bytes: mem.swap_used,
            swap_total_bytes: mem.swap_total,
            disk_used_bytes: disk.used,
            disk_total_bytes: disk.total,
            load_1: cpu.load_1,
            load_5: cpu.load_5,
            load_15: cpu.load_15,
            net_rx_rate: net.rx_rate,
            net_tx_rate: net.tx_rate,
            net_rx_total: net.rx_total,
            net_tx_total: net.tx_total,
            uptime_seconds: uptime,
            os_type: os_info.os_type,
            os_version: os_info.os_version,
            kernel_version: os_info.kernel_version,
            arch: os_info.arch,
            agent_version: AGENT_VERSION.to_string(),
            auto_update,
            ping_stats,
            public_ip: ip_cache.get(),
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
        );
        return;
    }

    install_signal_handlers();

    // 复用 HTTP/TLS 长连接池，避免每 10 秒重复 TLS 握手消耗小鸡 CPU 与内存
    let http = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout_read(Duration::from_secs(8))
        .timeout_write(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .max_idle_connections(2)
        .max_idle_connections_per_host(2)
        .build();

    let report_url = format!("{server_url}/api/monitor/report");
    let user_agent =
        format!("Mozilla/5.0 (compatible; GoVPS-Agent/{AGENT_VERSION}; +https://govps.xyz)");

    println!(
        "[GoVPS] Agent v{AGENT_VERSION} (Rust) 启动成功 (自动更新: {}, 三网测速: {})",
        if auto_update { "已启用" } else { "已禁用" },
        if ping_enabled { "已启用" } else { "已禁用" }
    );

    // 三网测速独立在后台线程每 30 秒采样，永不阻塞 10 秒心跳主循环
    let shared_pings = ping_tracker.spawn_background(&STOP_FLAG);
    // 预热公网 IP 缓存（直连 VPS 同步秒出，NAT 机后台异步）
    let _ = ip_cache.get();

    let heartbeat_interval = Duration::from_secs(10);
    let mut cycle: u64 = 0;
    let mut consecutive_errors: u64 = 0;

    while !STOP_FLAG.load(Ordering::SeqCst) {
        let loop_start = Instant::now();
        let cpu = collector.read_cpu();
        let mem = read_mem_info();
        let disk = read_disk_info();
        let net = collector.read_net();
        let uptime = read_uptime();
        let ping_stats = shared_pings
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        cycle = cycle.wrapping_add(1);

        let payload = ReportPayload {
            cpu_percent: cpu.percent,
            cpu_cores: cpu.cores,
            ram_used_bytes: mem.ram_used,
            ram_total_bytes: mem.ram_total,
            swap_used_bytes: mem.swap_used,
            swap_total_bytes: mem.swap_total,
            disk_used_bytes: disk.used,
            disk_total_bytes: disk.total,
            load_1: cpu.load_1,
            load_5: cpu.load_5,
            load_15: cpu.load_15,
            net_rx_rate: net.rx_rate,
            net_tx_rate: net.tx_rate,
            net_rx_total: net.rx_total,
            net_tx_total: net.tx_total,
            uptime_seconds: uptime,
            os_type: os_info.os_type.clone(),
            os_version: os_info.os_version.clone(),
            kernel_version: os_info.kernel_version.clone(),
            arch: os_info.arch.clone(),
            agent_version: AGENT_VERSION.to_string(),
            auto_update,
            ping_stats,
            public_ip: ip_cache.get(),
        };

        if let Ok(body) = serde_json::to_string(&payload) {
            match http
                .post(&report_url)
                .set("Content-Type", "application/json")
                .set("X-Node-Token", &token)
                .set("User-Agent", &user_agent)
                .send_string(&body)
            {
                Ok(resp) => {
                    if consecutive_errors > 0 {
                        println!(
                            "[GoVPS] 上报已恢复正常（此前连续失败 {consecutive_errors} 次）"
                        );
                        consecutive_errors = 0;
                    }
                    if resp.status() == 200 {
                        let mut text = String::new();
                        let _ = resp.into_reader().take(4096).read_to_string(&mut text);
                        if let Ok(parsed) = serde_json::from_str::<ReportResponse>(&text) {
                            if parsed.upgrade_available && auto_update {
                                updater.check_and_apply(
                                    &http,
                                    &server_url,
                                    &token,
                                    AGENT_VERSION,
                                    parsed.latest_version.as_deref(),
                                );
                            }
                        }
                    }
                }
                Err(e) => {
                    consecutive_errors = consecutive_errors.saturating_add(1);
                    // 节流异常日志：首次及每 30 次连续失败打印一次，防止断网刷爆 journald
                    if consecutive_errors == 1 || consecutive_errors % 30 == 0 {
                        eprintln!("[GoVPS] 数据上报异常 (连续第 {consecutive_errors} 次): {e}");
                    }
                }
            }
        }

        // 每小时兜底 HEAD 轻量检测一次自更新（360 * 10s = 1h，0 字节正文）
        if cycle % 360 == 0 && auto_update {
            updater.check_and_apply(&http, &server_url, &token, AGENT_VERSION, None);
        }

        let sleep_dur = heartbeat_interval.saturating_sub(loop_start.elapsed());
        if !sleep_dur.is_zero() {
            sleep_interruptible(sleep_dur);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_clean_env_value() {
        assert_eq!(
            clean_env_value("  \"GOVPS_TOKEN=node_abc\"  ", "GOVPS_TOKEN="),
            "node_abc"
        );
        assert_eq!(
            clean_env_value("GOVPS_TOKEN=node_abc", "GOVPS_TOKEN="),
            "node_abc"
        );
        assert_eq!(
            clean_env_value("GOVPS_TOKEN='node_xyz'", "GOVPS_TOKEN="),
            "node_xyz"
        );
    }
}
