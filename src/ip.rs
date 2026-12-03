use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const CACHE_TTL: Duration = Duration::from_secs(3600);
const RETRY_COOLDOWN: Duration = Duration::from_secs(300);

const V4_URLS: &[&str] = &[
    "https://api4.ipify.org",
    "https://v4.ident.me",
    "https://ipv4.icanhazip.com",
];

const V6_URLS: &[&str] = &[
    "https://api6.ipify.org",
    "https://v6.ident.me",
    "https://ipv6.icanhazip.com",
];

#[derive(Default)]
struct IpState {
    cached: Option<String>,
    last_attempt: Option<Instant>,
    fetching: bool,
}

#[derive(Clone)]
pub struct PublicIpCache {
    state: Arc<Mutex<IpState>>,
    user_agent: String,
    fallback_url: Option<String>,
}

impl PublicIpCache {
    pub fn new(agent_version: &str, server_url: &str) -> Self {
        let fallback_url = if server_url.starts_with("https://") {
            Some(format!(
                "{}/api/monitor/my-ip",
                server_url.trim_end_matches('/')
            ))
        } else {
            None
        };
        Self {
            state: Arc::new(Mutex::new(IpState::default())),
            user_agent: format!("GoVPS-Agent/{agent_version}"),
            fallback_url,
        }
    }

    /// 优先零延迟本地路由表查直连公网 IPv4/IPv6（零外部发包）；仅 NAT 内网时异步查公网 IP，命中缓存 1h、失败冷却 5m。
    pub fn get(&self) -> String {
        let now = Instant::now();
        {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let (Some(ip), Some(ts)) = (&st.cached, st.last_attempt) {
                if now.duration_since(ts) < CACHE_TTL {
                    return ip.clone();
                }
            }
        }

        // 快速同步路径：本地 UDP connect 只查内核路由表（<0.1ms、不发网络包），直连 VPS 首次心跳即带公网 IP
        if let Some(local_ip) = probe_local_public_ip() {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.cached = Some(local_ip.clone());
            st.last_attempt = Some(now);
            return local_ip;
        }

        let mut should_spawn = false;
        let current = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let cooled_down = st
                .last_attempt
                .map(|ts| now.duration_since(ts) >= RETRY_COOLDOWN)
                .unwrap_or(true);
            if !st.fetching && cooled_down {
                st.fetching = true;
                should_spawn = true;
            }
            st.cached.clone().unwrap_or_default()
        };

        if should_spawn {
            let state = Arc::clone(&self.state);
            let ua = self.user_agent.clone();
            let fallback_url = self.fallback_url.clone();
            thread::spawn(move || {
                let probed = probe_external_public_ip(&ua, fallback_url.as_deref());
                let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(ip) = probed {
                    st.cached = Some(ip);
                }
                st.last_attempt = Some(Instant::now());
                st.fetching = false;
            });
        }

        current
    }
}

pub fn is_valid_public_ip(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    let addr: IpAddr = trimmed.parse().ok()?;
    let ok = match addr {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    };
    if ok {
        Some(addr.to_string())
    } else {
        None
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
    {
        return false;
    }
    if o[0] == 0 {
        return false;
    }
    // 100.64.0.0/10 (CGNAT / Shared Address Space)
    if o[0] == 100 && (o[1] & 0b1100_0000) == 64 {
        return false;
    }
    // 192.0.0.0/24 (IETF Protocol Assignments)
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return false;
    }
    // 198.18.0.0/15 (Benchmarking)
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return false;
    }
    // 240.0.0.0/4 (Reserved)
    if o[0] >= 240 {
        return false;
    }
    true
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    if (segs[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    if (segs[0] & 0xffc0) == 0xfec0 {
        return false;
    }
    if (segs[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return false;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_v4(v4);
    }
    (segs[0] & 0xe000) == 0x2000
}

fn probe_local_public_ip() -> Option<String> {
    // 1. 直连公网 IPv4（不发包，仅查内核默认路由源地址）
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:80").is_ok() {
            if let Ok(local) = sock.local_addr() {
                if let Some(ip) = is_valid_public_ip(&local.ip().to_string()) {
                    return Some(ip);
                }
            }
        }
    }
    // 2. 纯 IPv6 直连 VPS
    if let Ok(sock) = UdpSocket::bind("[::]:0") {
        if sock.connect("[2606:4700:4700::1111]:80").is_ok() {
            if let Ok(local) = sock.local_addr() {
                if let Some(ip) = is_valid_public_ip(&local.ip().to_string()) {
                    return Some(ip);
                }
            }
        }
    }
    None
}

fn probe_external_public_ip(user_agent: &str, fallback_url: Option<&str>) -> Option<String> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(3))
        .timeout_read(Duration::from_secs(3))
        .timeout(Duration::from_secs(4))
        .build();

    // 1. NAT/内网环境下查询公网 IPv4
    for url in V4_URLS {
        if let Some(ip) = fetch_ip_from_url(&agent, url, user_agent) {
            return Some(ip);
        }
    }

    // 2. 纯 IPv6 NAT 查询公网 IPv6
    for url in V6_URLS {
        if let Some(ip) = fetch_ip_from_url(&agent, url, user_agent) {
            return Some(ip);
        }
    }

    // 3. 第三方探测站受限（如国内 NAT 机）时回退向 GoVPS 服务端查询自身出口 IP
    if let Some(url) = fallback_url {
        if let Some(ip) = fetch_ip_from_url(&agent, url, user_agent) {
            return Some(ip);
        }
    }

    None
}

fn fetch_ip_from_url(agent: &ureq::Agent, url: &str, user_agent: &str) -> Option<String> {
    let resp = agent.get(url).set("User-Agent", user_agent).call().ok()?;
    if resp.status() != 200 {
        return None;
    }
    let mut buf = String::new();
    let _ = resp.into_reader().take(64).read_to_string(&mut buf);
    is_valid_public_ip(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_public_ip_validation() {
        assert_eq!(is_valid_public_ip("1.1.1.1"), Some("1.1.1.1".to_string()));
        assert_eq!(
            is_valid_public_ip("2606:4700:4700::1111"),
            Some("2606:4700:4700::1111".to_string())
        );
        assert_eq!(is_valid_public_ip("127.0.0.1"), None);
        assert_eq!(is_valid_public_ip("10.0.0.5"), None);
        assert_eq!(is_valid_public_ip("192.168.1.1"), None);
        assert_eq!(is_valid_public_ip("100.64.0.1"), None);
        assert_eq!(is_valid_public_ip("169.254.1.1"), None);
        assert_eq!(is_valid_public_ip("fe80::1"), None);
        assert_eq!(is_valid_public_ip("fd00::1"), None);
        assert_eq!(is_valid_public_ip("2001:db8::1"), None);
        assert_eq!(is_valid_public_ip("not-an-ip"), None);
    }
}
