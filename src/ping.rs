use std::collections::{HashMap, VecDeque};
use std::mem;
use std::net::Ipv4Addr;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct PingStat {
    pub name: String,
    pub latency_ms: f64,
    pub loss_rate: f64,
}

#[derive(Debug, Clone, Copy)]
struct PingRound {
    sent: u32,
    recv: u32,
    rtt_ms: f64,
}

#[derive(Debug, Clone, Copy)]
pub struct CarrierTarget {
    pub name: &'static str,
    pub hosts: &'static [&'static str],
}

pub const PING_TARGETS: &[CarrierTarget] = &[
    CarrierTarget {
        name: "电信",
        hosts: &["202.96.209.133", "202.96.128.86"], // 上海电信 / 广东电信
    },
    CarrierTarget {
        name: "联通",
        hosts: &["112.64.120.1", "119.167.0.1"], // 上海联通 / 山东联通骨干
    },
    CarrierTarget {
        name: "移动",
        hosts: &["221.130.33.52", "211.136.192.6"], // 北京移动 / 广东移动
    },
];

pub struct PingTracker {
    count: u32,
    window: usize,
    enabled: bool,
    records: HashMap<&'static str, VecDeque<PingRound>>,
}

impl PingTracker {
    pub fn new(count: u32, window: usize, enabled: bool) -> Self {
        Self {
            count: count.clamp(1, 20),
            window: window.clamp(1, 30),
            enabled,
            records: HashMap::new(),
        }
    }

    pub fn probe_all(&mut self) -> Vec<PingStat> {
        if !self.enabled {
            return Vec::new();
        }

        let count = self.count;
        let base_id = (unsafe { libc::getpid() } as u16) & 0xfff0;

        let handles: Vec<_> = PING_TARGETS
            .iter()
            .enumerate()
            .map(|(idx, target)| {
                let target = *target;
                let icmp_id = base_id.wrapping_add((idx as u16) + 1);
                thread::spawn(move || (target.name, probe_carrier(target.hosts, count, icmp_id)))
            })
            .collect();

        let mut results = Vec::with_capacity(PING_TARGETS.len());
        let mut any_available = false;

        for handle in handles {
            let Ok((name, round_opt)) = handle.join() else {
                continue;
            };
            let Some(round) = round_opt else {
                continue;
            };
            any_available = true;
            let dq = self
                .records
                .entry(name)
                .or_insert_with(|| VecDeque::with_capacity(self.window));
            if dq.len() >= self.window {
                dq.pop_front();
            }
            dq.push_back(round);

            let (avg_rtt, window_loss) = aggregate_window(dq);
            results.push(PingStat {
                name: name.to_string(),
                latency_ms: avg_rtt,
                loss_rate: window_loss,
            });
        }

        if !any_available {
            return Vec::new();
        }
        results
    }
}

fn aggregate_window(dq: &VecDeque<PingRound>) -> (f64, f64) {
    let total_sent: u32 = dq.iter().map(|r| r.sent).sum();
    let total_recv: u32 = dq.iter().map(|r| r.recv).sum();
    if total_sent == 0 {
        return (0.0, 100.0);
    }

    let loss = (((total_sent.saturating_sub(total_recv)) as f64) / (total_sent as f64) * 100.0)
        .clamp(0.0, 100.0);
    let window_loss = (loss * 10.0).round() / 10.0;

    let mut weighted_sum = 0.0;
    let mut weight_count = 0u32;
    for item in dq {
        if item.recv > 0 && item.rtt_ms > 0.0 {
            weighted_sum += item.rtt_ms * (item.recv as f64);
            weight_count += item.recv;
        }
    }
    let avg_rtt = if weight_count > 0 {
        ((weighted_sum / weight_count as f64) * 10.0).round() / 10.0
    } else {
        0.0
    };
    (avg_rtt, window_loss)
}

fn probe_carrier(hosts: &[&str], count: u32, icmp_id: u16) -> Option<PingRound> {
    if hosts.is_empty() {
        return None;
    }
    let mut last_round: Option<PingRound> = None;
    for host in hosts {
        let Some(round) = probe_host(host, count, icmp_id) else {
            continue;
        };
        let has_reply = round.recv > 0;
        last_round = Some(round);
        if has_reply {
            break;
        }
    }
    last_round
}

fn probe_host(host: &str, count: u32, icmp_id: u16) -> Option<PingRound> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        if let Some(round) = probe_icmp_native(ip, count, icmp_id) {
            return Some(round);
        }
    }
    probe_via_ping_cmd(host, count)
}

/// 优先尝试 Linux 原生 ICMP socket（先非特权 SOCK_DGRAM，再 CAP_NET_RAW 的 SOCK_RAW），
/// 零子进程开销、无需系统安装 iputils-ping。
fn probe_icmp_native(target: Ipv4Addr, count: u32, icmp_id: u16) -> Option<PingRound> {
    let (fd, is_raw) = open_icmp_socket()?;
    let _guard = FdGuard(fd);

    let tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 250_000,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    let mut addr: libc::sockaddr_in = unsafe { mem::zeroed() };
    addr.sin_family = libc::AF_INET as libc::sa_family_t;
    addr.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes(target.octets()),
    };

    let mut sent = 0u32;
    let mut recv = 0u32;
    let mut rtt_sum = 0.0f64;
    let mut recv_buf = [0u8; 256];

    for seq in 1..=(count as u16) {
        let packet = build_icmp_echo_request(icmp_id, seq);
        let send_time = Instant::now();
        let n = unsafe {
            libc::sendto(
                fd,
                packet.as_ptr() as *const libc::c_void,
                packet.len(),
                0,
                &addr as *const libc::sockaddr_in as *const libc::sockaddr,
                mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EPERM) || err.raw_os_error() == Some(libc::EACCES) {
                return None;
            }
            sent += 1;
            continue;
        }
        sent += 1;

        let deadline = send_time + Duration::from_secs(1);
        loop {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let r = unsafe {
                libc::recv(
                    fd,
                    recv_buf.as_mut_ptr() as *mut libc::c_void,
                    recv_buf.len(),
                    0,
                )
            };
            if r <= 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                if err.raw_os_error() == Some(libc::EAGAIN)
                    || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                {
                    continue;
                }
                break;
            }

            let slice = &recv_buf[..(r as usize)];
            if match_icmp_echo_reply(slice, is_raw, icmp_id, seq) {
                recv += 1;
                rtt_sum += send_time.elapsed().as_secs_f64() * 1000.0;
                break;
            }
        }

        if seq < count as u16 {
            let elapsed = send_time.elapsed();
            let pacing = Duration::from_millis(200);
            if elapsed < pacing {
                thread::sleep(pacing - elapsed);
            }
        }
    }

    let avg_rtt = if recv > 0 {
        ((rtt_sum / recv as f64) * 10.0).round() / 10.0
    } else {
        0.0
    };
    Some(PingRound {
        sent,
        recv,
        rtt_ms: avg_rtt,
    })
}

fn open_icmp_socket() -> Option<(libc::c_int, bool)> {
    let fd_dgram = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP) };
    if fd_dgram >= 0 {
        return Some((fd_dgram, false));
    }
    let fd_raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP) };
    if fd_raw >= 0 {
        return Some((fd_raw, true));
    }
    None
}

struct FdGuard(libc::c_int);

impl Drop for FdGuard {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.0);
        }
    }
}

fn build_icmp_echo_request(id: u16, seq: u16) -> [u8; 24] {
    let mut pkt = [0u8; 24];
    pkt[0] = 8; // Echo Request
    pkt[1] = 0; // Code 0
    pkt[4..6].copy_from_slice(&id.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    pkt[8..16].copy_from_slice(b"govpspng");
    let csum = icmp_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    pkt
}

fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += (last as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn match_icmp_echo_reply(buf: &[u8], is_raw: bool, expected_id: u16, expected_seq: u16) -> bool {
    let icmp = if is_raw {
        if buf.len() < 20 {
            return false;
        }
        let ihl = ((buf[0] & 0x0f) as usize) * 4;
        if ihl < 20 || buf.len() < ihl + 8 {
            return false;
        }
        &buf[ihl..]
    } else {
        if buf.len() < 8 {
            return false;
        }
        buf
    };

    if icmp[0] != 0 || icmp[1] != 0 {
        return false;
    }
    let reply_id = u16::from_be_bytes([icmp[4], icmp[5]]);
    let reply_seq = u16::from_be_bytes([icmp[6], icmp[7]]);
    if is_raw {
        reply_id == expected_id && reply_seq == expected_seq
    } else {
        // Linux SOCK_DGRAM ICMP socket 由内核重写 ICMP identifier 并自动过滤属于本 socket 的回包
        reply_seq == expected_seq
    }
}

/// 降级路径：仅在原生 ICMP socket 受限（例如无特权 --user 模式且内核关闭 ping_group_range）时尝试系统 ping。
fn probe_via_ping_cmd(host: &str, count: u32) -> Option<PingRound> {
    let count_str = count.to_string();
    let run = |with_interval: bool| {
        let mut cmd = Command::new("ping");
        cmd.arg("-c").arg(&count_str);
        if with_interval {
            cmd.arg("-i").arg("0.2");
        }
        cmd.arg("-W").arg("1").arg(host);
        cmd.env("LC_ALL", "C").env("LANG", "C").env_remove("LANGUAGE");
        cmd.output()
    };

    let output = match run(true) {
        Ok(out) => {
            if !out.status.success()
                && String::from_utf8_lossy(&out.stderr)
                    .to_lowercase()
                    .contains("invalid")
            {
                run(false).ok()?
            } else {
                out
            }
        }
        Err(_) => return None,
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    Some(parse_ping_output(&stdout, count))
}

fn parse_ping_output(out: &str, default_count: u32) -> PingRound {
    let mut sent = default_count;
    let mut recv = 0u32;
    let mut rtt = 0.0f64;

    for line in out.lines() {
        if line.contains("packet loss") {
            for part in line.split(',') {
                let p = part.trim();
                if p.contains("transmitted") {
                    if let Some(v) = p.split_whitespace().next().and_then(|x| x.parse::<u32>().ok())
                    {
                        sent = v;
                    }
                } else if p.contains("received") {
                    if let Some(v) = p.split_whitespace().next().and_then(|x| x.parse::<u32>().ok())
                    {
                        recv = v;
                    }
                }
            }
        }
        if line.contains("avg") && line.contains('/') {
            if let Some((_, rhs)) = line.split_once('=') {
                if let Some(stats_str) = rhs.split_whitespace().next() {
                    let parts: Vec<&str> = stats_str.split('/').collect();
                    if parts.len() >= 2 {
                        if let Ok(avg) = parts[1].parse::<f64>() {
                            rtt = (avg * 10.0).round() / 10.0;
                        }
                    }
                }
            }
        }
    }

    PingRound {
        sent,
        recv,
        rtt_ms: rtt,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_icmp_packet_checksum_and_match() {
        let pkt = build_icmp_echo_request(0x1234, 7);
        assert_eq!(icmp_checksum(&pkt), 0);

        let mut reply = [0u8; 24];
        reply[0] = 0; // Echo Reply
        reply[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        reply[6..8].copy_from_slice(&7u16.to_be_bytes());
        assert!(match_icmp_echo_reply(&reply, false, 0x1234, 7));
        assert!(!match_icmp_echo_reply(&reply, false, 0x1234, 8));

        let mut raw_reply = vec![0x45u8; 20];
        raw_reply.extend_from_slice(&reply);
        assert!(match_icmp_echo_reply(&raw_reply, true, 0x1234, 7));
        assert!(!match_icmp_echo_reply(&raw_reply, true, 0x9999, 7));
    }

    #[test]
    fn test_parse_ping_output() {
        let iputils = "\
PING 202.96.209.133 (202.96.209.133) 56(84) bytes of data.
--- 202.96.209.133 ping statistics ---
10 packets transmitted, 9 received, 10% packet loss, time 1812ms
rtt min/avg/max/mdev = 31.2/34.56/40.1/2.1 ms
";
        let r = parse_ping_output(iputils, 10);
        assert_eq!(r.sent, 10);
        assert_eq!(r.recv, 9);
        assert_eq!(r.rtt_ms, 34.6);

        let busybox = "\
--- 202.96.209.133 ping statistics ---
10 packets transmitted, 10 packets received, 0% packet loss
round-trip min/avg/max = 12.1/15.23/18.4 ms
";
        let r2 = parse_ping_output(busybox, 10);
        assert_eq!(r2.sent, 10);
        assert_eq!(r2.recv, 10);
        assert_eq!(r2.rtt_ms, 15.2);
    }

    #[test]
    fn test_aggregate_window_weighted() {
        let mut dq = VecDeque::new();
        dq.push_back(PingRound {
            sent: 10,
            recv: 10,
            rtt_ms: 20.0,
        });
        dq.push_back(PingRound {
            sent: 10,
            recv: 5,
            rtt_ms: 50.0,
        });
        let (avg, loss) = aggregate_window(&dq);
        assert_eq!(avg, 30.0);
        assert_eq!(loss, 25.0);
    }
}
