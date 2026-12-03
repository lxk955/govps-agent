use std::ffi::CString;
use std::fs::{self, File, Permissions};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

const UPDATE_COOLDOWN: Duration = Duration::from_secs(1800);
const MAX_BIN_BYTES: usize = 16 * 1024 * 1024;

pub fn binary_arch_tag() -> Option<&'static str> {
    if cfg!(target_arch = "x86_64") {
        Some("amd64")
    } else if cfg!(target_arch = "aarch64") {
        Some("arm64")
    } else if cfg!(target_arch = "arm") {
        Some("armv7")
    } else if cfg!(target_arch = "x86") {
        Some("i686")
    } else {
        None
    }
}

pub struct Updater {
    enabled: bool,
    last_check: Option<Instant>,
}

impl Updater {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            last_check: None,
        }
    }

    /// 检测并执行平滑自更新：仅 HTTPS + HEAD 轻量预检 + 流式落盘边写边算 X-Agent-SHA256 + --version 自检 + 原子替换 + 原地 execv 重载。
    pub fn check_and_apply(
        &mut self,
        http: &ureq::Agent,
        server_url: &str,
        token: &str,
        current_version: &str,
        target_version: Option<&str>,
    ) {
        if !self.enabled {
            return;
        }
        if !server_url.starts_with("https://") {
            return;
        }
        let now = Instant::now();
        if let Some(prev) = self.last_check {
            if now.duration_since(prev) < UPDATE_COOLDOWN {
                return;
            }
        }
        self.last_check = Some(now);

        let Some(arch) = binary_arch_tag() else {
            return;
        };
        let Ok(exe_path) = std::env::current_exe() else {
            return;
        };
        let Some(install_dir) = exe_path.parent() else {
            return;
        };
        if !install_dir.is_dir() {
            return;
        }

        let update_url = format!(
            "{}/api/monitor/agent-bin/{arch}",
            server_url.trim_end_matches('/')
        );
        let tmp_path = install_dir.join("govps-agent.new");

        match download_and_verify(
            http,
            &update_url,
            token,
            current_version,
            target_version,
            &tmp_path,
        ) {
            Ok(Some(ver_line)) => {
                if let Err(e) = fs::rename(&tmp_path, &exe_path) {
                    eprintln!("[GoVPS] 自更新原子替换失败: {e}");
                    let _ = fs::remove_file(&tmp_path);
                    return;
                }
                println!(
                    "[GoVPS] 探针已平滑升级至 {} ({ver_line})，正在原地重载...",
                    target_version.unwrap_or("最新版")
                );
                exec_self(&exe_path);
            }
            Ok(None) => {
                let _ = fs::remove_file(&tmp_path);
            }
            Err(e) => {
                eprintln!("[GoVPS] 自动更新跳过: {e}");
                let _ = fs::remove_file(&tmp_path);
            }
        }
    }
}

fn download_and_verify(
    http: &ureq::Agent,
    update_url: &str,
    token: &str,
    current_version: &str,
    target_version: Option<&str>,
    tmp_path: &Path,
) -> Result<Option<String>, String> {
    let ua = format!("GoVPS-Agent/{current_version}");

    // 1. 先发 HEAD 轻量预检版本头（0 字节正文），版本已最新直接退出，避免每小时白拉流或断开长连接
    let head = http
        .head(update_url)
        .set("User-Agent", &ua)
        .set("X-Node-Token", token)
        .timeout(Duration::from_secs(10))
        .call()
        .map_err(|e| format!("版本预检失败: {e}"))?;

    if head.status() != 200 {
        return Err(format!("HEAD HTTP {}", head.status()));
    }

    if let Some(remote_ver) = head.header("X-Agent-Version") {
        if remote_ver.trim() == current_version {
            return Ok(None);
        }
        if let Some(expected_ver) = target_version {
            if !expected_ver.is_empty() && remote_ver.trim() != expected_ver.trim() {
                return Err(format!(
                    "版本头不一致: 期望 {expected_ver}, 实际 {remote_ver}"
                ));
            }
        }
    }

    let head_sha = head
        .header("X-Agent-SHA256")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s.len() == 64)
        .ok_or_else(|| "HEAD 缺少有效的 X-Agent-SHA256 校验头".to_string())?;

    // 2. 确认有新版后再 GET，边流式写临时文件边增量计算 SHA256（仅占 8KB 栈缓冲，64MB 小鸡无内存尖峰）
    let resp = http
        .get(update_url)
        .set("User-Agent", &ua)
        .set("X-Node-Token", token)
        .timeout(Duration::from_secs(30))
        .call()
        .map_err(|e| format!("拉取新版本失败: {e}"))?;

    if resp.status() != 200 {
        return Err(format!("HTTP {}", resp.status()));
    }

    if let Some(remote_ver) = resp.header("X-Agent-Version") {
        if remote_ver.trim() == current_version {
            return Ok(None);
        }
    }

    let expected_sha = resp
        .header("X-Agent-SHA256")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s.len() == 64)
        .unwrap_or(head_sha);

    let actual_sha = stream_to_file_with_sha256(resp.into_reader(), tmp_path, MAX_BIN_BYTES)?;
    if actual_sha != expected_sha {
        return Err("SHA256 校验不匹配，已拒绝更新".to_string());
    }

    fs::set_permissions(tmp_path, Permissions::from_mode(0o755))
        .map_err(|e| format!("设置执行权限失败: {e}"))?;

    // 自检新二进制可正常启动并输出有效版本标记，防止损坏包导致服务中断
    let out = Command::new(tmp_path)
        .arg("--version")
        .output()
        .map_err(|e| format!("新二进制自检执行失败: {e}"))?;
    if !out.status.success() {
        return Err(format!("新二进制自检退出码异常: {:?}", out.status.code()));
    }
    let ver_line = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !ver_line.starts_with("govps-agent ") {
        return Err(format!("新二进制自检输出异常: {ver_line}"));
    }

    Ok(Some(ver_line))
}

fn stream_to_file_with_sha256<R: Read>(
    mut reader: R,
    tmp_path: &Path,
    max_bytes: usize,
) -> Result<String, String> {
    let mut file = File::create(tmp_path).map_err(|e| format!("创建临时文件失败: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    let mut total: usize = 0;

    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("读取二进制流失败: {e}"))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n);
        if total > max_bytes {
            return Err(format!("二进制体积超出上限: >{max_bytes} bytes"));
        }
        hasher.update(&buf[..n]);
        file.write_all(&buf[..n])
            .map_err(|e| format!("写入临时文件失败: {e}"))?;
    }

    if total == 0 {
        return Err("二进制为空 (0 bytes)".to_string());
    }
    file.flush()
        .map_err(|e| format!("刷新临时文件失败: {e}"))?;
    Ok(digest_to_hex(hasher.finalize()))
}

fn digest_to_hex(digest: impl AsRef<[u8]>) -> String {
    let bytes = digest.as_ref();
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    digest_to_hex(hasher.finalize())
}

fn exec_self(exe_path: &PathBuf) {
    let Ok(c_exe) = CString::new(exe_path.as_os_str().as_bytes()) else {
        return;
    };
    let mut c_args: Vec<CString> = vec![c_exe.clone()];
    for arg in std::env::args_os().skip(1) {
        if let Ok(ca) = CString::new(arg.as_bytes()) {
            c_args.push(ca);
        }
    }
    let mut ptrs: Vec<*const libc::c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
    ptrs.push(std::ptr::null());

    unsafe {
        libc::execv(c_exe.as_ptr(), ptrs.as_ptr());
    }
    eprintln!(
        "[GoVPS] execv 重载失败: {}",
        std::io::Error::last_os_error()
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_sha256_hex() {
        assert_eq!(
            sha256_hex(b"hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn test_stream_to_file_with_sha256_and_limit() {
        let tmp = std::env::temp_dir().join(format!("govps-stream-test-{}.bin", std::process::id()));
        let got = stream_to_file_with_sha256(Cursor::new(b"hello"), &tmp, 1024).unwrap();
        assert_eq!(
            got,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        assert_eq!(fs::read(&tmp).unwrap(), b"hello");

        let too_big = stream_to_file_with_sha256(Cursor::new(b"1234567890"), &tmp, 5);
        assert!(too_big.is_err());
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn test_binary_arch_tag_present_on_supported_host() {
        #[cfg(any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "x86"
        ))]
        assert!(binary_arch_tag().is_some());
    }
}
