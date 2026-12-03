# GoVPS Monitor Agent (Rust)

超轻量的 [GoVPS](https://govps.xyz) VPS 监控探针，采用纯同步 Rust 编写并静态链接 `musl`：

- **零依赖单文件**：无需安装 Python3、bash 或 `iputils-ping`，二进制体积约 **~1.9 MB**，常驻内存约 **~2 MB RSS**，对 64MB/128MB NAT/Alpine 小鸡极度友好。
- **主流架构全覆盖**：自动发布 `amd64`、`arm64`、`armv7`、`i686` 四个静态二进制，并附 `checksums.sha256` 可核对校验。
- **原生 ICMP 测速**：内置轻量原生 ICMP socket 进行三网延迟与丢包滑动窗口采样（受限时自动降级系统 `ping`），零子进程开销。
- **透明安全**：源码极简（仅 5 个常见依赖 crate：`libc`、`serde`、`serde_json`、`sha2`、`ureq`），仅发起出站 HTTPS 上报，不包含任何远程命令执行、SSH 或反弹壳能力；自动更新严格校验 `HTTPS` + `X-Agent-SHA256` + 新二进制 `--version` 自检后原子替换。

## 一键安装 / 升级 / 卸载

在 [govps.xyz/monitor](https://govps.xyz/monitor) 创建节点获取专属 Token 后执行（脚本自动处理 `root` / `sudo` 权限）：

```sh
# 安装
curl -fsSL https://govps.xyz/agent.sh | sh -s <YOUR_TOKEN>

# 手动升级
curl -fsSL https://govps.xyz/agent.sh | sh -s update

# 卸载
sh /opt/govps-agent/agent.sh uninstall
```

## 从源码自行编译与核验

```sh
cargo test
cargo build --release --target x86_64-unknown-linux-musl
./target/x86_64-unknown-linux-musl/release/govps-agent --version
./target/x86_64-unknown-linux-musl/release/govps-agent --once --no-ping
```

## 环境变量说明（高级可选）

| 变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `GOVPS_TOKEN` | 必填 | 节点上报密钥（`node_...`） |
| `GOVPS_SERVER_URL` | `https://govps.xyz` | 上报服务端地址（仅接受 `https://`） |
| `GOVPS_AUTO_UPDATE` | `1` | 设为 `0` 关闭自动热更新 |
| `GOVPS_NO_PING` | `0` | 设为 `1` 关闭三网 ICMP 延迟测速 |

## License

MIT
