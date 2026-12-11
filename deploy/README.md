# 部署（0.1.0 · M3 进行中）

> 状态：产物就绪，**尚未部署**。业务路由（`/issue`、`/request`、`/secret/<name>`）
> 只在 Unix socket 上挂载，经 `unix_socket` / `notify_e2e` 集成测试验证；见
> `broker/TODO.md` §5/§6。

## 目录与权限约定

来源：`broker/docs/架构设计.md` §8.2 / §8.3。

| 路径 | 权限 | 属主 | 说明 |
|---|---|---|---|
| `/opt/rbw-broker` | `0700` | `broker:broker` | 只有 broker 用户可进 |
| `config.json` | `0600` | `broker:broker` | 含 socket 与后端参数，不得含密钥值 |
| `rbw-broker.db` | `0600` | `broker:broker` | 只存 token 哈希 |
| `audit.jsonl` | `0640` | `broker:broker` | 追加写；同组可读便于审计机采集 |
| `/run/rbw-broker/broker.sock` | `0660` | `broker:broker-client` | 组内 client 可连 |
| `/run/rbw-broker` | `0755` | `broker:broker` | 不可组写，防 symlink 抢占 |

`deploy/check-layout.sh` 只读校验上表，`deploy/check-layout.test.sh` 是它的自测
（7 个用例，含"目录可组写被拒""socket 0666 被拒"这类负例）。

## 一次性准备

```bash
sudo useradd --system --home /opt/rbw-broker --shell /usr/sbin/nologin broker
sudo groupadd --system broker-client
sudo install -d -m 0700 -o broker -g broker /opt/rbw-broker
sudo install -m 0700 -o broker -g broker ./rbw-broker /opt/rbw-broker/rbw-broker
sudo install -m 0600 -o broker -g broker ./config.json /opt/rbw-broker/config.json
sudo install -m 0644 deploy/rbw-broker.service /etc/systemd/system/rbw-broker.service
sudo systemctl daemon-reload
```

## 校验与启动

```bash
# 两条都能查：脚本版需要 POSIX shell，二进制版跨平台
sudo ./deploy/check-layout.sh --root /opt/rbw-broker
sudo /opt/rbw-broker/rbw-broker --config /opt/rbw-broker/config.json selftest
# 启用 unix socket 时一并核对 socket 与目录
sudo ./deploy/check-layout.sh --root /opt/rbw-broker --socket /run/rbw-broker/broker.sock

sudo systemctl enable --now rbw-broker
curl -fsS http://127.0.0.1:8891/health
```

`runtime = unix-socket` 时 `config.json` 需要同时写：

```json
{ "runtime": "unix-socket", "socket_path": "/run/rbw-broker/broker.sock", "socket_mode": "0660", "socket_group": "broker-client" }
```

`RuntimeDirectory=rbw-broker` 由 systemd 建目录，`RuntimeDirectoryMode=0755`
保证不可组写；`RuntimeDirectoryPreserve=yes` 让重启时不丢目录。

## 回滚

旧 Python `secrets-broker` 仍在 `127.0.0.1:8890`，端口不冲突，可以并行：

```bash
sudo systemctl stop rbw-broker
sudo systemctl disable rbw-broker
# 旧服务保持运行即可，客户端仍指向 8890
```

## 尚未覆盖

- 二进制签名与校验和（发布流程待定）；
- 从旧 `secrets-broker` 迁移既有 token（旧库 schema 1 → 新 schema 2 的迁移脚本未写）；
- 真实 Vaultwarden / rbw-agent 联调。

## 附：Vaultwarden 前端加载慢的排查记录（ubuntu1，2026-12-11）

**现象**：网页打开要 30s 以上，内嵌浏览器直接白屏超时。

**定位过程**（都在 ubuntu1 上用 curl 实测，不靠猜）：

| 检查 | 结果 | 结论 |
|---|---|---|
| 容器 `127.0.0.1:18080` | 200 | 服务端正常 |
| nginx 443/8443、LE 证书 | 在听；`Verify return code: 0` | 代理与证书正常 |
| 首屏 4 个文件 | 6,458,244 字节 | 体积大 |
| 其中 `main.js` 单文件 | TTFB 0.036s，总 **28.76s** | 服务端快，**卡在传输** |
| 公网下载速率 | **112 KB/s**（≈0.9 Mbps） | **硬瓶颈** |
| `curl -H 'Accept-Encoding: gzip'` | 体积与明文完全一致 | **gzip 没生效** |

**根因**：`/etc/nginx/nginx.conf` 里 `gzip on;` 是开着的，但 **`gzip_types` 整行被注释**，
所以 JS/CSS 一律不压缩。6.46MB 原样下发，按 112KB/s 要 58s。

**修复**：`deploy/nginx-vault-gzip.sh --apply`（只改 `conf.d/vault.conf` 的 server 块，
不动全局配置）。压缩后 1.91MB，同一链路约 7s；`Content-Encoding: gzip` 与 `Vary` 均已确认。
脚本带备份与 `--revert`。

**还有一个更快的路径（未启用）**：ubuntu1 在 Tailscale 内（`100.64.0.6`）。
把 `vault.adja.com.cn` 解析到该 IP 时，首屏 1.96MB **507ms**，比公网快约 14 倍。
需要客户端改 hosts 或做 `--resolve`，所以没有默认打开。

> `stream.d/sni.conf` 的 `default` 分支指向 headscale（`:8444`），
> 所以**不能直接用 IP 访问** —— 必须带 SNI `vault.adja.com.cn`，
> 否则拿到的是 19 字节的拒绝响应。

**新证书目前签不出来**：服务器上没有 certbot/acme.sh，80 端口从公网不可达
（HTTP-01 不通），DNS 也没有 API 凭据（DNS-01 不通）。现有证书是手工安装的，
2027-03-06 到期 —— 续期时要一并规划这条路径。
