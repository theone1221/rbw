# TODO — rbw-broker

> 位置：`broker/`
> 分支：工作分支 `dev`
> 定位：独立授权层；`rbw` 仅作**设计参考**，不保留它的运行时依赖
> 当前版本：`0.1.0`（新实现线从零开始，见 `docs/基线说明.md`）
> 参考上游：`doy/rbw` tag `v1.15.0`
> 业务基线：`feat/broker-v0.1`（`1.15.0.2`、schema `1`），代码在 `broker/rbw/` 只读留存
> 设计文档：`docs/架构设计.md`、`docs/方案对比.md`、`docs/设备授权与推送设计.md`、`docs/基线说明.md`
> 更新时间：2026-12-09（0.1.0 基线；WSL2 与 CI 双双验证 socket 语义；补 socket 集成测试与 release 门禁）

## 1. 目标与边界

- **Vaultwarden 不改**；新实现线不依赖 `rbw` / `rbw-agent`。
- broker 与 CLI 均为独立实现；CLI 默认走 TCP loopback，Unix socket 为可选强化。
- broker 默认不接触 master password；密钥权威是独立的 unlocked 后端
  （`docs/架构设计.md` §8.5.5、§9.1 I1）。
- 后端抽象 `SecretBackend`：`fake`（默认，本地/测试）/ `cli`（对拍）/
  `http`（M3.5）/ `api`（M4+，前提未定）。
- 客户端只连 broker，不直连 Vaultwarden。
- 不把 secret 值写进 token DB、SQLite、审计或审批通知。

## 2. 版本与兼容

- 新线版本从 `0.1.0` 起步，不再与 rbw 版本对齐。
- 不提供 rbw 兼容性声明；`doctor` 不再执行 `rbw --version`。
- 参考版本以常量形式写在 `broker/src/baseline.rs`，`--version` / `doctor` / `/health` 都会输出。
- SQLite schema：新线尚未落库，M3 起按 `2` 设计（`docs/架构设计.md` §6.4）。

## 3. 已完成（0.1.0 基线）

Lint/测试（2026-12-09，HEAD `6644fb9`）：

| 环境 | 单测 | `unix_socket` 集成 | clippy debug | clippy release |
|---|---|---|---|---|
| Windows | 85 | 跳过（`cfg(unix)`） | ✅ | ✅ |
| WSL2 Ubuntu 24.04 | 88 | ✅ 4/4 | ✅ | ✅ |
| CI ubuntu / windows / macos | ✅ / ✅ / ✅ | ✅ / 跳过 / 跳过 | ✅（lint job） | ✅（lint job） |

一条命令本地复现 CI：`pwsh scripts\verify.ps1`
（fmt → clippy debug → clippy release → check release → 全量测试）。

### B0：工程与版本

- 根 `Cargo.toml` 为 workspace，成员 `broker`；版本/许可/仓库统一在 `[workspace.package]`。
- crate 名称 `rbw-broker`，二进制 `rbw-broker`，版本 `0.1.0`。
- `--version` / `version` / `doctor` / `serve` / `/health` 可用。
- `baseline.rs` 固化参考上游（`doy/rbw v1.15.0`）与业务基线（`feat/broker-v0.1`）。

### B1：配置

- 字段：`bind` / `port` / `token_db` / `audit_log` / `runtime` / `socket_*` /
  `backend` / `backend_bin` / `backend_timeout_ms` / `secrets`。
- `deny_unknown_fields`：拼错的字段直接报错；示例配置用 `comment` 字段写说明。
- 默认端口 `8891`；`socket_mode` 只接受 `0600` / `0660`。
- `runtime=unix-socket` 要求 Unix 绝对路径、长度 ≤ 107、指向文件。
- `secrets.<name>` 必须有 `name` / `uuid` / `folder` 之一，`tier` 必须可解析；空 `field` / 空 `uuid` 报错。

### B2：领域纯函数

- `Tier`：high 300s / medium 8h / low 30d；`requires_approval`、`allows_reuse`。
- `Mode`：`single` / `reuse`；`reuse` 只对 low 生效。
- `ttl`：`effective_ttl`、`approved_ttl`（不许放大）、`reuse_expiry`、`resolve_grant`。
- `Principal`：`uid:<n>` / `cert:<cn>` / `client:<name>` / `tcp:<host>`，严格解析。
- `SecretRef`：uuid 优先于名称；`SecretValue` 的 Debug 永远脱敏。

### B3：安全基元

- `token`：32 字节随机，`sb_a_` 前缀（访问）/ `sb_req_`（请求），只存 `SHA-256`；
  `replay_key` 绑定 principal。
- `error`：`ErrorCode` → HTTP 状态映射，`From<anyhow::Error>` 做文本分类。
- `audit`：JSONL、串行写入、`sync_data`；写入前递归丢弃 `value` / `token` /
  `password` / `payload` 等字段。

### B4：后端与传输

- `SecretBackend` trait：`name` / `unlocked` / `get`。
- `FakeBackend`（含 `locked`）、`CliBackend`（`rbw get` 参数对齐 v1.15.0）。
- `transport::unix`：路径状态分类（缺失 / socket / 普通文件 / 符号链接 / 目录）、
  `umask_for`、目录收紧到 0755、`bind_with_policy`（只清理 socket 类型残留，
  bind 后收紧权限并按 `socket_group` chown）。
  bind 成功后的后置步骤（chmod / group 不存在 / chown）失败时会**删除自己刚创建的
  socket**，不留下掩盖真实错误的残留（`finalize_socket`）。
- 平台耦合只在 `transport::unix`；其余模块跨平台可测。

### B5：服务与命令

- HTTP：`/health` 返回版本、参考上游、runtime、backend 解锁状态；locked 时 503 + `degraded`。
- TCP 与 Unix socket 共用同一个 router；`runtime=unix-socket` 时两个 listener
  `try_join!` 并共享 Ctrl-C。
- CLI：`version` / `doctor` / `inspect [secret]` / `check-audit` / `probe` /
  `get [--reveal]` / `request` / `approve` / `serve`；`--bind` / `--port` 全局覆盖。
- `get` 审计只记元数据（secret 名、tier、principal、耗时、错误码），不记值。

### B6：验证基建

- `broker/tests/unix_socket.rs`（`cfg(unix)`）：启动真实二进制，断言���留 socket 被替换、
  权限 `0660`、UDS 与 TCP 的 `/health` 均为 200 且 `/secret/<name>` 为 404、
  普通文件占位拒绝启动且不被改动、`socket_group` 不存在拒绝启动、`runtime=tcp` 拒绝
  `socket_path`。
- `scripts/verify.ps1`：fmt → clippy(debug) → clippy(release) → check(release) → 全量测试。
- CI（`.github/workflows/ci.yml`）：`lint`（含 release 两道）、`test-{linux,windows,macos}`、
  `socket-it`（TCP `/health` 200 + 404、UDS `/health` 200 + 权限 660）。

## 4. 验证

```bash
pwsh scripts\verify.ps1          # 与 CI 同口径，一条命令跑完
cargo test -p rbw-broker
cargo clippy -p rbw-broker --all-targets -- -D warnings
cargo clippy -p rbw-broker --release --all-targets -- -D warnings
cargo run -p rbw-broker -- --config broker/config.example.json doctor
```

- `/health`：200，`broker_version=0.1.0`，`baseline.rbw=… v1.15.0`。
- `get demo-readonly`：默认打印掩码，`--reveal` 打印真实值（fake 后端）。
- `request headscale-api --ttl 9999`：`effective_ttl=300s`（报大无收益）。
- `approve headscale-api --ttl 120 --approved-ttl 600`：拒绝（不得放大）。
- `runtime=unix-socket`：socket 权限 `0660`，UDS 与 TCP 上 `/health` 都返回 200。

## 5. 当前限制

- **业务路由未实现**：`/request`、`/secret/<name>`、`/approve` 仍是占位；现有
  `request` / `approve` 只做规划校验，不落库。
- **没有 SQLite**：token/request 状态机尚未移植（参考 `broker/rbw/store.rs`）。
- **没有 principal 校验**：S4/S6 未做，socket 连接不区分调用者。
- **没有通知**：SMTP 未移植，后续优先 ntfy。
- **socket 业务路由未挂载**：`runtime=unix-socket` 目前与 TCP 共用同一个 router，
  因此 UDS 上只有 `/health`（200）。业务路由（`/issue`、`/request`、`/secret/<name>`）
  仍待 M3 落地。
- **Windows 无 socket 实测**：Windows 上 `tests/unix_socket.rs` 整体被 `cfg(unix)` 跳过，
  socket 行为只能靠 Linux（WSL / CI ubuntu）证明。
- **`probe`/`get` 走的是进程内后端**：不经过 broker 进程，M3 后改为 HTTP。
- **未部署**：生产仍是旧 Python `secrets-broker`。
- **参考提交未核对**：`REFERENCE_COMMIT` 待上游复核后填写（见 `docs/基线说明.md` §4）。

## 6. 下一步

1. **M3：HTTP + Unix socket + principal**（按子步骤推进，每步可验证）

   | 步 | 内容 | 状态 |
   |---|---|---|
   | S0 | TTL/复用纯函数与校验 | ✅ 已完成（`domain/ttl.rs`） |
   | S1 | `config.rs` 校验 socket 字段 | ✅ 已完成（路径风格按平台区分） |
   | S2 | `Principal`、`peer_to_principal`、`umask_for`、路径分类 | ✅ 已完成 |
   | S3 | bind/权限/防抢占 | ✅ WSL2 + CI 实测（含失败时清理残留） |
   | S4 | `PeerUdsListener` + `Connected` 注入 principal | 未开始 |
   | S5 | 双 `serve` + 共享 signal | ✅ TCP 与 UDS 共用 router；CI 断言 UDS `/health` 200 |
   | S6 | 业务路由强制 `token.principal == 连接 principal` | 未开始 |
   | S7 | 文档与 TODO 同步 | ✅ 本轮完成 |

2. **M3 业务落地**
   - 移植 `broker/rbw/store.rs` 的状态机并升级到 schema `2`；
   - `/issue`、`/request`、`/approve`、`/deny`、`/secret/<name>`；
   - 后端错误 → `ErrorCode` → 状态码（`status_for` 已就绪）；
   - `issue` 只允许 `broker-admin`。

3. **M3.5（可选）：HttpBackend + contract 测试**
   - sidecar 只绑 `127.0.0.1` + 共享 token；
   - Fake/Cli/Http 共用一组 contract 断言。

4. **M4：ApiBackend（前提未决）**
   - 先抽 `rbw-crypto` / `rbw-client`，不复制实现；
   - 修订不变量 I1 → I1′（密钥权威改由 broker 短暂持有）。

5. **通知渠道**
   - 优先 `NtfyNotifier`；备选 `Gotify` / `Webhook`；
   - 通知仍不包含 secret 值。

6. **部署与发布**
   - `/opt/rbw-broker` + systemd unit，独立 `broker` 用户；
   - 旧服务保留回滚；
   - M3 完成后打 tag `v0.1.0`。

## 7. 安全不变量

- 审计和通知里不得出现 secret 值；`AuditSink` 对危险字段强制丢弃。
- token DB 只存哈希；明文 token 只返回一次；请求凭证与访问凭证前缀不同。
- high 档默认必须 request/approve；break-glass 必须显式环境变量 + reason（M3 落地）。
- 默认禁止自批；任何自批必须留下 `self_approved` 审计。
- 客户端不直连 Vaultwarden；任何拓扑下只有一个"密钥权威"进程。
- 不把 broker 接到公网；跨机只走 Tailscale + mTLS。
- 取 secret 时 token 的 principal 必须等于连接 principal。
- 启动只清理 socket 类型文件，普通文件/符号链接一律拒绝启动。
- 平台相关代码只出现在 `cfg(unix)` 的 transport 模块；主体逻辑保持跨平台可测。
- 新实现线不引入 `rbw` / `rbw-agent` 作为运行依赖；对拍属于测试手段。

## 8. 验证约定

- **`cfg(unix)` 代码必须在 Linux 上编译并测试**：Windows 上永远编不到这些分支，
  本地的"全绿"对它们没有证明力。改到 `transport::unix` / `server` 的 socket 分支时，
  必须同时在 `broker/tests/unix_socket.rs` 或 CI `socket-it` 里留断言。
- **本地与 CI 同口径**：提交前跑 `pwsh scripts\verify.ps1`（fmt / clippy debug /
  clippy release / check release / 全量测试），与 `.github/workflows/ci.yml` 一致。
- **release 也要过**：`cfg(debug_assertions)` 门控的代码在 release 下消失，这类缺陷
  只有 `clippy --release` / `check --release` 能抓到。
- 真实文件系统上的 bind/chmod/属组语义易有竞态：断言要轮询，不要单点读取。
