# TODO — rbw-broker

> 位置：`d:/tempfile/tool/rbw/broker`
> 分支：文档在本仓库的 `dev` → `docs/broker-design`；`feat/broker-v0.1` 保留为历史与参考实现
> 定位：独立的授权层；`rbw` 仅作**设计参考**，新 broker/CLI 不保留它的运行时依赖
> 当前版本：新实现线从零开始（`feat/broker-v0.1` 上仍为 `1.15.0.2`）
> SQLite schema：现状 `1`（M3 目标 `2`）
> 设计文档：`docs/架构设计.md`、`docs/方案对比.md`、`docs/设备授权与推送设计.md`
> 更新时间：2026-12-08（补充 M3 同机 principal / Unix socket / 平台耦合结论；转向 rbw-free 新实现线）

## 1. 目标与边界

- **Vaultwarden 不改**；新实现线不依赖 `rbw` / `rbw-agent`，`CliBackend` 只作参考与对拍基线。
- 新 broker + 新 CLI 均为独立实现；CLI 默认走 TCP loopback，Unix socket 为可选强化。
- 两个进程模型保留：密钥权威进程持有会话，broker 负责 tier、token、审批、审计。
- broker 默认不接触 master password（ApiBackend 需先修订不变量，见 `docs/架构设计.md` §8.5.5 / §9.1 I1′）。
- 后端抽象 `AgentBackend`（未来 `SecretBackend`）：`CliBackend`（保留参考）/ `HttpBackend`（M3.5，可选）/ `ApiBackend`（M4+，前提未定）。
- 默认部署 = 单 hub 集中式；`mode = hub | node | node-standalone` 为配置开关，同一二进制（§8.5.4）。
- 客户端（CLI/UI/脚本）只连 broker，不直连 Vaultwarden；UI 不走 CLI（§8.5.2）。
- 同机取用可选 Unix socket + `SO_PEERCRED`；跨机后续走 mTLS。
- 不把 secret 值写进 token DB、审计或审批通知。

## 2. 版本与兼容

- 新实现线：版本号从零开始（建议 `0.1.0`），不再与 rbw 版本对齐。
- `feat/broker-v0.1`：`1.15.0.2`，仅作历史参考，不再演进。
- 新线是否需要 rbw 兼容性声明：**否**；`doctor` 不再检查 `rbw --version`。
- SQLite schema 版本：现状 `1`（新线可重新设计，M3 目标 `2`）；旧版本高时会拒绝打开。

## 3. 已完成

### M0：工程与版本

- 根 `Cargo.toml` 加入 workspace，成员 `broker`。
- 独立 crate `rbw-broker`，不依赖 rbw lib；当前只通过 CLI。
- `--version` / `doctor` / `serve` / `/health` 可用。
- 版本常量与 `cargo version` 有一致性测试。

### M1：SQLite / token 状态机

- 表：`schema_migrations / tokens / requests / rotation`。
- 字段：`principal / requester / approver / force / decision_reason / revoked_by`。
- `tokens` 只存 token 哈希；不存明文。
- `requests` 状态：`pending / approved / denied / expired / consumed`。
- 过期 pending 会迁移为 `expired`；`gc` 不再残留过期 pending。
- `approve / deny / consume` 都有过期保护。
- WAL、busy timeout、CHECK 约束、索引。
- 旧 Python token 不做迁移；旧 token 全部丢弃。

### M2a：CLI backend / policy / 管理命令

- `AgentBackend` trait；`CliBackend` 调 `rbw unlocked` + `rbw get`。
- `FakeBackend` 支撑单测，不依赖 rbw。
- 三档 policy：`high 300s` / `medium 8h` / `low 30d`。
- 命令：`issue / request / approve / deny / pending / list / revoke / gc / probe`。
- `issue` 对 high 默认拒绝；break-glass 需 `BROKER_BREAK_GLASS=1` + `--reason`。
- `approve` 默认拒绝同 principal 自批；`--allow-self` 应急并审计。
- 审计 JSONL：`issue / request / approve / deny-request / revoke / gc / notify-error`。
- 审计和邮件都不记录 secret 值。

### M2b：内建 SMTP

- `Notifier` trait；`NoopNotifier` / `SmtpNotifier` / `FakeNotifier`。
- `lettre` + rustls，不依赖 OpenSSL。
- 配置字段：`host / port / username / password / from / to / tls / timeout_ms`。
- `tls` 支持 `implicit / starttls / none`。
- SMTP 失败时请求仍保留，审计 `notify-error`，stderr warning。
- `SmtpConfig` 的 Debug 脱敏 password。
- 本地假 SMTP 服务器已实测成功；真实外部 SMTP 尚未在 hub 配置。

## 4. 验证

- `cargo test -p rbw-broker`：**61 passed / 0 failed**
- `cargo clippy -p rbw-broker --all-targets -- -D warnings`：通过
- `cargo fmt --all -- --check`：通过
- `rbw-broker --version`：`1.15.0.2`
- `/health`：200，`schema_version=1`
- CLI 集成：issue/list/request/approve/pending/break-glass 均实测
- 本地 SMTP：发送成功；失败路径审计 `notify-error`

## 5. 当前限制

> 以下多数条目针对 `feat/broker-v0.1`；新实现线（`dev`）以文档为准，代码尚未开始。

- **生产未部署**：hub 仍是旧 Python `secrets-broker`；Rust broker 只在本地通过。
- **真实 rbw 集成未跑**：新实现线不再把 rbw 作为运行时依赖，只保留"与 rbw 对拍"的可选校验。
- **M2a/M2b 之前未提交**：`f552882` 已入库。
- **无 HTTP `/request`/`/secret`**：M3 才实现；新线由新 broker 重新实现。
- **无 Unix socket / principal**：M3 设计已定（`docs/架构设计.md` §4.3 / §8.3）；新线把 socket 作为**可选强化**，默认 TCP loopback。
- **无 mTLS**：跨机身份尚未实现。
- **无 ntfy/Gotify/Webhook**：目前只有 SMTP 和 noop。
- **管理 CLI 仍靠 OS 权限**：代码层面还未强制 `broker-admin` 组。
- **Windows 构建限制解除**：新线不依赖 `rbw` / `rbw-agent`，broker 与 CLI 均可在 Windows 构建与测试；`cargo check -p rbw` 失败与此无关（rbw 本体仅作历史参考）。
- **首次部署同 uid 风险**：若走 socket 模式，client 与 broker 同 uid 时 `SO_PEERCRED` 只能证明 uid 相同。**必须先拆 uid**；默认 TCP 模式不受此限制，但强度更低（见 `docs/架构设计.md` §9.2）。
- **`probe` 只检查 unlocked**：不读取任何 secret；新线应改为 backend 自检 + `/health`。
- **后端错误不可区分**：`AgentBackend` 返回 `anyhow`，未解锁/不存在/字段不存在/超时/上游失败在 HTTP 层无法映射状态码（M3 打磨项，新线必须解决）。
- **CliBackend 每次 get 前重复 `rbw unlocked`**：额外进程与超时叠加（保留实现，不再作为默认路径）。
- **无 `mode` / `backend` 配置字段**：设计草案见 `docs/架构设计.md` §8.5.7，新线首次实现即引入。
- **默认端口仍是 8890**：已决定改 8891，需同步 `Config::default`、`config.example.json`、`empty_json_uses_defaults` 测试（新线直接以 8891 起步）。

## 6. 下一步

1. **M3：HTTP + Unix socket + principal**
   - `/request`、`/secret/<name>`；
   - socket 路径、`socket_mode`、`socket_group`；
   - `SO_PEERCRED` → `uid:<n>`；
   - token/request 绑定 principal；
   - 启用 socket 后 TCP 只保留 `/health`；
   - 跨 principal 401。
   - 设计结论见 `docs/架构设计.md` §4.3（principal 来源与 CLI/HTTP 分离）、§8.3（路径/权限/双 listener/peer_cred）、§8.4（平台耦合清单与分层目标）。

   M3 子步骤（每步可验证）：

   | 步 | 内容 | 验证 |
   |---|---|---|
   | S0 | TTL/复用模型：`requested_ttl` / `approved_ttl` / `mode` 纯函数与校验（含"报大无收益"规则） | 普通单测 |
   | S1 | `config.rs` 校验 `socket_path`（绝对路径）、`socket_mode`（仅 0600/0660）、非 Unix 上 `socket_path` 非空报错 | `cargo test -p rbw-broker`（Windows 也过） |
   | S2 | 纯函数：`Principal`、`peer_to_principal`、`umask_for`、路径状态分类 | 普通单测 |
   | S3 | bind/权限/防抢占（只清理 socket 类型，其它拒绝启动） | Linux 单测 |
   | S4 | `PeerUdsListener` + `Connected` → 注入 principal | Linux 单测 |
   | S5 | 双 `serve` + 共享 signal（`try_join!`，不用 `select!` 包 serve） | 手工启动验证 |
   | S6 | 业务路由强制 `token.principal == 连接 principal` | 单测：跨 principal 401 |
   | S7 | 文档与 unit 同步 | review |

   预计改动文件：`broker/src/config.rs`、新增 `principal` 与 `transport/unix*` 模块、`broker/src/server.rs`、`broker/src/commands.rs`（`local_principal` → `cli_principal`）、`broker/src/main.rs`、`broker/Cargo.toml`（按需）、本文档与 `config.example.json`。

   M3 讨论中明确的取舍：

   - principal = 建立连接时的对端 euid（快照），不是每请求实时查询；
   - 先设 umask 再 bind，bind 后 chmod 收尾；目录 0755 且不可组写；
   - `socket_group` 找不到组时启动失败；
   - 不在 M3 引入 authz 表，用 `tokens.principal` 比对作为授权；
   - 取用凭证绑定 requester（发起请求的 principal），approver 只能决定 `approved_ttl` 与 `mode`，不能改被授权 principal；`approved_for` 推到 M4（与 `broker-admin` 权限收敛一起做）；
   - `requested_ttl` 仅审计/审批参考，授权只看 `approved_ttl`；`reuse` 兑现时按 `min(approved_expires, now + tier_max)` 重算，报大 TTL 无收益；
   - root 不特殊放行，按 token 授权并审计；
   - TCP 路由永久只有 `/health`，不做「启用 socket 后再收缩」。

2. **M3.5（可选）：HttpBackend + contract 测试**
   - 本地 sidecar（WSL/容器内跑 `rbw`）暴露 loopback HTTP；broker 侧只做转发；
   - 只绑 `127.0.0.1` + 共享 token；错误映射与 CliBackend 一致；
   - 首次为 broker 引入 HTTP 客户端依赖（需记录在技术选型）；
   - backend contract 测试复用同一组断言（Fake/Cli/Http）；
   - 与 §8.5.4 的 `node` 模式区分：HttpBackend 是"取密钥"层，`node` 是"拓扑"层。

3. **M4：ApiBackend（前提未决）**
   - 前置：抽 `rbw-crypto` / `rbw-client`（禁止复制实现），Windows 可单测；
   - 先定"密钥权威"：外部 key-holder 或启动注入，修订不变量 I1 → I1′；
   - 未获批前只写设计，不落实现。

4. **通知渠道**
   - 优先新增 `NtfyNotifier`；
   - 备选 `GotifyNotifier` / `WebhookNotifier`；
   - 保留 `SmtpNotifier`，但 hub 不支持自建 SMTP（25 端口 blocked），外部邮件需用 relay；
   - 通知仍不包含 secret 值。

5. **部署**
   - 新路径 `/opt/rbw-broker`；
   - 生成 `rbw-broker.service`，先以 `ubuntu` 运行；
   - 验证 `rbw-agent` 已解锁、SQLite 可写、审计可写；
   - 再由 human 迁移到独立 `broker` 用户；
   - 旧 Python 服务保留回滚。

6. **权限收敛**
   - `issue` 只允许 `broker-admin` / 指定 UID；
   - agent 用户只能访问 broker socket；
   - broker 用户独占 rbw、`/opt/rbw-broker`、token DB、audit；
   - 跨机 mTLS 证书方案待定。

7. **发布**
   - M2a/M2b 提交；
   - M3 完成后再打 tag `v1.15.0.3`（以实际版本为准）；
   - 静态构建、校验和、部署文档。

## 7. 安全不变量

- 审计和通知里不得出现 secret 值。
- token DB 只存哈希；明文 token 只返回一次。
- high 档默认必须 request/approve；break-glass 必须显式环境变量 + reason。
- 默认禁止自批；任何自批必须留下 `self_approved` 审计。
- `rbw-agent` socket 不直接暴露给 client；client 只连 broker。
- 客户端不直连 Vaultwarden；任何拓扑下只有一个"密钥权威"进程登录 Vaultwarden。
- 不把 broker 接到公网；跨机只走 Tailscale + mTLS。
- 取 secret 时 token 的 principal 必须等于连接 principal；HTTP 路由不得回退到 CLI principal。
- 仅在启用 socket 时适用：启动只清理 socket 类型文件，普通文件/符号链接一律拒绝启动。
- 平台相关代码只出现在 `cfg(unix)` 的 transport 模块；主体逻辑保持跨平台可测。
- 新实现线不引入 `rbw` / `rbw-agent` 作为运行依赖；对拍属于测试手段，不复制 rbw 代码。
