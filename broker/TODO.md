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
- SQLite schema：`2` 已落地（`broker/src/store/`），迁移只追加、拒绝降级运行。

## 3. 已完成（0.1.0 基线）

Lint/测试（2026-12-11，并行分支合并后）：

| 环境 | 单测 | 集成（`backend_contract` / `notify_e2e` / `unix_socket` / `cli_get`） | clippy debug | clippy release |
|---|---|---|---|---|
| Windows | 161 | 9 / 跳过 / 跳过 | ✅ | ✅ |
| WSL2 Ubuntu 24.04 | 166 | 9 / 2 / 4 + cli_get 2 | ✅ | ✅ |
| CI ubuntu / windows / macos | ✅ / ✅ / ✅ | ✅ / 跳过 / 跳过 | ✅（lint job） | ✅（lint job） |

演进：12-09 基线（`6644fb9`）85/88 → 存储层 113/116 → 补用例 124/127 →
S4 130/133 → 并行分支 137/140 → 接缝 + 业务路由 148/151 →
自检与通知端到端 151/156。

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

### B7：存储层（`broker/src/store/`，schema 2）

- 依赖：`rusqlite 0.40.2`（`bundled`，MSRV 1.85 下可用的最后一个版本），部署机无需
  `libsqlite3-dev`；WAL + `synchronous=FULL` + `busy_timeout=5s`。
- `migrations.rs`：`schema_migrations` 版本表，迁移按序追加、整体事务；库存版本高于程序
  支持版本时**拒绝启动**；v1 建 `tokens` / `requests`，v2 追加
  `requested_ttl` / `approved_ttl` / `mode` / `superseded_by` / `tier` / `request_id` /
  `replay_key`，并用触发器把 `state` / `mode` / `tier` / `force` 收口到合法取值。
- `model.rs`（纯函数，跨平台可测）：`TokenRow::admit` 统一判定
  principal 不一致 / 已撤销 / 已过期 / 次数用尽；`reuse` 每次按 `now + tier_max` 重算；
  `approve_state` / `deny_state` 强制 pending 且**默认禁止自批**。
- `db.rs`：`Mutex<Connection>` 串行化读写；只按哈希查 token，明文不入库。
- `service.rs`：`issue` / `request` / `approve` / `deny` / `exchange` / `admit_token` /
  `revoke` / `sweep`；`request` 对同 principal+secret+label 的活跃请求去重；
  `exchange` 只能由 requester 换取，`single` 换完即 `consumed`。
- 修掉一个真实缺陷：主键原用 8 字节随机（64 位），同毫秒内重复申请会因主键碰撞被
  静默忽略；改为 128 位 `token::new_id()`，并加 `expires_at=300` 断言覆盖。

### B8：用例补齐与一致性修正（2026-12-10）

- **high 档 `reuse` 静默降级**：`approve(mode=Reuse)` 原先被 `Mode::resolve` 收成
  `single`，与 §5.1 不符。新增 `Mode::approve`（high/low 可 `reuse`，medium 恒
  `single`）与 `ttl::resolve_approved_grant`，审批路径改用它；缺省仍走 `resolve`，
  「没表态」不会被当成「批准复用」。
- **`validate_token` 与审批决策矛盾**：原来 `!tier.allows_reuse()` 就拒 `max_uses=0`，
  导致 high 档 reuse 审批通过却兑换失败。改为只拦 medium。
- **`sweep` 增加凭证过期**：原实现只扫 `requests`，过期凭证在库里永远是「有效」。
  新增 `Store::expire_tokens`（置 `revoked_at` + `revoked_reason='expired'`），
  `sweep` 返回 `(过期请求数, 过期凭证数)`。
- 补齐原先零覆盖的接口：`list_tokens`（含 principal 过滤）、`find_token_by_replay`、
  `supersede`（含幂等）、磁盘库重开（迁移幂等）、写入阶段被触发器拒绝。
- 新增断言：`admit` 被拒绝时**不记次、不写 `used_at`**；high reuse 换出的凭证
  多次可用且有效期不被推后。
- 文档对齐：§5.2.1 补 `Mode::resolve` / `Mode::approve` / `resolve_approved_grant`
  的对应关系，§6.2、§6.4 补 `replay_key` / `tier` 列与触发器约束；
  `docs/开发环境与验证策略.md` 里遗留的 `broker-core` / `broker-cli` 改为 `rbw-broker`。
- 用例自身的坑：在持有 `store.conn.lock()` 的同一线程里再调 `store.find_token()`
  会自锁死（已改为先释放 guard）；同一 `label` 的申请会按去重规则复用，用例需用
  不同 label 隔离。

### B9：S4 连接身份（`broker/src/peer.rs` + `transport::unix::PeerUdsListener`）
- `PeerUdsListener` 包装 `tokio::net::UnixListener`，在 **accept 时刻**取
  `SO_PEERCRED` 快照，作为 `Listener::Addr` 返回；`Connected<IncomingStream>`
  直接把它当"地址"解出来。语义因此固定在连接建立时，keep-alive 多请求共享同一
  principal（§4.3、§8.3）。
- 为什么不用 `ListenerExt::tap_io`：它只给 `&mut UnixStream`，没有地方挂
  per-connection 扩展。
- `into_make_service_with_connect_info` 只保证**提取器**拿到 `ConnectInfo`，
  不会写进请求扩展；因此 UDS 路由多挂了一层 `attach_peer_principal` 中间件，
  把 `ConnectInfo<PrincipalExt>` 搬进 `parts.extensions`。
- `PrincipalExt(Option<Principal>)` 故意不实现 `Default`：axum 的
  `FromRequestParts for Option<T>` 会把注入失败变成"没有 principal"，拒绝逻辑会
  因此退化成放行。取不到凭据时注入 `None`，提取器直接 500，不猜身份。
- 新增 `/whoami`（调试）：UDS 返回 `{"principal":"uid:<n>"}`，TCP 返回
  `{"principal":null}`。端到端断言两条传输互不串味，并验证 principal 就是对端 uid。
- 修掉测试自身的并发缺陷：`tests/unix_socket.rs` 四个用例原先共用 `PORT = 18893`，
  `cargo test` 并发执行时会连上别人的 broker（表现为 socket 权限读到 `0755`）。
  现在每个用例 `free_port()` 取独立端口，并通过 `--port` 覆盖。WSL 连跑 3 次稳定。

### B10：并行分支（四个 worktree，各自可独立验证）

| 分支 | 内容 | 验证 |
|---|---|---|
| `feat/http-backend` | `backend/http.rs` 客户端 + `tests/backend_contract.rs`（8 例，真 axum 假 sidecar）；新增 `lib.rs` 让集成测试能触达内部模块 | Win 130 + 10 + 8，WSL 133 + 10 + 8 + socket 4 |
| `feat/notify-ntfy` | `notify/ntfy.rs`：Bearer 走 header、topic 只来自配置且限字符集、body 由 `render` 生成 | Win 147，WSL 150 + socket 4 |
| `feat/ci-hardening` | `cargo check --locked`、MSRV job（现为 1.85）、socket-it 断言 `/whoami` 双传输 | 工作流用本地脚本校验（YAML + `bash -n`） |
| `feat/deploy` | systemd unit + `check-layout.sh` + 7 例自测 | `bash -n`、自测 7/7、`systemd-analyze security` 8.4→5.9 |

三个真实缺陷是这轮分支暴露的：

1. `HttpBackend` 把状态码翻译成文字后交给 `anyhow::bail!`，`Error::from(anyhow)`
   按文本再分类，404/401 全变成 `upstream`——HTTP 层会给每个 sidecar 错误回错状态。
   改为 `Error::new(code, …)` 携带 `ErrorCode`，测试用 `downcast_ref` 断言。
2. `model::can_absorb` 不检查 `superseded_by`，与文档不符；被取代但未过期的请求
   仍会吸收新请求。补判定并直接断言。
3. `deploy/check-layout.sh` 把 `stat` 的八进制输出当十进制比较，正确的 `0755`
   目录被判为可组写。

冗余清理：`model::should_expire`（生产代码零调用，SQL 里已等价实现）、
`TokenRow::describe`（零调用）。

口径说明：`lib.rs` 让整棵模块树成为公共 API，pedantic 的 `must_use_candidate` /
`missing_errors_doc` 会对全部既有入口报错。crate 级豁免这两条并注明"逐模块补齐"，
避免把无关改动塞进本次提交。

### B11：接缝 + 业务路由 + 两个并行分支（2026-12-11）

**接缝（`1f0690e`）**：`AppState` 收进 `store` / `notifier` / 审计路径，`serve`
改为接收它们；`config` 一次加完全部新字段（`backend_url`、`backend_token_env`、
`ntfy_base/topic/token_env`、`admin_principal`）；`server/routes/` 按职责拆文件，
后续分支各占一个。`router()` 保持 TCP-only，`socket_router()` 合并业务路由——
分成两个函数是安全约束：业务路由一旦挂到 TCP，"principal 必须等于连接 principal"
会退化成"TCP 上根本没有 principal 可比"。

**两个零重叠分支**：

| 分支 | 内容 | 验证 |
|---|---|---|
| `feat/selftest` | `selftest` 子命令：只读核对目录/文件权限，跨平台（Windows 显式 skip 而非假装通过） | Win 151、WSL 156 + socket 4 |
| `feat/notify-selftest` | `tests/notify_e2e.rs`：真 socket + 真 HTTP + 假 ntfy，断言"每次新建申请只发一条、去重不发、正文无凭据" | Win 148、WSL 151 + 2 + socket 4 |

**端到端测试抓到的两个真缺陷**（都藏在"通知失败不影响主流程"这条路径里，
所以此前一直没被发现）：

1. **`Title` 头带中文** → 请求在构造阶段就失败（`failed to parse header value`），
   被 `log::warn` 吞掉。标题改为 ASCII，并加 `TITLE.is_ascii()` 用例钉死。
2. **`reqwest::Client::new()` 会读 `http_proxy`** → 构建机上普遍有代理，通知
   （含请求人和 secret 名字）会被转发到未声明的主机。改为 `no_proxy()`，与
   `HttpBackend` 一致；确需代理时由部署方显式 `with_client` 注入。

**过程中修掉的接线缺陷**：业务路由最初替换掉 socket 上的 health router，
导致 UDS `/health` 变 404——由既有集成测试抓到；`/secret` 的断言也从 404 更新为
401（路由已存在，"没有凭证"与"没有路由"必须能区分）。

### B12：HttpBackend 接线（2026-12-11）

- `build_backend` 增加 `http` 分支：共享 token 只从 `backend_token_env` 指定的
  环境变量读取（写进 config 就等于写进版本库与备份），变量缺失或为空时**启动即失败**。
- `config`：`backend = "http"` 需要 `backend_url` + `backend_token_env`；非 http 后端
  **不允许**顺手写这两个字段（避免"看起来生效"）。URL 必须 http(s) 且有非空主机——
  `url` crate 把 `http://:9` 解析成 `host = Some("")`，只判 `is_none()` 会漏。
- `doctor` 在 http 后端下额外打印 `backend url` 与 `backend token env`，冒烟确认：
  有 token → `backend: http` + `backend status: error (upstream)`（侧车未起，符合预期）；
  无 token → `Error: 环境变量 RBW_SIDECAR_TOKEN 未设置`，进程未进入监听。
- `config.example.json` 补上全部新字段（默认空值，保持 `backend = "fake"` 可开箱运行）。

### B13：CLI 改走 broker HTTP（2026-12-11）

`probe` / `get` 此前进程内调用 `build_backend`，等于 CLI 自己成了第二个密钥权威，
绕过审计、状态机与 principal 校验。现在统一走 `client::BrokerClient`。

- **传输**：TCP 用 `reqwest`；UDS 用 `hyper` + `hyper-util` 手写一次
  `client::conn::http1::handshake`（`reqwest` 不支持 unix socket）。两条路径都
  `no_proxy()`：broker 在本机，走环境代理只会把请求送出本机。
- **为什么取密钥只能走 socket**：TCP 上没有连接身份，"凭证 principal == 连接
  principal" 无从成立。`get` 在 TCP 上直接报错并说明原因，而不是悄悄放行。
- **凭证来源**：`--token` 优先，其次 `RBW_BROKER_TOKEN`；都不给则本地拒绝。凭证
  不进配置文件（会被版本库与备份带走）。
- **响应体**：`SecretResponse` 的 `Debug` 手写为 `<redacted>`，避免值出现在日志或
  panic 信息里。

新增 `tests/cli_get.rs`（`cfg(unix)`），覆盖：无凭证本地拒绝、非法凭证显示
`unauthorized`、签发 → 取用 → 掩码输出、single 凭证不可复用、TCP 上拒绝取用。

两处被测试纠正的假设：`wait_for(socket.exists())` 在旧 socket 残留时立刻为真，
改为轮询**能否连接**；low 档默认 single，同一个 token 不能既 `--reveal` 又再取一次。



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
- **状态机已就绪但未接线**：`store::StoreService` 覆盖签发/申请/审批/换取/撤销/过期，
  尚未被 `serve` 与 CLI 调用；`token_db` 目前只在单测里打开。
- **业务路由已挂载，S6 校验就位**：`/issue`、`/request`、`/request/<id>`、
  `/approve`、`/deny`、`/secret/<name>` 只挂 Unix socket；`/secret` 校验
  `token.principal == 连接 principal`。TCP 上这些路径一律 404（有集成断言）。
- **`admin_principal` 为空即关闭管理端**：`/issue`、`/approve`、`/deny` 需要
  `config.admin_principal` 与连接 principal 相同；为空时返回 403 而不是放行。
- **通知已接线**：`/request` 新建时调用 `Notifier`；未配置 ntfy 时退化为
  `RecordingNotifier`。通知失败只记 warn，申请仍然落库。
- **CLI 已改走 broker HTTP**：`probe` / `get` 不再进程内构造后端（`broker/src/client.rs`）。
  `get` 需要 `runtime=unix-socket` + `--token`（或 `RBW_BROKER_TOKEN`）；TCP 上直接拒绝，
  因为那里没有连接身份可比。
- **HttpBackend 已接线**：`backend = "http"` 在 `Config::validate` 白名单内，共享
  token 只从 `backend_token_env` 指定的环境变量读取；缺失或为空时**启动即失败**，
  不会拖到第一次取密钥。
- **socket 业务路由已挂载**：UDS 上是 `router()` 与 `routes::router()` 的合并，
  `/health` 两条传输等价；TCP 上业务路由一律 404（有集成断言）。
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
   | S4 | `PeerUdsListener` + `Connected` 注入 principal | ✅ 已完成（见 B9） |
   | S5 | 双 `serve` + 共享 signal | ✅ TCP 与 UDS 共用 router；CI 断言 UDS `/health` 200 |
   | S6 | 业务路由强制 `token.principal == 连接 principal` | 未开始 |
   | S7 | 文档与 TODO 同步 | ✅ 本轮完成 |

2. **M3 业务落地**
   - ~~移植状态机并升级到 schema `2`~~ ✅ 已完成（`broker/src/store/`，B7）；
   - `/issue`、`/request`、`/approve`、`/deny`、`/secret/<name>` 接上 `StoreService`；
   - 后端错误 → `ErrorCode` → 状态码（`status_for` 已就绪）；
   - `issue` 只允许 `broker-admin`。

3. **M3.5：HttpBackend 接线**
   - ✅ 客户端、契约测试、配置校验与 `build_backend` 接线均已完成（B12）；
   - ✅ CLI 改走 broker HTTP（B13）：`probe` / `get` 用 `client::BrokerClient`；
   - 待办：真实 sidecar 联调；
   - sidecar 只绑 `127.0.0.1` + 共享 token（客户端按 Bearer 实现，且不读环境代理）。

4. **M4：ApiBackend（前提未决）**
   - 先抽 `rbw-crypto` / `rbw-client`，不复制实现；
   - 修订不变量 I1 → I1′（密钥权威改由 broker 短暂持有）。

5. **通知渠道**
   - ✅ `NtfyNotifier` 已实现（B10，`notify/ntfy.rs`）；
   - 待办：给 `Config` 加 `ntfy_base` / `ntfy_topic` / `ntfy_token`，在 `/request` 落地时调用；
   - 备选 `Gotify` / `Webhook`；通知仍不包含 secret 值。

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
