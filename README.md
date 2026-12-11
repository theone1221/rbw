# rbw-broker

独立的密钥授权 broker 与 CLI：按分级（high / medium / low）决定是否审批、
有效期与复用方式，并在审计中只记录元数据、不记录 secret 值。

- 不依赖 `rbw` / `rbw-agent`；`rbw` 仅作**设计参考**，参考版本固定在
  `doy/rbw` 的 `v1.15.0`（见 [broker/src/baseline.rs](broker/src/baseline.rs) 与
  [broker/docs/基线说明.md](broker/docs/基线说明.md)）。
- Windows、Linux、macOS 均为一等目标；平台相关代码收敛在 `cfg(unix)` 的
  transport 模块。
- 当前版本 `0.1.0`：基础设施与纯函数已就绪，业务路由随 M3 补齐（见
  [broker/TODO.md](broker/TODO.md)）。

## 快速开始

```bash
pwsh scripts\verify.ps1     # 与 CI 同口径：fmt / clippy(debug+release) / 测试
cargo test -p rbw-broker
cargo run -p rbw-broker -- --config broker/config.example.json doctor
cargo run -p rbw-broker -- --config broker/config.example.json inspect
cargo run -p rbw-broker -- --config broker/config.example.json serve --port 8891
curl http://127.0.0.1:8891/health
```

`runtime` 设为 `unix-socket` 时，`/health` 在 TCP 与 socket 上行为一致
（需要 `socket_path`，仅 Unix）。`/whoami` 回显连接 principal：socket 上是
`uid:<n>`，TCP 上是 `null`（TCP 没有连接身份）。部署见 [deploy/README.md](deploy/README.md)。

## 配置要点

| 字段 | 默认 | 说明 |
|---|---|---|
| `port` | `8891` | 与旧实现（`8890`）区分 |
| `runtime` | `tcp` | `unix-socket` 为可选强化，仅 Unix |
| `backend` | `fake` | `fake`（本地）/ `cli`（对拍 `rbw`）/ `http`（sidecar，需 `backend_url` + `backend_token_env`） |
| `secrets.<name>.tier` | — | 必须是 `high` / `medium` / `low` |
| `socket_mode` | `0660` | 只接受 `0600` / `0660` |

未知字段会被拒绝；示例见 [broker/config.example.json](broker/config.example.json)。

## 目录

```text
broker/
  src/            新实现（0.1.0 基线）
    backend/      fake / cli / http（sidecar）
    domain/       tier、ttl、principal、secret
    store/        SQLite schema 2 与 token/request 状态机
    notify/       ntfy 通知渠道
    peer.rs       连接 principal（UDS SO_PEERCRED）
  docs/           架构、方案、设备授权、基线说明
  rbw/            业务基线源码留档（不编译、不入库）
  config.example.json
  TODO.md
deploy/           systemd unit、目录权限检查（含自测）
```

## 许可

MIT，见 [LICENSE](LICENSE)。上游 `rbw` 同为 MIT；本项目仅参考其设计，
不复制其代码。
