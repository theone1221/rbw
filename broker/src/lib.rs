//! rbw-broker 的库形式。
//!
//! 二进制（`main.rs`）与集成测试共用**同一份**模块树：`main.rs` 只做 CLI 解析
//! 与调度，业务实现全部在这里。否则 `tests/` 里的集成测试就无法触达
//! `backend` / `store` / `peer` 这些内部模块，它们只能靠外部进程间接验证。
//!
//! 这里保持与 `main.rs` 完全一致的模块清单；任何一侧新增模块都要同步。
//!
//! 关于 lint：这些模块从"二进制私有模块"变成公共 API 后，pedantic 组里的
//! `must_use_candidate` / `missing_errors_doc` 会要求给**每一个**既有入口补文档
//! 与属性。那是与本次改动无关的大范围噪音，违反"不做无关改动"；H2 起再按模块
//! 逐一补齐。这里只豁免这两条，其余 lint 照旧。
#![allow(clippy::must_use_candidate, clippy::missing_errors_doc)]

pub mod audit;
pub mod backend;
pub mod baseline;
pub mod client;
pub mod commands;
pub mod config;
pub mod domain;
pub mod error;
pub mod notify;
pub mod peer;
pub mod selftest;
pub mod server;
pub mod store;
pub mod token;
pub mod transport;
pub mod version;
