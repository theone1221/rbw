//! 传输层。平台相关细节集中在 [`unix`]。

pub mod unix;

pub use unix::current_uid;

/// M3 业务路由会用到的平台工具；当前 CLI 只用到 `ensure_supported` / `current_uid`。
#[allow(unused_imports)]
pub use unix::{ensure_supported, path_state, umask_for, SocketPathState};
