pub mod principal;
pub mod secret;
pub mod tier;
pub mod ttl;

pub use principal::Principal;
pub use secret::{SecretRef, SecretValue};
pub use tier::Tier;

/// 后续业务路由（M3）会用到的重导出；当前 CLI 尚未全部使用。
#[allow(unused_imports)]
pub use principal::{peer_to_principal, PrincipalKind};
#[allow(unused_imports)]
pub use tier::Mode;
#[allow(unused_imports)]
pub use ttl::{approved_ttl, effective_ttl, resolve_grant, reuse_expiry, Grant};
