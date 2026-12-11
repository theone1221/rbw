#![allow(dead_code)]
//! token/request 持久化（schema 2）。
//!
//! - [`migrations`]：版本化建表与升级；
//! - [`model`]：纯状态机（跨平台可测，不碰数据库）；
//! - [`db`]：SQL 读写；
//! - [`service`]：把两者粘起来并做事务编排。

pub mod db;
pub mod migrations;
pub mod model;
pub mod service;

#[allow(unused_imports)]
pub use db::Store;
#[allow(unused_imports)]
pub use model::{Admission, RequestRow, RequestState, TokenRow};
#[allow(unused_imports)]
pub use service::{Approval, IssueRequest, IssueSpec, StoreService, Voucher};
