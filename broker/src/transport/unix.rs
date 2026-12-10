#![allow(dead_code)]
//! 平台相关的 socket 细节。
//!
//! 只有本模块出现 `cfg(unix)`；其余逻辑只看 [`SocketPolicy`] / [`peer_uid`]，
//! 因此 Windows 上也能编译并跑大部分测试（见 `docs/架构设计.md` §8.4）。

use crate::config::RuntimeMode;
use anyhow::{bail, Context, Result};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketPathState {
    Missing,
    Socket,
    RegularFile,
    Symlink,
    Directory,
}

impl SocketPathState {
    /// 只有缺失或残留 socket 可以继续；其余必须人工处理。
    pub fn is_bindable(self) -> bool {
        matches!(self, Self::Missing | Self::Socket)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Socket => "socket",
            Self::RegularFile => "regular-file",
            Self::Symlink => "symlink",
            Self::Directory => "directory",
        }
    }
}

pub fn path_state(path: &Path) -> Result<SocketPathState> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(SocketPathState::Missing)
        }
        Err(error) => return Err(error).with_context(|| format!("stat {}", path.display())),
    };
    Ok(classify(&metadata))
}

#[cfg(unix)]
fn classify(metadata: &std::fs::Metadata) -> SocketPathState {
    use std::os::unix::fs::FileTypeExt as _;
    let file_type = metadata.file_type();
    if file_type.is_symlink() {
        SocketPathState::Symlink
    } else if file_type.is_socket() {
        SocketPathState::Socket
    } else if file_type.is_dir() {
        SocketPathState::Directory
    } else {
        SocketPathState::RegularFile
    }
}

#[cfg(not(unix))]
fn classify(metadata: &std::fs::Metadata) -> SocketPathState {
    if metadata.is_dir() {
        SocketPathState::Directory
    } else {
        SocketPathState::RegularFile
    }
}

/// 启动前校验：非 Unix 平台直接拒绝 unix-socket 运行模式。
pub fn ensure_supported(runtime: RuntimeMode) -> Result<()> {
    if runtime == RuntimeMode::UnixSocket && cfg!(not(unix)) {
        bail!("runtime=unix-socket 仅在 Unix 平台可用");
    }
    Ok(())
}

/// bind 前把目录权限收紧到 `0755`（不可组写/他写）。
#[cfg(unix)]
pub fn prepare_socket_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    std::fs::create_dir_all(dir)
        .with_context(|| format!("创建 socket 目录失败: {}", dir.display()))?;
    let metadata = std::fs::metadata(dir)?;
    if !metadata.is_dir() {
        bail!("socket 目录不是目录: {}", dir.display());
    }
    if metadata.permissions().mode() & 0o022 != 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))
            .with_context(|| format!("收紧 socket 目录权限失败: {}", dir.display()))?;
    }
    Ok(())
}

/// 解析 `umask` 的取值：`0600` → `0o077`，`0660` → `0o007`。
pub fn umask_for(socket_mode: &str) -> Result<u32> {
    let mode = parse_socket_mode(socket_mode)?;
    Ok(0o777 & !mode)
}

fn parse_socket_mode(socket_mode: &str) -> Result<u32> {
    let mode = u32::from_str_radix(socket_mode, 8)
        .with_context(|| format!("socket_mode 不是八进制: {socket_mode}"))?;
    if !matches!(mode, 0o600 | 0o660) {
        bail!("socket_mode 只支持 0600 / 0660");
    }
    Ok(mode)
}

/// 校验并 bind：目录收紧到 0755、只清理 socket 类型残留、bind 后按
/// `socket_mode` / `socket_group` 收口权限。
#[cfg(unix)]
pub fn bind_with_policy(
    path: &Path,
    socket_mode: &str,
    socket_group: &str,
) -> Result<tokio::net::UnixListener> {
    let mode = parse_socket_mode(socket_mode)?;
    if let Some(parent) = path.parent() {
        prepare_socket_dir(parent)?;
    }

    match path_state(path)? {
        SocketPathState::Missing => {}
        SocketPathState::Socket => {
            std::fs::remove_file(path)
                .with_context(|| format!("清理残留 socket 失败: {}", path.display()))?;
            log::warn!("已清理残留 socket {}", path.display());
        }
        other => bail!(
            "socket_path {} 已被 {} 占用，拒绝启动",
            path.display(),
            other.as_str()
        ),
    }

    let listener = tokio::net::UnixListener::bind(path)
        .with_context(|| format!("bind unix socket 失败: {}", path.display()))?;

    // bind 之后先落权限，再按需改属组，避免出现组可写窗口。
    // 任何后置步骤失败都必须把自己刚创建的 socket 删掉，否则下次启动会
    // 看到"上次失败留下的残留"，掩盖真正的错误来源。
    if let Err(error) = finalize_socket(path, mode, socket_mode, socket_group) {
        drop(listener);
        let _ = std::fs::remove_file(path);
        return Err(error);
    }
    Ok(listener)
}

#[cfg(unix)]
fn finalize_socket(path: &Path, mode: u32, socket_mode: &str, socket_group: &str) -> Result<()> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("设置 socket 权限失败: {}", path.display()))?;
    if socket_group.is_empty() {
        return Ok(());
    }
    if mode & 0o070 == 0 {
        bail!("socket_mode={socket_mode} 不开放组权限，但仍配置了 socket_group");
    }
    let gid = resolve_group(socket_group)?;
    let meta = std::fs::metadata(path)?;
    let path_c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
        .context("socket_path 含 NUL")?;
    let rc = unsafe { libc::chown(path_c.as_ptr(), meta.uid(), gid) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("chown socket 失败: {}", path.display()));
    }
    Ok(())
}

#[cfg(unix)]
fn resolve_group(name: &str) -> Result<u32> {
    let name = std::ffi::CString::new(name).context("socket_group 含 NUL")?;
    let group = unsafe { libc::getgrnam(name.as_ptr()) };
    if group.is_null() {
        bail!("socket_group 不存在");
    }
    Ok(unsafe { (*group).gr_gid })
}

#[cfg(not(unix))]
pub fn bind_with_policy(_path: &Path, _socket_mode: &str, _socket_group: &str) -> Result<()> {
    bail!("unix socket 仅在 Unix 平台可用")
}

/// 在 accept 时刻快照对端凭据的 Unix listener。
///
/// 为什么不用 `axum::serve::ListenerExt::tap_io`：它只能拿到 `&mut UnixStream`，
/// 没有地方挂 per-connection 的扩展；而 `axum::serve::serve` 会把地址交给
/// `ConnectInfo<Addr>`，所以把 principal 放进地址、由 `IntoResponseParts` 注入到
/// 请求扩展里，是唯一不需要改写 hyper 的路径。
///
/// principal 语义因此固定在**连接建立时**：同一个 keep-alive 连接的多个请求共享
/// 同一个 uid，请求阶段不再重查（见 `docs/架构设计.md` §4.3、§8.3）。
#[cfg(unix)]
pub struct PeerUdsListener {
    inner: tokio::net::UnixListener,
}

#[cfg(unix)]
impl PeerUdsListener {
    pub fn new(inner: tokio::net::UnixListener) -> Self {
        Self { inner }
    }
}

#[cfg(unix)]
impl axum::serve::Listener for PeerUdsListener {
    type Io = tokio::net::UnixStream;
    type Addr = crate::peer::PrincipalExt;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let result = tokio::net::UnixListener::accept(&self.inner).await;
            match result {
                Ok((stream, _addr)) => {
                    let principal = peer_principal(&stream);
                    return (stream, principal);
                }
                Err(error) => {
                    // 连接级错误不该杀掉 listener；只有资源耗尽这类错误才值得退避。
                    if is_resource_exhausted(&error) {
                        log::warn!("accept 失败（资源受限），稍后重试: {error}");
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    } else {
                        log::debug!("accept 失败，继续: {error}");
                    }
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        // axum 只在 `ConnectInfo` 解码时用到地址；UDS 走 `Connected` 实现，
        // 这条路径不会被调用，保留下面的错误分支仅为了满足 trait。
        Err(std::io::Error::other(
            "PeerUdsListener 的地址位被 principal 占用，请使用 Connected 解码",
        ))
    }
}

/// axum 的 `ConnectInfo<T>` 用 `Connected<IncomingStream>` 取地址；
/// 对 UDS 而言"地址"就是 accept 时快照的 principal，因此直接返回它。
#[cfg(unix)]
impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, PeerUdsListener>>
    for crate::peer::PrincipalExt
{
    fn connect_info(stream: axum::serve::IncomingStream<'_, PeerUdsListener>) -> Self {
        stream.remote_addr().clone()
    }
}

/// 连接时刻的对端 uid → principal；取不到凭据时**不猜**，直接让注入失败。
#[cfg(unix)]
fn peer_principal(stream: &tokio::net::UnixStream) -> crate::peer::PrincipalExt {
    match stream.peer_cred() {
        // `uid_t` 在 Linux/macOS 上都是 u32，无需再做一次可失败的转换。
        Ok(cred) => crate::peer::PrincipalExt(Some(crate::domain::peer_to_principal(cred.uid()))),
        Err(error) => {
            // 拿不到凭据时不能编一个身份出来：注入 None，路由层会以 500 拒绝。
            log::warn!("取 socket 对端凭据失败: {error}");
            crate::peer::PrincipalExt::missing()
        }
    }
}

#[cfg(unix)]
fn is_resource_exhausted(error: &std::io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    )
}

/// 建立连接的对端 uid。
#[cfg(unix)]
pub fn peer_uid<F>(peer_cred: F) -> Option<u32>
where
    F: FnOnce() -> Result<u32>,
{
    peer_cred().ok()
}

#[cfg(not(unix))]
pub fn peer_uid<F>(_peer_cred: F) -> Option<u32>
where
    F: FnOnce() -> Result<u32>,
{
    None
}

/// 当前进程 uid；非 Unix 返回 `None`。
///
/// `cfg` 分派已经保证了平台语义，`Option` 是给调用方的统一契约，
/// 单平台分支看起来"恒有值"属于预期，显式豁免 clippy 的化简建议。
#[allow(clippy::unnecessary_wraps)]
pub fn current_uid() -> Option<u32> {
    #[cfg(unix)]
    {
        Some(unsafe { libc::getuid() })
    }
    #[cfg(not(unix))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_path(name: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(name);
        (dir, path)
    }

    #[test]
    fn missing_path_is_bindable() {
        let (dir, path) = temp_path("broker.sock");
        assert_eq!(path_state(&path).unwrap(), SocketPathState::Missing);
        assert!(SocketPathState::Missing.is_bindable());
        assert_eq!(
            path_state(&dir.path().join("x").join("y")).unwrap(),
            SocketPathState::Missing
        );
        drop(dir);
    }

    #[test]
    fn regular_file_and_directory_are_rejected() {
        let (dir, path) = temp_path("occupied");
        std::fs::write(&path, b"keep").unwrap();
        assert_eq!(path_state(&path).unwrap(), SocketPathState::RegularFile);
        assert!(!SocketPathState::RegularFile.is_bindable());

        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        assert_eq!(path_state(&sub).unwrap(), SocketPathState::Directory);
        assert!(!SocketPathState::Directory.is_bindable());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_is_never_cleaned_up() {
        use std::os::unix::fs::symlink;
        let (dir, path) = temp_path("link.sock");
        let target = dir.path().join("target");
        std::fs::write(&target, b"x").unwrap();
        symlink(&target, &path).unwrap();
        assert_eq!(path_state(&path).unwrap(), SocketPathState::Symlink);
        assert!(!SocketPathState::Symlink.is_bindable());
    }

    #[cfg(unix)]
    #[test]
    fn bound_socket_is_classified_as_socket() {
        let (dir, path) = temp_path("live.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        assert_eq!(path_state(&path).unwrap(), SocketPathState::Socket);
        assert!(SocketPathState::Socket.is_bindable());
        drop(dir);
    }

    #[test]
    fn umask_matches_socket_mode() {
        assert_eq!(umask_for("0600").unwrap(), 0o777 & !0o600);
        assert_eq!(umask_for("0660").unwrap(), 0o777 & !0o660);
        assert!(umask_for("0644").is_err());
        assert!(umask_for("nope").is_err());
    }

    #[test]
    fn unix_socket_mode_is_rejected_off_unix() {
        assert!(ensure_supported(RuntimeMode::Tcp).is_ok());
        assert_eq!(
            ensure_supported(RuntimeMode::UnixSocket).is_ok(),
            cfg!(unix)
        );
    }

    #[cfg(unix)]
    #[test]
    fn socket_dir_becomes_not_group_writable() {
        use std::os::unix::fs::PermissionsExt as _;
        let (dir, path) = temp_path("run");
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o777)).unwrap();
        prepare_socket_dir(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
        drop(dir);
    }

    #[test]
    fn peer_uid_wraps_closure() {
        let expected = if cfg!(unix) { Some(7) } else { None };
        assert_eq!(peer_uid(|| Ok(7)), expected);
        assert_eq!(peer_uid(|| Err(anyhow::anyhow!("no cred"))), None);
    }

    #[test]
    fn current_uid_present_only_on_unix() {
        assert_eq!(current_uid().is_some(), cfg!(unix));
    }
}
