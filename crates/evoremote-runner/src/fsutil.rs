use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;
use sha2::{Digest, Sha256};

static RANDOM_COUNTER: AtomicU64 = AtomicU64::new(1);

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub fn sha256_prefixed(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

pub(crate) fn json_depth(value: &Value) -> usize {
    let mut max_depth = 0usize;
    let mut stack: Vec<(&Value, usize)> = vec![(value, 1)];
    while let Some((current, depth)) = stack.pop() {
        if depth > max_depth {
            max_depth = depth;
        }
        match current {
            Value::Array(items) => {
                for item in items {
                    stack.push((item, depth + 1));
                }
            }
            Value::Object(map) => {
                for item in map.values() {
                    stack.push((item, depth + 1));
                }
            }
            _ => {}
        }
    }
    max_depth
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn random_hex(byte_len: usize) -> String {
    let mut buf = vec![0u8; byte_len];
    let mut filled = false;
    if let Ok(mut f) = File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            filled = true;
        }
    }
    if !filled {
        let counter = RANDOM_COUNTER.fetch_add(1, Ordering::SeqCst);
        let seed = format!("{}-{}-{}", now_unix_ms(), std::process::id(), counter);
        let mut hasher = Sha256::new();
        hasher.update(seed.as_bytes());
        let digest = hasher.finalize();
        for (idx, slot) in buf.iter_mut().enumerate() {
            *slot = digest[idx % digest.len()];
        }
    }
    let mut out = String::with_capacity(byte_len * 2);
    for byte in buf {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub fn ensure_private_dir(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub fn create_private_dir_new(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    let handle = File::open(dir)?;
    handle.sync_all()
}

/// Writes `bytes` to `dir/name` atomically: temp file lives in a fresh 0700
/// directory under `dir`, is fsynced, renamed into place, then the parent
/// directory is fsynced. The state is never partially visible at `dir/name`.
pub fn write_private_atomic(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    ensure_private_dir(dir)?;
    let tmp_dir = dir.join(format!(".tmp-{}", random_hex(16)));
    create_private_dir_new(&tmp_dir)?;
    let tmp_file = tmp_dir.join("payload");
    let result = (|| -> io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp_file)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_file, dir.join(name))?;
        sync_dir(dir)?;
        Ok(())
    })();
    let _ = fs::remove_dir_all(&tmp_dir);
    result
}

pub fn normalize_relative_path(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.contains('\0') {
        return Err("path_empty".to_string());
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err("path_absolute".to_string());
    }
    let mut parts: Vec<String> = Vec::new();
    for component in Path::new(raw).components() {
        match component {
            Component::Normal(part) => {
                let text = part.to_string_lossy().into_owned();
                if text.is_empty() {
                    return Err("path_empty_component".to_string());
                }
                parts.push(text);
            }
            Component::CurDir => {}
            Component::ParentDir => return Err("path_traversal".to_string()),
            Component::RootDir | Component::Prefix(_) => return Err("path_absolute".to_string()),
        }
    }
    if parts.is_empty() {
        return Err("path_root".to_string());
    }
    Ok(parts.join("/"))
}

/// Resolves an agent-supplied path (absolute inside workspace or relative) to
/// a normalized workspace-relative path. Symlinks are checked lexically here;
/// callers that touch the filesystem re-verify containment after canonicalize.
pub fn resolve_workspace_path(workspace: &Path, raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.contains('\0') {
        return Err("path_empty".to_string());
    }
    let candidate = Path::new(raw);
    let relative = if candidate.is_absolute() {
        let ws = workspace.to_string_lossy();
        let raw_text = candidate.to_string_lossy();
        let ws_trim = ws.trim_end_matches('/');
        if raw_text == ws_trim {
            return Err("path_root".to_string());
        }
        let prefix = format!("{ws_trim}/");
        if let Some(rest) = raw_text.strip_prefix(&prefix) {
            rest.to_string()
        } else {
            return Err("path_outside_workspace".to_string());
        }
    } else {
        raw.to_string()
    };
    normalize_relative_path(&relative)
}

/// Atomically writes a workspace file, refusing to traverse symlinked parent
/// directories (O_NOFOLLOW + openat walk) so an agent cannot escape the
/// workspace by planting a symlink.
pub fn write_workspace_file(workspace: &Path, relative: &str, bytes: &[u8]) -> Result<(), String> {
    let normalized = match normalize_relative_path(relative) {
        Ok(value) => value,
        Err(code) => return Err(code),
    };
    fs::create_dir_all(workspace).map_err(|e| format!("workspace_create_failed: {e}"))?;
    #[cfg(unix)]
    {
        write_workspace_file_unix(workspace, &normalized, bytes)
    }
    #[cfg(not(unix))]
    {
        let target = workspace.join(&normalized);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("workspace_parent_failed: {e}"))?;
        }
        let tmp = target.with_file_name(format!(".tmp-{}", random_hex(8)));
        let mut file = File::create(&tmp).map_err(|e| format!("workspace_tmp_failed: {e}"))?;
        file.write_all(bytes)
            .map_err(|e| format!("workspace_write_failed: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("workspace_sync_failed: {e}"))?;
        drop(file);
        fs::rename(&tmp, &target).map_err(|e| format!("workspace_rename_failed: {e}"))?;
        Ok(())
    }
}

#[cfg(unix)]
fn write_workspace_file_unix(
    workspace: &Path,
    normalized: &str,
    bytes: &[u8],
) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::FromRawFd;

    fn c_string(text: &str) -> Result<CString, String> {
        CString::new(text.as_bytes()).map_err(|_| "path_contains_nul".to_string())
    }

    struct Fd(i32);
    impl Drop for Fd {
        fn drop(&mut self) {
            if self.0 >= 0 {
                unsafe {
                    libc::close(self.0);
                }
            }
        }
    }

    let workspace_c = CString::new(workspace.as_os_str().as_bytes())
        .map_err(|_| "workspace_path_contains_nul".to_string())?;
    let root_fd = unsafe {
        libc::open(
            workspace_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(format!(
            "workspace_open_failed: {}",
            io::Error::last_os_error()
        ));
    }
    let root = Fd(root_fd);

    let segments: Vec<&str> = normalized.split('/').collect();
    if segments.is_empty() {
        return Err("path_root".to_string());
    }
    let (final_name, parents) = segments.split_last().expect("non-empty segments");
    let mut current_fd = root.0;
    let mut opened_parents: Vec<Fd> = Vec::new();
    for parent in parents {
        let parent_c = c_string(parent)?;
        let mut next = unsafe {
            libc::openat(
                current_fd,
                parent_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                let mk = unsafe { libc::mkdirat(current_fd, parent_c.as_ptr(), 0o755) };
                if mk < 0 {
                    let mk_err = io::Error::last_os_error();
                    if mk_err.raw_os_error() != Some(libc::EEXIST) {
                        return Err(format!("workspace_mkdir_failed: {mk_err}"));
                    }
                }
                next = unsafe {
                    libc::openat(
                        current_fd,
                        parent_c.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if next < 0 {
                    let reopen = io::Error::last_os_error();
                    return Err(format!("workspace_parent_symlink_or_missing: {reopen}"));
                }
            } else if err.raw_os_error() == Some(libc::ELOOP)
                || err.raw_os_error() == Some(libc::ENOTDIR)
            {
                return Err("workspace_parent_symlink_denied".to_string());
            } else {
                return Err(format!("workspace_parent_open_failed: {err}"));
            }
        }
        let fd = Fd(next);
        opened_parents.push(fd);
        current_fd = next;
    }

    let final_c = c_string(final_name)?;
    let tmp_name = format!(".evoremote-tmp-{}", random_hex(12));
    let tmp_c = c_string(&tmp_name)?;
    let tmp_fd = unsafe {
        libc::openat(
            current_fd,
            tmp_c.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o644,
        )
    };
    if tmp_fd < 0 {
        return Err(format!(
            "workspace_tmp_open_failed: {}",
            io::Error::last_os_error()
        ));
    }
    let tmp_file = unsafe { File::from_raw_fd(tmp_fd) };
    let write_result = (|| -> io::Result<()> {
        let mut file = tmp_file;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        let rename =
            unsafe { libc::renameat(current_fd, tmp_c.as_ptr(), current_fd, final_c.as_ptr()) };
        if rename < 0 {
            return Err(io::Error::last_os_error());
        }
        let dir_sync = unsafe { libc::fsync(current_fd) };
        if dir_sync < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })();
    if let Err(err) = write_result {
        unsafe {
            libc::unlinkat(current_fd, tmp_c.as_ptr(), 0);
        }
        return Err(format!("workspace_write_failed: {err}"));
    }
    drop(opened_parents);
    Ok(())
}

pub fn workspace_root_relative(workspace: &Path, file: &Path) -> Option<String> {
    let rel = file.strip_prefix(workspace).ok()?;
    let text = rel.to_string_lossy().replace('\\', "/");
    if text.is_empty() || text.starts_with('/') {
        return None;
    }
    Some(text)
}
