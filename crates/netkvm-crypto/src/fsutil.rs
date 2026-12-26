use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Atomically write `data` to `path` using a temporary file in the same
/// directory followed by a rename. On Unix the file is created with mode 0600
/// and the final file permissions are enforced to 0600 as well.
pub(crate) fn write_private_file(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let tmp_path = temp_path_for(path);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let mut file = options.open(&tmp_path)?;
    let result = (|| -> io::Result<()> {
        file.write_all(data)?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        set_private_permissions(path)?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    result
}

fn temp_path_for(path: &Path) -> PathBuf {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("netkvm");
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(".{name}.tmp.{}.{counter}", std::process::id()))
}

#[cfg(unix)]
pub(crate) fn set_private_permissions(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{chown, MetadataExt, PermissionsExt};
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;

    // If invoked as root (e.g. `sudo netkvm-clientd pair --config-dir /etc/netkvm`)
    // inside a service-owned directory (such as `netkvm:netkvm`), inherit the
    // directory's owner/group so the non-root systemd service can read the file.
    if let Some(parent) = path.parent() {
        let dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if let Ok(meta) = fs::metadata(dir) {
            if meta.uid() != 0 {
                let _ = chown(path, Some(meta.uid()), Some(meta.gid()));
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn set_private_permissions(_path: &Path) -> io::Result<()> {
    Ok(())
}
