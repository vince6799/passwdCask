//! Platform config/data directory resolution and private path helpers.
//!
//! `--home <dir>` overrides the user home directory for tests/portable setups:
//! config is `<home>/.config/passwdcask/` and data is
//! `<home>/.local/share/passwdcask/` (isolated from the real home).
//! Without an override, platform directories from the `dirs` crate are used
//! with a final `passwdcask` component.

use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Application directory name used under the platform config/data roots.
pub const APP_DIR_NAME: &str = "passwdcask";
/// Config file name inside [`AppPaths::config_dir`].
pub const CONFIG_FILE_NAME: &str = "config.toml";
/// Local SQLite database file name inside [`AppPaths::data_dir`].
pub const DATABASE_FILE_NAME: &str = "passwdcask.db";

/// Errors from path resolution and private file/directory helpers.
#[derive(Debug, Error)]
pub enum PathError {
    /// Neither an explicit `--home` override nor platform config/data dirs were available.
    #[error("could not determine user config/data directory")]
    NoBaseDir,
    /// The `--home` override was empty.
    #[error("--home override must not be empty")]
    InvalidHome,
    /// A path that should be a directory already exists as a non-directory.
    #[error("path exists but is not a directory: {}", .0.display())]
    NotADirectory(PathBuf),
    /// Underlying filesystem operation failed.
    #[error("I/O error on {}: {source}", path.display())]
    Io {
        /// Path that caused the failure.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
}

/// Resolved application config/data directories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    /// Directory containing `config.toml`.
    pub config_dir: PathBuf,
    /// Directory containing local ciphertext DB and caches.
    pub data_dir: PathBuf,
}

impl AppPaths {
    /// Resolve paths from platform directories (see the `dirs` crate).
    pub fn from_env() -> Result<Self, PathError> {
        Self::resolve(None)
    }

    /// Resolve paths, optionally overriding the user home (`--home <dir>`).
    pub fn resolve(home_override: Option<&Path>) -> Result<Self, PathError> {
        if let Some(home) = home_override {
            if home.as_os_str().is_empty() {
                return Err(PathError::InvalidHome);
            }
            return Ok(Self {
                config_dir: home.join(".config").join(APP_DIR_NAME),
                data_dir: home.join(".local").join("share").join(APP_DIR_NAME),
            });
        }
        let config_root = dirs::config_dir().ok_or(PathError::NoBaseDir)?;
        let data_root = dirs::data_dir().ok_or(PathError::NoBaseDir)?;
        Ok(Self {
            config_dir: config_root.join(APP_DIR_NAME),
            data_dir: data_root.join(APP_DIR_NAME),
        })
    }

    /// Config file path (`<config_dir>/config.toml`).
    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join(CONFIG_FILE_NAME)
    }

    /// Local SQLite database path (`<data_dir>/passwdcask.db`).
    pub fn database_file(&self) -> PathBuf {
        self.data_dir.join(DATABASE_FILE_NAME)
    }

    /// Create config/data directories (and tighten permissions to 0700 on Unix).
    pub fn ensure_dirs(&self) -> Result<(), PathError> {
        ensure_private_dir(&self.config_dir)?;
        ensure_private_dir(&self.data_dir)?;
        Ok(())
    }
}

/// Create `path` if missing and enforce owner-only permissions on Unix (0700).
///
/// If `path` already exists as a directory, its permissions are tightened to
/// 0700 as well. Fails with [`PathError::NotADirectory`] if `path` is not a
/// directory.
pub fn ensure_private_dir(path: &Path) -> Result<(), PathError> {
    if path.exists() && !path.is_dir() {
        return Err(PathError::NotADirectory(path.to_path_buf()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder
            .create(path)
            .map_err(|source| io_err(path, source))?;
        // Ensure existing directories are also tightened (mode on DirBuilder only
        // applies when creating).
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|source| io_err(path, source))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path).map_err(|source| io_err(path, source))?;
    }
    Ok(())
}

/// Tighten an existing file's permissions to 0600 on Unix without creating or
/// truncating it (no-op on non-Unix platforms). Fails with [`PathError::Io`] if
/// the file does not exist or permissions cannot be changed.
pub fn ensure_private_file_permissions(path: &Path) -> Result<(), PathError> {
    if !path.exists() {
        return Err(PathError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::from(std::io::ErrorKind::NotFound),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|source| io_err(path, source))?;
    }
    let _ = path;
    Ok(())
}

/// Write `contents` to `path`, creating the file with owner-only permissions
/// (0600 on Unix) and truncating any existing content.
///
/// The parent directory must already exist (use [`AppPaths::ensure_dirs`] or
/// [`ensure_private_dir`]). On Unix, an existing file's permissions are also
/// tightened to 0600.
pub fn write_private_file(path: &Path, contents: &[u8]) -> Result<(), PathError> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|source| io_err(path, source))?;
        file.write_all(contents)
            .map_err(|source| io_err(path, source))?;
        file.flush().map_err(|source| io_err(path, source))?;
        // Tighten permissions even when the file already existed with looser mode.
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|source| io_err(path, source))?;
    }
    #[cfg(not(unix))]
    {
        use std::io::Write;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .map_err(|source| io_err(path, source))?;
        file.write_all(contents)
            .map_err(|source| io_err(path, source))?;
        file.flush().map_err(|source| io_err(path, source))?;
    }
    Ok(())
}

fn io_err(path: &Path, source: std::io::Error) -> PathError {
    PathError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempHome(PathBuf);

    impl TempHome {
        fn new(name: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "passwdcask-paths-{name}-{}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempHome {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn resolve_with_home_override_uses_isolated_layout() {
        let home = TempHome::new("layout");
        let paths = AppPaths::resolve(Some(home.path())).unwrap();
        assert_eq!(
            paths.config_dir,
            home.path().join(".config").join(APP_DIR_NAME)
        );
        assert_eq!(
            paths.data_dir,
            home.path().join(".local").join("share").join(APP_DIR_NAME)
        );
        assert_eq!(paths.config_file(), paths.config_dir.join("config.toml"));
        assert_eq!(paths.database_file(), paths.data_dir.join("passwdcask.db"));

        paths.ensure_dirs().unwrap();
        assert!(paths.config_dir.is_dir());
        assert!(paths.data_dir.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let config_mode = fs::metadata(&paths.config_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let data_mode = fs::metadata(&paths.data_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(config_mode, 0o700);
            assert_eq!(data_mode, 0o700);
        }
        // Idempotent.
        paths.ensure_dirs().unwrap();
    }

    #[test]
    fn resolve_rejects_empty_home_override() {
        assert!(matches!(
            AppPaths::resolve(Some(Path::new(""))),
            Err(PathError::InvalidHome)
        ));
    }

    #[test]
    fn from_env_uses_platform_dirs_when_available() {
        match AppPaths::from_env() {
            Ok(paths) => {
                assert!(paths.config_dir.ends_with(APP_DIR_NAME));
                assert!(paths.data_dir.ends_with(APP_DIR_NAME));
                assert!(paths.config_file().ends_with(CONFIG_FILE_NAME));
                assert!(paths.database_file().ends_with(DATABASE_FILE_NAME));
            }
            Err(PathError::NoBaseDir) => {
                // Acceptable on platforms/environments without a home directory.
            }
            Err(other) => panic!("unexpected resolution error: {other}"),
        }
    }

    #[test]
    fn ensure_private_dir_rejects_non_directory() {
        let home = TempHome::new("notdir");
        let file = home.path().join("file");
        fs::write(&file, b"x").unwrap();
        assert!(matches!(
            ensure_private_dir(&file),
            Err(PathError::NotADirectory(p)) if p == file
        ));
    }

    #[cfg(unix)]
    #[test]
    fn ensure_private_dir_tightens_existing_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let home = TempHome::new("tighten-dir");
        let dir = home.path().join("loose");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_dir(&dir).unwrap();
        let mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[cfg(unix)]
    #[test]
    fn write_private_file_creates_0600_and_overwrites() {
        use std::os::unix::fs::PermissionsExt;
        let home = TempHome::new("private-file");
        let paths = AppPaths::resolve(Some(home.path())).unwrap();
        paths.ensure_dirs().unwrap();

        let file = paths.config_file();
        write_private_file(&file, b"account_id = \"abc\"\n").unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"account_id = \"abc\"\n");
        let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // Shorter overwrite truncates old content and keeps 0600.
        write_private_file(&file, b"new").unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"new");
        let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // Existing loose permissions are tightened by the helper.
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        write_private_file(&file, b"tight").unwrap();
        let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(fs::read(&file).unwrap(), b"tight");
    }

    #[test]
    fn write_private_file_fails_when_parent_missing() {
        let home = TempHome::new("missing-parent");
        let file = home.path().join("no-such-dir").join("file");
        let err = write_private_file(&file, b"x").unwrap_err();
        assert!(matches!(err, PathError::Io { .. }), "{err:?}");
    }
}
