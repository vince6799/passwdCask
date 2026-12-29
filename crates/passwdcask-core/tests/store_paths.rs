//! T5.1b: integration tests for store path layout and private permissions.

use passwdcask_core::store::{
    ensure_private_dir, write_private_file, AppPaths, PathError, APP_DIR_NAME, CONFIG_FILE_NAME,
    DATABASE_FILE_NAME,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "passwdcask-store-paths-{name}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn store_paths_home_override_layout_and_ensure_dirs() {
    let home = TempDir::new("layout");
    let paths = AppPaths::resolve(Some(home.path())).unwrap();

    assert_eq!(
        paths.config_dir,
        home.path().join(".config").join(APP_DIR_NAME)
    );
    assert_eq!(
        paths.data_dir,
        home.path().join(".local").join("share").join(APP_DIR_NAME)
    );
    assert_eq!(paths.config_file(), paths.config_dir.join(CONFIG_FILE_NAME));
    assert_eq!(
        paths.database_file(),
        paths.data_dir.join(DATABASE_FILE_NAME)
    );

    // Nothing exists before ensure_dirs.
    assert!(!paths.config_dir.exists());
    assert!(!paths.data_dir.exists());

    paths.ensure_dirs().unwrap();
    assert!(paths.config_dir.is_dir());
    assert!(paths.data_dir.is_dir());
    // No stray files created by ensure_dirs.
    assert!(!paths.config_file().exists());
    assert!(!paths.database_file().exists());

    #[cfg(unix)]
    {
        assert_eq!(mode_of(&paths.config_dir), 0o700);
        assert_eq!(mode_of(&paths.data_dir), 0o700);
    }

    // Idempotent and resolves deterministically.
    paths.ensure_dirs().unwrap();
    assert_eq!(AppPaths::resolve(Some(home.path())).unwrap(), paths);
    #[cfg(unix)]
    {
        assert_eq!(mode_of(&paths.config_dir), 0o700);
        assert_eq!(mode_of(&paths.data_dir), 0o700);
    }
}

#[test]
fn store_paths_empty_home_override_is_rejected() {
    assert!(matches!(
        AppPaths::resolve(Some(Path::new(""))),
        Err(PathError::InvalidHome)
    ));
}

#[cfg(unix)]
#[test]
fn store_paths_write_private_file_creates_0600_and_tightens_existing() {
    let home = TempDir::new("private-file");
    let paths = AppPaths::resolve(Some(home.path())).unwrap();
    paths.ensure_dirs().unwrap();
    let file = paths.config_file();

    // New file gets 0600.
    write_private_file(&file, b"account_id = \"demo\"\n").unwrap();
    assert_eq!(fs::read(&file).unwrap(), b"account_id = \"demo\"\n");
    assert_eq!(mode_of(&file), 0o600);

    // Overwrite truncates old content and keeps 0600.
    write_private_file(&file, b"short").unwrap();
    assert_eq!(fs::read(&file).unwrap(), b"short");
    assert_eq!(mode_of(&file), 0o600);

    // Empty content is allowed and still 0600.
    write_private_file(&file, b"").unwrap();
    assert_eq!(fs::read(&file).unwrap(), b"");
    assert_eq!(mode_of(&file), 0o600);

    // An existing file with loose permissions is tightened to 0600.
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    write_private_file(&file, b"tightened").unwrap();
    assert_eq!(fs::read(&file).unwrap(), b"tightened");
    assert_eq!(mode_of(&file), 0o600);
}

#[test]
fn store_paths_write_private_file_requires_parent_directory() {
    let home = TempDir::new("missing-parent");
    let paths = AppPaths::resolve(Some(home.path())).unwrap();
    // ensure_dirs was not called: parent does not exist.
    let file = paths.config_file();
    let err = write_private_file(&file, b"x").unwrap_err();
    assert!(matches!(err, PathError::Io { .. }), "{err:?}");
    assert!(!file.exists());
}

#[test]
fn store_paths_ensure_private_dir_rejects_file_and_creates_nested() {
    let home = TempDir::new("dirs");
    let file = home.path().join("regular-file");
    fs::write(&file, b"x").unwrap();
    match ensure_private_dir(&file) {
        Err(PathError::NotADirectory(path)) => assert_eq!(path, file),
        other => panic!("expected NotADirectory, got {other:?}"),
    }

    let nested = home.path().join("a").join("b").join("c");
    ensure_private_dir(&nested).unwrap();
    assert!(nested.is_dir());
    #[cfg(unix)]
    assert_eq!(mode_of(&nested), 0o700);
}

#[cfg(unix)]
#[test]
fn store_paths_ensure_private_dir_tightens_existing_loose_directory() {
    use std::os::unix::fs::PermissionsExt;
    let home = TempDir::new("tighten");
    let dir = home.path().join("loose");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(mode_of(&dir), 0o755);

    ensure_private_dir(&dir).unwrap();
    assert_eq!(mode_of(&dir), 0o700);
}

#[test]
fn store_paths_from_env_is_consistent_when_available() {
    match AppPaths::from_env() {
        Ok(paths) => {
            assert!(paths.config_dir.ends_with(APP_DIR_NAME));
            assert!(paths.data_dir.ends_with(APP_DIR_NAME));
            assert!(paths.config_file().ends_with(CONFIG_FILE_NAME));
            assert!(paths.database_file().ends_with(DATABASE_FILE_NAME));
            // Resolution does not create anything by itself.
            assert_eq!(paths, AppPaths::from_env().unwrap());
        }
        Err(PathError::NoBaseDir) => {}
        Err(other) => panic!("unexpected error: {other}"),
    }
}

#[test]
fn store_paths_paths_are_isolated_between_homes() {
    let home_a = TempDir::new("iso-a");
    let home_b = TempDir::new("iso-b");
    let a = AppPaths::resolve(Some(home_a.path())).unwrap();
    let b = AppPaths::resolve(Some(home_b.path())).unwrap();

    assert!(a.config_dir.starts_with(home_a.path()));
    assert!(a.data_dir.starts_with(home_a.path()));
    assert!(b.config_dir.starts_with(home_b.path()));
    assert!(b.data_dir.starts_with(home_b.path()));
    assert_ne!(a.config_dir, b.config_dir);
    assert_ne!(a.data_dir, b.data_dir);
    assert_ne!(a.config_file(), b.config_file());
    assert_ne!(a.database_file(), b.database_file());

    a.ensure_dirs().unwrap();
    b.ensure_dirs().unwrap();
    write_private_file(&a.config_file(), b"home-a").unwrap();
    write_private_file(&b.config_file(), b"home-b").unwrap();
    assert_eq!(fs::read(a.config_file()).unwrap(), b"home-a");
    assert_eq!(fs::read(b.config_file()).unwrap(), b"home-b");
}
