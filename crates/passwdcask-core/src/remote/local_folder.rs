//! Local folder remote store (`T7.2a`/`T7.2b`).
//!
//! Layout: `<root>/vaults/<vault_id>.cblob` with a sibling `.lock` file used
//! for exclusive compare-and-swap writes. `rev` is `sha256(bytes)`. Writes use
//! an atomic tmp file + fsync + rename + directory fsync and owner-only
//! permissions (0700 dirs / 0600 files on Unix). Works with NAS mounts and
//! consumer cloud sync folders (`docs/PLAN.md` §7.2).

use super::{RemoteError, RemoteHead, RemoteStore};
use crate::format::parse_container;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

/// Lock timeout while another writer holds the CAS lock.
pub const LOCK_TIMEOUT: Duration = Duration::from_secs(5);
/// Lock files older than this are considered stale (crashed process).
pub const STALE_LOCK_AGE: Duration = Duration::from_secs(60);
const LOCK_POLL_INTERVAL: Duration = Duration::from_millis(2);

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Local folder / mounted sync-folder backend for one vault.
#[derive(Debug, Clone)]
pub struct LocalFolderStore {
    root: PathBuf,
    vault_id: String,
}

impl LocalFolderStore {
    /// Create a backend rooted at `root` for `vault_id`.
    ///
    /// `vault_id` is restricted to a safe filename charset (alphanumeric,
    /// `-`, `_`, max 64 bytes) so it cannot escape the `vaults/` directory.
    pub fn new(root: impl Into<PathBuf>, vault_id: impl Into<String>) -> Result<Self, RemoteError> {
        let root = root.into();
        if root.as_os_str().is_empty() {
            return Err(RemoteError::Other(
                "local folder root must not be empty".into(),
            ));
        }
        let vault_id = vault_id.into();
        let valid = !vault_id.is_empty()
            && vault_id.len() <= 64
            && vault_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !valid {
            return Err(RemoteError::Other(
                "invalid vault id for local folder path".into(),
            ));
        }
        Ok(Self { root, vault_id })
    }

    /// Root directory configured for this store.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Directory containing the vault blob and lock file.
    pub fn vaults_dir(&self) -> PathBuf {
        self.root.join("vaults")
    }

    /// Blob path: `<root>/vaults/<vault_id>.cblob`.
    pub fn blob_path(&self) -> PathBuf {
        self.vaults_dir().join(format!("{}.cblob", self.vault_id))
    }

    /// CAS lock path: sibling `<vault_id>.cblob.lock`.
    pub fn lock_path(&self) -> PathBuf {
        self.vaults_dir()
            .join(format!("{}.cblob.lock", self.vault_id))
    }

    fn ensure_dir(&self) -> Result<(), RemoteError> {
        let dir = self.vaults_dir();
        crate::store::paths::ensure_private_dir(&dir)
            .map_err(|e| RemoteError::Other(format!("could not create local folder: {e}")))
    }

    fn read_current(&self) -> Result<(Vec<u8>, String), RemoteError> {
        match fs::read(self.blob_path()) {
            Ok(bytes) => {
                let rev = sha256_hex(&bytes);
                Ok((bytes, rev))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(RemoteError::NotFound),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Err(RemoteError::Auth(
                format!("local folder read permission denied: {e}"),
            )),
            Err(e) => Err(RemoteError::Other(format!("local folder read failed: {e}"))),
        }
    }

    fn write_atomic(&self, bytes: &[u8]) -> Result<(), RemoteError> {
        let dir = self.vaults_dir();
        let counter = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!(
            ".{}.cblob.tmp-{}-{counter}",
            self.vault_id,
            std::process::id()
        ));
        let final_path = self.blob_path();

        let open_res = {
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&tmp)
            }
            #[cfg(not(unix))]
            {
                OpenOptions::new().write(true).create_new(true).open(&tmp)
            }
        };
        let mut file = open_res
            .map_err(|e| RemoteError::Other(format!("local folder tmp open failed: {e}")))?;
        let write_res = (|| -> std::io::Result<()> {
            file.write_all(bytes)?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(RemoteError::Other(format!(
                "local folder write failed: {e}"
            )));
        }
        drop(file);
        if let Err(e) = fs::rename(&tmp, &final_path) {
            let _ = fs::remove_file(&tmp);
            return Err(RemoteError::Other(format!(
                "local folder rename failed: {e}"
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&final_path, fs::Permissions::from_mode(0o600));
        }
        // Best-effort directory fsync so the rename is durable after a crash.
        #[cfg(unix)]
        if let Ok(dir_file) = std::fs::File::open(&dir) {
            let _ = dir_file.sync_all();
        }
        Ok(())
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn head_from_bytes(bytes: &[u8]) -> Result<RemoteHead, RemoteError> {
    let container = parse_container(bytes).map_err(|e| {
        RemoteError::Other(format!("local folder blob is not a valid container: {e}"))
    })?;
    Ok(RemoteHead::new(
        sha256_hex(bytes),
        container.seq,
        bytes.len() as u64,
    ))
}

#[derive(Debug)]
struct LockGuard {
    path: PathBuf,
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn acquire_lock(lock_path: &Path) -> Result<LockGuard, RemoteError> {
    acquire_lock_with_timeout(lock_path, LOCK_TIMEOUT)
}

fn acquire_lock_with_timeout(
    lock_path: &Path,
    timeout: Duration,
) -> Result<LockGuard, RemoteError> {
    let deadline = Instant::now() + timeout;
    loop {
        let open_res = {
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(lock_path)
            }
            #[cfg(not(unix))]
            {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(lock_path)
            }
        };
        match open_res {
            Ok(mut file) => {
                let _ = write!(file, "{}", std::process::id());
                let _ = file.sync_all();
                return Ok(LockGuard {
                    path: lock_path.to_path_buf(),
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // Remove a stale lock left by a crashed process.
                if let Ok(meta) = fs::metadata(lock_path) {
                    if let Ok(modified) = meta.modified() {
                        if SystemTime::now()
                            .duration_since(modified)
                            .map(|age| age >= STALE_LOCK_AGE)
                            .unwrap_or(false)
                        {
                            let _ = fs::remove_file(lock_path);
                            continue;
                        }
                    }
                }
                if Instant::now() >= deadline {
                    return Err(RemoteError::Other(
                        "local folder lock timeout (another writer active)".into(),
                    ));
                }
                std::thread::sleep(LOCK_POLL_INTERVAL);
            }
            Err(e) => {
                return Err(RemoteError::Other(format!(
                    "local folder lock open failed: {e}"
                )))
            }
        }
    }
}

impl RemoteStore for LocalFolderStore {
    fn head(&self) -> Result<RemoteHead, RemoteError> {
        let (bytes, _rev) = self.read_current()?;
        head_from_bytes(&bytes)
    }

    fn get(&self) -> Result<Vec<u8>, RemoteError> {
        self.read_current().map(|(bytes, _)| bytes)
    }

    fn put(
        &self,
        base_rev: Option<&str>,
        blob: &[u8],
        _message: &str,
    ) -> Result<RemoteHead, RemoteError> {
        // Validate the container header before touching the remote folder.
        let new_head = head_from_bytes(blob)?;
        self.ensure_dir()?;
        let _lock = acquire_lock(&self.lock_path())?;

        let current = match self.read_current() {
            Ok((_bytes, rev)) => Some(rev),
            Err(RemoteError::NotFound) => None,
            Err(err) => return Err(err),
        };
        match (base_rev, current.as_deref()) {
            (None, Some(actual)) => {
                return Err(RemoteError::Conflict {
                    expected: None,
                    actual: Some(actual.to_string()),
                })
            }
            (Some(expected), None) => {
                return Err(RemoteError::Conflict {
                    expected: Some(expected.to_string()),
                    actual: None,
                })
            }
            (Some(expected), Some(actual)) if expected != actual => {
                return Err(RemoteError::Conflict {
                    expected: Some(expected.to_string()),
                    actual: Some(actual.to_string()),
                })
            }
            _ => {}
        }

        self.write_atomic(blob)?;
        Ok(new_head)
    }

    fn list_history(&self) -> Result<Vec<RemoteHead>, RemoteError> {
        match self.head() {
            Ok(head) => Ok(vec![head]),
            Err(RemoteError::NotFound) => Ok(Vec::new()),
            Err(err) => Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote::conformance::run_conformance;
    use std::sync::atomic::AtomicUsize;

    fn temp_root(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "passwdcask-local-folder-{name}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    struct TempDir(PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const TEST_VAULT_ID: &str = "11223344556677889900aabbccddeeff";

    #[test]
    fn local_folder_passes_conformance_suite() {
        let dir = TempDir(temp_root("conformance"));
        let counter = AtomicUsize::new(0);
        let base = dir.0.clone();
        run_conformance(move || {
            let n = counter.fetch_add(1, Ordering::Relaxed);
            let root = base.join(format!("run-{n}"));
            Box::new(LocalFolderStore::new(root, TEST_VAULT_ID).unwrap())
        });
    }

    #[test]
    fn path_layout_permissions_and_list_history() {
        let dir = TempDir(temp_root("layout"));
        let store = LocalFolderStore::new(&dir.0, TEST_VAULT_ID).unwrap();
        assert_eq!(store.vaults_dir(), dir.0.join("vaults"));
        assert_eq!(
            store.blob_path(),
            dir.0.join("vaults").join(format!("{TEST_VAULT_ID}.cblob"))
        );
        assert!(store.list_history().unwrap().is_empty());

        let bytes = crate::remote::conformance_blob(1, None);
        let head = store.put(None, &bytes, "test").unwrap();
        assert_eq!(fs::read(store.blob_path()).unwrap(), bytes);
        assert_eq!(store.get().unwrap(), bytes);
        assert!(store.list_history().unwrap().contains(&head));
        // Lock file is removed after put.
        assert!(!store.lock_path().exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = fs::metadata(store.blob_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600);
            let dir_mode = fs::metadata(store.vaults_dir())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
        }

        // Corrupting the stored blob makes head fail cleanly (not panic).
        let bad = store.blob_path();
        fs::write(&bad, b"not a container").unwrap();
        assert!(matches!(store.head(), Err(RemoteError::Other(_))));
    }

    #[test]
    fn invalid_vault_id_and_empty_root_are_rejected() {
        assert!(LocalFolderStore::new("", TEST_VAULT_ID).is_err());
        for bad in ["", "a/b", "../x", "a.b", &"x".repeat(65)] {
            assert!(
                LocalFolderStore::new("/tmp", bad).is_err(),
                "accepted {bad}"
            );
        }
        assert!(LocalFolderStore::new("/tmp", "vault-1_x").is_ok());
    }

    #[test]
    fn exclusive_lock_blocks_second_writer_until_released() {
        let dir = TempDir(temp_root("lock"));
        let store = LocalFolderStore::new(&dir.0, TEST_VAULT_ID).unwrap();
        store.ensure_dir().unwrap();
        let lock_path = store.lock_path();

        // Another writer holds the lock.
        fs::write(&lock_path, b"other").unwrap();
        let err = acquire_lock_with_timeout(&lock_path, Duration::from_millis(30)).unwrap_err();
        assert!(matches!(err, RemoteError::Other(_)), "{err:?}");
        fs::remove_file(&lock_path).unwrap();

        // Acquiring succeeds and Drop releases the lock file.
        let guard = acquire_lock(&lock_path).unwrap();
        assert!(lock_path.exists());
        drop(guard);
        assert!(!lock_path.exists());
    }
}
