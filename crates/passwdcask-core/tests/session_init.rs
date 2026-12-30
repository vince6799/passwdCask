//! Integration tests for vault initialization (T5.6b):
//! password policy enforcement, cleanup on persistence failure, and reopening
//! from persisted config + local DB + credential store.

use passwdcask_core::config::DeviceConfig;
use passwdcask_core::crypto::{MasterPassword, SecretKey};
use passwdcask_core::session::{init_vault, InitError, Session};
use passwdcask_core::store::creds::{CredError, CredStore, MemoryCredStore};
use passwdcask_core::store::db::{get_sync_state, latest_blob, open as open_db};
use passwdcask_core::store::paths::AppPaths;
use secrecy::{ExposeSecret, SecretBox};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

struct TempHome(PathBuf);

impl TempHome {
    fn new(name: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "passwdcask-session-init-{name}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn strong_password() -> MasterPassword {
    MasterPassword::new("Correct-Horse-Battery-Staple-42!")
}

/// Credential store whose `set` always fails, to exercise forwarded cleanup.
struct FailingSetStore;

impl CredStore for FailingSetStore {
    fn set(&self, _key: &str, _secret: &str) -> Result<(), CredError> {
        Err(CredError::Backend("injected set failure".into()))
    }
    fn get(&self, _key: &str) -> Result<Option<SecretBox<str>>, CredError> {
        Ok(None)
    }
    fn delete(&self, _key: &str) -> Result<(), CredError> {
        Ok(())
    }
}

#[test]
fn init_rejects_weak_password_before_creating_anything() {
    let home = TempHome::new("weak");
    let paths = AppPaths::resolve(Some(&home.0)).unwrap();
    let creds = MemoryCredStore::new();

    for weak in ["short", "password12345", "1234567890123456"] {
        let password = MasterPassword::new(weak);
        let err = init_vault(&paths, &creds, &password, "Personal", 100).unwrap_err();
        assert!(matches!(err, InitError::WeakPassword(_)), "{err:?}");
        assert!(!paths.config_file().exists());
        assert!(!paths.database_file().exists());
        assert!(!paths.config_dir.exists());
        assert!(!paths.data_dir.exists());
    }
}

#[test]
fn init_cleans_up_config_and_db_rows_when_credential_store_fails() {
    let home = TempHome::new("cleanup");
    let paths = AppPaths::resolve(Some(&home.0)).unwrap();
    let creds = FailingSetStore;

    let err = init_vault(&paths, &creds, &strong_password(), "Personal", 100).unwrap_err();
    assert!(
        matches!(err, InitError::Cred(CredError::Backend(_))),
        "{err:?}"
    );

    // Config file was rolled back.
    assert!(!paths.config_file().exists());

    // Database has no leftover blob or sync_state rows.
    assert!(paths.database_file().exists());
    let conn = open_db(&paths.database_file()).unwrap();
    let blobs: i64 = conn
        .query_row("SELECT COUNT(*) FROM blobs", [], |row| row.get(0))
        .unwrap();
    let states: i64 = conn
        .query_row("SELECT COUNT(*) FROM sync_state", [], |row| row.get(0))
        .unwrap();
    assert_eq!(blobs, 0);
    assert_eq!(states, 0);

    // A subsequent successful init works in the same home.
    let creds = MemoryCredStore::new();
    let ok = init_vault(&paths, &creds, &strong_password(), "Personal", 200).unwrap();
    assert_eq!(ok.container.seq, 1);
    assert!(paths.config_file().exists());
    assert_eq!(
        latest_blob(&conn, &ok.vault_id).unwrap().unwrap().rev,
        ok.rev
    );
    assert!(get_sync_state(&conn, &ok.vault_id).unwrap().unwrap().dirty);
}

#[test]
fn init_then_reopen_from_persisted_state_and_credential_store() {
    let home = TempHome::new("reopen");
    let paths = AppPaths::resolve(Some(&home.0)).unwrap();
    let creds = MemoryCredStore::new();
    let password = strong_password();

    let created = init_vault(&paths, &creds, &password, "Personal", 1_700_000_000).unwrap();
    let account_hex = created.account_id.to_hex();
    let encoded_secret = created.secret_key.encode();

    // Simulate a later launch: load non-secret config and local ciphertext.
    let cfg = DeviceConfig::load_from_paths(&paths).unwrap();
    assert_eq!(cfg.account_id, account_hex);
    assert_eq!(cfg.vault_id, created.vault_id);
    assert!(cfg.remotes.is_empty());
    assert!(!fs::read_to_string(paths.config_file())
        .unwrap()
        .contains(&encoded_secret));

    let conn = open_db(&paths.database_file()).unwrap();
    let blob = latest_blob(&conn, &cfg.vault_id).unwrap().unwrap();
    assert_eq!(blob.seq, 1);
    assert_eq!(blob.rev, created.rev);

    // Secret Key comes from CredStore, not the config.
    let cred_key = passwdcask_core::store::creds::secret_key_cred_key(&cfg.account_id);
    let stored = creds.get(&cred_key).unwrap().unwrap();
    assert_eq!(stored.expose_secret(), encoded_secret);
    let secret_key = SecretKey::parse(stored.expose_secret()).unwrap();

    let session = Session::unlock(&blob.bytes, &password, &secret_key).unwrap();
    assert_eq!(session.account_id(), account_hex);
    assert_eq!(session.vault_id(), cfg.vault_id);
    assert_eq!(session.vault().unwrap().name, "Personal");
    assert_eq!(session.seq(), 1);

    // Wrong password or wrong Secret Key still cannot open it.
    let wrong_pw = MasterPassword::new("Wrong-Horse-Battery-Staple-99!");
    assert!(Session::unlock(&blob.bytes, &wrong_pw, &secret_key).is_err());
    let wrong_key = SecretKey::from_bytes([0x99; passwdcask_core::crypto::SECRET_KEY_LEN]);
    assert!(Session::unlock(&blob.bytes, &password, &wrong_key).is_err());
}
