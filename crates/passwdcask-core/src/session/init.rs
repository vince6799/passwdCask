//! First-time vault initialization (`T5.6a`).
//!
//! [`create_vault`] builds a brand-new account + vault entirely in memory:
//! random `account_id`/`vault_id`/Secret Key, account-bound KDF params, derived
//! account key and a sealed version-1 `.cblob` container.
//!
//! [`init_vault`] additionally persists the result: ciphertext blob into the
//! local SQLite store (`sync_state.dirty = true`), non-secret `DeviceConfig`
//! TOML (0600), and the Secret Key into the [`CredStore`] (never the TOML or
//! SQLite database; see `docs/PLAN.md` §7.4).

use crate::config::ConfigError;
use crate::config::DeviceConfig;
use crate::crypto::{
    check_password, derive_keys, AccountId, CryptoError, KdfParams, MasterPassword, PasswordError,
    SecretKey, SymKey,
};
use crate::format::{container_rev_hex, seal, FormatError, VaultContainer};
use crate::kit::KitData;
use crate::store::creds::{secret_key_cred_key, CredError, CredStore};
use crate::store::db::{
    open as open_db, save_blob, set_sync_state, BlobRecord, BlobSource, DbError, SyncState,
};
use crate::store::paths::{AppPaths, PathError};
use crate::vault::{Vault, VaultError};
use rusqlite::Connection;
use std::fmt;
use thiserror::Error;

/// Length of a generated vault id in bytes (hex-encoded to 32 chars).
pub const VAULT_ID_LEN: usize = 16;

/// Errors from vault initialization. Messages never contain secret values.
#[derive(Debug, Error)]
pub enum InitError {
    /// Cryptographic operation/generation error.
    #[error("cryptography error: {0}")]
    Crypto(#[from] CryptoError),
    /// Container sealing error (including vault validation).
    #[error("container format error: {0}")]
    Format(#[from] FormatError),
    /// Vault payload validation error.
    #[error("vault validation error: {0}")]
    Vault(#[from] VaultError),
    /// Local database error.
    #[error("local store error: {0}")]
    Db(#[from] DbError),
    /// Direct SQLite error while persisting the initial blob.
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// Config/data directory or private file error.
    #[error("path error: {0}")]
    Path(#[from] PathError),
    /// Device config serialization/write error.
    #[error("config error: {0}")]
    Config(#[from] ConfigError),
    /// Credential store error (storing the Secret Key).
    #[error("credential error: {0}")]
    Cred(#[from] CredError),
    /// Master password rejected by the strength policy.
    #[error("weak master password: {0}")]
    WeakPassword(#[from] PasswordError),
}

/// Result of creating a new account/vault (and, for [`init_vault`], persisting it).
///
/// Contains the Secret Key and kit material in memory for the caller to show /
/// export once; it must never be logged or persisted in plaintext.
pub struct InitResult {
    /// Freshly generated non-secret account id.
    pub account_id: AccountId,
    /// Freshly generated Secret Key (also stored in [`CredStore`] by [`init_vault`]).
    pub secret_key: SecretKey,
    /// Freshly generated vault id (32 lowercase hex chars).
    pub vault_id: String,
    /// Account-bound Argon2id parameters used for the container.
    pub kdf: KdfParams,
    /// Sealed version-1 container.
    pub container: VaultContainer,
    /// Canonical container bytes (persisted locally by [`init_vault`]).
    pub blob: Vec<u8>,
    /// `sha256` hex of [`Self::blob`].
    pub rev: String,
    /// Data for rendering the Emergency Kit (in memory only).
    pub kit_data: KitData,
}

impl fmt::Debug for InitResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InitResult")
            .field("account_id", &self.account_id.to_hex())
            .field("secret_key", &"[REDACTED]")
            .field("vault_id", &self.vault_id)
            .field("seq", &self.container.seq)
            .field("rev", &self.rev)
            .field("blob_len", &self.blob.len())
            .finish()
    }
}

/// Generate a random 32-hex-char vault id.
pub fn generate_vault_id() -> Result<String, CryptoError> {
    let mut bytes = [0u8; VAULT_ID_LEN];
    getrandom::fill(&mut bytes).map_err(|e| CryptoError::Random(e.to_string()))?;
    Ok(hex::encode(bytes))
}

struct CreatedVault {
    result: InitResult,
    ak: SymKey,
    vault: Vault,
}

fn build_new_vault(
    password: &MasterPassword,
    name: &str,
    now: u64,
) -> Result<CreatedVault, InitError> {
    // Enforce the master password policy before generating or persisting anything.
    check_password(password.expose())?;

    let account_id = AccountId::generate()?;
    let secret_key = SecretKey::generate()?;
    let vault_id = generate_vault_id()?;
    let kdf = KdfParams::for_account(&account_id);

    let vault = Vault::new(vault_id.clone(), account_id.to_hex(), name, now);
    vault.validate()?;

    let derived = derive_keys(password, &secret_key, &kdf, &account_id)?;
    let ak = derived.ak;

    let container = seal(&ak, &kdf, &vault, 1, None)?;
    let blob = container.to_canonical_bytes()?;
    let rev = container_rev_hex(&blob);

    let kit_data = KitData {
        account_id: account_id.to_hex(),
        secret_key: secret_key.encode(),
        vault_id: vault_id.clone(),
        vault_name: name.to_string(),
        created_at: now,
    };

    let result = InitResult {
        account_id,
        secret_key,
        vault_id,
        kdf,
        container,
        blob,
        rev,
        kit_data,
    };
    Ok(CreatedVault { result, ak, vault })
}

/// Create a new account + vault in memory (no disk writes).
///
/// Generates account id, Secret Key, vault id, KDF params and the sealed
/// version-1 container. Use [`init_vault`] to also persist locally.
pub fn create_vault(
    password: &MasterPassword,
    name: &str,
    now: u64,
) -> Result<InitResult, InitError> {
    Ok(build_new_vault(password, name, now)?.result)
}

/// Create and persist a new account + vault.
///
/// Persists:
/// - ciphertext blob (version 1, `seq=1`) + `sync_state(dirty=1)` into the local
///   SQLite database (`<data_dir>/passwdcask.db`),
/// - non-secret [`DeviceConfig`] (`account_id`, `vault_id`, empty remotes) to
///   `<config_dir>/config.toml` with 0600 permissions,
/// - Secret Key to `creds` under `secret-key:<account_id>` (never to TOML/DB).
pub fn init_vault(
    paths: &AppPaths,
    creds: &dyn CredStore,
    password: &MasterPassword,
    name: &str,
    now: u64,
) -> Result<InitResult, InitError> {
    let CreatedVault {
        result,
        ak: _ak,
        vault: _vault,
    } = build_new_vault(password, name, now)?;

    paths.ensure_dirs()?;
    let conn: Connection = open_db(&paths.database_file())?;

    // Persist the already-sealed version-1 container so the returned blob/rev
    // exactly matches the locally stored row.
    let config_path = paths.config_file();
    let config_existed = config_path.exists();
    let tx = conn.unchecked_transaction()?;
    save_blob(
        &tx,
        &BlobRecord {
            vault_id: result.vault_id.clone(),
            rev: result.rev.clone(),
            seq: 1,
            source: BlobSource::Local,
            created_at: now,
            bytes: result.blob.clone(),
        },
    )?;
    set_sync_state(
        &tx,
        &SyncState {
            vault_id: result.vault_id.clone(),
            last_rev: None,
            last_seq: 0,
            dirty: true,
            last_sync_at: None,
        },
    )?;
    tx.commit()?;

    let cfg = DeviceConfig::new(result.account_id.to_hex(), result.vault_id.clone());
    if let Err(err) = cfg.save_to_paths(paths) {
        cleanup_partial_init(
            &conn,
            &result.vault_id,
            &result.rev,
            &config_path,
            config_existed,
        );
        return Err(err.into());
    }

    // Store the Secret Key in the credential store (canonical encoded form).
    if let Err(err) = creds.set(
        &secret_key_cred_key(&result.account_id.to_hex()),
        &result.secret_key.encode(),
    ) {
        cleanup_partial_init(
            &conn,
            &result.vault_id,
            &result.rev,
            &config_path,
            config_existed,
        );
        return Err(err.into());
    }

    // `_ak` and `_vault` drop here; `SymKey`/`Vault` handle cleanup.
    Ok(result)
}

/// Best-effort rollback of partially written init state after a persistence
/// failure (removes the new blob/sync_state row and any newly written config).
fn cleanup_partial_init(
    conn: &Connection,
    vault_id: &str,
    rev: &str,
    config_path: &std::path::Path,
    config_existed: bool,
) {
    let _ = crate::store::db::delete_blob(conn, vault_id, rev);
    let _ = conn.execute("DELETE FROM sync_state WHERE vault_id = ?1", [vault_id]);
    if !config_existed {
        let _ = std::fs::remove_file(config_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DeviceConfig;
    use crate::format::open;
    use crate::session::Session;
    use crate::store::creds::MemoryCredStore;
    use crate::store::db::{get_blob, get_sync_state, latest_blob};
    use secrecy::ExposeSecret;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempHome(std::path::PathBuf);

    impl TempHome {
        fn new(name: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "passwdcask-init-{name}-{}-{nanos}",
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

    fn test_password() -> MasterPassword {
        MasterPassword::new("Correct-Horse-Battery-Staple-42!")
    }

    #[test]
    fn create_vault_builds_version_one_and_unlocks_with_secret_key() {
        let password = test_password();
        let created = create_vault(&password, "Personal", 1_700_000_000).unwrap();

        let account_hex = created.account_id.to_hex();
        assert_eq!(account_hex.len(), 32);
        assert_eq!(created.vault_id.len(), 32);
        assert_eq!(created.container.seq, 1);
        assert_eq!(created.container.prev, None);
        assert_eq!(created.container.account_id, account_hex);
        assert_eq!(created.container.vault_id, created.vault_id);
        assert_eq!(
            created.blob,
            created.container.to_canonical_bytes().unwrap()
        );
        assert_eq!(created.rev, container_rev_hex(&created.blob));
        assert_eq!(created.kdf, KdfParams::for_account(&created.account_id));

        let encoded = created.secret_key.encode();
        assert_eq!(encoded.len(), 39);
        assert_eq!(SecretKey::parse(&encoded).unwrap(), created.secret_key);
        assert_eq!(created.kit_data.account_id, account_hex);
        assert_eq!(created.kit_data.secret_key, encoded);
        assert_eq!(created.kit_data.vault_id, created.vault_id);
        assert_eq!(created.kit_data.vault_name, "Personal");
        assert_eq!(created.kit_data.created_at, 1_700_000_000);
        assert!(!format!("{:?}", created.kit_data).contains(&encoded));

        // Reopen with the derived key directly and via Session.
        let derived = derive_keys(
            &password,
            &created.secret_key,
            &created.kdf,
            &created.account_id,
        )
        .unwrap();
        let opened = open(&derived.ak, &created.blob).unwrap();
        assert_eq!(opened.vault.name, "Personal");
        assert_eq!(opened.vault.id, created.vault_id);
        assert_eq!(opened.vault.account_id, account_hex);
        assert!(opened.vault.items.is_empty());
        assert_eq!(opened.seq, 1);

        let session = Session::unlock(&created.blob, &password, &created.secret_key).unwrap();
        assert_eq!(session.account_id(), account_hex);
        assert_eq!(session.vault_id(), created.vault_id);
        assert_eq!(session.vault().unwrap().name, "Personal");
        assert_eq!(session.seq(), 1);
    }

    #[test]
    fn init_vault_persists_blob_config_and_keyring_secret_not_plaintext() {
        let home = TempHome::new("persist");
        let paths = AppPaths::resolve(Some(&home.0)).unwrap();
        let creds = MemoryCredStore::new();
        let password = test_password();

        let result = init_vault(&paths, &creds, &password, "Personal", 1_700_000_000).unwrap();
        let account_hex = result.account_id.to_hex();

        // Local DB holds version 1 + dirty sync_state.
        let conn = open_db(&paths.database_file()).unwrap();
        let latest = latest_blob(&conn, &result.vault_id).unwrap().unwrap();
        assert_eq!(latest.seq, 1);
        assert_eq!(latest.rev, result.rev);
        assert_eq!(latest.bytes, result.blob);
        assert_eq!(latest.source, BlobSource::Local);
        assert_eq!(latest.created_at, 1_700_000_000);
        assert!(get_blob(&conn, &result.vault_id, &result.rev)
            .unwrap()
            .is_some());
        let state = get_sync_state(&conn, &result.vault_id).unwrap().unwrap();
        assert!(state.dirty);
        assert_eq!(state.last_rev, None);
        assert_eq!(state.last_seq, 0);

        // Config TOML contains only non-secret fields and is 0600.
        let config_path = paths.config_file();
        let config_text = fs::read_to_string(&config_path).unwrap();
        let cfg = DeviceConfig::load_from_paths(&paths).unwrap();
        assert_eq!(cfg.account_id, account_hex);
        assert_eq!(cfg.vault_id, result.vault_id);
        assert!(cfg.remotes.is_empty());
        let encoded_secret = result.secret_key.encode();
        assert!(!config_text.contains(&encoded_secret));
        assert!(!config_text.to_ascii_lowercase().contains("secret"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&config_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        // DB file (ciphertext only) must not contain the encoded Secret Key either.
        let db_bytes = fs::read(paths.database_file()).unwrap();
        let needle = encoded_secret.as_bytes();
        assert!(
            !db_bytes.windows(needle.len()).any(|w| w == needle),
            "Secret Key must not be stored in the local SQLite file"
        );

        // Secret Key lives in CredStore under the per-account key.
        let cred_key = secret_key_cred_key(&account_hex);
        let stored = creds.get(&cred_key).unwrap().unwrap();
        assert_eq!(stored.expose_secret(), encoded_secret);

        // Reopen from persisted state using only password + credential store.
        let loaded_blob = latest_blob(&conn, &cfg.vault_id).unwrap().unwrap();
        let secret_key =
            SecretKey::parse(creds.get(&cred_key).unwrap().unwrap().expose_secret()).unwrap();
        let session = Session::unlock(&loaded_blob.bytes, &password, &secret_key).unwrap();
        assert_eq!(session.account_id(), account_hex);
        assert_eq!(session.vault_id(), result.vault_id);
        assert_eq!(session.vault().unwrap().name, "Personal");
    }

    #[test]
    fn init_vault_generates_distinct_ids_each_time() {
        let home = TempHome::new("distinct");
        let paths1 = AppPaths::resolve(Some(&home.0)).unwrap();
        let a = create_vault(&test_password(), "A", 1).unwrap();
        let b = create_vault(&test_password(), "A", 1).unwrap();
        assert_ne!(a.account_id.to_hex(), b.account_id.to_hex());
        assert_ne!(a.vault_id, b.vault_id);
        assert_ne!(a.secret_key.encode(), b.secret_key.encode());
        // Silence unused 8-warning for paths1 in this test body.
        let _ = paths1;
    }
}
