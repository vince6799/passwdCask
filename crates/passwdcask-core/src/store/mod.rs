//! Local ciphertext store (E5).
//!
//! Local storage only ever holds `.cblob` ciphertext blobs and non-secret sync
//! metadata; plaintext vault data, keys and secrets must never be persisted
//! (see `docs/PLAN.md` §7.4).

pub mod creds;
pub mod db;
pub mod paths;
pub mod vault_store;

pub use creds::{
    env_var_for_cred, resolve_credential, secret_key_cred_key, CredError, CredStore,
    KeyringCredStore, MemoryCredStore, GITHUB_TOKEN_CRED, SECRET_KEY_CRED_PREFIX, SERVICE_NAME,
    WEBDAV_PASSWORD_CRED,
};
pub use db::{
    delete_blob, get_attempts, get_blob, get_sync_state, latest_blob, migrate, open,
    open_in_memory, prune_history, recent_blobs, record_attempt_failure, reset_attempts, save_blob,
    set_attempts_locked_until, set_sync_state, AttemptState, BlobRecord, BlobSource, DbError,
    SyncState, SCHEMA_VERSION,
};
pub use paths::{
    ensure_private_dir, ensure_private_file_permissions, write_private_file, AppPaths, PathError,
    APP_DIR_NAME, CONFIG_FILE_NAME, DATABASE_FILE_NAME,
};
pub use vault_store::{SavedVersion, VaultStore, VaultStoreError};
