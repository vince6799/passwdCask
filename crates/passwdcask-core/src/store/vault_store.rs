//! High-level vault version store (T5.4a).
//!
//! [`VaultStore::save_new_version`] seals a new vault version (`seq+1`,
//! `prev=previous payload_hash`) and persists the ciphertext blob plus
//! `sync_state` (`dirty=1`) in one SQLite transaction. Only `.cblob` ciphertext
//! bytes and non-secret metadata are stored (`docs/PLAN.md` §7.4).

use super::db::{
    get_sync_state, latest_blob, save_blob, set_sync_state, BlobRecord, BlobSource, DbError,
    SyncState,
};
use crate::crypto::kdf::KdfParams;
use crate::crypto::keys::SymKey;
use crate::format::{container_rev_hex, parse_container, seal, FormatError, VaultContainer};
use crate::vault::Vault;
use rusqlite::Connection;
use thiserror::Error;

/// Errors from vault store operations.
#[derive(Debug, Error)]
pub enum VaultStoreError {
    /// Local database error.
    #[error("store error: {0}")]
    Db(#[from] DbError),
    /// Container sealing/parsing/validation error.
    #[error("format error: {0}")]
    Format(#[from] FormatError),
    /// Direct SQLite transaction error.
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// Vault sequence number would overflow `u64`.
    #[error("sequence number overflow for vault {0}")]
    SequenceOverflow(String),
}

/// The version that was just saved by [`VaultStore::save_new_version`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedVersion {
    /// Sealed container (already persisted locally).
    pub container: VaultContainer,
    /// Canonical container file bytes (what was persisted / would be uploaded).
    pub bytes: Vec<u8>,
    /// `sha256` hex of `bytes`.
    pub rev: String,
    /// New sequence number (`previous + 1`, or 1 for the first version).
    pub seq: u64,
    /// Previous version's payload hash (hex), or `None` for version 1.
    pub prev: Option<String>,
    /// New payload hash (hex).
    pub payload_hash: String,
}

/// Borrowed view of the local SQLite store for vault versions.
pub struct VaultStore<'a> {
    conn: &'a Connection,
}

impl<'a> VaultStore<'a> {
    /// Wrap a database connection.
    pub fn new(conn: &'a Connection) -> Self {
        Self { conn }
    }

    /// Seal and persist a new vault version.
    ///
    /// Inside one transaction:
    /// 1. Reads the latest local blob for `vault.id` (if any) to compute
    ///    `seq = latest.seq + 1` and `prev = latest payload_hash` (first version
    ///    uses `seq=1`, `prev=None`).
    /// 2. Validates/seals `vault` with `ak`/`kdf` via [`crate::format::seal`]
    ///    (fresh random VK + nonces).
    /// 3. Inserts the ciphertext blob (`source=Local`, `created_at=now`).
    /// 4. Sets `sync_state.dirty = true` for the vault, preserving existing
    ///    remote-tracking fields (`last_rev`, `last_seq`, `last_sync_at`).
    pub fn save_new_version(
        &self,
        ak: &SymKey,
        kdf: &KdfParams,
        vault: &Vault,
        now: u64,
    ) -> Result<SavedVersion, VaultStoreError> {
        let tx = self.conn.unchecked_transaction()?;

        let (seq, prev) = match latest_blob(&tx, &vault.id)? {
            Some(latest) => {
                let payload_hash = parse_container(&latest.bytes)?.payload_hash_hex();
                let seq = latest
                    .seq
                    .checked_add(1)
                    .ok_or_else(|| VaultStoreError::SequenceOverflow(vault.id.clone()))?;
                (seq, Some(payload_hash))
            }
            None => (1, None),
        };

        let container = seal(ak, kdf, vault, seq, prev.as_deref())?;
        let bytes = container.to_canonical_bytes()?;
        let rev = container_rev_hex(&bytes);
        let payload_hash = container.payload_hash_hex();

        let record = BlobRecord {
            vault_id: vault.id.clone(),
            rev: rev.clone(),
            seq,
            source: BlobSource::Local,
            created_at: now,
            bytes: bytes.clone(),
        };
        save_blob(&tx, &record)?;

        let existing = get_sync_state(&tx, &vault.id)?;
        let mut state = existing.unwrap_or(SyncState {
            vault_id: vault.id.clone(),
            last_rev: None,
            last_seq: 0,
            dirty: false,
            last_sync_at: None,
        });
        state.dirty = true;
        set_sync_state(&tx, &state)?;

        tx.commit()?;

        Ok(SavedVersion {
            container,
            bytes,
            rev,
            seq,
            prev,
            payload_hash,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{AccountId, DEFAULT_P, DEFAULT_T, MIN_M_KIB};
    use crate::format::{open, OpenedContainer};
    use crate::store::db::{
        get_blob, get_sync_state, open_in_memory, recent_blobs, save_blob, set_sync_state,
        BlobRecord, BlobSource, SyncState,
    };
    use crate::vault::{Category, Field, FieldKind, Item, Vault};

    const ACCOUNT_HEX: &str = "00112233445566778899aabbccddeeff";
    const VAULT_ID: &str = "ffeeddccbbaa99887766554433221100";
    const VAULT_ID_2: &str = "00112233445566778899aabbccddeeff";

    fn test_ak() -> SymKey {
        SymKey::from_bytes([0x42; 32])
    }

    fn test_kdf() -> KdfParams {
        let account = AccountId::from_hex(ACCOUNT_HEX).unwrap();
        KdfParams::new(MIN_M_KIB, DEFAULT_T, DEFAULT_P, *account.as_bytes())
    }

    fn test_vault(vault_id: &str) -> Vault {
        let mut vault = Vault::new(vault_id, ACCOUNT_HEX, "Personal", 1_700_000_000);
        let mut item = Item::new("item-1", "Example Login", Category::Login, 1_700_000_001);
        item.fields = vec![Field::new(
            "f-pass",
            FieldKind::Password,
            "Password",
            "fake-vault-store-secret",
        )];
        item.tags = vec!["test".into()];
        vault.items.push(item);
        vault.updated_at = 1_700_000_001;
        vault
    }

    #[test]
    fn save_new_version_reads_back_and_decrypts() {
        let conn = open_in_memory().unwrap();
        let store = VaultStore::new(&conn);
        let ak = test_ak();
        let kdf = test_kdf();
        let vault = test_vault(VAULT_ID);

        let saved = store.save_new_version(&ak, &kdf, &vault, 1_000).unwrap();
        assert_eq!(saved.seq, 1);
        assert_eq!(saved.prev, None);
        assert_eq!(saved.bytes, saved.container.to_canonical_bytes().unwrap());
        assert_eq!(saved.rev, container_rev_hex(&saved.bytes));
        assert_eq!(saved.payload_hash, saved.container.payload_hash_hex());
        assert_eq!(saved.container.account_id, ACCOUNT_HEX);
        assert_eq!(saved.container.vault_id, VAULT_ID);

        // Persisted blob matches the returned bytes and decrypts back to the vault.
        let stored = get_blob(&conn, VAULT_ID, &saved.rev).unwrap().unwrap();
        assert_eq!(stored.seq, 1);
        assert_eq!(stored.source, BlobSource::Local);
        assert_eq!(stored.created_at, 1_000);
        assert_eq!(stored.bytes, saved.bytes);
        let opened: OpenedContainer = open(&ak, &stored.bytes).unwrap();
        assert_eq!(opened.vault, vault);
        assert_eq!(opened.seq, 1);
        assert_eq!(opened.prev, None);

        // sync_state marked dirty for the new local version.
        let state = get_sync_state(&conn, VAULT_ID).unwrap().unwrap();
        assert_eq!(
            state,
            SyncState {
                vault_id: VAULT_ID.into(),
                last_rev: None,
                last_seq: 0,
                dirty: true,
                last_sync_at: None,
            }
        );
        assert_eq!(
            latest_blob(&conn, VAULT_ID).unwrap().unwrap().rev,
            saved.rev
        );
    }

    #[test]
    fn save_new_version_increments_seq_links_prev_and_preserves_remote_state() {
        let conn = open_in_memory().unwrap();
        let store = VaultStore::new(&conn);
        let ak = test_ak();
        let kdf = test_kdf();
        let vault = test_vault(VAULT_ID);

        // Pretend a remote sync happened at seq 10/rev "remote-rev".
        set_sync_state(
            &conn,
            &SyncState {
                vault_id: VAULT_ID.into(),
                last_rev: Some("remote-rev".into()),
                last_seq: 10,
                dirty: false,
                last_sync_at: Some(50),
            },
        )
        .unwrap();

        let v1 = store.save_new_version(&ak, &kdf, &vault, 100).unwrap();
        assert_eq!(v1.seq, 1);
        assert_eq!(v1.prev, None);

        let mut vault2 = vault.clone();
        vault2.items[0].title = "Example Login v2".into();
        vault2.updated_at += 5;
        let v2 = store.save_new_version(&ak, &kdf, &vault2, 200).unwrap();
        assert_eq!(v2.seq, 2);
        assert_eq!(v2.prev.as_deref(), Some(v1.payload_hash.as_str()));
        assert_ne!(v1.rev, v2.rev);
        assert_ne!(v1.bytes, v2.bytes);

        let opened = open(&ak, &v2.bytes).unwrap();
        assert_eq!(opened.vault, vault2);
        assert_eq!(opened.seq, 2);
        assert_eq!(opened.prev.as_deref(), Some(v1.payload_hash.as_str()));

        // Both versions remain, newest first.
        let recent = recent_blobs(&conn, VAULT_ID, 10).unwrap();
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0].rev, v2.rev);
        assert_eq!(recent[1].rev, v1.rev);
        assert_eq!(latest_blob(&conn, VAULT_ID).unwrap().unwrap().rev, v2.rev);

        // Remote-tracking fields are preserved; dirty set by local save.
        let state = get_sync_state(&conn, VAULT_ID).unwrap().unwrap();
        assert_eq!(state.last_rev.as_deref(), Some("remote-rev"));
        assert_eq!(state.last_seq, 10);
        assert_eq!(state.last_sync_at, Some(50));
        assert!(state.dirty);
    }

    #[test]
    fn save_new_version_builds_on_latest_remote_blob_seq() {
        let conn = open_in_memory().unwrap();
        let ak = test_ak();
        let kdf = test_kdf();
        let vault = test_vault(VAULT_ID);

        // Existing newest blob is a remote version at seq 4.
        let remote_container = seal(&ak, &kdf, &vault, 4, None).unwrap();
        let remote_bytes = remote_container.to_canonical_bytes().unwrap();
        let remote_rev = container_rev_hex(&remote_bytes);
        save_blob(
            &conn,
            &BlobRecord {
                vault_id: VAULT_ID.into(),
                rev: remote_rev.clone(),
                seq: 4,
                source: BlobSource::Remote,
                created_at: 40,
                bytes: remote_bytes,
            },
        )
        .unwrap();

        let store = VaultStore::new(&conn);
        let saved = store.save_new_version(&ak, &kdf, &vault, 50).unwrap();
        assert_eq!(saved.seq, 5);
        assert_eq!(
            saved.prev.as_deref(),
            Some(remote_container.payload_hash_hex().as_str())
        );
        assert_eq!(saved.container.prev, saved.prev);
        assert_eq!(latest_blob(&conn, VAULT_ID).unwrap().unwrap().seq, 5);
    }

    #[test]
    fn save_new_version_keeps_vaults_isolated() {
        let conn = open_in_memory().unwrap();
        let store = VaultStore::new(&conn);
        let ak = test_ak();
        let kdf = test_kdf();
        let vault_a = test_vault(VAULT_ID);
        let vault_b = test_vault(VAULT_ID_2);

        assert_eq!(
            store.save_new_version(&ak, &kdf, &vault_a, 10).unwrap().seq,
            1
        );
        assert_eq!(
            store.save_new_version(&ak, &kdf, &vault_b, 20).unwrap().seq,
            1
        );
        let a2 = store.save_new_version(&ak, &kdf, &vault_a, 30).unwrap();
        assert_eq!(a2.seq, 2);
        assert_eq!(latest_blob(&conn, VAULT_ID).unwrap().unwrap().seq, 2);
        assert_eq!(latest_blob(&conn, VAULT_ID_2).unwrap().unwrap().seq, 1);
        assert!(get_sync_state(&conn, VAULT_ID).unwrap().unwrap().dirty);
        assert!(get_sync_state(&conn, VAULT_ID_2).unwrap().unwrap().dirty);
    }

    #[test]
    fn save_new_version_rejects_invalid_vault_without_writing() {
        let conn = open_in_memory().unwrap();
        let store = VaultStore::new(&conn);
        let ak = test_ak();
        let kdf = test_kdf();

        let mut invalid = test_vault(VAULT_ID);
        invalid.name = "n".repeat(crate::vault::MAX_VAULT_NAME_LEN + 1);
        let err = store.save_new_version(&ak, &kdf, &invalid, 10).unwrap_err();
        assert!(
            matches!(err, VaultStoreError::Format(FormatError::BadPayload(_))),
            "{err:?}"
        );

        assert!(latest_blob(&conn, VAULT_ID).unwrap().is_none());
        assert!(get_sync_state(&conn, VAULT_ID).unwrap().is_none());
    }
}
