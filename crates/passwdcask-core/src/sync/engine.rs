//! Sync engine core (`T6.4a`): one pull/merge/push cycle against a
//! [`RemoteStore`] using the local SQLite ciphertext cache.
//!
//! Flow:
//! 1. `head()` the remote.
//! 2. If remote is absent, push the latest local version (or seal v1 if none).
//! 3. If remote `last_rev` equals the stored `sync_state.last_rev` and local is
//!    clean -> no-op; if local is dirty -> conditional push of the latest local
//!    blob.
//! 4. Remote changed: reject `remote.seq < local max seq` (`RollbackDetected`),
//!    download + authenticate/open the remote container, merge local/remote.
//! 5. If the merge result already equals the remote vault (pure pull), adopt
//!    the remote bytes locally without uploading.
//! 6. Otherwise seal a new version (`seq = max(local, remote) + 1`, `prev` =
//!    payload hash of the newer base version), conditional `put(base_rev=head.rev)`
//!    and persist the exact bytes + `sync_state` (clean) locally.

use super::merge::{merge_vaults, MergeReport};
use crate::crypto::kdf::KdfParams;
use crate::crypto::keys::SymKey;
use crate::format::{
    container_rev_hex, open as open_container, parse_container, seal, FormatError,
};
use crate::remote::{RemoteError, RemoteHead, RemoteStore};
use crate::store::db::{
    get_sync_state, latest_blob, recent_blobs, save_blob, set_sync_state, BlobRecord, BlobSource,
    DbError, SyncState,
};
use crate::vault::Vault;
use rusqlite::Connection;
use std::collections::HashMap;
use thiserror::Error;

/// Maximum conditional-write conflict retries after the initial attempt.
pub const MAX_CONFLICT_RETRIES: usize = 3;

/// High-level action performed by [`sync_once`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncAction {
    /// Remote and local were already in sync.
    Noop,
    /// Local version uploaded to the remote.
    Pushed,
    /// Remote version downloaded and adopted locally without uploading.
    Pulled,
    /// Local and remote merged into a new version and uploaded.
    Merged,
}

/// Adapter for remote version history listing (`T6.6a`).
///
/// Returns backend heads newest-first, mapping backend failures into
/// [`SyncError::Remote`].
pub fn list_remote_history(remote: &dyn RemoteStore) -> Result<Vec<RemoteHead>, SyncError> {
    Ok(remote.list_history()?)
}

/// Result of one [`sync_once`] call. `vault` is the final decrypted vault in
/// memory (never logged/persisted); `report` is in-memory only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncOutcome {
    /// Action taken.
    pub action: SyncAction,
    /// Final vault state after sync.
    pub vault: Vault,
    /// Merge report relative to the local vault (empty for noop/push/pull if no merge conflicts).
    pub report: MergeReport,
    /// Content rev (`sha256` of canonical container bytes) of the latest local blob.
    pub local_rev: Option<String>,
    /// Sequence number of the latest local blob (0 if none).
    pub local_seq: u64,
    /// Remote head after sync, if known.
    pub remote_head: Option<RemoteHead>,
}

/// Errors from the sync engine.
#[derive(Debug, Error)]
pub enum SyncError {
    /// Local database error.
    #[error("local store error: {0}")]
    Db(#[from] DbError),
    /// Direct SQLite error.
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// Container format/authentication error.
    #[error("container format error: {0}")]
    Format(#[from] FormatError),
    /// Remote backend error (including `Conflict`).
    #[error("remote error: {0}")]
    Remote(#[from] RemoteError),
    /// Remote sequence number is lower than the local max (possible rollback/tamper).
    #[error("rollback detected: remote seq {remote_seq} < local seq {local_seq}")]
    RollbackDetected {
        /// Sequence number reported by the remote head.
        remote_seq: u64,
        /// Highest local sequence number.
        local_seq: u64,
    },
    /// Remote vault/account identity does not match the local vault.
    #[error("remote vault identity mismatch: {0}")]
    VaultMismatch(String),
    /// A locally stored blob's `rev` does not match `sha256(bytes)`.
    #[error("rev mismatch: expected {expected}, actual {actual}")]
    RevMismatch {
        /// Stored rev.
        expected: String,
        /// Computed rev.
        actual: String,
    },
    /// Remote head seq does not match the downloaded container's seq.
    #[error("seq mismatch: head seq {head_seq}, container seq {container_seq}")]
    SeqMismatch {
        /// Sequence reported by the remote head.
        head_seq: u64,
        /// Sequence inside the downloaded container.
        container_seq: u64,
    },
    /// A version's `prev` does not match the previous version's payload hash.
    #[error("prev chain invalid at seq {seq}: expected {expected:?}, actual {actual:?}")]
    PrevChainInvalid {
        /// Sequence number of the version with the bad link.
        seq: u64,
        /// Expected previous payload hash (`None` for seq 1).
        expected: Option<String>,
        /// Actual `prev` field.
        actual: Option<String>,
    },
    /// Sequence number overflow while sealing a new version.
    #[error("sequence number overflow for vault {0}")]
    SequenceOverflow(String),
    /// Conditional writes kept conflicting after all retries.
    #[error("remote conflict exhausted after {retries} retries")]
    ConflictExhausted {
        /// Number of retries performed after the initial attempt.
        retries: usize,
    },
}

struct LocalState {
    latest: Option<BlobRecord>,
    max_seq: u64,
    latest_payload_hash: Option<String>,
    /// Payload hashes by seq for locally cached versions (for prev-chain checks).
    payloads_by_seq: HashMap<u64, Vec<String>>,
    state: Option<SyncState>,
}

fn load_local(conn: &Connection, vault_id: &str) -> Result<LocalState, SyncError> {
    let latest = latest_blob(conn, vault_id)?;
    let recent = recent_blobs(conn, vault_id, 10)?;

    let mut payloads_by_seq: HashMap<u64, Vec<String>> = HashMap::new();
    let mut chain: Vec<(u64, Option<String>, String)> = Vec::new();
    let mut latest_payload_hash = None;
    for record in &recent {
        let actual = container_rev_hex(&record.bytes);
        if actual != record.rev {
            return Err(SyncError::RevMismatch {
                expected: record.rev.clone(),
                actual,
            });
        }
        let container = parse_container(&record.bytes)?;
        let payload_hash = container.payload_hash_hex();
        payloads_by_seq
            .entry(record.seq)
            .or_default()
            .push(payload_hash.clone());
        chain.push((record.seq, container.prev.clone(), record.rev.clone()));
        if let Some(l) = &latest {
            if l.rev == record.rev && l.seq == record.seq {
                latest_payload_hash = Some(payload_hash);
            }
        }
    }
    if let Some(record) = &latest {
        if latest_payload_hash.is_none() {
            let actual = container_rev_hex(&record.bytes);
            if actual != record.rev {
                return Err(SyncError::RevMismatch {
                    expected: record.rev.clone(),
                    actual,
                });
            }
            latest_payload_hash = Some(parse_container(&record.bytes)?.payload_hash_hex());
        }
    }

    // Validate locally cached prev structural invariants. Cross-version
    // predecessor hash matching is done for downloaded remote versions where
    // the local state proves the parent (see sync_once_inner).
    for (seq, prev, _rev) in &chain {
        if *seq == 1 && prev.is_some() {
            return Err(SyncError::PrevChainInvalid {
                seq: 1,
                expected: None,
                actual: prev.clone(),
            });
        }
        if *seq > 1 && prev.is_none() {
            return Err(SyncError::PrevChainInvalid {
                seq: *seq,
                expected: payloads_by_seq
                    .get(&(seq - 1))
                    .and_then(|v| v.first().cloned()),
                actual: None,
            });
        }
    }

    let state = get_sync_state(conn, vault_id)?;
    let max_seq = latest
        .as_ref()
        .map(|b| b.seq)
        .unwrap_or(0)
        .max(state.as_ref().map(|s| s.last_seq).unwrap_or(0));
    Ok(LocalState {
        latest,
        max_seq,
        latest_payload_hash,
        payloads_by_seq,
        state,
    })
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn mark_synced(
    conn: &Connection,
    vault_id: &str,
    last_rev: String,
    last_seq: u64,
    now: u64,
) -> Result<(), SyncError> {
    let mut state = get_sync_state(conn, vault_id)?.unwrap_or(SyncState {
        vault_id: vault_id.to_string(),
        last_rev: None,
        last_seq: 0,
        dirty: false,
        last_sync_at: None,
    });
    state.last_rev = Some(last_rev);
    state.last_seq = last_seq;
    state.dirty = false;
    state.last_sync_at = Some(now);
    set_sync_state(conn, &state)?;
    Ok(())
}

fn latest_out(conn: &Connection, vault_id: &str) -> Result<(Option<String>, u64), SyncError> {
    let latest = latest_blob(conn, vault_id)?;
    Ok(match latest {
        Some(b) => (Some(b.rev), b.seq),
        None => (None, 0),
    })
}

/// Perform one sync cycle (see module docs).
///
/// `vault` is the current decrypted local vault (must correspond to the latest
/// local blob when one exists). `conn` is the local SQLite store. `ak`/`kdf`
/// are the unlocked account key and KDF params for sealing new versions.
///
/// Conditional-write conflicts (`RemoteError::Conflict`) are retried by
/// re-running the whole head/get/merge/put cycle up to [`MAX_CONFLICT_RETRIES`]
/// times; if the remote keeps conflicting the call fails with
/// [`SyncError::ConflictExhausted`]. Network/auth/rate-limit errors are
/// returned immediately and leave local `sync_state.dirty` untouched for a
/// later retry.
pub fn sync_once(
    remote: &dyn RemoteStore,
    conn: &Connection,
    ak: &SymKey,
    kdf: &KdfParams,
    vault: &Vault,
    now: u64,
) -> Result<SyncOutcome, SyncError> {
    let mut retries = 0usize;
    loop {
        match sync_once_inner(remote, conn, ak, kdf, vault, now) {
            Ok(outcome) => return Ok(outcome),
            Err(SyncError::Remote(RemoteError::Conflict { .. })) => {
                if retries < MAX_CONFLICT_RETRIES {
                    retries += 1;
                    continue;
                }
                return Err(SyncError::ConflictExhausted { retries });
            }
            Err(err) => return Err(err),
        }
    }
}

fn sync_once_inner(
    remote: &dyn RemoteStore,
    conn: &Connection,
    ak: &SymKey,
    kdf: &KdfParams,
    vault: &Vault,
    now: u64,
) -> Result<SyncOutcome, SyncError> {
    let vault_id = vault.id.clone();
    let local = load_local(conn, &vault_id)?;
    let dirty = local.state.as_ref().map(|s| s.dirty).unwrap_or(true);
    let last_rev = local.state.as_ref().and_then(|s| s.last_rev.clone());

    // 1. Remote head.
    let head = match remote.head() {
        Ok(head) => Some(head),
        Err(RemoteError::NotFound) => None,
        Err(err) => return Err(err.into()),
    };

    // 2. Remote empty: first push.
    if head.is_none() {
        let (bytes, seq, content_rev) = match &local.latest {
            Some(record) => (record.bytes.clone(), record.seq, record.rev.clone()),
            None => {
                let container = seal(ak, kdf, vault, 1, None)?;
                let bytes = container.to_canonical_bytes()?;
                let rev = container_rev_hex(&bytes);
                (bytes, 1, rev)
            }
        };
        let put_head = remote.put(None, &bytes, "passwdcask sync")?;
        if local.latest.is_none() {
            let record = BlobRecord {
                vault_id: vault_id.clone(),
                rev: content_rev.clone(),
                seq,
                source: BlobSource::Local,
                created_at: now,
                bytes,
            };
            save_blob(conn, &record)?;
        }
        mark_synced(conn, &vault_id, put_head.rev.clone(), put_head.seq, now)?;
        let (local_rev, local_seq) = latest_out(conn, &vault_id)?;
        return Ok(SyncOutcome {
            action: SyncAction::Pushed,
            vault: vault.clone(),
            report: MergeReport::default(),
            local_rev,
            local_seq,
            remote_head: Some(put_head),
        });
    }
    let head = head.expect("checked above");

    // 3. Remote unchanged since last sync.
    if last_rev.as_deref() == Some(head.rev.as_str()) {
        if !dirty {
            let (local_rev, local_seq) = latest_out(conn, &vault_id)?;
            return Ok(SyncOutcome {
                action: SyncAction::Noop,
                vault: vault.clone(),
                report: MergeReport::default(),
                local_rev,
                local_seq,
                remote_head: Some(head),
            });
        }
        if let Some(record) = &local.latest {
            if record.rev == head.rev {
                // Local bytes already equal remote head content: just clear dirty.
                mark_synced(conn, &vault_id, head.rev.clone(), head.seq, now)?;
                let (local_rev, local_seq) = latest_out(conn, &vault_id)?;
                return Ok(SyncOutcome {
                    action: SyncAction::Noop,
                    vault: vault.clone(),
                    report: MergeReport::default(),
                    local_rev,
                    local_seq,
                    remote_head: Some(head),
                });
            }
            let put_head = remote.put(Some(&head.rev), &record.bytes, "passwdcask sync")?;
            mark_synced(conn, &vault_id, put_head.rev.clone(), put_head.seq, now)?;
            let (local_rev, local_seq) = latest_out(conn, &vault_id)?;
            return Ok(SyncOutcome {
                action: SyncAction::Pushed,
                vault: vault.clone(),
                report: MergeReport::default(),
                local_rev,
                local_seq,
                remote_head: Some(put_head),
            });
        }
        // Dirty with no local blob: fall through to pull/merge path to seal one.
    }

    // 4. Remote changed (or first sync with existing remote): rollback check.
    //
    // Compare against the last remote sequence this device has seen
    // (`sync_state.last_seq`), not the highest unsynced local fork version:
    // offline local edits legitimately advance the local seq beyond the remote
    // head and must merge rather than be flagged as a rollback.
    let last_synced_seq = local.state.as_ref().map(|s| s.last_seq).unwrap_or(0);
    if head.seq < last_synced_seq {
        return Err(SyncError::RollbackDetected {
            remote_seq: head.seq,
            local_seq: last_synced_seq,
        });
    }

    let remote_bytes = remote.get()?;
    let remote_content_rev = container_rev_hex(&remote_bytes);
    // Backends whose rev is a SHA-256 content hash (local folder / memory)
    // must match the downloaded bytes; ETag/git-sha backends are skipped here
    // and covered by authenticated container parsing.
    if is_sha256_hex(&head.rev) && remote_content_rev != head.rev {
        return Err(SyncError::RevMismatch {
            expected: head.rev.clone(),
            actual: remote_content_rev,
        });
    }
    let opened = open_container(ak, &remote_bytes)?;
    if opened.vault.id != vault.id || opened.vault.account_id != vault.account_id {
        return Err(SyncError::VaultMismatch(
            "remote vault id/account does not match local vault".into(),
        ));
    }
    if opened.seq != head.seq {
        return Err(SyncError::SeqMismatch {
            head_seq: head.seq,
            container_seq: opened.seq,
        });
    }
    // Validate the remote container's prev link.
    //
    // Structural invariants always apply (`seq == 1` -> `prev == None`,
    // `seq > 1` -> `prev == Some`). Additionally, when the remote is exactly
    // one version ahead of a clean local state, its `prev` must equal the local
    // latest payload hash (proving linear descent). Forks/jumps where the
    // parent is not in local state cannot be hash-compared here.
    if opened.seq == 1 {
        if opened.prev.is_some() {
            return Err(SyncError::PrevChainInvalid {
                seq: 1,
                expected: None,
                actual: opened.prev.clone(),
            });
        }
    } else {
        match &opened.prev {
            None => {
                return Err(SyncError::PrevChainInvalid {
                    seq: opened.seq,
                    expected: local
                        .payloads_by_seq
                        .get(&(opened.seq - 1))
                        .and_then(|v| v.first().cloned()),
                    actual: None,
                });
            }
            Some(prev_hash) => {
                if !dirty && opened.seq == local.max_seq + 1 {
                    if let Some(expected) = &local.latest_payload_hash {
                        if prev_hash != expected {
                            return Err(SyncError::PrevChainInvalid {
                                seq: opened.seq,
                                expected: Some(expected.clone()),
                                actual: Some(prev_hash.clone()),
                            });
                        }
                    }
                }
            }
        }
    }
    let remote_payload_hash = opened.payload_hash.clone();

    let merged = merge_vaults(vault, &opened.vault, now);
    let merged_vault = merged.vault;

    // 5. Pure pull: merged result already equals the remote vault and the
    // remote is strictly ahead of the local cache (otherwise saving an older
    // remote seq could leave a stale higher-seq local fork as latest).
    if merged_vault == opened.vault && local.max_seq < opened.seq {
        let tx = conn.unchecked_transaction()?;
        save_blob(
            &tx,
            &BlobRecord {
                vault_id: vault_id.clone(),
                rev: remote_content_rev.clone(),
                seq: opened.seq,
                source: BlobSource::Remote,
                created_at: now,
                bytes: remote_bytes.clone(),
            },
        )?;
        let mut state = get_sync_state(&tx, &vault_id)?.unwrap_or(SyncState {
            vault_id: vault_id.clone(),
            last_rev: None,
            last_seq: 0,
            dirty: false,
            last_sync_at: None,
        });
        state.last_rev = Some(head.rev.clone());
        state.last_seq = head.seq;
        state.dirty = false;
        state.last_sync_at = Some(now);
        set_sync_state(&tx, &state)?;
        tx.commit()?;
        let (local_rev, local_seq) = latest_out(conn, &vault_id)?;
        return Ok(SyncOutcome {
            action: SyncAction::Pulled,
            vault: merged_vault,
            report: merged.report,
            local_rev,
            local_seq,
            remote_head: Some(head),
        });
    }

    // 6. Merge + push a new version on top of the newer base.
    let base_seq = local.max_seq.max(opened.seq);
    let new_seq = base_seq
        .checked_add(1)
        .ok_or_else(|| SyncError::SequenceOverflow(vault_id.clone()))?;
    let prev_payload_hash = if opened.seq >= local.max_seq {
        remote_payload_hash
    } else {
        local
            .latest_payload_hash
            .clone()
            .or(Some(remote_payload_hash))
            .unwrap_or_default()
    };

    let container = seal(ak, kdf, &merged_vault, new_seq, Some(&prev_payload_hash))?;
    let new_bytes = container.to_canonical_bytes()?;
    let new_content_rev = container_rev_hex(&new_bytes);

    let put_head = remote.put(Some(&head.rev), &new_bytes, "passwdcask sync")?;

    let tx = conn.unchecked_transaction()?;
    save_blob(
        &tx,
        &BlobRecord {
            vault_id: vault_id.clone(),
            rev: new_content_rev.clone(),
            seq: new_seq,
            source: BlobSource::Local,
            created_at: now,
            bytes: new_bytes,
        },
    )?;
    let mut state = get_sync_state(&tx, &vault_id)?.unwrap_or(SyncState {
        vault_id: vault_id.clone(),
        last_rev: None,
        last_seq: 0,
        dirty: false,
        last_sync_at: None,
    });
    state.last_rev = Some(put_head.rev.clone());
    state.last_seq = put_head.seq;
    state.dirty = false;
    state.last_sync_at = Some(now);
    set_sync_state(&tx, &state)?;
    tx.commit()?;

    let (local_rev, local_seq) = latest_out(conn, &vault_id)?;
    Ok(SyncOutcome {
        action: SyncAction::Merged,
        vault: merged_vault,
        report: merged.report,
        local_rev,
        local_seq,
        remote_head: Some(put_head),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::kdf::KdfParams;
    use crate::format::{container_rev_hex, seal};
    use crate::remote::MemoryStore;
    use crate::store::db::{
        get_sync_state, latest_blob, open_in_memory, recent_blobs, save_blob, set_sync_state,
        BlobRecord, BlobSource, SyncState,
    };
    use crate::store::VaultStore;
    use crate::vault::{Category, Item};

    const ACCOUNT: &str = "00112233445566778899aabbccddeeff";
    const VAULT_ID: &str = "ffeeddccbbaa99887766554433221100";

    fn test_ak() -> SymKey {
        SymKey::from_bytes([0x42; 32])
    }

    fn test_kdf() -> KdfParams {
        KdfParams::new(32_768, 1, 1, [0x11; 16])
    }

    fn base_vault() -> Vault {
        Vault::new(VAULT_ID, ACCOUNT, "Personal", 100)
    }

    fn vault_with(ids: &[&str], updated_at: u64) -> Vault {
        let mut v = base_vault();
        v.updated_at = updated_at;
        v.items = ids
            .iter()
            .map(|id| Item::new(*id, format!("Title {id}"), Category::Login, 100))
            .collect();
        v
    }

    fn seal_bytes(vault: &Vault, seq: u64, prev: Option<&str>) -> (Vec<u8>, String, String) {
        let container = seal(&test_ak(), &test_kdf(), vault, seq, prev).unwrap();
        let bytes = container.to_canonical_bytes().unwrap();
        let rev = container_rev_hex(&bytes);
        let payload_hash = container.payload_hash_hex();
        (bytes, rev, payload_hash)
    }

    fn store_local_blob(
        conn: &Connection,
        vault: &Vault,
        seq: u64,
        prev: Option<&str>,
        now: u64,
    ) -> (Vec<u8>, String, String) {
        let (bytes, rev, payload_hash) = seal_bytes(vault, seq, prev);
        save_blob(
            conn,
            &BlobRecord {
                vault_id: vault.id.clone(),
                rev: rev.clone(),
                seq,
                source: BlobSource::Local,
                created_at: now,
                bytes: bytes.clone(),
            },
        )
        .unwrap();
        (bytes, rev, payload_hash)
    }

    fn set_state(conn: &Connection, last_rev: Option<&str>, last_seq: u64, dirty: bool) {
        set_sync_state(
            conn,
            &SyncState {
                vault_id: VAULT_ID.into(),
                last_rev: last_rev.map(str::to_string),
                last_seq,
                dirty,
                last_sync_at: None,
            },
        )
        .unwrap();
    }

    #[test]
    fn first_sync_pushes_local_version_then_noop() {
        let conn = open_in_memory().unwrap();
        let remote = MemoryStore::new();
        let vault = vault_with(&["a"], 100);
        let (bytes, rev, _) = store_local_blob(&conn, &vault, 1, None, 10);
        set_state(&conn, None, 0, true);

        let out = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &vault, 1000).unwrap();
        assert_eq!(out.action, SyncAction::Pushed);
        assert_eq!(out.vault, vault);
        assert_eq!(out.local_rev.as_deref(), Some(rev.as_str()));
        let head = remote.head().unwrap();
        assert_eq!(remote.get().unwrap(), bytes);
        assert_eq!(out.remote_head.as_ref().unwrap().rev, head.rev);
        assert_eq!(head.seq, 1);
        let state = get_sync_state(&conn, VAULT_ID).unwrap().unwrap();
        assert_eq!(state.last_rev.as_deref(), Some(head.rev.as_str()));
        assert_eq!(state.last_seq, 1);
        assert!(!state.dirty);
        assert_eq!(state.last_sync_at, Some(1000));

        // Second sync with no local changes is a no-op.
        let again = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &vault, 2000).unwrap();
        assert_eq!(again.action, SyncAction::Noop);
        assert_eq!(remote.head().unwrap(), head);
    }

    #[test]
    fn dirty_local_push_when_remote_head_is_last_synced_rev() {
        let conn = open_in_memory().unwrap();
        let remote = MemoryStore::new();
        let v1 = vault_with(&["a"], 100);
        let (_, _, payload1) = store_local_blob(&conn, &v1, 1, None, 10);
        set_state(&conn, None, 0, true);
        let first = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &v1, 1000).unwrap();
        assert_eq!(first.action, SyncAction::Pushed);
        let remote_rev = first.remote_head.as_ref().unwrap().rev.clone();

        // Local edits produce seq=2 blob, dirty=true, last_rev still remote v1 rev.
        let v2 = vault_with(&["a", "b"], 200);
        let (bytes2, rev2, _) = store_local_blob(&conn, &v2, 2, Some(&payload1), 1500);
        set_state(&conn, Some(&remote_rev), 1, true);

        let out = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &v2, 2000).unwrap();
        assert_eq!(out.action, SyncAction::Pushed);
        assert_eq!(remote.get().unwrap(), bytes2);
        assert_eq!(remote.head().unwrap().seq, 2);
        assert_eq!(out.local_rev.as_deref(), Some(rev2.as_str()));
        assert_eq!(remote.list_history().unwrap().len(), 2);
        assert!(!get_sync_state(&conn, VAULT_ID).unwrap().unwrap().dirty);
    }

    #[test]
    fn pure_pull_adopts_remote_without_uploading() {
        let conn = open_in_memory().unwrap();
        let remote = MemoryStore::new();
        let v1 = vault_with(&["a"], 100);
        let (_, _, payload1) = store_local_blob(&conn, &v1, 1, None, 10);
        set_state(&conn, None, 0, true);
        let first = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &v1, 1000).unwrap();
        let rev1 = first.remote_head.unwrap().rev;

        // Another device pushes seq 2 directly to the remote.
        let v2 = vault_with(&["a", "b"], 200);
        let (bytes2, rev2, _) = seal_bytes(&v2, 2, Some(&payload1));
        let head2 = remote.put(Some(&rev1), &bytes2, "other device").unwrap();
        assert_eq!(head2.seq, 2);
        assert_eq!(remote.list_history().unwrap().len(), 2);

        // Local has no unsynced changes (dirty=false, last_rev=rev1), remote changed.
        let out = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &v1, 3000).unwrap();
        assert_eq!(out.action, SyncAction::Pulled);
        assert_eq!(out.vault, v2);
        // Remote was not modified by a pure pull.
        assert_eq!(remote.list_history().unwrap().len(), 2);
        assert_eq!(remote.head().unwrap().seq, 2);
        // Local adopted the remote blob and sync_state.
        let latest = latest_blob(&conn, VAULT_ID).unwrap().unwrap();
        assert_eq!(latest.seq, 2);
        assert_eq!(latest.rev, rev2);
        assert_eq!(latest.source, BlobSource::Remote);
        assert_eq!(latest.bytes, bytes2);
        let state = get_sync_state(&conn, VAULT_ID).unwrap().unwrap();
        assert_eq!(state.last_rev.as_deref(), Some(head2.rev.as_str()));
        assert!(!state.dirty);

        // Next sync is a no-op.
        let again = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &v2, 4000).unwrap();
        assert_eq!(again.action, SyncAction::Noop);
    }

    #[test]
    fn pull_merge_push_seals_next_version_and_updates_remote_and_local() {
        let conn = open_in_memory().unwrap();
        let remote = MemoryStore::new();
        let v1 = vault_with(&["a"], 100);
        let (_, _, payload1) = store_local_blob(&conn, &v1, 1, None, 10);
        set_state(&conn, None, 0, true);
        let first = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &v1, 1000).unwrap();
        let rev1 = first.remote_head.unwrap().rev;

        // Remote device adds item "b" as seq 2.
        let remote_v2 = vault_with(&["a", "b"], 200);
        let (remote_bytes2, _, payload2) = seal_bytes(&remote_v2, 2, Some(&payload1));
        remote
            .put(Some(&rev1), &remote_bytes2, "remote edit")
            .unwrap();

        // Local device adds item "c" as seq 2 (dirty, fork at same seq).
        let local_v2 = vault_with(&["a", "c"], 150);
        let (_, _, _) = store_local_blob(&conn, &local_v2, 2, Some(&payload1), 1500);
        // Keep sync_state.last_rev at rev1 (remote changed since last sync).
        set_state(&conn, Some(&rev1), 1, true);

        let out = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &local_v2, 2000).unwrap();
        assert_eq!(out.action, SyncAction::Merged);
        let mut ids: Vec<_> = out.vault.items.iter().map(|i| i.id.as_str()).collect();
        ids.sort_unstable();
        assert_eq!(ids, vec!["a", "b", "c"]);
        assert_eq!(out.local_seq, 3);

        let head3 = remote.head().unwrap();
        assert_eq!(head3.seq, 3);
        assert_eq!(head3.rev, out.remote_head.as_ref().unwrap().rev);
        assert_eq!(remote.list_history().unwrap().len(), 3);

        // Remote seq-3 container is valid and decrypts to the merged vault.
        let opened_remote = open_container(&test_ak(), &remote.get().unwrap()).unwrap();
        assert_eq!(opened_remote.vault, out.vault);
        assert_eq!(opened_remote.seq, 3);
        assert_eq!(opened_remote.prev.as_deref(), Some(payload2.as_str()));

        // Local persisted the exact uploaded ciphertext as latest local blob.
        let latest = latest_blob(&conn, VAULT_ID).unwrap().unwrap();
        assert_eq!(latest.seq, 3);
        assert_eq!(latest.bytes, remote.get().unwrap());
        assert_eq!(latest.rev, container_rev_hex(&latest.bytes));
        let state = get_sync_state(&conn, VAULT_ID).unwrap().unwrap();
        assert_eq!(state.last_rev.as_deref(), Some(head3.rev.as_str()));
        assert_eq!(state.last_seq, 3);
        assert!(!state.dirty);
        assert_eq!(state.last_sync_at, Some(2000));
        assert_eq!(recent_blobs(&conn, VAULT_ID, 10).unwrap().len(), 3);

        // Sync with merged result is now no-op.
        let noop = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &out.vault, 3000).unwrap();
        assert_eq!(noop.action, SyncAction::Noop);
    }

    #[test]
    fn rollback_detected_when_remote_seq_is_behind_last_synced_seq() {
        let conn = open_in_memory().unwrap();
        let remote = MemoryStore::new();
        let v1 = vault_with(&["a"], 100);
        let (_, _, payload1) = store_local_blob(&conn, &v1, 1, None, 10);
        set_state(&conn, None, 0, true);
        sync_once(&remote, &conn, &test_ak(), &test_kdf(), &v1, 100).unwrap();

        // This device previously saw remote seq 2 (state.last_seq = 2), but
        // the remote now reports seq 1 at a different rev -> rollback.
        let v2 = vault_with(&["a", "x"], 300);
        store_local_blob(&conn, &v2, 2, Some(&payload1), 200);
        set_state(&conn, Some("stale-rev"), 2, true);
        let err = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &v2, 300).unwrap_err();
        assert!(
            matches!(
                err,
                SyncError::RollbackDetected {
                    remote_seq: 1,
                    local_seq: 2
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn local_offline_versions_ahead_of_remote_merge_instead_of_rollback() {
        let conn = open_in_memory().unwrap();
        let remote = MemoryStore::new();
        let v1 = vault_with(&["a"], 100);
        let (_, _, payload1) = store_local_blob(&conn, &v1, 1, None, 10);
        set_state(&conn, None, 0, true);
        sync_once(&remote, &conn, &test_ak(), &test_kdf(), &v1, 1000).unwrap();

        // Remote advances one version; local device made two offline versions.
        let remote_v2 = vault_with(&["a", "r"], 200);
        let (rbytes, _, _) = seal_bytes(&remote_v2, 2, Some(&payload1));
        remote
            .put(Some(&remote.head().unwrap().rev), &rbytes, "remote")
            .unwrap();
        let local_v3 = vault_with(&["a", "x"], 150);
        store_local_blob(&conn, &local_v3, 3, Some(&payload1), 1500);
        set_state(&conn, Some(&remote.list_history().unwrap()[1].rev), 1, true);

        let out = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &local_v3, 2000).unwrap();
        assert_eq!(out.action, SyncAction::Merged);
        let ids: Vec<&str> = out.vault.items.iter().map(|i| i.id.as_str()).collect();
        assert!(ids.contains(&"a") && ids.contains(&"x") && ids.contains(&"r"));
    }

    #[test]
    fn rev_mismatch_in_local_cache_is_detected() {
        let conn = open_in_memory().unwrap();
        let remote = MemoryStore::new();
        let vault = vault_with(&["a"], 100);
        let (_, _, _) = store_local_blob(&conn, &vault, 1, None, 10);
        // Tamper the locally stored blob bytes without updating rev.
        conn.execute(
            "UPDATE blobs SET bytes = ?1 WHERE vault_id = ?2 AND seq = 1",
            rusqlite::params![b"tampered".as_slice(), VAULT_ID],
        )
        .unwrap();
        let err = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &vault, 100).unwrap_err();
        assert!(matches!(err, SyncError::RevMismatch { .. }), "{err:?}");
    }

    #[test]
    fn conflict_is_retried_re_running_the_cycle_and_then_succeeds() {
        let conn = open_in_memory().unwrap();
        let remote = MemoryStore::new();
        let vault = vault_with(&["a"], 100);
        store_local_blob(&conn, &vault, 1, None, 10);
        set_state(&conn, None, 0, true);

        // Two injected conflicts: initial attempt + 1 retry fail, 2nd retry succeeds.
        remote.inject_error(
            crate::remote::MemoryOp::Put,
            RemoteError::Conflict {
                expected: None,
                actual: Some("other".into()),
            },
        );
        remote.inject_error(
            crate::remote::MemoryOp::Put,
            RemoteError::Conflict {
                expected: None,
                actual: Some("other2".into()),
            },
        );

        let out = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &vault, 1000).unwrap();
        assert_eq!(out.action, SyncAction::Pushed);
        assert_eq!(remote.head().unwrap().seq, 1);
        assert!(!get_sync_state(&conn, VAULT_ID).unwrap().unwrap().dirty);
    }

    #[test]
    fn conflict_after_three_retries_returns_conflict_exhausted() {
        let conn = open_in_memory().unwrap();
        let remote = MemoryStore::new();
        let vault = vault_with(&["a"], 100);
        store_local_blob(&conn, &vault, 1, None, 10);
        set_state(&conn, None, 0, true);

        for i in 0..=MAX_CONFLICT_RETRIES {
            remote.inject_error(
                crate::remote::MemoryOp::Put,
                RemoteError::Conflict {
                    expected: None,
                    actual: Some(format!("other-{i}")),
                },
            );
        }
        let err = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &vault, 1000).unwrap_err();
        assert!(
            matches!(err, SyncError::ConflictExhausted { retries: 3 }),
            "{err:?}"
        );
        // Local remains dirty/unsynced for a later retry.
        let state = get_sync_state(&conn, VAULT_ID).unwrap().unwrap();
        assert!(state.dirty);
        assert_eq!(state.last_rev, None);
        assert!(
            remote.head().is_err(),
            "no remote version should be written"
        );
    }

    #[test]
    fn network_failure_keeps_local_dirty_and_retry_succeeds() {
        let conn = open_in_memory().unwrap();
        let remote = MemoryStore::new();
        let vault = vault_with(&["a"], 100);
        let (bytes, rev, _) = store_local_blob(&conn, &vault, 1, None, 10);
        set_state(&conn, None, 0, true);

        remote.inject_error(
            crate::remote::MemoryOp::Put,
            RemoteError::Network("timeout".into()),
        );
        let err = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &vault, 1000).unwrap_err();
        assert!(
            matches!(err, SyncError::Remote(RemoteError::Network(_))),
            "{err:?}"
        );
        // Local latest blob and dirty flag are retained for the next attempt.
        let state = get_sync_state(&conn, VAULT_ID).unwrap().unwrap();
        assert!(state.dirty);
        assert_eq!(state.last_rev, None);
        assert_eq!(latest_blob(&conn, VAULT_ID).unwrap().unwrap().bytes, bytes);

        // Next attempt (no injected failure) pushes the retained blob.
        let out = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &vault, 2000).unwrap();
        assert_eq!(out.action, SyncAction::Pushed);
        assert_eq!(remote.get().unwrap(), bytes);
        assert_eq!(out.local_rev.as_deref(), Some(rev.as_str()));
        assert!(!get_sync_state(&conn, VAULT_ID).unwrap().unwrap().dirty);
    }

    #[test]
    fn repeated_sync_is_idempotent_no_changes_to_local_or_remote() {
        let conn = open_in_memory().unwrap();
        let remote = MemoryStore::new();
        let vault = vault_with(&["a"], 100);
        store_local_blob(&conn, &vault, 1, None, 10);
        set_state(&conn, None, 0, true);

        let first = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &vault, 1000).unwrap();
        assert_eq!(first.action, SyncAction::Pushed);
        let remote_head = remote.head().unwrap();
        let history_len = remote.list_history().unwrap().len();
        let local_count = recent_blobs(&conn, VAULT_ID, 10).unwrap().len();
        let state = get_sync_state(&conn, VAULT_ID).unwrap().unwrap();

        for now in [2000, 3000, 4000] {
            let out = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &vault, now).unwrap();
            assert_eq!(out.action, SyncAction::Noop);
            assert_eq!(out.vault, vault);
        }
        assert_eq!(remote.head().unwrap(), remote_head);
        assert_eq!(remote.list_history().unwrap().len(), history_len);
        assert_eq!(
            recent_blobs(&conn, VAULT_ID, 10).unwrap().len(),
            local_count
        );
        assert_eq!(get_sync_state(&conn, VAULT_ID).unwrap().unwrap(), state);
    }

    #[test]
    fn list_remote_history_adapter_returns_versions_newest_first() {
        let conn = open_in_memory().unwrap();
        let remote = MemoryStore::new();
        let v1 = vault_with(&["a"], 100);
        let (_, _, payload1) = store_local_blob(&conn, &v1, 1, None, 10);
        set_state(&conn, None, 0, true);
        sync_once(&remote, &conn, &test_ak(), &test_kdf(), &v1, 1000).unwrap();

        let v2 = vault_with(&["a", "b"], 200);
        let (bytes2, _, _) = seal_bytes(&v2, 2, Some(&payload1));
        let head1 = remote.head().unwrap();
        remote.put(Some(&head1.rev), &bytes2, "second").unwrap();

        let history = list_remote_history(&remote).unwrap();
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].seq, 2);
        assert_eq!(history[1], head1);
    }

    #[test]
    fn restore_rev_then_sync_uploads_new_forward_version() {
        let conn = open_in_memory().unwrap();
        let remote = MemoryStore::new();
        let v1 = vault_with(&["a"], 100);
        let (_, _, payload1) = store_local_blob(&conn, &v1, 1, None, 10);
        set_state(&conn, None, 0, true);
        sync_once(&remote, &conn, &test_ak(), &test_kdf(), &v1, 1000).unwrap();

        let store = VaultStore::new(&conn);
        let v2 = vault_with(&["a", "b"], 200);
        let saved2 = store
            .save_new_version(&test_ak(), &test_kdf(), &v2, 100)
            .unwrap();
        assert_eq!(saved2.seq, 2);

        // Restore v1 content as seq 3, then sync pushes it as a new remote version.
        let seq1_rev = recent_blobs(&conn, VAULT_ID, 10)
            .unwrap()
            .into_iter()
            .find(|b| b.seq == 1)
            .unwrap()
            .rev;
        let restored = store
            .restore_rev(&test_ak(), &test_kdf(), VAULT_ID, &seq1_rev, 300)
            .unwrap();
        assert_eq!(restored.seq, 3);
        let out = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &v1, 2000).unwrap();
        assert_eq!(out.action, SyncAction::Pushed);
        assert_eq!(remote.head().unwrap().seq, 3);
        let opened = open_container(&test_ak(), &remote.get().unwrap()).unwrap();
        assert_eq!(opened.vault, v1);
        assert_eq!(opened.seq, 3);
        assert_eq!(opened.prev.as_deref(), Some(saved2.payload_hash.as_str()));
        let _ = payload1;
    }
}
