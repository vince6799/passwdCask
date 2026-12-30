//! Integration tests for the sync engine mock scenarios (`T6.4c`):
//! first push, pure pull, pull+merge+push, real conditional-write conflict
//! retry, and network failure followed by retry.

use passwdcask_core::crypto::{KdfParams, SymKey};
use passwdcask_core::format::{container_rev_hex, open as open_container, seal};
use passwdcask_core::remote::{MemoryOp, MemoryStore, RemoteError, RemoteHead, RemoteStore};
use passwdcask_core::store::db::{
    get_sync_state, latest_blob, open_in_memory, recent_blobs, save_blob, set_sync_state,
    BlobRecord, BlobSource, SyncState,
};
use passwdcask_core::sync::{sync_once, SyncAction, SyncError};
use passwdcask_core::vault::{Category, Item, Vault};
use rusqlite::Connection;

const ACCOUNT: &str = "00112233445566778899aabbccddeeff";
const VAULT_ID: &str = "ffeeddccbbaa99887766554433221100";

fn test_ak() -> SymKey {
    SymKey::from_bytes([0x42; 32])
}

fn test_kdf() -> KdfParams {
    KdfParams::new(32_768, 1, 1, [0x11; 16])
}

fn vault_with(ids: &[&str], updated_at: u64) -> Vault {
    let mut v = Vault::new(VAULT_ID, ACCOUNT, "Personal", 100);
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

fn store_local(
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

/// Store wrapper that simulates a competing device write on the first `put`:
/// it writes `competitor` with the caller's base revision, then retries the
/// caller's put with the same stale base so the backend returns a real
/// `Conflict`. Subsequent puts delegate normally.
struct RacingStore {
    inner: MemoryStore,
    competitor: Vec<u8>,
    raced: std::sync::atomic::AtomicBool,
}

impl RacingStore {
    fn new(competitor: Vec<u8>) -> Self {
        Self {
            inner: MemoryStore::new(),
            competitor,
            raced: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl RemoteStore for RacingStore {
    fn head(&self) -> Result<RemoteHead, RemoteError> {
        self.inner.head()
    }
    fn get(&self) -> Result<Vec<u8>, RemoteError> {
        self.inner.get()
    }
    fn put(
        &self,
        base_rev: Option<&str>,
        blob: &[u8],
        message: &str,
    ) -> Result<RemoteHead, RemoteError> {
        if !self.raced.swap(true, std::sync::atomic::Ordering::SeqCst) {
            // Competing device succeeds first...
            self.inner.put(base_rev, &self.competitor, "competitor")?;
            // ...so our conditional put against the stale base conflicts.
            return self.inner.put(base_rev, blob, message);
        }
        self.inner.put(base_rev, blob, message)
    }
    fn list_history(&self) -> Result<Vec<RemoteHead>, RemoteError> {
        self.inner.list_history()
    }
}

#[test]
fn scenario_first_push_then_noop() {
    let conn = open_in_memory().unwrap();
    let remote = MemoryStore::new();
    let v1 = vault_with(&["a"], 100);
    let (bytes, rev, _) = store_local(&conn, &v1, 1, None, 10);
    set_state(&conn, None, 0, true);

    let out = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &v1, 1000).unwrap();
    assert_eq!(out.action, SyncAction::Pushed);
    assert_eq!(out.local_rev.as_deref(), Some(rev.as_str()));
    assert_eq!(remote.get().unwrap(), bytes);
    assert_eq!(remote.head().unwrap().seq, 1);
    let state = get_sync_state(&conn, VAULT_ID).unwrap().unwrap();
    assert_eq!(
        state.last_rev.as_deref(),
        Some(remote.head().unwrap().rev.as_str())
    );
    assert!(!state.dirty);

    let again = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &v1, 2000).unwrap();
    assert_eq!(again.action, SyncAction::Noop);
    assert_eq!(remote.list_history().unwrap().len(), 1);
}

#[test]
fn scenario_pure_pull_downloads_remote_without_uploading() {
    let conn = open_in_memory().unwrap();
    let remote = MemoryStore::new();
    let v1 = vault_with(&["a"], 100);
    let (_, _, payload1) = store_local(&conn, &v1, 1, None, 10);
    set_state(&conn, None, 0, true);
    let first = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &v1, 1000).unwrap();
    let rev1 = first.remote_head.unwrap().rev;

    // Another device pushes seq 2.
    let v2 = vault_with(&["a", "b"], 200);
    let (bytes2, rev2, _) = seal_bytes(&v2, 2, Some(&payload1));
    let head2 = remote.put(Some(&rev1), &bytes2, "other device").unwrap();
    let history_before = remote.list_history().unwrap().len();

    let out = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &v1, 2000).unwrap();
    assert_eq!(out.action, SyncAction::Pulled);
    assert_eq!(out.vault, v2);
    assert_eq!(remote.list_history().unwrap().len(), history_before);
    assert_eq!(remote.head().unwrap(), head2);
    let latest = latest_blob(&conn, VAULT_ID).unwrap().unwrap();
    assert_eq!(latest.seq, 2);
    assert_eq!(latest.rev, rev2);
    assert_eq!(latest.source, BlobSource::Remote);
    assert_eq!(latest.bytes, bytes2);
}

#[test]
fn scenario_pull_merge_push_converges_both_devices() {
    let conn = open_in_memory().unwrap();
    let remote = MemoryStore::new();
    let v1 = vault_with(&["a"], 100);
    let (_, _, payload1) = store_local(&conn, &v1, 1, None, 10);
    set_state(&conn, None, 0, true);
    let first = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &v1, 1000).unwrap();
    let rev1 = first.remote_head.unwrap().rev;

    // Remote adds "b" (seq 2).
    let remote_v2 = vault_with(&["a", "b"], 200);
    let (remote_bytes2, _, payload2) = seal_bytes(&remote_v2, 2, Some(&payload1));
    remote
        .put(Some(&rev1), &remote_bytes2, "remote edit")
        .unwrap();

    // Local adds "c" as a forked seq 2 (dirty; last_rev still rev1).
    let local_v2 = vault_with(&["a", "c"], 150);
    store_local(&conn, &local_v2, 2, Some(&payload1), 1500);
    set_state(&conn, Some(&rev1), 1, true);

    let out = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &local_v2, 2000).unwrap();
    assert_eq!(out.action, SyncAction::Merged);
    let mut ids: Vec<_> = out.vault.items.iter().map(|i| i.id.as_str()).collect();
    ids.sort_unstable();
    assert_eq!(ids, vec!["a", "b", "c"]);
    assert_eq!(remote.list_history().unwrap().len(), 3);
    assert_eq!(remote.head().unwrap().seq, 3);
    assert_eq!(out.local_seq, 3);

    // Remote seq 3 decrypts to the same merged vault and chains to remote seq 2.
    let opened = open_container(&test_ak(), &remote.get().unwrap()).unwrap();
    assert_eq!(opened.vault, out.vault);
    assert_eq!(opened.seq, 3);
    assert_eq!(opened.prev.as_deref(), Some(payload2.as_str()));

    // Local persisted the exact uploaded bytes as latest local blob.
    let latest = latest_blob(&conn, VAULT_ID).unwrap().unwrap();
    assert_eq!(latest.seq, 3);
    assert_eq!(latest.bytes, remote.get().unwrap());
    assert_eq!(latest.rev, container_rev_hex(&latest.bytes));
    assert_eq!(recent_blobs(&conn, VAULT_ID, 10).unwrap().len(), 3);
    assert!(!get_sync_state(&conn, VAULT_ID).unwrap().unwrap().dirty);
}

#[test]
fn scenario_real_conflict_retry_merges_competitor_version() {
    let conn = open_in_memory().unwrap();
    let baseline = MemoryStore::new();
    let v1 = vault_with(&["a"], 100);
    let (_, _, payload1) = store_local(&conn, &v1, 1, None, 10);
    set_state(&conn, None, 0, true);
    let first = sync_once(&baseline, &conn, &test_ak(), &test_kdf(), &v1, 1000).unwrap();
    let rev1 = first.remote_head.unwrap().rev;
    let baseline_bytes = baseline.get().unwrap();

    // Seed RacingStore with the exact same baseline remote state so its head
    // rev matches the local sync_state.last_rev.
    let racing = RacingStore::new({
        let competitor_v2 = vault_with(&["a", "b"], 200);
        seal_bytes(&competitor_v2, 2, Some(&payload1)).0
    });
    racing.inner.put(None, &baseline_bytes, "baseline").unwrap();
    assert_eq!(racing.head().unwrap().rev, rev1);

    // Local adds "c" as dirty seq 2.
    let local_v2 = vault_with(&["a", "c"], 150);
    store_local(&conn, &local_v2, 2, Some(&payload1), 1500);
    set_state(&conn, Some(&rev1), 1, true);

    let out = sync_once(&racing, &conn, &test_ak(), &test_kdf(), &local_v2, 2000).unwrap();
    assert_eq!(out.action, SyncAction::Merged);
    let mut ids: Vec<_> = out.vault.items.iter().map(|i| i.id.as_str()).collect();
    ids.sort_unstable();
    assert_eq!(ids, vec!["a", "b", "c"]);
    // Competitor seq 2 + merged seq 3.
    assert_eq!(racing.list_history().unwrap().len(), 3);
    assert_eq!(racing.head().unwrap().seq, 3);
    let opened = open_container(&test_ak(), &racing.get().unwrap()).unwrap();
    assert_eq!(opened.vault, out.vault);
}

#[test]
fn scenario_network_failure_retry_pushes_retained_local_state() {
    let conn = open_in_memory().unwrap();
    let remote = MemoryStore::new();
    let v1 = vault_with(&["a"], 100);
    let (bytes, rev, _) = store_local(&conn, &v1, 1, None, 10);
    set_state(&conn, None, 0, true);

    remote.inject_error(MemoryOp::Put, RemoteError::Network("offline".into()));
    let err = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &v1, 1000).unwrap_err();
    assert!(
        matches!(err, SyncError::Remote(RemoteError::Network(_))),
        "{err:?}"
    );
    let state = get_sync_state(&conn, VAULT_ID).unwrap().unwrap();
    assert!(state.dirty, "local pending changes must stay dirty");
    assert_eq!(state.last_rev, None);
    assert_eq!(latest_blob(&conn, VAULT_ID).unwrap().unwrap().bytes, bytes);

    let out = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &v1, 2000).unwrap();
    assert_eq!(out.action, SyncAction::Pushed);
    assert_eq!(out.local_rev.as_deref(), Some(rev.as_str()));
    assert_eq!(remote.get().unwrap(), bytes);
    assert!(!get_sync_state(&conn, VAULT_ID).unwrap().unwrap().dirty);
}

/// Store wrapper that flips a byte of the first `get` response to simulate a
/// tampered/corrupted download.
struct TamperGetStore {
    inner: MemoryStore,
    tampered: std::sync::atomic::AtomicBool,
}

impl RemoteStore for TamperGetStore {
    fn head(&self) -> Result<RemoteHead, RemoteError> {
        self.inner.head()
    }
    fn get(&self) -> Result<Vec<u8>, RemoteError> {
        let mut bytes = self.inner.get()?;
        if !self
            .tampered
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            if let Some(last) = bytes.last_mut() {
                *last ^= 0x01;
            }
        }
        Ok(bytes)
    }
    fn put(
        &self,
        base_rev: Option<&str>,
        blob: &[u8],
        message: &str,
    ) -> Result<RemoteHead, RemoteError> {
        self.inner.put(base_rev, blob, message)
    }
    fn list_history(&self) -> Result<Vec<RemoteHead>, RemoteError> {
        self.inner.list_history()
    }
}

/// Store wrapper whose first `head` reports a bogus (higher) seq.
struct SeqLiarStore {
    inner: MemoryStore,
    lied: std::sync::atomic::AtomicBool,
}

impl RemoteStore for SeqLiarStore {
    fn head(&self) -> Result<RemoteHead, RemoteError> {
        let mut head = self.inner.head()?;
        if !self.lied.swap(true, std::sync::atomic::Ordering::SeqCst) {
            head.seq += 1;
        }
        Ok(head)
    }
    fn get(&self) -> Result<Vec<u8>, RemoteError> {
        self.inner.get()
    }
    fn put(
        &self,
        base_rev: Option<&str>,
        blob: &[u8],
        message: &str,
    ) -> Result<RemoteHead, RemoteError> {
        self.inner.put(base_rev, blob, message)
    }
    fn list_history(&self) -> Result<Vec<RemoteHead>, RemoteError> {
        self.inner.list_history()
    }
}

#[test]
fn tamper_detection_rejects_remote_bytes_with_mismatched_rev() {
    let conn = open_in_memory().unwrap();
    let remote = MemoryStore::new();
    let v1 = vault_with(&["a"], 100);
    let (_, _, payload1) = store_local(&conn, &v1, 1, None, 10);
    set_state(&conn, None, 0, true);
    let first = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &v1, 1000).unwrap();
    let rev1 = first.remote_head.unwrap().rev;

    // Remote advances to seq 2 with valid ciphertext.
    let v2 = vault_with(&["a", "b"], 200);
    let (bytes2, _, payload2) = seal_bytes(&v2, 2, Some(&payload1));
    remote.put(Some(&rev1), &bytes2, "remote").unwrap();

    let tampered = TamperGetStore {
        inner: remote,
        tampered: std::sync::atomic::AtomicBool::new(false),
    };
    let err = sync_once(&tampered, &conn, &test_ak(), &test_kdf(), &v1, 2000).unwrap_err();
    assert!(matches!(err, SyncError::RevMismatch { .. }), "{err:?}");
    let _ = payload2;
}

#[test]
fn tamper_detection_rejects_invalid_prev_chain() {
    let conn = open_in_memory().unwrap();
    let remote = MemoryStore::new();
    let v1 = vault_with(&["a"], 100);
    let (_, _, _) = store_local(&conn, &v1, 1, None, 10);
    set_state(&conn, None, 0, true);
    let first = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &v1, 1000).unwrap();
    let rev1 = first.remote_head.unwrap().rev;

    // Remote seq 2 claims a bogus previous payload hash.
    let v2 = vault_with(&["a", "b"], 200);
    let bogus_prev = "0".repeat(64);
    let (bytes2, _, _) = seal_bytes(&v2, 2, Some(&bogus_prev));
    remote.put(Some(&rev1), &bytes2, "bad prev").unwrap();

    let err = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &v1, 2000).unwrap_err();
    assert!(
        matches!(err, SyncError::PrevChainInvalid { seq: 2, .. }),
        "{err:?}"
    );
}

#[test]
fn tamper_detection_rejects_head_seq_mismatching_container_seq() {
    let conn = open_in_memory().unwrap();
    let remote = MemoryStore::new();
    let v1 = vault_with(&["a"], 100);
    let (_, _, payload1) = store_local(&conn, &v1, 1, None, 10);
    set_state(&conn, None, 0, true);
    let first = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &v1, 1000).unwrap();
    let rev1 = first.remote_head.unwrap().rev;

    let v2 = vault_with(&["a", "b"], 200);
    let (bytes2, _, _) = seal_bytes(&v2, 2, Some(&payload1));
    remote.put(Some(&rev1), &bytes2, "remote").unwrap();

    let liar = SeqLiarStore {
        inner: remote,
        lied: std::sync::atomic::AtomicBool::new(false),
    };
    let err = sync_once(&liar, &conn, &test_ak(), &test_kdf(), &v1, 2000).unwrap_err();
    assert!(
        matches!(
            err,
            SyncError::SeqMismatch {
                head_seq: 3,
                container_seq: 2
            }
        ),
        "{err:?}"
    );
}

#[test]
fn tamper_detection_rejects_seq_rollback() {
    let conn = open_in_memory().unwrap();
    let remote = MemoryStore::new();
    let v1 = vault_with(&["a"], 100);
    let (_, _, payload1) = store_local(&conn, &v1, 1, None, 10);
    set_state(&conn, None, 0, true);
    sync_once(&remote, &conn, &test_ak(), &test_kdf(), &v1, 1000).unwrap();

    // Device previously synchronized remote seq 2; remote now reports seq 1.
    let v2 = vault_with(&["a", "x"], 300);
    store_local(&conn, &v2, 2, Some(&payload1), 1500);
    set_state(&conn, Some("stale-rev"), 2, true);
    let err = sync_once(&remote, &conn, &test_ak(), &test_kdf(), &v2, 2000).unwrap_err();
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
