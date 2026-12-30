//! Integration tests for `LocalFolderStore` (`T7.2c`): shared conformance,
//! NotFound handling, and concurrent conditional writes where only one writer
//! wins under the `.lock` CAS protocol.

use passwdcask_core::remote::{
    conformance_blob, run_conformance, LocalFolderStore, RemoteError, RemoteStore,
};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::time::{SystemTime, UNIX_EPOCH};

const VAULT_ID: &str = "11223344556677889900aabbccddeeff";

fn temp_root(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "passwdcask-remote-local-{name}-{}-{nanos}",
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

#[test]
fn local_folder_passes_shared_conformance_suite() {
    let dir = TempDir(temp_root("conformance"));
    let base = dir.0.clone();
    let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    run_conformance(move || {
        let n = counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let root = base.join(format!("run-{n}"));
        Box::new(LocalFolderStore::new(root, VAULT_ID).unwrap())
    });
}

#[test]
fn missing_blob_is_not_found_and_lock_file_is_cleaned() {
    let dir = TempDir(temp_root("missing"));
    let store = LocalFolderStore::new(&dir.0, VAULT_ID).unwrap();
    assert_eq!(store.head().unwrap_err(), RemoteError::NotFound);
    assert_eq!(store.get().unwrap_err(), RemoteError::NotFound);
    assert!(store.list_history().unwrap().is_empty());

    let b1 = conformance_blob(1, None);
    store.put(None, &b1, "first").unwrap();
    assert!(
        !store.lock_path().exists(),
        "lock must be removed after put"
    );
    assert!(store.blob_path().is_file());
}

#[test]
fn two_threads_racing_create_only_one_succeeds() {
    let dir = TempDir(temp_root("race-create"));
    let store = LocalFolderStore::new(&dir.0, VAULT_ID).unwrap();
    let blob_a = conformance_blob(1, None);
    let blob_b = conformance_blob(1, None);
    assert_ne!(blob_a, blob_b);

    let barrier = Arc::new(Barrier::new(3));
    let mut results: Vec<Result<_, RemoteError>> = Vec::new();
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for blob in [blob_a.clone(), blob_b.clone()] {
            let store = store.clone();
            let barrier = Arc::clone(&barrier);
            handles.push(scope.spawn(move || {
                barrier.wait();
                store.put(None, &blob, "race create")
            }));
        }
        barrier.wait();
        for h in handles {
            results.push(h.join().unwrap());
        }
    });

    let ok_count = results.iter().filter(|r| r.is_ok()).count();
    let conflict_count = results
        .iter()
        .filter(|r| matches!(r, Err(RemoteError::Conflict { .. })))
        .count();
    assert_eq!(ok_count, 1, "exactly one create must win: {results:?}");
    assert_eq!(
        conflict_count, 1,
        "the loser must get Conflict: {results:?}"
    );

    // Remote content equals the winner's bytes.
    let winner_idx = results.iter().position(|r| r.is_ok()).unwrap();
    let winner_bytes = if winner_idx == 0 { &blob_a } else { &blob_b };
    assert_eq!(store.get().unwrap(), *winner_bytes);
    assert!(!store.lock_path().exists());
}

#[test]
fn two_threads_racing_conditional_update_only_one_succeeds() {
    let dir = TempDir(temp_root("race-update"));
    let store = LocalFolderStore::new(&dir.0, VAULT_ID).unwrap();
    let b1 = conformance_blob(1, None);
    let head1 = store.put(None, &b1, "base").unwrap();

    let b2a = conformance_blob(2, None);
    let b2b = conformance_blob(2, None);
    let base_rev = head1.rev.clone();
    assert_ne!(b2a, b2b);

    let barrier = Arc::new(Barrier::new(3));
    let mut results: Vec<Result<_, RemoteError>> = Vec::new();
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for blob in [b2a.clone(), b2b.clone()] {
            let store = store.clone();
            let base = base_rev.clone();
            let barrier = Arc::clone(&barrier);
            handles.push(scope.spawn(move || {
                barrier.wait();
                store.put(Some(&base), &blob, "race update")
            }));
        }
        barrier.wait();
        for h in handles {
            results.push(h.join().unwrap());
        }
    });

    let ok_count = results.iter().filter(|r| r.is_ok()).count();
    let conflict_count = results
        .iter()
        .filter(|r| matches!(r, Err(RemoteError::Conflict { .. })))
        .count();
    assert_eq!(ok_count, 1, "exactly one update must win: {results:?}");
    assert_eq!(
        conflict_count, 1,
        "the loser must get Conflict: {results:?}"
    );

    let winner_idx = results.iter().position(|r| r.is_ok()).unwrap();
    let winner_bytes = if winner_idx == 0 { &b2a } else { &b2b };
    assert_eq!(store.get().unwrap(), *winner_bytes);
    assert_eq!(store.head().unwrap().seq, 2);
    assert!(!store.lock_path().exists());
}
