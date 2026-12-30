//! In-memory [`RemoteStore`] for deterministic sync tests (`T6.1b`).
//!
//! Supports conditional writes (`base_rev` CAS), full version history and
//! one-shot failure injection (network/auth/conflict/rate-limit) so sync engine
//! scenarios can be exercised without network access.

use super::{RemoteError, RemoteHead, RemoteStore};
use crate::format::parse_container;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::sync::Mutex;

/// Operations that can fail in [`MemoryStore`] injection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryOp {
    /// [`RemoteStore::head`].
    Head,
    /// [`RemoteStore::get`].
    Get,
    /// [`RemoteStore::put`].
    Put,
    /// [`RemoteStore::list_history`].
    ListHistory,
}

#[derive(Debug, Clone)]
struct MemoryVersion {
    rev: String,
    seq: u64,
    bytes: Vec<u8>,
    #[allow(dead_code)] // kept for parity with commit-message backends
    message: String,
}

impl MemoryVersion {
    fn head(&self) -> RemoteHead {
        RemoteHead::new(self.rev.clone(), self.seq, self.bytes.len() as u64)
    }
}

#[derive(Default)]
struct Inner {
    current: Option<MemoryVersion>,
    /// Newest first.
    history: Vec<MemoryVersion>,
    injected: VecDeque<(MemoryOp, RemoteError)>,
}

/// Deterministic in-memory remote store.
#[derive(Default)]
pub struct MemoryStore {
    inner: Mutex<Inner>,
}

impl MemoryStore {
    /// Create an empty remote store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue a one-shot failure for the next call to `op`.
    ///
    /// The error is returned instead of performing the operation; subsequent
    /// calls behave normally (the entry is consumed).
    pub fn inject_error(&self, op: MemoryOp, error: RemoteError) {
        self.lock().injected.push_back((op, error));
    }

    /// Number of stored versions (history length).
    pub fn version_count(&self) -> usize {
        self.lock().history.len()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn take_injected(inner: &mut Inner, op: MemoryOp) -> Option<RemoteError> {
        let pos = inner
            .injected
            .iter()
            .position(|(queued_op, _)| *queued_op == op)?;
        inner.injected.remove(pos).map(|(_, err)| err)
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn seq_from_blob(blob: &[u8]) -> u64 {
    parse_container(blob).map(|c| c.seq).unwrap_or(0)
}

impl RemoteStore for MemoryStore {
    fn head(&self) -> Result<RemoteHead, RemoteError> {
        let mut inner = self.lock();
        if let Some(err) = Self::take_injected(&mut inner, MemoryOp::Head) {
            return Err(err);
        }
        inner
            .current
            .as_ref()
            .map(MemoryVersion::head)
            .ok_or(RemoteError::NotFound)
    }

    fn get(&self) -> Result<Vec<u8>, RemoteError> {
        let mut inner = self.lock();
        if let Some(err) = Self::take_injected(&mut inner, MemoryOp::Get) {
            return Err(err);
        }
        inner
            .current
            .as_ref()
            .map(|v| v.bytes.clone())
            .ok_or(RemoteError::NotFound)
    }

    fn put(
        &self,
        base_rev: Option<&str>,
        blob: &[u8],
        message: &str,
    ) -> Result<RemoteHead, RemoteError> {
        let mut inner = self.lock();
        if let Some(err) = Self::take_injected(&mut inner, MemoryOp::Put) {
            return Err(err);
        }

        match (base_rev, inner.current.as_ref()) {
            (None, Some(current)) => {
                return Err(RemoteError::Conflict {
                    expected: None,
                    actual: Some(current.rev.clone()),
                })
            }
            (Some(expected), None) => {
                return Err(RemoteError::Conflict {
                    expected: Some(expected.to_string()),
                    actual: None,
                })
            }
            (Some(expected), Some(current)) if current.rev != expected => {
                return Err(RemoteError::Conflict {
                    expected: Some(expected.to_string()),
                    actual: Some(current.rev.clone()),
                })
            }
            _ => {}
        }

        let version = MemoryVersion {
            rev: sha256_hex(blob),
            seq: seq_from_blob(blob),
            bytes: blob.to_vec(),
            message: message.to_string(),
        };
        let head = version.head();
        inner.current = Some(version.clone());
        inner.history.insert(0, version);
        Ok(head)
    }

    fn list_history(&self) -> Result<Vec<RemoteHead>, RemoteError> {
        let mut inner = self.lock();
        if let Some(err) = Self::take_injected(&mut inner, MemoryOp::ListHistory) {
            return Err(err);
        }
        Ok(inner.history.iter().map(MemoryVersion::head).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::kdf::KdfParams;
    use crate::crypto::keys::SymKey;
    use crate::format::seal;
    use crate::vault::Vault;

    fn test_blob(seq: u64) -> Vec<u8> {
        let ak = SymKey::from_bytes([0x42; 32]);
        let kdf = KdfParams::new(32_768, 1, 1, [0x11; 16]);
        let vault = Vault::new(
            "00112233445566778899aabbccddeeff",
            "ffeeddccbbaa99887766554433221100",
            "Test",
            1,
        );
        seal(&ak, &kdf, &vault, seq, None)
            .unwrap()
            .to_canonical_bytes()
            .unwrap()
    }

    #[test]
    fn empty_store_head_and_get_are_not_found() {
        let store = MemoryStore::new();
        assert_eq!(store.head().unwrap_err(), RemoteError::NotFound);
        assert_eq!(store.get().unwrap_err(), RemoteError::NotFound);
        assert!(store.list_history().unwrap().is_empty());
    }

    #[test]
    fn first_put_and_conditional_updates_with_history() {
        let store = MemoryStore::new();
        let b1 = test_blob(1);
        let h1 = store.put(None, &b1, "v1").unwrap();
        assert_eq!(h1.seq, 1);
        assert_eq!(h1.size, b1.len() as u64);
        assert_eq!(h1.rev, sha256_hex(&b1));
        assert_eq!(store.get().unwrap(), b1);
        assert_eq!(store.head().unwrap(), h1);

        // Creating again with base None conflicts while a blob exists.
        let b2 = test_blob(2);
        match store.put(None, &b2, "v2").unwrap_err() {
            RemoteError::Conflict { expected, actual } => {
                assert_eq!(expected, None);
                assert_eq!(actual.as_deref(), Some(h1.rev.as_str()));
            }
            other => panic!("unexpected error: {other:?}"),
        }

        // Stale base conflicts with actual rev.
        match store.put(Some("stale"), &b2, "v2").unwrap_err() {
            RemoteError::Conflict { expected, actual } => {
                assert_eq!(expected.as_deref(), Some("stale"));
                assert_eq!(actual.as_deref(), Some(h1.rev.as_str()));
            }
            other => panic!("unexpected error: {other:?}"),
        }

        // Correct base succeeds.
        let h2 = store.put(Some(&h1.rev), &b2, "v2").unwrap();
        assert_eq!(h2.seq, 2);
        assert_ne!(h2.rev, h1.rev);
        assert_eq!(store.get().unwrap(), b2);
        assert_eq!(store.head().unwrap(), h2);

        // History newest first; versions retained.
        let history = store.list_history().unwrap();
        assert_eq!(history, vec![h2.clone(), h1]);
        assert_eq!(store.version_count(), 2);

        // Updating against a missing store is a conflict.
        let missing = MemoryStore::new();
        assert!(matches!(
            missing.put(Some("rev"), &b1, "x").unwrap_err(),
            RemoteError::Conflict {
                expected: Some(_),
                actual: None
            }
        ));
    }

    #[test]
    fn injected_errors_are_consumed_once_and_do_not_mutate_state() {
        let store = MemoryStore::new();
        let b1 = test_blob(1);

        store.inject_error(MemoryOp::Put, RemoteError::Network("down".into()));
        assert_eq!(
            store.put(None, &b1, "v1").unwrap_err(),
            RemoteError::Network("down".into())
        );
        assert!(store.head().is_err(), "no version should have been stored");

        // Next put succeeds after the one-shot failure.
        let h1 = store.put(None, &b1, "v1").unwrap();

        store.inject_error(
            MemoryOp::Get,
            RemoteError::RateLimited {
                retry_after_secs: Some(5),
            },
        );
        assert!(matches!(
            store.get().unwrap_err(),
            RemoteError::RateLimited { .. }
        ));
        assert_eq!(store.get().unwrap(), b1);

        store.inject_error(
            MemoryOp::Put,
            RemoteError::Conflict {
                expected: Some(h1.rev.clone()),
                actual: Some("other".into()),
            },
        );
        assert!(matches!(
            store.put(Some(&h1.rev), &test_blob(2), "v2").unwrap_err(),
            RemoteError::Conflict { .. }
        ));
        assert_eq!(store.head().unwrap(), h1);

        store.inject_error(MemoryOp::Head, RemoteError::Auth("401".into()));
        assert!(matches!(store.head().unwrap_err(), RemoteError::Auth(_)));
        store.inject_error(MemoryOp::ListHistory, RemoteError::Other("boom".into()));
        assert!(matches!(
            store.list_history().unwrap_err(),
            RemoteError::Other(_)
        ));
    }
}
