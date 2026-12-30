//! Shared `RemoteStore` conformance suite (`T7.1a`).
//!
//! Every backend implementation (LocalFolder, GitHub, WebDAV, MemoryStore)
//! must pass [`run_conformance`]. The suite uses valid canonical `.cblob`
//! containers (sealed with throwaway test keys) so `head.seq` is well-defined,
//! and asserts only backend-agnostic contract behavior:
//!
//! - absent store: `head`/`get` -> `NotFound`, `list_history` empty
//! - first `put(None, ...)`: creates head with non-empty rev, matching seq/size
//! - conditional writes: `put(None, ...)` on existing / stale `base_rev` ->
//!   `Conflict`; current `base_rev` succeeds and advances rev/seq
//! - bytes are stored verbatim (ciphertext is opaque to the backend)
//! - `list_history` is newest-first with the current head first

use super::{RemoteError, RemoteStore};
use crate::crypto::kdf::KdfParams;
use crate::crypto::keys::SymKey;
use crate::format::seal;
use crate::vault::Vault;

const CONFORMANCE_VAULT_ID: &str = "11223344556677889900aabbccddeeff";
const CONFORMANCE_ACCOUNT_ID: &str = "ffeeddccbbaa99887766554433221100";

/// Build a deterministic-format canonical `.cblob` container for `seq` using
/// throwaway test keys (random VK/nonces make each call's bytes distinct).
pub fn conformance_blob(seq: u64, prev: Option<&str>) -> Vec<u8> {
    let ak = SymKey::from_bytes([0x42; 32]);
    let kdf = KdfParams::new(32_768, 1, 1, [0x11; 16]);
    let vault = Vault::new(
        CONFORMANCE_VAULT_ID,
        CONFORMANCE_ACCOUNT_ID,
        format!("Conformance seq {seq}"),
        1_000 + seq,
    );
    seal(&ak, &kdf, &vault, seq, prev)
        .expect("conformance vault seals")
        .to_canonical_bytes()
        .expect("canonical bytes")
}

/// Assert one condition with a backend-agnostic message.
macro_rules! check {
    ($cond:expr, $($msg:tt)+) => {
        assert!($cond, $($msg)+)
    };
}

/// Run the full conformance suite against stores produced by `factory`.
///
/// `factory` must return a fresh, independent empty store on every call.
pub fn run_conformance<F>(factory: F)
where
    F: Fn() -> Box<dyn RemoteStore>,
{
    absent_store_returns_not_found(&factory);
    first_put_creates_and_get_returns_exact_bytes(&factory);
    create_on_existing_conflicts(&factory);
    stale_and_missing_base_conflict(&factory);
    update_with_current_base_advances_head_and_history(&factory);
}

fn absent_store_returns_not_found<F>(factory: &F)
where
    F: Fn() -> Box<dyn RemoteStore>,
{
    let store = factory();
    match store.head() {
        Err(RemoteError::NotFound) => {}
        other => panic!("empty store head must be NotFound, got {other:?}"),
    }
    match store.get() {
        Err(RemoteError::NotFound) => {}
        other => panic!("empty store get must be NotFound, got {other:?}"),
    }
    let history = store
        .list_history()
        .expect("empty store list_history must succeed (empty list)");
    check!(
        history.is_empty(),
        "empty store list_history must be empty, got {history:?}"
    );
}

fn first_put_creates_and_get_returns_exact_bytes<F>(factory: &F)
where
    F: Fn() -> Box<dyn RemoteStore>,
{
    let store = factory();
    let bytes = conformance_blob(1, None);
    let head = store
        .put(None, &bytes, "conformance first put")
        .expect("first put must succeed");
    check!(!head.rev.is_empty(), "head.rev must be non-empty");
    check!(
        head.seq == 1,
        "head.seq must equal blob seq 1, got {}",
        head.seq
    );
    check!(
        head.size == bytes.len() as u64,
        "head.size must equal blob length {}, got {}",
        bytes.len(),
        head.size
    );
    let got = store.get().expect("get after first put must succeed");
    check!(
        got == bytes,
        "get must return the exact bytes that were put"
    );
    let head_again = store.head().expect("head after first put must succeed");
    check!(head_again == head, "head must match the put return value");
    let history = store.list_history().expect("list_history must succeed");
    check!(
        !history.is_empty() && history[0] == head,
        "list_history newest-first must start with current head, got {history:?}"
    );
}

fn create_on_existing_conflicts<F>(factory: &F)
where
    F: Fn() -> Box<dyn RemoteStore>,
{
    let store = factory();
    let b1 = conformance_blob(1, None);
    let h1 = store.put(None, &b1, "first").unwrap();
    let b2 = conformance_blob(2, None);
    match store.put(None, &b2, "create again") {
        Err(RemoteError::Conflict { expected, actual }) => {
            check!(expected.is_none(), "create conflict expected=None");
            check!(
                actual.as_deref() == Some(h1.rev.as_str()),
                "create conflict actual must be current rev, got {actual:?}"
            );
        }
        other => panic!("put(None) on existing store must Conflict, got {other:?}"),
    }
    // Failed conditional write must not modify remote content.
    check!(
        store.get().unwrap() == b1,
        "conflict must not overwrite blob"
    );
    check!(store.head().unwrap() == h1, "conflict must not change head");
}

fn stale_and_missing_base_conflict<F>(factory: &F)
where
    F: Fn() -> Box<dyn RemoteStore>,
{
    // Stale base against existing store.
    let store = factory();
    let b1 = conformance_blob(1, None);
    let h1 = store.put(None, &b1, "first").unwrap();
    let b2 = conformance_blob(2, None);
    match store.put(Some("stale-rev-does-not-exist"), &b2, "stale") {
        Err(RemoteError::Conflict { expected, actual }) => {
            check!(
                expected.as_deref() == Some("stale-rev-does-not-exist"),
                "stale conflict expected must echo caller base, got {expected:?}"
            );
            check!(
                actual.as_deref() == Some(h1.rev.as_str()),
                "stale conflict actual must be current rev, got {actual:?}"
            );
        }
        other => panic!("stale base put must Conflict, got {other:?}"),
    }
    check!(
        store.get().unwrap() == b1,
        "stale conflict must not overwrite"
    );

    // Some(base) against an empty store conflicts (nothing to update).
    let empty = factory();
    match empty.put(Some("some-rev"), &b1, "update missing") {
        Err(RemoteError::Conflict { expected, actual }) => {
            check!(
                expected.as_deref() == Some("some-rev"),
                "missing-base conflict expected echo"
            );
            check!(
                actual.is_none(),
                "missing-base conflict actual must be None"
            );
        }
        other => panic!("put(Some) on empty store must Conflict, got {other:?}"),
    }
    check!(
        matches!(empty.head(), Err(RemoteError::NotFound)),
        "failed conditional put must leave store empty"
    );
}

fn update_with_current_base_advances_head_and_history<F>(factory: &F)
where
    F: Fn() -> Box<dyn RemoteStore>,
{
    let store = factory();
    let b1 = conformance_blob(1, None);
    let h1 = store.put(None, &b1, "v1").unwrap();
    let b2 = conformance_blob(2, None);
    let h2 = store
        .put(Some(&h1.rev), &b2, "v2")
        .expect("put with current base must succeed");
    check!(h2.seq == 2, "updated head seq must be 2, got {}", h2.seq);
    check!(h2.rev != h1.rev, "updated head rev must change");
    check!(
        h2.size == b2.len() as u64,
        "updated head size must match bytes"
    );
    check!(store.get().unwrap() == b2, "get must return updated bytes");
    check!(
        store.head().unwrap() == h2,
        "head must report updated version"
    );

    let history = store.list_history().expect("list_history after update");
    check!(
        !history.is_empty() && history[0] == h2,
        "list_history newest-first must start with updated head, got {history:?}"
    );
    // Backends with full history may also expose h1; those without history
    // (remote APIs that only expose current head) may return just [h2].
    if history.len() > 1 {
        let positions: Vec<&str> = history.iter().map(|h| h.rev.as_str()).collect();
        check!(
            positions.contains(&h1.rev.as_str()),
            "multi-version history must include the previous rev {positions:?}"
        );
    }

    // A further conditional update must use the new head rev.
    let b3 = conformance_blob(3, None);
    let h3 = store
        .put(Some(&h2.rev), &b3, "v3")
        .expect("third put with h2 base must succeed");
    check!(h3.seq == 3, "third head seq must be 3");
    check!(store.get().unwrap() == b3, "get must return v3 bytes");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote::MemoryStore;

    #[test]
    fn memory_store_passes_shared_conformance_suite() {
        run_conformance(|| Box::new(MemoryStore::new()));
    }
}
