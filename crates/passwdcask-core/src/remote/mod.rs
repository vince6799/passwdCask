//! Remote blob storage abstraction (E6/E7).
//!
//! `RemoteStore` is the only interface the sync engine uses. Every backend
//! (LocalFolder, WebDAV, GitHub) maps its own failures into [`RemoteError`] and
//! passes the shared conformance suite. Remotes only ever see `.cblob`
//! authenticated ciphertext (`docs/PLAN.md` §7.2/§7.4).

pub mod config;
pub mod conformance;
pub mod github;
pub mod local_folder;
pub mod memory;
pub mod webdav;

pub use config::{
    GitProvider, RemoteConfig, RemoteConfigError, DEFAULT_BLOB_PATH_TEMPLATE, DEFAULT_GIT_BRANCH,
};
pub use conformance::{conformance_blob, run_conformance};
pub use github::{
    GitHubConfig, GitHubStore, DEFAULT_GITHUB_API_BASE, DEFAULT_GITHUB_BRANCH,
    DEFAULT_GITHUB_PATH_TEMPLATE, MAX_HTTP_RETRIES, RETRY_BASE_DELAY, SMALL_FILE_LIMIT,
};
pub use local_folder::{LocalFolderStore, LOCK_TIMEOUT, STALE_LOCK_AGE};
pub use memory::{MemoryOp, MemoryStore};
pub use webdav::{WebDavConfig, WebDavStore, MAX_REDIRECTS, WEBDAV_VAULT_DIR};

use std::fmt;
use thiserror::Error;

/// Metadata describing one remote ciphertext version.
///
/// `rev` is the backend's content identifier (ETag, Git blob SHA, or
/// `sha256(bytes)` for local folders) and is used for conditional writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteHead {
    /// Backend revision identifier (non-empty, opaque).
    pub rev: String,
    /// Vault sequence number contained in the blob (starts at 1).
    pub seq: u64,
    /// Ciphertext size in bytes (optional metadata; 0 when unknown).
    pub size: u64,
}

impl RemoteHead {
    /// Construct a head with explicit size.
    pub fn new(rev: impl Into<String>, seq: u64, size: u64) -> Self {
        Self {
            rev: rev.into(),
            seq,
            size,
        }
    }
}

/// Unified remote error set (all backends map into these variants).
///
/// Display strings must never include credentials, tokens or plaintext.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RemoteError {
    /// Conditional write failed because the remote revision differs from
    /// `base_rev` (`expected`).
    #[error("remote conflict (expected {expected:?}, actual {actual:?})")]
    Conflict {
        /// Revision the caller expected as the write base.
        expected: Option<String>,
        /// Current remote revision, when known.
        actual: Option<String>,
    },
    /// The requested remote object (or its parent) does not exist.
    #[error("remote object not found")]
    NotFound,
    /// Authentication/authorization failure (bad or missing credentials).
    #[error("remote authentication failed: {0}")]
    Auth(String),
    /// Network/transport failure (timeout, DNS, connection reset, ...).
    #[error("remote network error: {0}")]
    Network(String),
    /// Backend rate limit; retryable after an optional delay.
    #[error("remote rate limited (retry after {retry_after_secs:?}s)")]
    RateLimited {
        /// Server-provided retry delay in seconds, if any.
        retry_after_secs: Option<u64>,
    },
    /// Backend or protocol feature is not supported in MVP-0 (e.g. non-GitHub
    /// Git provider, WebDAV server without conditional writes).
    #[error("remote feature unsupported: {0}")]
    Unsupported(String),
    /// Any other backend failure (safe, non-secret description).
    #[error("remote error: {0}")]
    Other(String),
}

/// Remote ciphertext storage operations.
///
/// Implementations are synchronous; network backends perform blocking I/O.
/// All methods are object-safe so the sync engine can hold `dyn RemoteStore`.
pub trait RemoteStore {
    /// Current remote head, or [`RemoteError::NotFound`] if the blob does not
    /// exist yet.
    fn head(&self) -> Result<RemoteHead, RemoteError>;

    /// Download the current remote ciphertext bytes.
    ///
    /// Returns [`RemoteError::NotFound`] if there is no blob yet.
    fn get(&self) -> Result<Vec<u8>, RemoteError>;

    /// Conditionally write `blob` (canonical `.cblob` bytes).
    ///
    /// - `base_rev = Some(rev)` performs a compare-and-swap: the write succeeds
    ///   only if the current remote revision equals `rev`, otherwise
    ///   [`RemoteError::Conflict`].
    /// - `base_rev = None` creates the blob only if it does not exist yet;
    ///   if it already exists, [`RemoteError::Conflict`] is returned.
    ///
    /// `message` is a non-secret commit/description string for backends that
    /// support commit messages (ignored by others). Returns the new
    /// [`RemoteHead`].
    fn put(
        &self,
        base_rev: Option<&str>,
        blob: &[u8],
        message: &str,
    ) -> Result<RemoteHead, RemoteError>;

    /// List available remote versions, newest first. Backends without server
    /// history may return only the current head (or an empty list when absent).
    fn list_history(&self) -> Result<Vec<RemoteHead>, RemoteError>;
}

impl fmt::Debug for dyn RemoteStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("dyn RemoteStore")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_head_constructor_and_fields() {
        let head = RemoteHead::new("abc123", 4, 512);
        assert_eq!(head.rev, "abc123");
        assert_eq!(head.seq, 4);
        assert_eq!(head.size, 512);
    }

    #[test]
    fn all_required_error_variants_exist_and_display_without_secrets() {
        let errors = [
            RemoteError::Conflict {
                expected: Some("r1".into()),
                actual: Some("r2".into()),
            },
            RemoteError::NotFound,
            RemoteError::Auth("401 Unauthorized".into()),
            RemoteError::Network("timed out".into()),
            RemoteError::RateLimited {
                retry_after_secs: Some(30),
            },
            RemoteError::Unsupported("gitlab not implemented".into()),
            RemoteError::Other("unexpected status 500".into()),
        ];
        for err in &errors {
            let text = err.to_string();
            assert!(!text.is_empty());
            assert!(!text.to_lowercase().contains("token="));
        }
        assert!(matches!(errors[1], RemoteError::NotFound));
    }

    struct DummyStore;

    impl RemoteStore for DummyStore {
        fn head(&self) -> Result<RemoteHead, RemoteError> {
            Err(RemoteError::NotFound)
        }
        fn get(&self) -> Result<Vec<u8>, RemoteError> {
            Err(RemoteError::NotFound)
        }
        fn put(
            &self,
            _base_rev: Option<&str>,
            _blob: &[u8],
            _message: &str,
        ) -> Result<RemoteHead, RemoteError> {
            Ok(RemoteHead::new("rev", 1, 0))
        }
        fn list_history(&self) -> Result<Vec<RemoteHead>, RemoteError> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn trait_is_object_safe() {
        let store: Box<dyn RemoteStore> = Box::new(DummyStore);
        assert!(matches!(store.head(), Err(RemoteError::NotFound)));
        let head = store.put(None, b"ciphertext", "init").unwrap();
        assert_eq!(head.rev, "rev");
        assert!(store.list_history().unwrap().is_empty());
        assert_eq!(format!("{:?}", &*store), "dyn RemoteStore");
    }
}
