//! Vault container format v1 (`.cblob`).
//!
//! The container is a canonical JSON document (fixed field order, no extra
//! whitespace, no trailing bytes) whose payload is encrypted as a whole.
//! Layout and semantics are specified in `docs/FORMAT.md`.
//!
//! ```json
//! {"magic":"PWCK","format":1,"account_id":"…","vault_id":"…","seq":1,"prev":null,
//!  "kdf":{…},"key_wrap":{"nonce":"…","ciphertext":"…"},
//!  "payload":{"nonce":"…","ciphertext":"…"}}
//! ```

pub mod container;

pub use container::{
    container_rev, container_rev_hex, decrypt_payload, open, parse_container, seal,
    ContainerHeader, KeyWrap, OpenedContainer, PayloadBlob, VaultContainer, FORMAT_VERSION, MAGIC,
};

/// Errors returned by the container format layer.
///
/// Variants carry human-readable context only; messages never contain secret
/// material or plaintext.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FormatError {
    /// The `magic` field is not `PWCK`.
    #[error("bad container magic")]
    BadMagic,
    /// The `format` field is not a supported container format version.
    #[error("unsupported container format version: {0}")]
    BadFormat(u32),
    /// The wrapped vault key is malformed or failed to unwrap.
    #[error("invalid key wrap: {0}")]
    BadKeyWrap(String),
    /// The encrypted payload is malformed or failed to decrypt/parse.
    #[error("invalid payload: {0}")]
    BadPayload(String),
    /// The input is not strict canonical JSON for a v1 container.
    #[error("invalid container JSON: {0}")]
    InvalidJson(String),
    /// A field has an unexpected byte/character length or encoding.
    #[error("invalid length: {0}")]
    InvalidLength(String),
}
