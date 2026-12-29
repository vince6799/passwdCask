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
pub mod error;

pub use container::{
    container_rev, container_rev_hex, decrypt_payload, open, parse_container, seal,
    seal_deterministic, ContainerHeader, KeyWrap, OpenedContainer, PayloadBlob, VaultContainer,
    FORMAT_VERSION, MAGIC,
};
pub use error::FormatError;
