//! Local ciphertext store (E5).
//!
//! Local storage only ever holds `.cblob` ciphertext blobs and non-secret sync
//! metadata; plaintext vault data, keys and secrets must never be persisted
//! (see `docs/PLAN.md` §7.4).

pub mod paths;

pub use paths::{
    ensure_private_dir, write_private_file, AppPaths, PathError, APP_DIR_NAME, CONFIG_FILE_NAME,
    DATABASE_FILE_NAME,
};
