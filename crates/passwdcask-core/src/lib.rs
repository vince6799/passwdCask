//! # passwdcask-core
//!
//! Zero-knowledge password vault core: key hierarchy, vault container format,
//! TOTP, password generator, local ciphertext store, and sync engine.
//!
//! Security invariants enforced across this crate:
//! - Plaintext vault data, master password and Secret Key never hit disk or logs.
//! - All secret material is wrapped in `secrecy` / `zeroize` types and zeroized on drop.
//! - Remote storage only ever sees authenticated ciphertext (`.cblob` containers).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Crate version (from Cargo.toml).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod config;
pub mod crypto;
pub mod format;
pub mod generator;
pub mod kit;
pub mod remote;
pub mod session;
pub mod store;
pub mod sync;
pub mod totp;
pub mod vault;
pub mod wordlists;
