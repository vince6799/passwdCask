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

#[cfg(test)]
pub(crate) mod test_support {
    use std::ffi::OsString;
    use std::sync::{Mutex, MutexGuard};

    /// Serializes tests that mutate process environment variables.
    static ENV_MUTEX: Mutex<()> = Mutex::new(());

    /// Acquire the environment-test lock, ignoring poisoning from an earlier panic.
    pub(crate) fn lock_env() -> MutexGuard<'static, ()> {
        ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Restores the given environment variables to their original values on drop.
    pub(crate) struct EnvGuard {
        saved: Vec<(&'static str, Option<OsString>)>,
    }

    impl EnvGuard {
        /// Snapshot the listed variables so they can be restored on drop.
        pub(crate) fn new(keys: &[&'static str]) -> Self {
            let saved = keys
                .iter()
                .map(|&key| (key, std::env::var_os(key)))
                .collect();
            Self { saved }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (key, value) in &self.saved {
                match value {
                    Some(value) => std::env::set_var(key, value),
                    None => std::env::remove_var(key),
                }
            }
        }
    }
}
