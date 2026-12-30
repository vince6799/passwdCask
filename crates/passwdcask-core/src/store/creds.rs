//! Credential store abstraction (OS keyring, in-memory test store, env fallback).
//!
//! Secrets such as the account Secret Key and remote tokens/passwords must
//! never be written to the TOML config or logs (see `docs/PLAN.md` §7.4). They
//! are kept in the OS keyring through [`KeyringCredStore`] and only fall back
//! to environment variables when the caller explicitly allows it
//! (`allow_env = true`, wired to a CLI flag), never implicitly.

use secrecy::{ExposeSecret, SecretBox};
use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;
use thiserror::Error;

/// Default keyring service name.
pub const SERVICE_NAME: &str = "passwdcask";
/// Credential key prefix for the per-account Secret Key (`secret-key:<account_id>`).
pub const SECRET_KEY_CRED_PREFIX: &str = "secret-key:";
/// Credential key for a GitHub personal access token.
pub const GITHUB_TOKEN_CRED: &str = "github-token";
/// Credential key for a WebDAV password/app password.
pub const WEBDAV_PASSWORD_CRED: &str = "webdav-password";

/// Errors from credential store operations. Messages never include secret values.
#[derive(Debug, Error)]
pub enum CredError {
    /// The underlying OS keyring / credential backend failed.
    #[error("credential backend error: {0}")]
    Backend(String),
    /// A credential key was empty or otherwise invalid.
    #[error("invalid credential key")]
    InvalidKey,
}

/// Minimal credential store interface.
///
/// Values are wrapped in [`SecretBox`] so `Debug` stays redacted and memory is
/// zeroized on drop.
pub trait CredStore {
    /// Store (or replace) `secret` under `key`.
    fn set(&self, key: &str, secret: &str) -> Result<(), CredError>;
    /// Retrieve the secret for `key`; `Ok(None)` when absent.
    fn get(&self, key: &str) -> Result<Option<SecretBox<str>>, CredError>;
    /// Delete the entry for `key` (missing entries are not an error).
    fn delete(&self, key: &str) -> Result<(), CredError>;
}

/// Per-account credential key for the Secret Key (non-secret account id in key).
pub fn secret_key_cred_key(account_id: &str) -> String {
    format!("{SECRET_KEY_CRED_PREFIX}{account_id}")
}

/// Environment variable name used as an explicit-opt-in fallback for `key`.
///
/// Only remote credentials have env mappings; the Secret Key is intentionally
/// not readable from the environment in this table.
pub fn env_var_for_cred(key: &str) -> Option<&'static str> {
    match key {
        GITHUB_TOKEN_CRED => Some("PASSWDCASK_GITHUB_TOKEN"),
        WEBDAV_PASSWORD_CRED => Some("PASSWDCASK_WEBDAV_PASSWORD"),
        _ => None,
    }
}

/// Resolve a credential: keyring first, then env fallback only when `allow_env`.
///
/// A store read error is returned as-is (no silent env override on backend
/// failure). Empty env values are treated as unset.
pub fn resolve_credential(
    store: &dyn CredStore,
    key: &str,
    allow_env: bool,
) -> Result<Option<SecretBox<str>>, CredError> {
    if let Some(secret) = store.get(key)? {
        return Ok(Some(secret));
    }
    if !allow_env {
        return Ok(None);
    }
    if let Some(var) = env_var_for_cred(key) {
        if let Ok(value) = std::env::var(var) {
            if !value.is_empty() {
                return Ok(Some(SecretBox::from(value.into_boxed_str())));
            }
        }
    }
    Ok(None)
}

/// OS keyring-backed credential store (macOS Keychain, Windows Credential
/// Manager, Linux kernel keyring).
pub struct KeyringCredStore {
    service: String,
}

impl KeyringCredStore {
    /// Create a store using the default [`SERVICE_NAME`].
    pub fn new() -> Self {
        Self {
            service: SERVICE_NAME.to_string(),
        }
    }

    /// Create a store with a custom keyring service name.
    pub fn with_service(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    fn entry(&self, key: &str) -> Result<keyring::Entry, CredError> {
        if key.is_empty() {
            return Err(CredError::InvalidKey);
        }
        keyring::Entry::new(&self.service, key).map_err(|e| CredError::Backend(e.to_string()))
    }
}

impl Default for KeyringCredStore {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for KeyringCredStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyringCredStore")
            .field("service", &self.service)
            .finish()
    }
}

impl CredStore for KeyringCredStore {
    fn set(&self, key: &str, secret: &str) -> Result<(), CredError> {
        self.entry(key)?
            .set_password(secret)
            .map_err(|e| CredError::Backend(e.to_string()))
    }

    fn get(&self, key: &str) -> Result<Option<SecretBox<str>>, CredError> {
        match self.entry(key)?.get_password() {
            Ok(password) => Ok(Some(SecretBox::from(password.into_boxed_str()))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(CredError::Backend(e.to_string())),
        }
    }

    fn delete(&self, key: &str) -> Result<(), CredError> {
        match self.entry(key)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(CredError::Backend(e.to_string())),
        }
    }
}

/// In-memory credential store for tests and ephemeral contexts.
///
/// Secrets are stored in a `Mutex<HashMap>` and zeroized when dropped (the
/// `SecretBox<str>` values drop with the map).
#[derive(Default)]
pub struct MemoryCredStore {
    entries: Mutex<HashMap<String, SecretBox<str>>>,
}

impl MemoryCredStore {
    /// Create an empty store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl fmt::Debug for MemoryCredStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MemoryCredStore([REDACTED])")
    }
}

fn lock_entries(
    entries: &Mutex<HashMap<String, SecretBox<str>>>,
) -> std::sync::MutexGuard<'_, HashMap<String, SecretBox<str>>> {
    entries.lock().unwrap_or_else(|e| e.into_inner())
}

impl CredStore for MemoryCredStore {
    fn set(&self, key: &str, secret: &str) -> Result<(), CredError> {
        if key.is_empty() {
            return Err(CredError::InvalidKey);
        }
        lock_entries(&self.entries).insert(
            key.to_string(),
            SecretBox::from(secret.to_string().into_boxed_str()),
        );
        Ok(())
    }

    fn get(&self, key: &str) -> Result<Option<SecretBox<str>>, CredError> {
        if key.is_empty() {
            return Err(CredError::InvalidKey);
        }
        let guard = lock_entries(&self.entries);
        Ok(guard
            .get(key)
            .map(|v| SecretBox::from(v.expose_secret().to_string().into_boxed_str())))
    }

    fn delete(&self, key: &str) -> Result<(), CredError> {
        if key.is_empty() {
            return Err(CredError::InvalidKey);
        }
        lock_entries(&self.entries).remove(key);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_store_roundtrip_overwrite_and_delete() {
        let store = MemoryCredStore::new();
        assert!(store.get("missing").unwrap().is_none());

        store.set("k", "v1").unwrap();
        assert_eq!(store.get("k").unwrap().unwrap().expose_secret(), "v1");

        store.set("k", "v2").unwrap();
        assert_eq!(store.get("k").unwrap().unwrap().expose_secret(), "v2");

        store.delete("k").unwrap();
        assert!(store.get("k").unwrap().is_none());
        // Deleting a missing entry is not an error.
        store.delete("k").unwrap();
    }

    #[test]
    fn empty_key_is_invalid() {
        let store = MemoryCredStore::new();
        assert!(matches!(store.set("", "v"), Err(CredError::InvalidKey)));
        assert!(matches!(store.get(""), Err(CredError::InvalidKey)));
        assert!(matches!(store.delete(""), Err(CredError::InvalidKey)));
    }

    #[test]
    fn debug_does_not_reveal_secret() {
        let store = MemoryCredStore::new();
        store.set("k", "super-secret-value").unwrap();
        let dbg = format!("{store:?}");
        assert!(!dbg.contains("super-secret-value"));
        let secret = store.get("k").unwrap().unwrap();
        let dbg = format!("{secret:?}");
        assert!(!dbg.contains("super-secret-value"));
    }

    #[test]
    fn trait_is_object_safe_and_key_constants_are_stable() {
        let store: Box<dyn CredStore> = Box::new(MemoryCredStore::new());
        store.set(GITHUB_TOKEN_CRED, "t").unwrap();
        assert_eq!(
            store
                .get(GITHUB_TOKEN_CRED)
                .unwrap()
                .unwrap()
                .expose_secret(),
            "t"
        );
        assert_eq!(secret_key_cred_key("abc"), "secret-key:abc");
        assert_eq!(
            env_var_for_cred(GITHUB_TOKEN_CRED),
            Some("PASSWDCASK_GITHUB_TOKEN")
        );
        assert_eq!(
            env_var_for_cred(WEBDAV_PASSWORD_CRED),
            Some("PASSWDCASK_WEBDAV_PASSWORD")
        );
        assert_eq!(env_var_for_cred(&secret_key_cred_key("abc")), None);
    }

    #[test]
    fn resolve_uses_store_first_then_env_only_when_allowed() {
        let _env_lock = crate::test_support::lock_env();
        let _env_guard = crate::test_support::EnvGuard::new(&[
            "PASSWDCASK_GITHUB_TOKEN",
            "PASSWDCASK_WEBDAV_PASSWORD",
        ]);
        let store = MemoryCredStore::new();
        std::env::set_var("PASSWDCASK_GITHUB_TOKEN", "env-token");
        std::env::set_var("PASSWDCASK_WEBDAV_PASSWORD", "env-pass");

        // allow_env=false ignores the environment.
        assert!(resolve_credential(&store, GITHUB_TOKEN_CRED, false)
            .unwrap()
            .is_none());
        // allow_env=true falls back to env.
        let resolved = resolve_credential(&store, GITHUB_TOKEN_CRED, true)
            .unwrap()
            .unwrap();
        assert_eq!(resolved.expose_secret(), "env-token");

        // Keyring value takes precedence over env.
        store.set(GITHUB_TOKEN_CRED, "keyring-token").unwrap();
        let resolved = resolve_credential(&store, GITHUB_TOKEN_CRED, true)
            .unwrap()
            .unwrap();
        assert_eq!(resolved.expose_secret(), "keyring-token");

        // No env mapping for Secret Key -> None even with allow_env.
        assert!(
            resolve_credential(&store, &secret_key_cred_key("abc"), true)
                .unwrap()
                .is_none()
        );

        // Empty env value behaves like unset.
        std::env::set_var("PASSWDCASK_WEBDAV_PASSWORD", "");
        assert!(resolve_credential(&store, WEBDAV_PASSWORD_CRED, true)
            .unwrap()
            .is_none());

        std::env::remove_var("PASSWDCASK_GITHUB_TOKEN");
        std::env::remove_var("PASSWDCASK_WEBDAV_PASSWORD");
    }

    #[test]
    fn keyring_store_constructs_without_touching_backend() {
        let store = KeyringCredStore::new();
        assert_eq!(store.service, SERVICE_NAME);
        assert!(store.entry("").is_err());
        let dbg = format!("{store:?}");
        assert!(dbg.contains(SERVICE_NAME));
    }
}
