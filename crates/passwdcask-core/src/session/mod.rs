//! Unlocked in-memory session (E5).
//!
//! [`Session::unlock`] derives the account key from the master password +
//! Secret Key + container KDF parameters, opens the `.cblob` container and
//! keeps the decrypted [`Vault`] in memory only (never persisted in plaintext;
//! see `docs/PLAN.md` §7.4). Lock/zeroization and unlock backoff arrive in T5.3b.

pub mod init;

pub use init::{create_vault, generate_vault_id, init_vault, InitError, InitResult};

use crate::crypto::{
    derive_keys, AccountId, CryptoError, DerivedKeys, MasterPassword, SecretKey, SymKey,
};
use crate::format::{self, parse_container, FormatError};
use crate::store::db::{
    get_attempts, record_attempt_failure, reset_attempts, set_attempts_locked_until, DbError,
};
use crate::vault::Vault;
use rusqlite::Connection;
use std::fmt;
use thiserror::Error;
use zeroize::Zeroize;

/// Consecutive failed unlock attempts before backoff begins.
pub const FAILURE_THRESHOLD: u64 = 5;
/// Base backoff delay after the threshold (seconds).
pub const BASE_BACKOFF_SECS: u64 = 30;
/// Maximum backoff delay (seconds, 24 hours).
pub const MAX_BACKOFF_SECS: u64 = 86_400;

/// Backoff delay in seconds for `failures` consecutive failed attempts.
///
/// Returns `0` below [`FAILURE_THRESHOLD`]; at 5 failures returns
/// [`BASE_BACKOFF_SECS`] (30s), then doubles per additional failure
/// (60s, 120s, ...), capped at [`MAX_BACKOFF_SECS`] (24h).
pub fn unlock_backoff_secs(failures: u64) -> u64 {
    if failures < FAILURE_THRESHOLD {
        return 0;
    }
    let exponent = (failures - FAILURE_THRESHOLD).min(63) as u32;
    let multiplier = 2u64.checked_pow(exponent).unwrap_or(u64::MAX);
    BASE_BACKOFF_SECS
        .saturating_mul(multiplier)
        .min(MAX_BACKOFF_SECS)
}

/// Errors returned by session unlock operations.
#[derive(Debug, Error)]
pub enum SessionError {
    /// Container format/authentication error (including wrong password or
    /// wrong Secret Key, which both map to `FormatError::BadKeyWrap`).
    #[error("container format error: {0}")]
    Format(#[from] FormatError),
    /// Key derivation or account-id parsing error.
    #[error("cryptography error: {0}")]
    Crypto(#[from] CryptoError),
    /// Local attempt store error.
    #[error("local store error: {0}")]
    Store(#[from] DbError),
    /// Unlock is temporarily locked out due to repeated failures.
    #[error("unlock is locked until {locked_until} (current time {now})")]
    LockedOut {
        /// Unix time when another attempt is allowed.
        locked_until: u64,
        /// Injected current time of this attempt.
        now: u64,
    },
}

/// Unlocked vault session held only in memory.
///
/// `Debug` prints non-secret metadata (account/vault id, seq, item count) and
/// never prints the account key or vault contents.
pub struct Session {
    ak: SymKey,
    vault: Option<Vault>,
    account_id: String,
    vault_id: String,
    seq: u64,
    prev: Option<String>,
    payload_hash: String,
    rev: String,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("account_id", &self.account_id)
            .field("vault_id", &self.vault_id)
            .field("seq", &self.seq)
            .field("locked", &self.locked())
            .field("items", &self.vault.as_ref().map(|vault| vault.items.len()))
            .finish()
    }
}

impl Session {
    /// Unlock a `.cblob` container with `password` and `secret_key`.
    ///
    /// Steps: strict parse container → derive AK from password + Secret Key +
    /// container `kdf` + `account_id` → authenticate and decrypt the container
    /// (which also validates `vault.id == vault_id` and
    /// `vault.account_id == account_id`) → build the in-memory session.
    ///
    /// Wrong password and wrong Secret Key both fail at VK unwrap with
    /// `SessionError::Format(FormatError::BadKeyWrap(_))`.
    pub fn unlock(
        blob: &[u8],
        password: &MasterPassword,
        secret_key: &SecretKey,
    ) -> Result<Self, SessionError> {
        let container = parse_container(blob)?;
        let account = AccountId::from_hex(&container.account_id)?;
        let DerivedKeys { ak, .. } = derive_keys(password, secret_key, &container.kdf, &account)?;
        let opened = format::open(&ak, blob)?;

        // Defensive check after decryption (format::open already enforces this).
        if opened.vault.account_id != container.account_id || opened.vault.id != container.vault_id
        {
            return Err(SessionError::Format(FormatError::BadPayload(
                "vault id/account_id does not match container header".into(),
            )));
        }

        Ok(Self {
            ak,
            vault: Some(opened.vault),
            account_id: container.account_id,
            vault_id: container.vault_id,
            seq: opened.seq,
            prev: opened.prev,
            payload_hash: opened.payload_hash,
            rev: opened.rev,
        })
    }

    /// Lock the session: zeroize the in-memory vault and account key.
    /// Idempotent; also called from `Drop`.
    pub fn lock(&mut self) {
        if let Some(mut vault) = self.vault.take() {
            vault.zeroize();
        }
        self.ak.zeroize();
    }

    /// Returns `true` when the session has been locked (vault cleared).
    pub fn locked(&self) -> bool {
        self.vault.is_none()
    }

    /// Decrypted vault (in memory only), or `None` when locked.
    pub fn vault(&self) -> Option<&Vault> {
        self.vault.as_ref()
    }

    /// Mutable decrypted vault (in memory only), or `None` when locked.
    pub fn vault_mut(&mut self) -> Option<&mut Vault> {
        self.vault.as_mut()
    }

    /// Account identifier (32 lowercase hex chars).
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    /// Vault identifier (32 lowercase hex chars).
    pub fn vault_id(&self) -> &str {
        &self.vault_id
    }

    /// Sequence number of the opened container version.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// Previous version's payload hash (hex), or `None` for version 1.
    pub fn prev(&self) -> Option<&str> {
        self.prev.as_deref()
    }

    /// Payload ciphertext SHA-256 (hex) of the opened version.
    pub fn payload_hash(&self) -> &str {
        &self.payload_hash
    }

    /// `rev` (`sha256` of the whole container bytes, hex) of the opened version.
    pub fn rev(&self) -> &str {
        &self.rev
    }

    /// Account key (wrapping key for vault keys). Crate-internal only; callers
    /// must not log or persist it.
    #[allow(dead_code)] // consumed by VaultStore sealing in T5.4a
    pub(crate) fn account_key(&self) -> Option<&SymKey> {
        if self.vault.is_some() {
            Some(&self.ak)
        } else {
            None
        }
    }

    /// Unlock with persistent failure counting/backoff (`attempts` table).
    ///
    /// - If `scope` is currently locked (`locked_until > now`), returns
    ///   [`SessionError::LockedOut`] without performing key derivation.
    /// - On success, clears the failure counter for `scope`.
    /// - On failure, increments the counter; at 5 failures (and every failure
    ///   beyond) sets `locked_until = now + delay` and returns
    ///   `LockedOut`; earlier failures return the underlying unlock error
    ///   (wrong password and wrong Secret Key both yield `BadKeyWrap`).
    ///
    /// `now` is injected (Unix seconds) for deterministic tests.
    pub fn unlock_with_backoff(
        conn: &Connection,
        scope: &str,
        blob: &[u8],
        password: &MasterPassword,
        secret_key: &SecretKey,
        now: u64,
    ) -> Result<Self, SessionError> {
        if let Some(state) = get_attempts(conn, scope)? {
            if state.locked_until > now {
                return Err(SessionError::LockedOut {
                    locked_until: state.locked_until,
                    now,
                });
            }
        }
        match Self::unlock(blob, password, secret_key) {
            Ok(session) => {
                reset_attempts(conn, scope)?;
                Ok(session)
            }
            Err(err) => {
                let state = record_attempt_failure(conn, scope, now)?;
                let delay = unlock_backoff_secs(state.failures);
                if delay > 0 {
                    let locked_until = now.saturating_add(delay);
                    set_attempts_locked_until(conn, scope, locked_until)?;
                    Err(SessionError::LockedOut { locked_until, now })
                } else {
                    Err(err)
                }
            }
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.lock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{KdfParams, MIN_M_KIB};
    use crate::format::{container_rev_hex, seal, VaultContainer};
    use crate::vault::{Category, Field, FieldKind, Item};
    use std::time::{SystemTime, UNIX_EPOCH};

    const ACCOUNT_HEX: &str = "00112233445566778899aabbccddeeff";
    const VAULT_ID: &str = "ffeeddccbbaa99887766554433221100";
    const SECRET_MARKER: &str = "FAKE-SESSION-SECRET-VALUE";

    fn test_account() -> AccountId {
        AccountId::from_hex(ACCOUNT_HEX).unwrap()
    }

    fn test_password() -> MasterPassword {
        MasterPassword::new("fake-master-password-for-session-tests")
    }

    fn test_secret_key() -> SecretKey {
        SecretKey::from_bytes([0x11; crate::crypto::SECRET_KEY_LEN])
    }

    fn test_kdf(account: &AccountId) -> KdfParams {
        // Valid lower-bound params keep tests fast; production uses for_account defaults.
        KdfParams::new(MIN_M_KIB, 1, 1, *account.as_bytes())
    }

    fn test_vault(account: &AccountId) -> Vault {
        let mut vault = Vault::new(VAULT_ID, account.to_hex(), "Personal", 1_700_000_000);
        let mut item = Item::new("item-1", "Example Login", Category::Login, 1_700_000_001);
        item.fields = vec![
            Field::new(
                "f-user",
                FieldKind::Text,
                "Username",
                "alice@example.invalid",
            ),
            Field::new("f-pass", FieldKind::Password, "Password", SECRET_MARKER),
        ];
        item.tags = vec!["work".into()];
        item.notes = "session test note".into();
        vault.items.push(item);
        vault.updated_at = 1_700_000_001;
        vault
    }

    fn derive_test_ak(account: &AccountId, kdf: &KdfParams) -> SymKey {
        derive_keys(&test_password(), &test_secret_key(), kdf, account)
            .unwrap()
            .ak
    }

    fn seal_version(
        vault: &Vault,
        ak: &SymKey,
        kdf: &KdfParams,
        seq: u64,
        prev: Option<&str>,
    ) -> (VaultContainer, Vec<u8>) {
        let account = test_account();
        let container = seal(ak, kdf, vault, seq, prev).unwrap();
        let bytes = container.to_canonical_bytes().unwrap();
        assert_eq!(vault.account_id, account.to_hex());
        (container, bytes)
    }

    #[test]
    fn unlock_round_trip_and_version_metadata() {
        let account = test_account();
        let kdf = test_kdf(&account);
        let ak = derive_test_ak(&account, &kdf);
        let vault1 = test_vault(&account);

        let (c1, bytes1) = seal_version(&vault1, &ak, &kdf, 1, None);
        let session = Session::unlock(&bytes1, &test_password(), &test_secret_key()).unwrap();
        assert_eq!(session.vault().unwrap(), &vault1);
        assert_eq!(session.account_id(), ACCOUNT_HEX);
        assert_eq!(session.vault_id(), VAULT_ID);
        assert_eq!(session.seq(), 1);
        assert_eq!(session.prev(), None);
        assert_eq!(session.payload_hash(), c1.payload_hash_hex());
        assert_eq!(session.rev(), container_rev_hex(&bytes1));
        assert_eq!(session.account_key().unwrap().expose(), ak.expose());

        let mut vault2 = vault1.clone();
        vault2.items[0].title = "Example Login v2".into();
        vault2.updated_at += 10;
        let prev = c1.payload_hash_hex();
        let (c2, bytes2) = seal_version(&vault2, &ak, &kdf, 2, Some(&prev));
        let session2 = Session::unlock(&bytes2, &test_password(), &test_secret_key()).unwrap();
        assert_eq!(session2.vault().unwrap(), &vault2);
        assert_eq!(session2.seq(), 2);
        assert_eq!(session2.prev(), Some(prev.as_str()));
        assert_eq!(session2.payload_hash(), c2.payload_hash_hex());
        assert_eq!(session2.rev(), container_rev_hex(&bytes2));
        assert_ne!(session.rev(), session2.rev());
    }

    #[test]
    fn session_accessors_and_vault_mutation_are_in_memory_only() {
        let account = test_account();
        let kdf = test_kdf(&account);
        let ak = derive_test_ak(&account, &kdf);
        let vault = test_vault(&account);
        let (_, bytes) = seal_version(&vault, &ak, &kdf, 1, None);

        let mut session = Session::unlock(&bytes, &test_password(), &test_secret_key()).unwrap();
        session.vault_mut().unwrap().items[0].title = "Edited".into();
        assert_eq!(session.vault().unwrap().items[0].title, "Edited");
        // Original container bytes still decrypt to the unedited version.
        let reloaded = Session::unlock(&bytes, &test_password(), &test_secret_key()).unwrap();
        assert_eq!(reloaded.vault().unwrap().items[0].title, "Example Login");
    }

    #[test]
    fn unlock_rejects_wrong_password_and_wrong_secret_key_identically() {
        let account = test_account();
        let kdf = test_kdf(&account);
        let ak = derive_test_ak(&account, &kdf);
        let vault = test_vault(&account);
        let (_, bytes) = seal_version(&vault, &ak, &kdf, 1, None);

        let wrong_password = MasterPassword::new("wrong-fake-password-for-tests");
        let err = Session::unlock(&bytes, &wrong_password, &test_secret_key()).unwrap_err();
        assert!(
            matches!(err, SessionError::Format(FormatError::BadKeyWrap(_))),
            "{err:?}"
        );
        let message = err.to_string();
        assert!(!message.contains("fake-master-password"));
        assert!(!message.contains(SECRET_MARKER));

        let wrong_secret = SecretKey::from_bytes([0x22; crate::crypto::SECRET_KEY_LEN]);
        let err = Session::unlock(&bytes, &test_password(), &wrong_secret).unwrap_err();
        assert!(
            matches!(err, SessionError::Format(FormatError::BadKeyWrap(_))),
            "{err:?}"
        );
        let secret_hex = "11".repeat(20);
        assert!(!err.to_string().contains(&secret_hex));
    }

    #[test]
    fn unlock_rejects_tampered_container_and_malformed_input() {
        let account = test_account();
        let kdf = test_kdf(&account);
        let ak = derive_test_ak(&account, &kdf);
        let vault = test_vault(&account);
        let (container, bytes) = seal_version(&vault, &ak, &kdf, 1, None);

        // Header KDF tampering breaks header_hash AAD + derived AK.
        let mut bad_kdf = container.clone();
        bad_kdf.kdf.m_kib += 1;
        let err = Session::unlock(
            &bad_kdf.to_canonical_bytes().unwrap(),
            &test_password(),
            &test_secret_key(),
        )
        .unwrap_err();
        assert!(
            matches!(err, SessionError::Format(FormatError::BadKeyWrap(_))),
            "{err:?}"
        );

        // Payload tampering fails payload AEAD.
        let mut bad_payload = container.clone();
        bad_payload.payload.ciphertext[0] ^= 0x01;
        let err = Session::unlock(
            &bad_payload.to_canonical_bytes().unwrap(),
            &test_password(),
            &test_secret_key(),
        )
        .unwrap_err();
        assert!(
            matches!(err, SessionError::Format(FormatError::BadPayload(_))),
            "{err:?}"
        );

        // Malformed JSON fails before key derivation.
        let err =
            Session::unlock(b"not a container", &test_password(), &test_secret_key()).unwrap_err();
        assert!(
            matches!(err, SessionError::Format(FormatError::InvalidJson(_))),
            "{err:?}"
        );

        // Trailing newline rejected by strict canonical parsing.
        let mut with_newline = bytes.clone();
        with_newline.push(b'\n');
        let err = Session::unlock(&with_newline, &test_password(), &test_secret_key()).unwrap_err();
        assert!(
            matches!(err, SessionError::Format(FormatError::InvalidJson(_))),
            "{err:?}"
        );
    }

    #[test]
    fn debug_redacts_session_secrets_and_vault_contents() {
        let account = test_account();
        let kdf = test_kdf(&account);
        let ak = derive_test_ak(&account, &kdf);
        let vault = test_vault(&account);
        let (_, bytes) = seal_version(&vault, &ak, &kdf, 1, None);

        let session = Session::unlock(&bytes, &test_password(), &test_secret_key()).unwrap();
        let dbg = format!("{session:?}");
        assert!(dbg.contains("Session"), "{dbg}");
        assert!(dbg.contains(ACCOUNT_HEX), "{dbg}");
        assert!(dbg.contains(VAULT_ID), "{dbg}");
        assert!(dbg.contains("items"), "{dbg}");
        assert!(!dbg.contains(SECRET_MARKER), "leaked field value: {dbg}");
        assert!(!dbg.contains("Example Login"), "leaked item title: {dbg}");
        assert!(!dbg.contains("session test note"), "leaked notes: {dbg}");
        assert!(!dbg.contains(&hex::encode(ak.expose())), "leaked AK: {dbg}");
        assert!(
            !dbg.contains(&hex::encode(test_secret_key().expose())),
            "leaked Secret Key: {dbg}"
        );
    }

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "passwdcask-session-{name}-{}-{nanos}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn lock_zeroizes_vault_and_key_and_is_idempotent() {
        let account = test_account();
        let kdf = test_kdf(&account);
        let ak = derive_test_ak(&account, &kdf);
        let vault = test_vault(&account);
        let (_, bytes) = seal_version(&vault, &ak, &kdf, 1, None);

        let mut session = Session::unlock(&bytes, &test_password(), &test_secret_key()).unwrap();
        assert!(!session.locked());
        assert!(session.vault().is_some());
        assert!(session.vault_mut().is_some());
        assert!(session.account_key().is_some());
        assert_ne!(*session.account_key().unwrap().expose(), [0u8; 32]);

        session.lock();
        assert!(session.locked());
        assert!(session.vault().is_none());
        assert!(session.vault_mut().is_none());
        assert!(session.account_key().is_none());
        assert!(
            session.ak.expose().iter().all(|&b| b == 0),
            "account key must be zeroized on lock"
        );
        // Metadata accessors stay readable; lock is idempotent.
        assert_eq!(session.account_id(), ACCOUNT_HEX);
        assert_eq!(session.vault_id(), VAULT_ID);
        session.lock();
        assert!(session.locked());
    }

    #[test]
    fn unlock_backoff_schedule_values() {
        for failures in 0..=4 {
            assert_eq!(unlock_backoff_secs(failures), 0);
        }
        assert_eq!(unlock_backoff_secs(5), 30);
        assert_eq!(unlock_backoff_secs(6), 60);
        assert_eq!(unlock_backoff_secs(7), 120);
        assert_eq!(unlock_backoff_secs(8), 240);
        assert_eq!(unlock_backoff_secs(16), 30 * 2048);
        assert_eq!(unlock_backoff_secs(17), MAX_BACKOFF_SECS);
        assert_eq!(unlock_backoff_secs(u64::MAX), MAX_BACKOFF_SECS);
    }

    #[test]
    fn unlock_with_backoff_locks_after_five_failures_and_persists() {
        let account = test_account();
        let kdf = test_kdf(&account);
        let ak = derive_test_ak(&account, &kdf);
        let vault = test_vault(&account);
        let (_, bytes) = seal_version(&vault, &ak, &kdf, 1, None);

        let dir = TempDir::new("backoff");
        crate::store::ensure_private_dir(dir.path()).unwrap();
        let db_path = dir.path().join("passwdcask.db");
        let wrong_password = MasterPassword::new("wrong-fake-password-for-backoff-tests");
        let t0 = 1_000_000u64;

        let conn = crate::store::open(&db_path).unwrap();
        for i in 1..=4u64 {
            let err = Session::unlock_with_backoff(
                &conn,
                "unlock",
                &bytes,
                &wrong_password,
                &test_secret_key(),
                t0,
            )
            .unwrap_err();
            assert!(
                matches!(err, SessionError::Format(FormatError::BadKeyWrap(_))),
                "attempt {i}: {err:?}"
            );
            let state = crate::store::get_attempts(&conn, "unlock")
                .unwrap()
                .unwrap();
            assert_eq!(state.failures, i);
            assert_eq!(state.locked_until, 0);
        }

        // 5th failure triggers 30s lock.
        let err = Session::unlock_with_backoff(
            &conn,
            "unlock",
            &bytes,
            &wrong_password,
            &test_secret_key(),
            t0,
        )
        .unwrap_err();
        assert!(
            matches!(err, SessionError::LockedOut { locked_until, now }
                if locked_until == t0 + 30 && now == t0),
            "{err:?}"
        );
        let state = crate::store::get_attempts(&conn, "unlock")
            .unwrap()
            .unwrap();
        assert_eq!(state.failures, 5);
        assert_eq!(state.locked_until, t0 + 30);

        // While locked, correct credentials are also rejected without incrementing count.
        let err = Session::unlock_with_backoff(
            &conn,
            "unlock",
            &bytes,
            &test_password(),
            &test_secret_key(),
            t0 + 10,
        )
        .unwrap_err();
        assert!(
            matches!(err, SessionError::LockedOut { locked_until, now }
                if locked_until == t0 + 30 && now == t0 + 10),
            "{err:?}"
        );
        assert_eq!(
            crate::store::get_attempts(&conn, "unlock")
                .unwrap()
                .unwrap()
                .failures,
            5
        );

        // Reopen DB ("restart"): lockout persists.
        drop(conn);
        let conn = crate::store::open(&db_path).unwrap();
        let err = Session::unlock_with_backoff(
            &conn,
            "unlock",
            &bytes,
            &test_password(),
            &test_secret_key(),
            t0 + 10,
        )
        .unwrap_err();
        assert!(matches!(err, SessionError::LockedOut { .. }), "{err:?}");

        // At exact expiry correct credentials succeed and reset the counter.
        assert!(Session::unlock_with_backoff(
            &conn,
            "unlock",
            &bytes,
            &test_password(),
            &test_secret_key(),
            t0 + 30
        )
        .is_ok());
        assert!(crate::store::get_attempts(&conn, "unlock")
            .unwrap()
            .is_none());

        // After reset, 5 more failures -> 30s; 6th failure -> 60s (exponential).
        let t1 = t0 + 1_000;
        for _ in 0..5 {
            let _ = Session::unlock_with_backoff(
                &conn,
                "unlock",
                &bytes,
                &wrong_password,
                &test_secret_key(),
                t1,
            )
            .unwrap_err();
        }
        let err = Session::unlock_with_backoff(
            &conn,
            "unlock",
            &bytes,
            &wrong_password,
            &test_secret_key(),
            t1 + 30,
        )
        .unwrap_err();
        assert!(
            matches!(err, SessionError::LockedOut { locked_until, now }
                if now == t1 + 30 && locked_until == t1 + 90),
            "{err:?}"
        );
        assert_eq!(
            crate::store::get_attempts(&conn, "unlock")
                .unwrap()
                .unwrap()
                .failures,
            6
        );
    }
}
