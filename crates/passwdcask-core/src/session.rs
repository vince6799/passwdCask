//! Unlocked in-memory session (E5).
//!
//! [`Session::unlock`] derives the account key from the master password +
//! Secret Key + container KDF parameters, opens the `.cblob` container and
//! keeps the decrypted [`Vault`] in memory only (never persisted in plaintext;
//! see `docs/PLAN.md` §7.4). Lock/zeroization and unlock backoff arrive in T5.3b.

use crate::crypto::{
    derive_keys, AccountId, CryptoError, DerivedKeys, MasterPassword, SecretKey, SymKey,
};
use crate::format::{self, parse_container, FormatError};
use crate::vault::Vault;
use std::fmt;
use thiserror::Error;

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
}

/// Unlocked vault session held only in memory.
///
/// `Debug` prints non-secret metadata (account/vault id, seq, item count) and
/// never prints the account key or vault contents.
pub struct Session {
    ak: SymKey,
    vault: Vault,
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
            .field("items", &self.vault.items.len())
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
            vault: opened.vault,
            account_id: container.account_id,
            vault_id: container.vault_id,
            seq: opened.seq,
            prev: opened.prev,
            payload_hash: opened.payload_hash,
            rev: opened.rev,
        })
    }

    /// Decrypted vault (in memory only).
    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    /// Mutable decrypted vault (in memory only).
    pub fn vault_mut(&mut self) -> &mut Vault {
        &mut self.vault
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
    pub(crate) fn account_key(&self) -> &SymKey {
        &self.ak
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{KdfParams, MIN_M_KIB};
    use crate::format::{container_rev_hex, seal, VaultContainer};
    use crate::vault::{Category, Field, FieldKind, Item};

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
        assert_eq!(session.vault(), &vault1);
        assert_eq!(session.account_id(), ACCOUNT_HEX);
        assert_eq!(session.vault_id(), VAULT_ID);
        assert_eq!(session.seq(), 1);
        assert_eq!(session.prev(), None);
        assert_eq!(session.payload_hash(), c1.payload_hash_hex());
        assert_eq!(session.rev(), container_rev_hex(&bytes1));
        assert_eq!(session.account_key().expose(), ak.expose());

        let mut vault2 = vault1.clone();
        vault2.items[0].title = "Example Login v2".into();
        vault2.updated_at += 10;
        let prev = c1.payload_hash_hex();
        let (c2, bytes2) = seal_version(&vault2, &ak, &kdf, 2, Some(&prev));
        let session2 = Session::unlock(&bytes2, &test_password(), &test_secret_key()).unwrap();
        assert_eq!(session2.vault(), &vault2);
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
        session.vault_mut().items[0].title = "Edited".into();
        assert_eq!(session.vault().items[0].title, "Edited");
        // Original container bytes still decrypt to the unedited version.
        let reloaded = Session::unlock(&bytes, &test_password(), &test_secret_key()).unwrap();
        assert_eq!(reloaded.vault().items[0].title, "Example Login");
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
}
