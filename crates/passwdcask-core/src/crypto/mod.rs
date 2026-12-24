//! Cryptographic primitives and key derivation for passwdCask.
//!
//! Full design: `docs/CRYPTO.md`.
//!
//! Key hierarchy (see `docs/TASKS.md` E1):
//!
//! ```text
//! master password + Secret Key (160-bit, kept on device / Emergency Kit)
//!        │
//!        ├─ Argon2id(password NFC, salt)                    -> password_hash (32B, never stored)
//!        ├─ HKDF-SHA512(ikm = password_hash || secret_key,
//!        │              salt = account_id, info = .../muk)   -> MUK
//!        └─ HKDF-SHA512(ikm = MUK, salt = account_id,
//!                       info = .../account-key)             -> AK (account key)
//! ```
//!
//! Secret material is wrapped in [`SymKey`], [`SecretKey`], [`MasterPassword`]
//! and zeroized on drop. No type in this module implements `Debug` with secrets.

pub mod aead;
pub mod kdf;
pub mod keys;
pub mod policy;

pub use aead::{open, open_sealed, seal, Sealed, NONCE_LEN};
pub use kdf::{
    derive_account_key, derive_muk, derive_password_hash, KdfParams, DEFAULT_M_KIB, DEFAULT_P,
    DEFAULT_T, MAX_M_KIB, MAX_P, MAX_T, MIN_M_KIB, MIN_P, MIN_T, SALT_LEN,
};
pub use keys::{
    derive_keys, unwrap_key, wrap_key, AccountId, DerivedKeys, MasterPassword, SecretKey, SymKey,
    ACCOUNT_ID_LEN, SECRET_KEY_LEN, SYM_KEY_LEN,
};
pub use policy::{
    assess_password, check_password, PasswordAssessment, PasswordError, Strength, MIN_PASSWORD_LEN,
    RECOMMENDED_PASSWORD_LEN,
};

/// Errors returned by the crypto layer. Messages never contain secret material.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    /// KDF parameters are outside the allowed bounds.
    #[error("invalid KDF parameters: {0}")]
    InvalidKdfParams(String),
    /// The underlying Argon2 call failed.
    #[error("KDF failure: {0}")]
    Kdf(String),
    /// HKDF expand failed (never happens for our fixed 32-byte output).
    #[error("HKDF failure")]
    Hkdf,
    /// Operating system CSPRNG failed.
    #[error("random source failure: {0}")]
    Random(String),
    /// AEAD authentication failed (wrong key, tampered ciphertext, wrong AAD).
    #[error("decryption failed")]
    OpenFailed,
    /// AEAD encryption failed (never happens for reasonable input sizes).
    #[error("encryption failed")]
    SealFailed,
    /// A Secret Key string could not be parsed.
    #[error("invalid Secret Key: {0}")]
    InvalidSecretKey(String),
    /// A key or encoded value had an unexpected length.
    #[error("invalid length: expected {expected} bytes, got {got}")]
    InvalidLength {
        /// Expected byte length.
        expected: usize,
        /// Actual byte length.
        got: usize,
    },
}
