//! Key types, Secret Key encoding (Crockford Base32), key wrapping and derivation glue.

use super::aead::{open, seal, Sealed};
use super::kdf::{derive_account_key, derive_muk, derive_password_hash, KdfParams};
use super::CryptoError;
use crate::crypto::aead::NONCE_LEN;
use secrecy::{ExposeSecret, SecretBox};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Length of a raw account id in bytes (hex-encoded to 32 chars where displayed).
pub const ACCOUNT_ID_LEN: usize = 16;
/// Length of a Secret Key in bytes (160 bits).
pub const SECRET_KEY_LEN: usize = 20;
/// Length of a symmetric key in bytes (256 bits).
pub const SYM_KEY_LEN: usize = 32;

const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A 256-bit symmetric key (AK, VK, MUK, or KDF output). Zeroized on drop, redacted `Debug`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SymKey([u8; SYM_KEY_LEN]);

impl SymKey {
    /// Wrap 32 raw bytes as a key.
    pub fn from_bytes(bytes: [u8; SYM_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw key bytes. Callers must not copy or log the result.
    pub fn expose(&self) -> &[u8; SYM_KEY_LEN] {
        &self.0
    }

    /// Generate a fresh random key from the OS CSPRNG.
    pub fn random() -> Result<Self, CryptoError> {
        let mut bytes = [0u8; SYM_KEY_LEN];
        fill_random(&mut bytes)?;
        Ok(Self(bytes))
    }
}

impl fmt::Debug for SymKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SymKey([REDACTED])")
    }
}

/// Account identifier: 16 random bytes. Not secret; shown as 32 hex chars.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AccountId([u8; ACCOUNT_ID_LEN]);

impl AccountId {
    /// Generate a random account id.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut bytes = [0u8; ACCOUNT_ID_LEN];
        fill_random(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// Wrap raw bytes.
    pub fn from_bytes(bytes: [u8; ACCOUNT_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrow raw bytes (used as HKDF salt and KDF salt).
    pub fn as_bytes(&self) -> &[u8; ACCOUNT_ID_LEN] {
        &self.0
    }

    /// Lowercase hex encoding (32 chars).
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Parse 32 hex chars into an account id.
    pub fn from_hex(s: &str) -> Result<Self, CryptoError> {
        let bytes = hex::decode(s).map_err(|e| CryptoError::InvalidLength {
            expected: ACCOUNT_ID_LEN,
            got: e.to_string().len(),
        })?;
        let arr: [u8; ACCOUNT_ID_LEN] =
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidLength {
                    expected: ACCOUNT_ID_LEN,
                    got: bytes.len(),
                })?;
        Ok(Self(arr))
    }
}

impl fmt::Debug for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AccountId({})", self.to_hex())
    }
}

/// 160-bit Secret Key. Zeroized on drop; displays in 8 groups of 4 Crockford Base32 chars.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretKey([u8; SECRET_KEY_LEN]);

impl SecretKey {
    /// Generate a random Secret Key.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut bytes = [0u8; SECRET_KEY_LEN];
        fill_random(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// Wrap raw bytes.
    pub fn from_bytes(bytes: [u8; SECRET_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrow raw bytes for the KDF / HKDF input.
    pub fn expose(&self) -> &[u8; SECRET_KEY_LEN] {
        &self.0
    }

    /// Canonical display/Exchange format: `XXXX-XXXX-...` (8 groups of 4, 39 chars total).
    ///
    /// Crockford Base32 alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ` (no I, L, O, U).
    pub fn encode(&self) -> String {
        let mut chars = [0u8; 32];
        for (i, c) in chars.iter_mut().enumerate() {
            let mut v = 0u8;
            for j in 0..5 {
                v = (v << 1) | bit_at(&self.0, i * 5 + j);
            }
            *c = CROCKFORD_ALPHABET[v as usize];
        }
        let mut out = String::with_capacity(39);
        for (g, chunk) in chars.chunks(4).enumerate() {
            if g > 0 {
                out.push('-');
            }
            out.push_str(std::str::from_utf8(chunk).expect("ascii alphabet"));
        }
        out
    }

    /// Parse an encoded Secret Key. Tolerates lowercase, hyphens and spaces, and
    /// Crockford confusables (`I`/`L` -> `1`, `O` -> `0`). Requires exactly 32 chars.
    pub fn parse(input: &str) -> Result<Self, CryptoError> {
        let mut chars: Vec<u8> = Vec::with_capacity(32);
        for c in input.chars() {
            if c == '-' || c.is_whitespace() {
                continue;
            }
            let up = c.to_ascii_uppercase();
            let mapped = match up {
                'I' | 'L' => '1',
                'O' => '0',
                other => other,
            };
            let idx = CROCKFORD_ALPHABET.iter().position(|&a| a == mapped as u8);
            let idx = idx.ok_or_else(|| {
                CryptoError::InvalidSecretKey(format!("unexpected character {c:?}"))
            })?;
            chars.push(idx as u8);
        }
        if chars.len() != 32 {
            return Err(CryptoError::InvalidSecretKey(format!(
                "expected 32 characters, got {}",
                chars.len()
            )));
        }
        let mut bytes = [0u8; SECRET_KEY_LEN];
        for (i, byte) in bytes.iter_mut().enumerate() {
            // Each group of 5 bits spans byte boundaries; build from the bit array.
            let start_bit = i * 8;
            let mut b = 0u8;
            for j in 0..8 {
                let bit_index = start_bit + j;
                let char_idx = chars[bit_index / 5] as usize;
                let bit_in_char = 4 - (bit_index % 5);
                let bit = ((char_idx >> bit_in_char) & 1) as u8;
                b = (b << 1) | bit;
            }
            *byte = b;
        }
        Ok(Self(bytes))
    }
}

impl PartialEq for SecretKey {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.0, &other.0)
    }
}
impl Eq for SecretKey {}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

fn bit_at(bytes: &[u8], bit: usize) -> u8 {
    (bytes[bit / 8] >> (7 - (bit % 8))) & 1
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Master password wrapper. NFC-normalized inside the KDF; redacted `Debug`; zeroized on drop.
pub struct MasterPassword(SecretBox<str>);

impl MasterPassword {
    /// Wrap a master password (should come from a terminal/UI prompt, never argv if avoidable).
    pub fn new(password: impl Into<String>) -> Self {
        let boxed: Box<str> = password.into().into_boxed_str();
        Self(SecretBox::from(boxed))
    }

    /// Borrow the password text. Must not be logged.
    pub fn expose(&self) -> &str {
        self.0.expose_secret()
    }
}

impl fmt::Debug for MasterPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterPassword([REDACTED])")
    }
}

/// Result of the full key derivation chain for an account.
pub struct DerivedKeys {
    /// Master Unlock Key (unlocks account-level key material).
    pub muk: SymKey,
    /// Account Key (wraps Vault Keys; never leaves the device).
    pub ak: SymKey,
}

/// Run the full derivation: `password + Secret Key -> MUK -> AK`.
pub fn derive_keys(
    password: &MasterPassword,
    secret_key: &SecretKey,
    params: &KdfParams,
    account_id: &AccountId,
) -> Result<DerivedKeys, CryptoError> {
    let password_hash = derive_password_hash(password, params)?;
    let muk = derive_muk(&password_hash, secret_key, account_id)?;
    let ak = derive_account_key(&muk, account_id)?;
    Ok(DerivedKeys { muk, ak })
}

/// Wrap (encrypt) a symmetric key under a wrapping key (e.g. AK wrapping a Vault Key).
pub fn wrap_key(
    wrapping_key: &SymKey,
    key_to_wrap: &SymKey,
    aad: &[u8],
) -> Result<Sealed, CryptoError> {
    seal(wrapping_key, key_to_wrap.expose(), aad)
}

/// Unwrap a symmetric key, authenticating `aad`. Fails on wrong key/AAD/tamper.
pub fn unwrap_key(
    wrapping_key: &SymKey,
    sealed: &Sealed,
    aad: &[u8],
) -> Result<SymKey, CryptoError> {
    let mut bytes = open(wrapping_key, sealed.nonce(), sealed.ciphertext(), aad)?;
    let arr: [u8; SYM_KEY_LEN] =
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidLength {
                expected: SYM_KEY_LEN,
                got: bytes.len(),
            })?;
    // Copy into the key, then wipe the temporary buffer.
    let key = SymKey::from_bytes(arr);
    bytes.zeroize();
    Ok(key)
}

/// Length of a wrapped-key nonce, re-exported for callers building AAD/headers.
pub const WRAPPED_KEY_NONCE_LEN: usize = NONCE_LEN;

fn fill_random(buf: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::fill(buf).map_err(|e| CryptoError::Random(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crockford_alphabet_is_valid() {
        assert_eq!(CROCKFORD_ALPHABET.len(), 32);
        for bad in *b"ILOU" {
            assert!(!CROCKFORD_ALPHABET.contains(&bad));
        }
    }

    #[test]
    fn secret_key_encode_parse_roundtrip() {
        let sk = SecretKey::from_bytes([0xAB; SECRET_KEY_LEN]);
        let s = sk.encode();
        assert_eq!(s.len(), 39);
        assert_eq!(s.chars().filter(|&c| c == '-').count(), 7);
        let parsed = SecretKey::parse(&s).unwrap();
        assert_eq!(parsed, sk);
        // tolerates lowercase / spaces / confusables
        let messy = format!(" {} ", s.to_lowercase().replace('0', "o").replace('1', "l"));
        assert_eq!(SecretKey::parse(&messy).unwrap(), sk);
    }

    #[test]
    fn secret_key_rejects_bad_input() {
        assert!(SecretKey::parse("SHORT").is_err());
        let mut s = SecretKey::from_bytes([0; 20]).encode();
        s.replace_range(0..1, "U");
        assert!(SecretKey::parse(&s).is_err());
        let too_long = "A".repeat(33);
        assert!(SecretKey::parse(&too_long).is_err());
    }

    #[test]
    fn debug_redacts_secrets() {
        let sk = SecretKey::from_bytes([1; SECRET_KEY_LEN]);
        assert_eq!(format!("{sk:?}"), "SecretKey([REDACTED])");
        let k = SymKey::from_bytes([2; SYM_KEY_LEN]);
        assert_eq!(format!("{k:?}"), "SymKey([REDACTED])");
        let p = MasterPassword::new("hunter2");
        assert_eq!(format!("{p:?}"), "MasterPassword([REDACTED])");
        assert!(!format!("{p:?}").contains("hunter2"));
    }

    #[test]
    fn account_id_hex_roundtrip() {
        let id = AccountId::generate().unwrap();
        assert_eq!(id.to_hex().len(), 32);
        assert_eq!(AccountId::from_hex(&id.to_hex()).unwrap(), id);
        assert!(AccountId::from_hex("zz").is_err());
    }

    #[test]
    fn wrap_unwrap_key_roundtrip_and_aad_binding() {
        let wrapping = SymKey::random().unwrap();
        let key = SymKey::random().unwrap();
        let sealed = wrap_key(&wrapping, &key, b"aad").unwrap();
        let unwrapped = unwrap_key(&wrapping, &sealed, b"aad").unwrap();
        assert_eq!(unwrapped.expose(), key.expose());
        assert!(unwrap_key(&wrapping, &sealed, b"other").is_err());
        assert!(unwrap_key(&SymKey::random().unwrap(), &sealed, b"aad").is_err());
    }
}
