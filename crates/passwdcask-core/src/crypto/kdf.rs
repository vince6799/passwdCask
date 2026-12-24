//! Argon2id password hashing and HKDF-SHA512 key derivation.
//!
//! Parameters are stored in the vault container header (and bound into the AAD by
//! the format layer, so an attacker cannot downgrade them silently).

use super::keys::{AccountId, MasterPassword, SecretKey, SymKey, SYM_KEY_LEN};
use super::CryptoError;
use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use std::time::Instant;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroize;

/// Default Argon2id memory cost in KiB (64 MiB).
pub const DEFAULT_M_KIB: u32 = 65_536;
/// Default Argon2id iterations.
pub const DEFAULT_T: u32 = 3;
/// Default Argon2id parallelism (lanes).
pub const DEFAULT_P: u32 = 4;
/// Minimum allowed memory cost in KiB (32 MiB).
pub const MIN_M_KIB: u32 = 32_768;
/// Maximum allowed memory cost in KiB (1 GiB).
pub const MAX_M_KIB: u32 = 1_048_576;
/// Minimum allowed iterations.
pub const MIN_T: u32 = 1;
/// Maximum allowed iterations.
pub const MAX_T: u32 = 10;
/// Minimum allowed parallelism.
pub const MIN_P: u32 = 1;
/// Maximum allowed parallelism.
pub const MAX_P: u32 = 8;
/// Salt length in bytes.
pub const SALT_LEN: usize = 16;

const MUK_INFO: &[u8] = b"passwdCask/v1/muk";
const ACCOUNT_KEY_INFO: &[u8] = b"passwdCask/v1/account-key";

/// Argon2id parameters. Serialized as JSON with hex salt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdfParams {
    /// Memory cost in KiB.
    pub m_kib: u32,
    /// Iterations (time cost).
    pub t: u32,
    /// Parallelism (lanes).
    pub p: u32,
    /// 16-byte salt, hex-encoded in JSON.
    #[serde(with = "salt_hex")]
    pub salt: [u8; SALT_LEN],
}

impl KdfParams {
    /// Construct params without validation (call [`Self::validate`] before use).
    pub fn new(m_kib: u32, t: u32, p: u32, salt: [u8; SALT_LEN]) -> Self {
        Self { m_kib, t, p, salt }
    }

    /// Default parameters for a new account; the salt equals the account id.
    pub fn for_account(account_id: &AccountId) -> Self {
        Self {
            m_kib: DEFAULT_M_KIB,
            t: DEFAULT_T,
            p: DEFAULT_P,
            salt: *account_id.as_bytes(),
        }
    }

    /// Check parameter bounds. Rejects anything outside the allowed range so a
    /// tampered header cannot weaken the KDF below 32 MiB / 1 iteration.
    pub fn validate(&self) -> Result<(), CryptoError> {
        if !(MIN_M_KIB..=MAX_M_KIB).contains(&self.m_kib) {
            return Err(CryptoError::InvalidKdfParams(format!(
                "m_kib {} outside [{MIN_M_KIB}, {MAX_M_KIB}]",
                self.m_kib
            )));
        }
        if !(MIN_T..=MAX_T).contains(&self.t) {
            return Err(CryptoError::InvalidKdfParams(format!(
                "t {} outside [{MIN_T}, {MAX_T}]",
                self.t
            )));
        }
        if !(MIN_P..=MAX_P).contains(&self.p) {
            return Err(CryptoError::InvalidKdfParams(format!(
                "p {} outside [{MIN_P}, {MAX_P}]",
                self.p
            )));
        }
        Ok(())
    }

    /// Benchmark this device with the default params and scale memory cost to
    /// roughly `target_ms` (clamped to allowed bounds). Uses a fixed dummy password.
    pub fn calibrate(salt: [u8; SALT_LEN], target_ms: u64) -> Result<Self, CryptoError> {
        let probe = Self::new(DEFAULT_M_KIB, DEFAULT_T, DEFAULT_P, salt);
        let mut out = [0u8; SYM_KEY_LEN];
        let started = Instant::now();
        argon2id_hash(&[0u8; 32], &probe, &mut out)?;
        let elapsed_ms = started.elapsed().as_millis().max(1) as u64;
        out.zeroize();
        let scaled = (u64::from(DEFAULT_M_KIB) * target_ms.max(1) / elapsed_ms)
            .clamp(u64::from(MIN_M_KIB), u64::from(MAX_M_KIB)) as u32;
        Ok(Self {
            m_kib: scaled,
            ..probe
        })
    }
}

/// Derive the 32-byte Argon2id output from the master password (NFC-normalized).
///
/// The result is `password_hash`, used only as HKDF input for the MUK and never stored.
pub fn derive_password_hash(
    password: &MasterPassword,
    params: &KdfParams,
) -> Result<SymKey, CryptoError> {
    params.validate()?;
    let mut normalized: String = password.expose().nfc().collect();
    let mut out = [0u8; SYM_KEY_LEN];
    let result = argon2id_hash(normalized.as_bytes(), params, &mut out);
    // Wipe the normalized copy regardless of the result.
    normalized.zeroize();
    result?;
    let key = SymKey::from_bytes(out);
    out.zeroize();
    Ok(key)
}

/// HKDF-SHA512(ikm = password_hash || secret_key, salt = account_id) -> MUK.
pub fn derive_muk(
    password_hash: &SymKey,
    secret_key: &SecretKey,
    account_id: &AccountId,
) -> Result<SymKey, CryptoError> {
    let mut ikm = [0u8; SYM_KEY_LEN + super::keys::SECRET_KEY_LEN];
    ikm[..SYM_KEY_LEN].copy_from_slice(password_hash.expose());
    ikm[SYM_KEY_LEN..].copy_from_slice(secret_key.expose());
    let mut okm = [0u8; SYM_KEY_LEN];
    let result = hkdf_expand(&ikm, account_id.as_bytes(), MUK_INFO, &mut okm);
    ikm.zeroize();
    result?;
    let key = SymKey::from_bytes(okm);
    okm.zeroize();
    Ok(key)
}

/// HKDF-SHA512(ikm = MUK, salt = account_id) -> Account Key (AK).
pub fn derive_account_key(muk: &SymKey, account_id: &AccountId) -> Result<SymKey, CryptoError> {
    let mut okm = [0u8; SYM_KEY_LEN];
    hkdf_expand(
        muk.expose(),
        account_id.as_bytes(),
        ACCOUNT_KEY_INFO,
        &mut okm,
    )?;
    let key = SymKey::from_bytes(okm);
    okm.zeroize();
    Ok(key)
}

fn hkdf_expand(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    out: &mut [u8; SYM_KEY_LEN],
) -> Result<(), CryptoError> {
    let hk = hkdf::Hkdf::<Sha512>::new(Some(salt), ikm);
    hk.expand(info, out).map_err(|_| CryptoError::Hkdf)
}

fn argon2id_hash(
    password: &[u8],
    params: &KdfParams,
    out: &mut [u8; SYM_KEY_LEN],
) -> Result<(), CryptoError> {
    let argon_params = Params::new(params.m_kib, params.t, params.p, Some(SYM_KEY_LEN))
        .map_err(|e| CryptoError::InvalidKdfParams(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    argon2
        .hash_password_into(password, &params.salt, out)
        .map_err(|e| CryptoError::Kdf(e.to_string()))
}

mod salt_hex {
    use super::SALT_LEN;
    use serde::de::Error as DeError;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(salt: &[u8; SALT_LEN], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(salt))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; SALT_LEN], D::Error> {
        let s = String::deserialize(d)?;
        let bytes = hex::decode(&s).map_err(D::Error::custom)?;
        let arr: [u8; SALT_LEN] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| D::Error::custom("salt must be 16 bytes"))?;
        Ok(arr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cheap_params() -> KdfParams {
        // Lowest allowed bounds so tests stay fast (still 32 MiB, ~20-40 ms).
        KdfParams::new(MIN_M_KIB, 1, 1, [0x0Bu8; SALT_LEN])
    }

    #[test]
    fn validation_rejects_out_of_bounds() {
        let mut p = cheap_params();
        p.m_kib = MIN_M_KIB - 1;
        assert!(matches!(
            p.validate(),
            Err(CryptoError::InvalidKdfParams(_))
        ));
        p = cheap_params();
        p.t = 0;
        assert!(p.validate().is_err());
        p = cheap_params();
        p.p = MAX_P + 1;
        assert!(p.validate().is_err());
        assert!(cheap_params().validate().is_ok());
        assert!(KdfParams::for_account(&AccountId::from_bytes([1; 16]))
            .validate()
            .is_ok());
    }

    #[test]
    fn serde_roundtrip_and_bounds() {
        let p = KdfParams::new(65_536, 3, 4, [0xAA; SALT_LEN]);
        let json = serde_json::to_string(&p).unwrap();
        assert!(json.contains("\"salt\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\""));
        let back: KdfParams = serde_json::from_str(&json).unwrap();
        assert_eq!(back, p);
        // unknown field rejected (downgrade / injection attempts)
        let bad = r#"{"m_kib":65536,"t":3,"p":4,"salt":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","x":1}"#;
        assert!(serde_json::from_str::<KdfParams>(bad).is_err());
        // short salt rejected
        let short = r#"{"m_kib":65536,"t":3,"p":4,"salt":"aa"}"#;
        assert!(serde_json::from_str::<KdfParams>(short).is_err());
    }

    #[test]
    fn kdf_changes_with_every_input() {
        let params = cheap_params();
        let pw = MasterPassword::new("correct horse battery staple");
        let base = derive_password_hash(&pw, &params).unwrap();

        // same input is deterministic
        let again = derive_password_hash(
            &MasterPassword::new("correct horse battery staple"),
            &params,
        )
        .unwrap();
        assert_eq!(base.expose(), again.expose());

        // NFC normalization: "é" as precomposed vs decomposed yield same hash
        let composed = derive_password_hash(&MasterPassword::new("caf\u{e9}"), &params).unwrap();
        let decomposed =
            derive_password_hash(&MasterPassword::new("cafe\u{301}"), &params).unwrap();
        assert_eq!(composed.expose(), decomposed.expose());

        // different password
        let other_pw = derive_password_hash(&MasterPassword::new("wrong"), &params).unwrap();
        assert_ne!(base.expose(), other_pw.expose());

        // different salt
        let mut salt2 = params.clone();
        salt2.salt[0] ^= 1;
        let other_salt = derive_password_hash(&pw, &salt2).unwrap();
        assert_ne!(base.expose(), other_salt.expose());

        // different cost
        let mut cost2 = params.clone();
        cost2.t = 2;
        let other_cost = derive_password_hash(&pw, &cost2).unwrap();
        assert_ne!(base.expose(), other_cost.expose());
    }

    #[test]
    fn kdf_bounds_checked_before_hashing() {
        let mut p = cheap_params();
        p.m_kib = 8; // attacker downgrade attempt
        let err = derive_password_hash(&MasterPassword::new("secret"), &p).unwrap_err();
        assert!(matches!(err, CryptoError::InvalidKdfParams(_)));
    }

    #[test]
    fn calibrate_returns_valid_params() {
        let p = KdfParams::calibrate([0x11; SALT_LEN], 50).unwrap();
        p.validate().unwrap();
        assert_eq!(p.salt, [0x11; SALT_LEN]);
        assert_eq!(p.t, DEFAULT_T);
        assert_eq!(p.p, DEFAULT_P);
    }
}
