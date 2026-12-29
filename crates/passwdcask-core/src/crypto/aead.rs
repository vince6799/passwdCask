//! Authenticated encryption: XChaCha20-Poly1305 with 192-bit random nonces.
//!
//! Every `seal` draws a fresh OS-CSPRNG nonce; callers must pass `aad` binding the
//! ciphertext to its context (account/vault/item/field/version). `open` fails on any
//! key, nonce, ciphertext or AAD mismatch.

use super::keys::SymKey;
use super::CryptoError;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};

/// Length of the XChaCha20-Poly1305 nonce in bytes (192 bits).
pub const NONCE_LEN: usize = 24;

/// Ciphertext with its random nonce. `ciphertext` includes the 16-byte Poly1305 tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    nonce: [u8; NONCE_LEN],
    ciphertext: Vec<u8>,
}

impl Sealed {
    /// Borrow the nonce.
    pub fn nonce(&self) -> &[u8; NONCE_LEN] {
        &self.nonce
    }

    /// Borrow the ciphertext (includes the 16-byte authentication tag).
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// Rebuild from stored parts (e.g. a decoded container file).
    pub fn from_parts(nonce: [u8; NONCE_LEN], ciphertext: Vec<u8>) -> Self {
        Self { nonce, ciphertext }
    }
}

/// Encrypt `plaintext` with a fresh random nonce, authenticating `aad`.
pub fn seal(key: &SymKey, plaintext: &[u8], aad: &[u8]) -> Result<Sealed, CryptoError> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|e| CryptoError::Random(e.to_string()))?;
    seal_with_nonce(key, &nonce, plaintext, aad)
}

/// Decrypt and authenticate `ciphertext` under `key`, `nonce` and `aad`.
pub fn open(
    key: &SymKey,
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key.expose()));
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::OpenFailed)
}

/// Decrypt a [`Sealed`] value with the given `aad`.
pub fn open_sealed(key: &SymKey, sealed: &Sealed, aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
    open(key, sealed.nonce(), sealed.ciphertext(), aad)
}

/// Deterministic sealing for known-answer tests only. Never use for real data:
/// a repeated nonce under the same key destroys AEAD confidentiality.
pub(crate) fn seal_with_nonce(
    key: &SymKey,
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Sealed, CryptoError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key.expose()));
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::SealFailed)?;
    Ok(Sealed {
        nonce: *nonce,
        ciphertext,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn hex_to_vec(s: &str) -> Vec<u8> {
        hex::decode(s).expect("valid hex")
    }

    /// Vector from draft-irtf-cfrg-xchacha-03, Appendix A.1 (AEAD_XCHACHA20_POLY1305).
    #[test]
    fn rfc_xchacha20_poly1305_vector() {
        let key_bytes =
            hex_to_vec("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let key = SymKey::from_bytes(key_bytes.try_into().unwrap());
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&hex_to_vec(
            "404142434445464748494a4b4c4d4e4f5051525354555657",
        ));
        let aad = hex_to_vec("50515253c0c1c2c3c4c5c6c7");
        let plaintext = hex_to_vec(
            "4c616469657320616e642047656e746c656d656e206f662074686520636c6173\
             73206f66202739393a204966204920636f756c64206f6666657220796f75206f\
             6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73\
             637265656e20776f756c642062652069742e",
        );
        let expected_ct = hex_to_vec(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
             731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b45\
             22f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3ff\
             f921f9664c97637da9768812f615c68b13b52ec0875924c1c7987947deafd87\
             80acf49",
        );

        let sealed = seal_with_nonce(&key, &nonce, &plaintext, &aad).unwrap();
        assert_eq!(sealed.ciphertext(), expected_ct.as_slice());

        let opened = open(&key, &nonce, sealed.ciphertext(), &aad).unwrap();
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn any_single_byte_tamper_fails() {
        let key = SymKey::from_bytes([7; 32]);
        let sealed = seal(&key, b"attack at dawn", b"ctx").unwrap();

        for i in 0..sealed.ciphertext().len() {
            let mut ct = sealed.ciphertext().to_vec();
            ct[i] ^= 0x01;
            assert!(
                matches!(
                    open(&key, sealed.nonce(), &ct, b"ctx"),
                    Err(CryptoError::OpenFailed)
                ),
                "flipping ciphertext byte {i} must fail"
            );
        }
        for i in 0..NONCE_LEN {
            let mut nonce = *sealed.nonce();
            nonce[i] ^= 0x01;
            assert!(open(&key, &nonce, sealed.ciphertext(), b"ctx").is_err());
        }
        assert!(open(&key, sealed.nonce(), sealed.ciphertext(), b"other").is_err());
        assert!(open(
            &SymKey::from_bytes([8; 32]),
            sealed.nonce(),
            sealed.ciphertext(),
            b"ctx"
        )
        .is_err());
        // truncation
        let ct = sealed.ciphertext();
        assert!(open(&key, sealed.nonce(), &ct[..ct.len() - 1], b"ctx").is_err());
    }

    #[test]
    fn nonces_are_unique_and_fresh() {
        let key = SymKey::from_bytes([3; 32]);
        let mut seen = HashSet::new();
        for _ in 0..100_000 {
            let sealed = seal(&key, b"x", b"").unwrap();
            assert!(seen.insert(*sealed.nonce()), "nonce collision");
        }
    }

    #[test]
    fn same_plaintext_produces_different_ciphertext() {
        let key = SymKey::from_bytes([4; 32]);
        let a = seal(&key, b"hello", b"aad").unwrap();
        let b = seal(&key, b"hello", b"aad").unwrap();
        assert_ne!(a.nonce(), b.nonce());
        assert_ne!(a.ciphertext(), b.ciphertext());
    }
}
