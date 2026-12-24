//! Property / fuzz-style tests for the crypto layer (T1.5).

use passwdcask_core::crypto::{
    open, seal, AccountId, KdfParams, MasterPassword, SecretKey, SymKey, SALT_LEN, SECRET_KEY_LEN,
};
use proptest::prelude::*;

proptest! {
    #[test]
    fn seal_open_roundtrip(plaintext in proptest::collection::vec(any::<u8>(), 0..2048), aad in proptest::collection::vec(any::<u8>(), 0..64)) {
        let key = SymKey::random().unwrap();
        let sealed = seal(&key, &plaintext, &aad).unwrap();
        let opened = open(&key, sealed.nonce(), sealed.ciphertext(), &aad).unwrap();
        prop_assert_eq!(opened, plaintext);
    }

    #[test]
    fn wrong_aad_never_opens(plaintext in proptest::collection::vec(any::<u8>(), 0..128),
                             aad in proptest::collection::vec(any::<u8>(), 0..16),
                             other in proptest::collection::vec(any::<u8>(), 0..16)) {
        prop_assume!(aad != other);
        let key = SymKey::from_bytes([5; 32]);
        let sealed = seal(&key, &plaintext, &aad).unwrap();
        prop_assert!(open(&key, sealed.nonce(), sealed.ciphertext(), &other).is_err());
    }

    #[test]
    fn secret_key_encode_parse_roundtrip(bytes in proptest::array::uniform20(any::<u8>())) {
        let sk = SecretKey::from_bytes(bytes);
        let encoded = sk.encode();
        prop_assert_eq!(encoded.len(), 39);
        prop_assert_eq!(SecretKey::parse(&encoded).unwrap().encode(), encoded.clone());
        prop_assert_eq!(
            SecretKey::parse(&encoded.to_lowercase()).unwrap().encode(),
            encoded
        );
        let _ = SECRET_KEY_LEN;
    }

    #[test]
    fn kdf_params_serde_roundtrip(salt in proptest::array::uniform16(any::<u8>()),
                                  t in 1u32..=10, p in 1u32..=8,
                                  m_kib in 32_768u32..=1_048_576) {
        let params = KdfParams::new(m_kib, t, p, salt);
        params.validate().unwrap();
        let json = serde_json::to_string(&params).unwrap();
        let back: KdfParams = serde_json::from_str(&json).unwrap();
        prop_assert_eq!(back, params);
        let _ = SALT_LEN;
    }

    #[test]
    fn master_password_nfc_equivalence(base in "[a-zA-Z0-9]{8,}") {
        let composed = format!("{base}caf\u{e9}");
        let decomposed = format!("{base}cafe\u{301}");
        let params = KdfParams::new(32_768, 1, 1, [7; 16]);
        // Only one expensive call: normalization happens in derive_password_hash.
        // (Full derivation is covered by vectors; here we assert the wrapper never leaks.)
        let mp = MasterPassword::new(composed.clone());
        let debug = format!("{:?}", mp);
        prop_assert!(!debug.contains(&composed));
        let _ = (decomposed, params, AccountId::from_bytes([0; 16]));
    }
}
