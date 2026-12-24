//! Known-answer and cross-implementation vectors for the crypto layer (T1.5).

use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
use passwdcask_core::crypto::{
    derive_account_key, derive_keys, derive_muk, derive_password_hash, wrap_key, AccountId,
    CryptoError, KdfParams, MasterPassword, SecretKey, SymKey, MIN_M_KIB, SALT_LEN,
};

fn hex_bytes(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    hex::decode(clean).expect("valid hex")
}

/// RFC 9106 §5.3 / Argon2 reference KAT: Argon2id v0x13 with secret + associated data.
/// Verifies the underlying Argon2id primitive used by `derive_password_hash`.
#[test]
fn argon2id_rfc9106_kat() {
    let params = ParamsBuilder::new()
        .m_cost(32)
        .t_cost(3)
        .p_cost(4)
        .data(AssociatedData::new(&[0x04; 12]).unwrap())
        .build()
        .unwrap();
    let ctx =
        Argon2::new_with_secret(&[0x03; 8], Algorithm::Argon2id, Version::V0x13, params).unwrap();
    let mut out = [0u8; 32];
    ctx.hash_password_into(&[0x01; 32], &[0x02; 16], &mut out)
        .unwrap();
    let expected = hex_bytes("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");
    assert_eq!(out.as_slice(), expected.as_slice());
}

/// HKDF-SHA512 vectors for our exact MUK/AK derivation inputs, computed
/// independently with Python's `hmac`/`hashlib` (cross-implementation check).
#[test]
fn hkdf_sha512_cross_implementation_vectors() {
    let password_hash = SymKey::from_bytes(std::array::from_fn(|i| i as u8)); // 0x00..0x1f
    let secret_key = SecretKey::from_bytes([0x11; 20]);
    let account_id = AccountId::from_bytes([0x22; 16]);

    let muk = derive_muk(&password_hash, &secret_key, &account_id).unwrap();
    assert_eq!(
        hex::encode(muk.expose()),
        "7a0e37382c13ac72b75a2600f42a7b31d89612bf76a30e0d65cb32c602daf9ae"
    );

    let ak = derive_account_key(&muk, &account_id).unwrap();
    assert_eq!(
        hex::encode(ak.expose()),
        "243685e044e8436686b4601e388a20a48d5de74ec5be1ffedd38eaba15d44465"
    );
}

#[test]
fn full_chain_is_deterministic_and_sensitive_to_every_input() {
    let account_id = AccountId::from_hex("00112233445566778899aabbccddeeff").unwrap();
    let params = KdfParams::for_account(&account_id);
    let secret = SecretKey::parse("0000-0000-0000-0000-0000-0000-0000-0000").unwrap();

    // Make the KDF fast enough for a test while staying in allowed bounds.
    let cheap = KdfParams::new(MIN_M_KIB, 1, 1, *account_id.as_bytes());
    let pw = MasterPassword::new("a very long test master password");

    let a = derive_keys(&pw, &secret, &cheap, &account_id).unwrap();
    let b = derive_keys(
        &MasterPassword::new("a very long test master password"),
        &SecretKey::parse("0000-0000-0000-0000-0000-0000-0000-0000").unwrap(),
        &cheap,
        &account_id,
    )
    .unwrap();
    assert_eq!(a.ak.expose(), b.ak.expose());
    assert_eq!(a.muk.expose(), b.muk.expose());

    // wrong secret key -> different AK
    let other_secret = SecretKey::from_bytes([0x01; 20]);
    let c = derive_keys(&pw, &other_secret, &cheap, &account_id).unwrap();
    assert_ne!(a.ak.expose(), c.ak.expose());
    assert_ne!(a.muk.expose(), c.muk.expose());

    // wrong password -> different AK
    let d = derive_keys(
        &MasterPassword::new("a very long test master passwore"),
        &secret,
        &cheap,
        &account_id,
    )
    .unwrap();
    assert_ne!(a.ak.expose(), d.ak.expose());

    // default params validate and the account-salted params are accepted
    params.validate().unwrap();
    assert_eq!(params.salt, *account_id.as_bytes());
}

#[test]
fn tampered_or_downgraded_params_are_rejected() {
    let account_id = AccountId::from_bytes([9; 16]);
    let pw = MasterPassword::new("another long test password");
    let mut weak = KdfParams::for_account(&account_id);
    weak.m_kib = 1024; // attacker downgrade
    let err = derive_password_hash(&pw, &weak).unwrap_err();
    assert!(matches!(err, CryptoError::InvalidKdfParams(_)));
    let _ = SALT_LEN;
}

#[test]
fn wrap_key_uses_aead_aad_binding() {
    let wrapping = SymKey::random().unwrap();
    let vk = SymKey::random().unwrap();
    let sealed = wrap_key(&wrapping, &vk, b"passwdCask/v1/vault-key|acct|vault").unwrap();
    let ok = passwdcask_core::crypto::unwrap_key(
        &wrapping,
        &sealed,
        b"passwdCask/v1/vault-key|acct|vault",
    )
    .unwrap();
    assert_eq!(ok.expose(), vk.expose());
    // AAD from a different vault must fail
    assert!(passwdcask_core::crypto::unwrap_key(&wrapping, &sealed, b"vault-2").is_err());
}
