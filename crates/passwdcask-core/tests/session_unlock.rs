//! T5.3c: unlock credential failure indistinguishability and injected-clock backoff tests.

use passwdcask_core::crypto::{
    derive_keys, AccountId, KdfParams, MasterPassword, SecretKey, MIN_M_KIB, SECRET_KEY_LEN,
};
use passwdcask_core::format::{seal, FormatError};
use passwdcask_core::session::{Session, SessionError};
use passwdcask_core::store::{get_attempts, open_in_memory};
use passwdcask_core::vault::{Category, Field, FieldKind, Item, Vault};

const ACCOUNT_HEX: &str = "00112233445566778899aabbccddeeff";
const VAULT_ID: &str = "ffeeddccbbaa99887766554433221100";
const SECRET_MARKER: &str = "FAKE-UNLOCK-TEST-SECRET-VALUE";

fn test_account() -> AccountId {
    AccountId::from_hex(ACCOUNT_HEX).unwrap()
}

fn test_kdf(account: &AccountId) -> KdfParams {
    KdfParams::new(MIN_M_KIB, 1, 1, *account.as_bytes())
}

fn right_password() -> MasterPassword {
    MasterPassword::new("correct-fake-password-for-unlock-tests")
}

fn right_secret_key() -> SecretKey {
    SecretKey::from_bytes([0x11; SECRET_KEY_LEN])
}

fn make_container_bytes() -> Vec<u8> {
    let account = test_account();
    let kdf = test_kdf(&account);
    let ak = derive_keys(&right_password(), &right_secret_key(), &kdf, &account)
        .unwrap()
        .ak;
    let mut vault = Vault::new(VAULT_ID, account.to_hex(), "Personal", 1_700_000_000);
    let mut item = Item::new("item-1", "Example Login", Category::Login, 1_700_000_001);
    item.fields = vec![Field::new(
        "f-pass",
        FieldKind::Password,
        "Password",
        SECRET_MARKER,
    )];
    vault.items.push(item);
    vault.updated_at = 1_700_000_001;
    let container = seal(&ak, &kdf, &vault, 1, None).unwrap();
    container.to_canonical_bytes().unwrap()
}

#[test]
fn session_unlock_wrong_password_and_wrong_secret_key_are_indistinguishable() {
    let bytes = make_container_bytes();

    let wrong_password = MasterPassword::new("wrong-fake-password-for-unlock-tests");
    let err_pw = Session::unlock(&bytes, &wrong_password, &right_secret_key()).unwrap_err();
    let wrong_secret = SecretKey::from_bytes([0x22; SECRET_KEY_LEN]);
    let err_sk = Session::unlock(&bytes, &right_password(), &wrong_secret).unwrap_err();

    // Both paths fail at VK unwrap with the same variant and identical message.
    assert!(
        matches!(err_pw, SessionError::Format(FormatError::BadKeyWrap(_))),
        "{err_pw:?}"
    );
    assert!(
        matches!(err_sk, SessionError::Format(FormatError::BadKeyWrap(_))),
        "{err_sk:?}"
    );
    assert_eq!(err_pw.to_string(), err_sk.to_string());

    // No secret material or distinguishing detail appears in messages.
    for err in [&err_pw, &err_sk] {
        let msg = err.to_string();
        assert!(!msg.contains(SECRET_MARKER), "{msg}");
        assert!(!msg.contains("correct-fake-password"), "{msg}");
        assert!(!msg.contains("wrong-fake-password"), "{msg}");
        assert!(!msg.to_ascii_lowercase().contains("secret key"), "{msg}");
    }

    // Both wrong credential paths increment the same attempt counter.
    let conn = open_in_memory().unwrap();
    let err = Session::unlock_with_backoff(
        &conn,
        "unlock",
        &bytes,
        &wrong_password,
        &right_secret_key(),
        1_000,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        SessionError::Format(FormatError::BadKeyWrap(_))
    ));
    let err = Session::unlock_with_backoff(
        &conn,
        "unlock",
        &bytes,
        &right_password(),
        &wrong_secret,
        1_000,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        SessionError::Format(FormatError::BadKeyWrap(_))
    ));
    let state = get_attempts(&conn, "unlock").unwrap().unwrap();
    assert_eq!(state.failures, 2);
    assert_eq!(state.locked_until, 0);
}

#[test]
fn session_unlock_backoff_clock_threshold_and_expiry() {
    let conn = open_in_memory().unwrap();
    let scope = "unlock";
    // Malformed container fails before key derivation, keeping the clock matrix fast.
    let bad_blob = b"not a valid container";
    let t0 = 1_000_000u64;

    for expected in 1..=4u64 {
        let err = Session::unlock_with_backoff(
            &conn,
            scope,
            bad_blob,
            &right_password(),
            &right_secret_key(),
            t0,
        )
        .unwrap_err();
        assert!(
            matches!(err, SessionError::Format(FormatError::InvalidJson(_))),
            "attempt {expected}: {err:?}"
        );
        let state = get_attempts(&conn, scope).unwrap().unwrap();
        assert_eq!(state.failures, expected);
        assert_eq!(state.locked_until, 0);
    }

    // 5th failure -> 30s lockout.
    let err = Session::unlock_with_backoff(
        &conn,
        scope,
        bad_blob,
        &right_password(),
        &right_secret_key(),
        t0,
    )
    .unwrap_err();
    assert!(
        matches!(err, SessionError::LockedOut { locked_until, now }
            if now == t0 && locked_until == t0 + 30),
        "{err:?}"
    );
    let state = get_attempts(&conn, scope).unwrap().unwrap();
    assert_eq!(state.failures, 5);
    assert_eq!(state.locked_until, t0 + 30);

    // One second before expiry is still blocked; counter is not incremented.
    let err = Session::unlock_with_backoff(
        &conn,
        scope,
        bad_blob,
        &right_password(),
        &right_secret_key(),
        t0 + 29,
    )
    .unwrap_err();
    assert!(
        matches!(err, SessionError::LockedOut { locked_until, now }
            if now == t0 + 29 && locked_until == t0 + 30),
        "{err:?}"
    );
    assert_eq!(
        get_attempts(&conn, scope).unwrap().unwrap().failures,
        5,
        "blocked attempts must not increment failure count"
    );

    // Exactly at expiry an attempt is allowed; failure #6 -> 60s lockout.
    let err = Session::unlock_with_backoff(
        &conn,
        scope,
        bad_blob,
        &right_password(),
        &right_secret_key(),
        t0 + 30,
    )
    .unwrap_err();
    assert!(
        matches!(err, SessionError::LockedOut { locked_until, now }
            if now == t0 + 30 && locked_until == t0 + 90),
        "{err:?}"
    );
    let state = get_attempts(&conn, scope).unwrap().unwrap();
    assert_eq!(state.failures, 6);
    assert_eq!(state.locked_until, t0 + 90);

    // At the new expiry, correct credentials succeed and clear attempts.
    let bytes = make_container_bytes();
    let session = Session::unlock_with_backoff(
        &conn,
        scope,
        &bytes,
        &right_password(),
        &right_secret_key(),
        t0 + 90,
    )
    .unwrap();
    assert_eq!(session.account_id(), ACCOUNT_HEX);
    assert_eq!(session.vault().unwrap().items.len(), 1);
    assert!(get_attempts(&conn, scope).unwrap().is_none());
}

#[test]
fn session_unlock_backoff_ignores_other_scopes() {
    let conn = open_in_memory().unwrap();
    let bad_blob = b"not a valid container";
    let t = 5_000u64;

    for _ in 0..5 {
        let _ = Session::unlock_with_backoff(
            &conn,
            "scope-a",
            bad_blob,
            &right_password(),
            &right_secret_key(),
            t,
        )
        .unwrap_err();
    }
    assert!(matches!(
        get_attempts(&conn, "scope-a").unwrap().unwrap().failures,
        5
    ));
    // Scope B starts fresh and is not locked.
    let err = Session::unlock_with_backoff(
        &conn,
        "scope-b",
        bad_blob,
        &right_password(),
        &right_secret_key(),
        t,
    )
    .unwrap_err();
    assert!(
        matches!(err, SessionError::Format(FormatError::InvalidJson(_))),
        "{err:?}"
    );
    assert_eq!(get_attempts(&conn, "scope-b").unwrap().unwrap().failures, 1);
    assert!(
        get_attempts(&conn, "scope-a")
            .unwrap()
            .unwrap()
            .locked_until
            > t
    );
}
