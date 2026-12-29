//! T2.4a: deterministic fixture generator for container format v1.
//!
//! All data here is synthetic/fake (fixed keys, fixed nonces, fake credentials).
//! Run explicitly to regenerate the committed `.cblob` files:
//!
//! ```bash
//! cargo test -p passwdcask-core --test fixtures_gen -- --ignored
//! ```

mod support;

use passwdcask_core::crypto::NONCE_LEN;
use passwdcask_core::format::{open, seal_deterministic, VaultContainer};
use passwdcask_core::vault::{Category, Field, FieldKind, Item, Vault};
use std::fs;
use std::path::{Path, PathBuf};
use support::{fixture_ak, fixture_kdf, fixture_vk, ACCOUNT_ID, VAULT_ID};

const T0: u64 = 1_700_000_000;

fn vault_single() -> Vault {
    let mut vault = Vault::new(VAULT_ID, ACCOUNT_ID, "Personal", T0);
    let mut login = Item::new("item-login-1", "Example Login", Category::Login, T0 + 100);
    login.fields = vec![
        Field::new(
            "f-username",
            FieldKind::Text,
            "Username",
            "alice@example.invalid",
        ),
        Field::new(
            "f-password",
            FieldKind::Password,
            "Password",
            "fake-password-for-fixtures",
        ),
        Field::new(
            "f-url",
            FieldKind::Url,
            "Website",
            "https://example.invalid",
        ),
        Field::new(
            "f-totp",
            FieldKind::Totp,
            "2FA",
            "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example",
        ),
    ];
    login.tags = vec!["demo".into()];
    vault.items.push(login);
    vault.updated_at = T0 + 100;
    vault
}

fn vault_multi() -> Vault {
    let mut vault = vault_single();
    vault.updated_at = T0 + 200;

    let mut note = Item::new("item-note-1", "Wi-Fi Note", Category::SecureNote, T0 + 150);
    note.fields = vec![Field::new(
        "f-note",
        FieldKind::Text,
        "Note",
        "Synthetic secure note for fixtures.",
    )];
    note.tags = vec!["home".into()];
    note.notes = "Not a real secret.".into();
    vault.items.push(note);

    let mut card = Item::new("item-card-1", "Demo Card", Category::CreditCard, T0 + 180);
    card.fields = vec![
        Field::new(
            "f-card-number",
            FieldKind::Text,
            "Card Number",
            "0000 0000 0000 4242",
        ),
        Field::new("f-expiry", FieldKind::Date, "Expiry", "2030-12-31"),
        Field::new("f-cvv", FieldKind::Concealed, "CVV", "000"),
    ];
    card.tags = vec!["shopping".into()];
    card.favorite = true;
    vault.items.push(card);

    vault
}

fn vault_tombstone() -> Vault {
    let mut vault = vault_multi();
    vault.updated_at = T0 + 300;
    let note = vault.item_mut("item-note-1").expect("note exists");
    note.deleted_at = Some(T0 + 300);
    note.updated_at = T0 + 300;
    vault
}

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
}

fn write_fixture(dir: &Path, name: &str, container: &VaultContainer) -> Vec<u8> {
    let bytes = container.to_canonical_bytes().expect("canonical encoding");
    fs::write(dir.join(name), &bytes).expect("write fixture");
    bytes
}

#[test]
#[ignore = "regenerates committed .cblob fixtures; run with --ignored"]
fn generate_fixtures() {
    let dir = fixtures_dir();
    fs::create_dir_all(&dir).expect("create fixtures dir");

    let ak = fixture_ak();
    let vk = fixture_vk();
    let kdf = fixture_kdf();

    let v1 = vault_single();
    let single = seal_deterministic(
        &ak,
        &kdf,
        &v1,
        1,
        None,
        &vk,
        &[0x11; NONCE_LEN],
        &[0x12; NONCE_LEN],
    )
    .expect("seal single");
    let single_bytes = write_fixture(&dir, "single.cblob", &single);
    let single_opened = open(&ak, &single_bytes).expect("open single");
    assert_eq!(single_opened.vault, v1);
    assert_eq!(single_opened.seq, 1);
    assert_eq!(single_opened.prev, None);

    let v2 = vault_multi();
    let multi = seal_deterministic(
        &ak,
        &kdf,
        &v2,
        2,
        Some(&single_opened.payload_hash),
        &vk,
        &[0x21; NONCE_LEN],
        &[0x22; NONCE_LEN],
    )
    .expect("seal multi");
    let multi_bytes = write_fixture(&dir, "multi.cblob", &multi);
    let multi_opened = open(&ak, &multi_bytes).expect("open multi");
    assert_eq!(multi_opened.vault, v2);
    assert_eq!(multi_opened.seq, 2);
    assert_eq!(
        multi_opened.prev.as_deref(),
        Some(single_opened.payload_hash.as_str())
    );

    let v3 = vault_tombstone();
    let tombstone = seal_deterministic(
        &ak,
        &kdf,
        &v3,
        3,
        Some(&multi_opened.payload_hash),
        &vk,
        &[0x31; NONCE_LEN],
        &[0x32; NONCE_LEN],
    )
    .expect("seal tombstone");
    let tombstone_bytes = write_fixture(&dir, "tombstone.cblob", &tombstone);
    let tombstone_opened = open(&ak, &tombstone_bytes).expect("open tombstone");
    assert_eq!(tombstone_opened.vault, v3);
    assert_eq!(tombstone_opened.seq, 3);
    assert_eq!(
        tombstone_opened.prev.as_deref(),
        Some(multi_opened.payload_hash.as_str())
    );
    assert!(tombstone_opened
        .vault
        .item("item-note-1")
        .unwrap()
        .is_deleted());

    println!(
        "wrote fixtures: single.cblob ({} B), multi.cblob ({} B), tombstone.cblob ({} B)",
        single_bytes.len(),
        multi_bytes.len(),
        tombstone_bytes.len()
    );
}

#[test]
fn fixtures_are_deterministic() {
    // Build in memory and compare with committed files; fails if generator drifted.
    let dir = fixtures_dir();
    let ak = fixture_ak();
    let vk = fixture_vk();
    let kdf = fixture_kdf();

    let v1 = vault_single();
    let single = seal_deterministic(
        &ak,
        &kdf,
        &v1,
        1,
        None,
        &vk,
        &[0x11; NONCE_LEN],
        &[0x12; NONCE_LEN],
    )
    .unwrap();
    let single_bytes = single.to_canonical_bytes().unwrap();
    assert_eq!(
        fs::read(dir.join("single.cblob")).unwrap(),
        single_bytes,
        "single.cblob must be regenerated with fixtures_gen --ignored"
    );
    let single_opened = open(&ak, &single_bytes).unwrap();
    let v2 = vault_multi();
    let multi = seal_deterministic(
        &ak,
        &kdf,
        &v2,
        2,
        Some(&single_opened.payload_hash),
        &vk,
        &[0x21; NONCE_LEN],
        &[0x22; NONCE_LEN],
    )
    .unwrap();
    let multi_bytes = multi.to_canonical_bytes().unwrap();
    assert_eq!(fs::read(dir.join("multi.cblob")).unwrap(), multi_bytes);
    let multi_opened = open(&ak, &multi_bytes).unwrap();
    let v3 = vault_tombstone();
    let tombstone = seal_deterministic(
        &ak,
        &kdf,
        &v3,
        3,
        Some(&multi_opened.payload_hash),
        &vk,
        &[0x31; NONCE_LEN],
        &[0x32; NONCE_LEN],
    )
    .unwrap();
    assert_eq!(
        fs::read(dir.join("tombstone.cblob")).unwrap(),
        tombstone.to_canonical_bytes().unwrap()
    );
}
