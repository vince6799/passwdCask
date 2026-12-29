//! T2.4b: golden tests for the committed `.cblob` fixtures.

mod support;

use passwdcask_core::crypto::SymKey;
use passwdcask_core::format::{
    container_rev_hex, open, parse_container, FormatError, OpenedContainer, FORMAT_VERSION, MAGIC,
};
use passwdcask_core::vault::{Category, FieldKind};
use std::fs;
use std::path::PathBuf;
use support::{fixture_ak, fixture_kdf, ACCOUNT_ID, VAULT_ID};

const T0: u64 = 1_700_000_000;

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn fixture_bytes(name: &str) -> Vec<u8> {
    let path = fixture_path(name);
    fs::read(&path).unwrap_or_else(|e| panic!("missing fixture {}: {e}", path.display()))
}

fn open_fixture(name: &str) -> (Vec<u8>, OpenedContainer) {
    let bytes = fixture_bytes(name);
    let opened =
        open(&fixture_ak(), &bytes).unwrap_or_else(|e| panic!("fixture {name} must open: {e:?}"));
    (bytes, opened)
}

#[test]
fn format_golden_single_fixture() {
    let (bytes, opened) = open_fixture("single.cblob");

    assert_eq!(opened.seq, 1);
    assert_eq!(opened.prev, None);
    assert_eq!(opened.rev, container_rev_hex(&bytes));
    assert_eq!(opened.rev.len(), 64);
    assert_eq!(opened.payload_hash.len(), 64);

    let vault = &opened.vault;
    assert_eq!(vault.schema, 1);
    assert_eq!(vault.id, VAULT_ID);
    assert_eq!(vault.account_id, ACCOUNT_ID);
    assert_eq!(vault.name, "Personal");
    assert_eq!(vault.created_at, T0);
    assert_eq!(vault.updated_at, T0 + 100);
    assert_eq!(vault.items.len(), 1);

    let item = &vault.items[0];
    assert_eq!(item.id, "item-login-1");
    assert_eq!(item.title, "Example Login");
    assert_eq!(item.category, Category::Login);
    assert_eq!(item.tags, vec!["demo".to_string()]);
    assert!(!item.favorite);
    assert!(item.notes.is_empty());
    assert_eq!(item.created_at, T0 + 100);
    assert_eq!(item.updated_at, T0 + 100);
    assert_eq!(item.deleted_at, None);
    assert_eq!(item.conflict_of, None);
    assert!(!item.conflict);

    assert_eq!(item.fields.len(), 4);
    let fields = &item.fields;
    assert_eq!(fields[0].id, "f-username");
    assert_eq!(fields[0].kind, FieldKind::Text);
    assert_eq!(fields[0].label, "Username");
    assert_eq!(fields[0].value, "alice@example.invalid");

    assert_eq!(fields[1].id, "f-password");
    assert_eq!(fields[1].kind, FieldKind::Password);
    assert_eq!(fields[1].label, "Password");
    assert_eq!(fields[1].value, "fake-password-for-fixtures");

    assert_eq!(fields[2].id, "f-url");
    assert_eq!(fields[2].kind, FieldKind::Url);
    assert_eq!(fields[2].label, "Website");
    assert_eq!(fields[2].value, "https://example.invalid");

    assert_eq!(fields[3].id, "f-totp");
    assert_eq!(fields[3].kind, FieldKind::Totp);
    assert_eq!(fields[3].label, "2FA");
    assert_eq!(
        fields[3].value,
        "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example"
    );
}

#[test]
fn format_golden_multi_fixture() {
    let (_, single) = open_fixture("single.cblob");
    let (bytes, opened) = open_fixture("multi.cblob");

    assert_eq!(opened.seq, 2);
    assert_eq!(opened.prev.as_deref(), Some(single.payload_hash.as_str()));
    assert_eq!(opened.rev, container_rev_hex(&bytes));

    let vault = &opened.vault;
    assert_eq!(vault.schema, 1);
    assert_eq!(vault.id, VAULT_ID);
    assert_eq!(vault.account_id, ACCOUNT_ID);
    assert_eq!(vault.name, "Personal");
    assert_eq!(vault.created_at, T0);
    assert_eq!(vault.updated_at, T0 + 200);
    assert_eq!(vault.items.len(), 3);

    let ids: Vec<&str> = vault.items.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(ids, vec!["item-login-1", "item-note-1", "item-card-1"]);

    // Login item is unchanged from single.cblob.
    assert_eq!(vault.items[0], single.vault.items[0]);
    assert!(!vault.items[0].is_deleted());

    // Secure note item.
    let note = vault.item("item-note-1").unwrap();
    assert_eq!(note.title, "Wi-Fi Note");
    assert_eq!(note.category, Category::SecureNote);
    assert_eq!(note.fields.len(), 1);
    assert_eq!(note.fields[0].id, "f-note");
    assert_eq!(note.fields[0].kind, FieldKind::Text);
    assert_eq!(note.fields[0].label, "Note");
    assert_eq!(note.fields[0].value, "Synthetic secure note for fixtures.");
    assert_eq!(note.tags, vec!["home".to_string()]);
    assert!(!note.favorite);
    assert_eq!(note.notes, "Not a real secret.");
    assert_eq!(note.created_at, T0 + 150);
    assert_eq!(note.updated_at, T0 + 150);
    assert_eq!(note.deleted_at, None);

    // Credit card item.
    let card = vault.item("item-card-1").unwrap();
    assert_eq!(card.title, "Demo Card");
    assert_eq!(card.category, Category::CreditCard);
    assert_eq!(card.tags, vec!["shopping".to_string()]);
    assert!(card.favorite);
    assert!(card.notes.is_empty());
    assert_eq!(card.created_at, T0 + 180);
    assert_eq!(card.updated_at, T0 + 180);
    assert_eq!(card.deleted_at, None);
    assert_eq!(card.fields.len(), 3);
    assert_eq!(card.fields[0].id, "f-card-number");
    assert_eq!(card.fields[0].kind, FieldKind::Text);
    assert_eq!(card.fields[0].label, "Card Number");
    assert_eq!(card.fields[0].value, "0000 0000 0000 4242");
    assert_eq!(card.fields[1].id, "f-expiry");
    assert_eq!(card.fields[1].kind, FieldKind::Date);
    assert_eq!(card.fields[1].label, "Expiry");
    assert_eq!(card.fields[1].value, "2030-12-31");
    assert_eq!(card.fields[2].id, "f-cvv");
    assert_eq!(card.fields[2].kind, FieldKind::Concealed);
    assert_eq!(card.fields[2].label, "CVV");
    assert_eq!(card.fields[2].value, "000");
}

#[test]
fn format_golden_tombstone_fixture() {
    let (_, multi) = open_fixture("multi.cblob");
    let (bytes, opened) = open_fixture("tombstone.cblob");

    assert_eq!(opened.seq, 3);
    assert_eq!(opened.prev.as_deref(), Some(multi.payload_hash.as_str()));
    assert_eq!(opened.rev, container_rev_hex(&bytes));

    let vault = &opened.vault;
    assert_eq!(vault.schema, 1);
    assert_eq!(vault.id, VAULT_ID);
    assert_eq!(vault.account_id, ACCOUNT_ID);
    assert_eq!(vault.created_at, T0);
    assert_eq!(vault.updated_at, T0 + 300);
    assert_eq!(vault.items.len(), 3);

    let note = vault.item("item-note-1").unwrap();
    assert!(note.is_deleted());
    assert_eq!(note.deleted_at, Some(T0 + 300));
    assert_eq!(note.updated_at, T0 + 300);
    assert_eq!(note.created_at, T0 + 150);
    // Tombstone keeps its content (only deleted_at is set).
    assert_eq!(note.title, "Wi-Fi Note");
    assert_eq!(note.fields[0].value, "Synthetic secure note for fixtures.");

    // Other items remain live and unchanged from multi.cblob.
    assert_eq!(vault.item("item-login-1"), multi.vault.item("item-login-1"));
    assert_eq!(vault.item("item-card-1"), multi.vault.item("item-card-1"));
    assert!(!vault.item("item-login-1").unwrap().is_deleted());
    assert!(!vault.item("item-card-1").unwrap().is_deleted());
}

#[test]
fn format_golden_header_fields_match_constants() {
    for name in ["single.cblob", "multi.cblob", "tombstone.cblob"] {
        let bytes = fixture_bytes(name);
        let container = parse_container(&bytes).expect("fixture must strictly parse");
        assert_eq!(container.magic, MAGIC, "{name}");
        assert_eq!(container.format, FORMAT_VERSION, "{name}");
        assert_eq!(container.account_id, ACCOUNT_ID, "{name}");
        assert_eq!(container.vault_id, VAULT_ID, "{name}");
        assert_eq!(container.kdf, fixture_kdf(), "{name}");
        assert_eq!(
            container.to_canonical_bytes().unwrap(),
            bytes,
            "{name} must be canonical JSON"
        );
        assert_eq!(
            container.rev_hex().unwrap(),
            container_rev_hex(&bytes),
            "{name}"
        );
        assert_eq!(container.header_hash_hex().unwrap().len(), 64, "{name}");
        let opened = open(&fixture_ak(), &bytes).unwrap();
        assert_eq!(opened.payload_hash, container.payload_hash_hex(), "{name}");
    }
}

#[test]
fn format_golden_fixtures_are_ciphertext_only() {
    // None of the fixture plaintext may appear in the .cblob bytes or header.
    let needles = [
        "Example Login",
        "alice@example.invalid",
        "fake-password-for-fixtures",
        "Synthetic secure note",
        "item-login-1",
        "Wi-Fi Note",
        "Demo Card",
        "0000 0000 0000 4242",
        "otpauth://",
    ];
    for name in ["single.cblob", "multi.cblob", "tombstone.cblob"] {
        let bytes = fixture_bytes(name);
        for needle in needles {
            assert!(
                !bytes
                    .windows(needle.len())
                    .any(|window| window == needle.as_bytes()),
                "fixture {name} leaks plaintext needle {needle:?}"
            );
        }
        // No printable long run of the plaintext-like markers.
        assert!(!bytes.windows(4).any(|w| w == b"FAKE"), "{name}");
    }
}

#[test]
fn format_golden_fixtures_reject_wrong_key() {
    let wrong_ak = SymKey::from_bytes([0x99; 32]);
    for name in ["single.cblob", "multi.cblob", "tombstone.cblob"] {
        let bytes = fixture_bytes(name);
        let err = open(&wrong_ak, &bytes).unwrap_err();
        assert!(matches!(err, FormatError::BadKeyWrap(_)), "{name}: {err:?}");
    }
}
