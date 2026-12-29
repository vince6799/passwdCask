//! T2.2c: container error mapping and tamper matrix (all fake data).

use passwdcask_core::crypto::{
    seal as aead_seal, wrap_key, KdfParams, SymKey, DEFAULT_P, DEFAULT_T, NONCE_LEN, SALT_LEN,
};
use passwdcask_core::format::{
    container_rev_hex, open, parse_container, seal, ContainerHeader, FormatError, KeyWrap,
    OpenedContainer, PayloadBlob, VaultContainer, FORMAT_VERSION, MAGIC,
};
use passwdcask_core::vault::{
    Category, Field, FieldKind, Item, Vault, MAX_TITLE_LEN, VAULT_SCHEMA_VERSION,
};

const ACCOUNT_HEX: &str = "00112233445566778899aabbccddeeff";
const VAULT_HEX: &str = "ffeeddccbbaa99887766554433221100";
const OTHER_ACCOUNT_HEX: &str = "00000000000000000000000000000001";
const OTHER_VAULT_HEX: &str = "00000000000000000000000000000002";
const SECRET_MARKER: &str = "FAKE-SECRET-VALUE-FOR-TAMPER-TESTS";

fn fixed_ak() -> SymKey {
    SymKey::from_bytes([0x42; 32])
}

fn fixed_kdf() -> KdfParams {
    KdfParams::new(65_536, DEFAULT_T, DEFAULT_P, [0xAB; SALT_LEN])
}

fn fixed_vault() -> Vault {
    let mut vault = Vault::new(VAULT_HEX, ACCOUNT_HEX, "Personal", 1_700_000_000);
    let mut login = Item::new("item-1", "Example Login", Category::Login, 1_700_000_001);
    login.fields = vec![
        Field::new("f-user", FieldKind::Text, "Username", "alice"),
        Field::new("f-pass", FieldKind::Password, "Password", SECRET_MARKER),
        Field::new(
            "f-totp",
            FieldKind::Totp,
            "2FA",
            "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example",
        ),
    ];
    login.tags = vec!["work".into()];
    login.favorite = true;
    login.notes = "synthetic note".into();

    let mut note = Item::new("item-2", "Old Note", Category::SecureNote, 1_700_000_002);
    note.deleted_at = Some(1_700_000_005);
    note.updated_at = 1_700_000_005;

    vault.items = vec![login, note];
    vault.updated_at = 1_700_000_005;
    vault
}

fn sample_container() -> VaultContainer {
    seal(&fixed_ak(), &fixed_kdf(), &fixed_vault(), 1, None).unwrap()
}

fn canonical(c: &VaultContainer) -> Vec<u8> {
    c.to_canonical_bytes().unwrap()
}

fn assert_bad_magic(bytes: &[u8]) {
    assert!(
        matches!(open(&fixed_ak(), bytes), Err(FormatError::BadMagic)),
        "expected BadMagic"
    );
}

fn assert_bad_wrap(bytes: &[u8], case: &str) {
    let err = open(&fixed_ak(), bytes).expect_err(case);
    assert!(matches!(err, FormatError::BadKeyWrap(_)), "{case}: {err:?}");
}

fn assert_bad_payload(bytes: &[u8], case: &str) {
    let err = open(&fixed_ak(), bytes).expect_err(case);
    assert!(matches!(err, FormatError::BadPayload(_)), "{case}: {err:?}");
}

fn assert_invalid_json(bytes: &[u8], case: &str) {
    let err = open(&fixed_ak(), bytes).expect_err(case);
    assert!(
        matches!(err, FormatError::InvalidJson(_)),
        "{case}: {err:?}"
    );
}

fn seal_raw(ak: &SymKey, header: ContainerHeader, plaintext: &[u8]) -> VaultContainer {
    let header_hash = header.header_hash().unwrap();
    let vk = SymKey::random().unwrap();
    let kw = KeyWrap::from_sealed(&wrap_key(ak, &vk, &header_hash).unwrap());
    let payload = PayloadBlob::from_sealed(&aead_seal(&vk, plaintext, &header_hash).unwrap());
    VaultContainer::new(header, kw, payload)
}

#[test]
fn format_baseline_container_opens_with_expected_metadata() {
    let container = sample_container();
    let bytes = canonical(&container);
    assert_eq!(
        parse_container(&bytes).unwrap(),
        container,
        "sealed canonical bytes must strictly re-parse"
    );
    let opened: OpenedContainer = open(&fixed_ak(), &bytes).unwrap();
    assert_eq!(opened.vault, fixed_vault());
    assert_eq!(opened.vault.schema, VAULT_SCHEMA_VERSION);
    assert_eq!(opened.seq, 1);
    assert_eq!(opened.prev, None);
    assert_eq!(opened.payload_hash, container.payload_hash_hex());
    assert_eq!(opened.rev, container_rev_hex(&bytes));
    assert_eq!(container.magic, MAGIC);
    assert_eq!(container.format, FORMAT_VERSION);
}

#[test]
fn format_tamper_matrix_each_field_maps_to_expected_error() {
    let base = sample_container();

    // magic -> BadMagic
    let mut c = base.clone();
    c.magic = "PCAS".into();
    assert_bad_magic(&canonical(&c));

    // format -> BadFormat
    let mut c = base.clone();
    c.format = 2;
    assert_eq!(
        open(&fixed_ak(), &canonical(&c)),
        Err(FormatError::BadFormat(2))
    );

    // account_id (valid hex, different value) -> header hash changes -> BadKeyWrap
    let mut c = base.clone();
    c.account_id = OTHER_ACCOUNT_HEX.into();
    assert_bad_wrap(&canonical(&c), "account_id");

    // vault_id -> BadKeyWrap
    let mut c = base.clone();
    c.vault_id = OTHER_VAULT_HEX.into();
    assert_bad_wrap(&canonical(&c), "vault_id");

    // seq -> BadKeyWrap
    let mut c = base.clone();
    c.seq += 1;
    assert_bad_wrap(&canonical(&c), "seq");

    // prev (null -> valid 64 hex) -> BadKeyWrap
    let mut c = base.clone();
    c.prev = Some("cd".repeat(32));
    assert_bad_wrap(&canonical(&c), "prev");

    // kdf params -> BadKeyWrap
    let mut c = base.clone();
    c.kdf.m_kib += 1;
    assert_bad_wrap(&canonical(&c), "kdf.m_kib");

    let mut c = base.clone();
    c.kdf.t += 1;
    assert_bad_wrap(&canonical(&c), "kdf.t");

    let mut c = base.clone();
    c.kdf.p = 1;
    assert_bad_wrap(&canonical(&c), "kdf.p");

    let mut c = base.clone();
    c.kdf.salt[0] ^= 0x01;
    assert_bad_wrap(&canonical(&c), "kdf.salt");

    // key_wrap nonce/ciphertext -> BadKeyWrap
    let mut c = base.clone();
    c.key_wrap.nonce[0] ^= 0x01;
    assert_bad_wrap(&canonical(&c), "key_wrap.nonce");

    let mut c = base.clone();
    c.key_wrap.ciphertext[0] ^= 0x01;
    assert_bad_wrap(&canonical(&c), "key_wrap.ciphertext");

    let mut c = base.clone();
    c.key_wrap.ciphertext.truncate(47);
    assert_bad_wrap(&canonical(&c), "key_wrap.ciphertext truncated");

    // payload nonce/ciphertext -> BadPayload
    let mut c = base.clone();
    c.payload.nonce[0] ^= 0x01;
    assert_bad_payload(&canonical(&c), "payload.nonce");

    let mut c = base.clone();
    c.payload.ciphertext[0] ^= 0x01;
    assert_bad_payload(&canonical(&c), "payload.ciphertext");

    let mut c = base.clone();
    c.payload.ciphertext.truncate(8);
    assert_bad_payload(&canonical(&c), "payload.ciphertext truncated");
}

#[test]
fn format_wrong_account_key_and_account_mismatch() {
    let bytes = canonical(&sample_container());

    // Wrong AK: unwrap fails without oracle details.
    let wrong_ak = SymKey::from_bytes([0x99; 32]);
    let err = open(&wrong_ak, &bytes).unwrap_err();
    assert!(matches!(err, FormatError::BadKeyWrap(_)), "{err:?}");

    // Validly sealed container whose payload claims another account id.
    let mut wrong_account_vault = fixed_vault();
    wrong_account_vault.account_id = OTHER_ACCOUNT_HEX.into();
    let header = ContainerHeader::new(ACCOUNT_HEX, VAULT_HEX, 1, None, fixed_kdf());
    let container = seal_raw(
        &fixed_ak(),
        header,
        &serde_json::to_vec(&wrong_account_vault).unwrap(),
    );
    assert_bad_payload(&canonical(&container), "payload account mismatch");

    // Validly sealed container whose payload claims another vault id.
    let mut wrong_vault_vault = fixed_vault();
    wrong_vault_vault.id = OTHER_VAULT_HEX.into();
    let header = ContainerHeader::new(ACCOUNT_HEX, VAULT_HEX, 1, None, fixed_kdf());
    let container = seal_raw(
        &fixed_ak(),
        header,
        &serde_json::to_vec(&wrong_vault_vault).unwrap(),
    );
    assert_bad_payload(&canonical(&container), "payload vault id mismatch");
}

#[test]
fn format_truncation_and_trailing_bytes_are_rejected_without_panics() {
    let bytes = canonical(&sample_container());

    for cut in 0..bytes.len() {
        let result = open(&fixed_ak(), &bytes[..cut]);
        assert!(result.is_err(), "truncation to {cut} bytes must fail");
    }

    for suffix in [
        b" ".as_slice(),
        b"\n",
        b"\r\n",
        b"\0",
        b"{}",
        b"null",
        b"garbage",
    ] {
        let mut with_suffix = bytes.clone();
        with_suffix.extend_from_slice(suffix);
        let err = open(&fixed_ak(), &with_suffix).unwrap_err();
        assert!(
            matches!(err, FormatError::InvalidJson(_)),
            "suffix {suffix:?}: {err:?}"
        );
    }
}

#[test]
fn format_every_single_byte_flip_is_rejected() {
    let bytes = canonical(&sample_container());
    for i in 0..bytes.len() {
        let mut mutated = bytes.clone();
        mutated[i] ^= 0x01;
        assert!(
            open(&fixed_ak(), &mutated).is_err(),
            "flipping byte {i} must fail"
        );
    }
}

#[test]
fn format_non_canonical_json_and_unknown_fields_are_rejected() {
    let container = sample_container();
    let bytes = canonical(&container);
    let json = String::from_utf8(bytes.clone()).unwrap();

    // Extra whitespace / pretty printing.
    let pretty = serde_json::to_string_pretty(&container).unwrap();
    assert_invalid_json(pretty.as_bytes(), "pretty json");
    let spaced = json.replace(r#""magic":"PWCK""#, r#""magic": "PWCK""#);
    assert_invalid_json(spaced.as_bytes(), "extra whitespace");

    // Different field order.
    let reordered = json.replace(
        r#"{"magic":"PWCK","format":1"#,
        r#"{"format":1,"magic":"PWCK""#,
    );
    assert_invalid_json(reordered.as_bytes(), "reordered fields");

    // Unknown fields at each level.
    let extra_top = json.replace(r#""seq":1"#, r#""seq":1,"future":true"#);
    assert_invalid_json(extra_top.as_bytes(), "unknown top-level field");
    let extra_kdf = json.replace(r#""p":4"#, r#""p":4,"future":0"#);
    assert_invalid_json(extra_kdf.as_bytes(), "unknown kdf field");
    let extra_kw = json.replace(
        r#""key_wrap":{"nonce""#,
        r#""key_wrap":{"future":0,"nonce""#,
    );
    assert_invalid_json(extra_kw.as_bytes(), "unknown key_wrap field");
    let extra_payload = json.replace(r#""payload":{"nonce""#, r#""payload":{"future":0,"nonce""#);
    assert_invalid_json(extra_payload.as_bytes(), "unknown payload field");

    // Unknown field inside the encrypted vault payload -> BadPayload.
    let payload_json = String::from_utf8(serde_json::to_vec(&fixed_vault()).unwrap()).unwrap();
    let extra_vault = payload_json.replace(r#""schema":1"#, r#""schema":1,"future":true"#);
    let raw = seal_raw(&fixed_ak(), sample_header(), extra_vault.as_bytes());
    assert_bad_payload(&canonical(&raw), "unknown vault payload field");

    // Invalid header field encodings -> InvalidLength.
    let mut bad_id = container.clone();
    bad_id.account_id = "not-hex".into();
    let err = open(&fixed_ak(), &canonical(&bad_id)).unwrap_err();
    assert!(matches!(err, FormatError::InvalidLength(_)), "{err:?}");

    let mut bad_prev = container.clone();
    bad_prev.prev = Some("short".into());
    let err = open(&fixed_ak(), &canonical(&bad_prev)).unwrap_err();
    assert!(matches!(err, FormatError::InvalidLength(_)), "{err:?}");
}

fn sample_header() -> ContainerHeader {
    ContainerHeader::new(ACCOUNT_HEX, VAULT_HEX, 1, None, fixed_kdf())
}

#[test]
fn format_error_messages_never_contain_secret_material() {
    let base = sample_container();
    let bytes = canonical(&base);

    let mut errors = Vec::new();
    errors.push(open(&SymKey::from_bytes([0x99; 32]), &bytes).unwrap_err());

    let mut c = base.clone();
    c.payload.ciphertext[0] ^= 0x01;
    errors.push(open(&fixed_ak(), &canonical(&c)).unwrap_err());

    let mut c = base.clone();
    c.key_wrap.ciphertext[0] ^= 0x01;
    errors.push(open(&fixed_ak(), &canonical(&c)).unwrap_err());

    let mut c = base.clone();
    c.magic = "PCAS".into();
    errors.push(open(&fixed_ak(), &canonical(&c)).unwrap_err());

    let mut c = base.clone();
    c.prev = Some("short".into());
    errors.push(open(&fixed_ak(), &canonical(&c)).unwrap_err());

    for err in errors {
        let text = err.to_string();
        assert!(
            !text.contains(SECRET_MARKER),
            "leaked payload secret: {text}"
        );
        assert!(!text.contains("session token"), "unexpected payload text");
        assert!(!text.contains("not-a-real"), "unexpected placeholder");
        // AK bytes as hex must never show up in an error message.
        assert!(!text.contains(&"42".repeat(32)), "leaked key bytes: {text}");
    }
}

#[test]
fn format_nonce_length_constant_is_24_bytes() {
    assert_eq!(NONCE_LEN, 24);
    let kw = KeyWrap {
        nonce: [0u8; NONCE_LEN],
        ciphertext: vec![0u8; 48],
    };
    let json = serde_json::to_string(&kw).unwrap();
    // nonce hex is 48 chars
    assert!(json.contains(&"0".repeat(48)), "{json}");
    let parsed: KeyWrap = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, kw);
}

#[test]
fn format_open_and_seal_reject_vault_exceeding_limits() {
    // seal() refuses to create a container from an invalid vault.
    let mut too_long_title = fixed_vault();
    too_long_title.items[0].title = "t".repeat(MAX_TITLE_LEN + 1);
    match seal(&fixed_ak(), &fixed_kdf(), &too_long_title, 1, None) {
        Err(FormatError::BadPayload(msg)) => {
            assert!(msg.contains("vault validation failed"), "{msg}")
        }
        other => panic!("expected BadPayload, got {other:?}"),
    }

    // open() rejects an untrusted container whose payload exceeds limits
    // (crafted without seal() to simulate a malicious remote writer).
    let mut over_limit = fixed_vault();
    over_limit.items[0].fields = (0..201)
        .map(|i| Field::new(format!("f{i}"), FieldKind::Text, "l", ""))
        .collect();
    let header = ContainerHeader::new(ACCOUNT_HEX, VAULT_HEX, 1, None, fixed_kdf());
    let container = seal_raw(
        &fixed_ak(),
        header,
        &serde_json::to_vec(&over_limit).unwrap(),
    );
    assert_bad_payload(&canonical(&container), "too many fields");
}
