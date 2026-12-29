//! T2.3b: property tests feeding arbitrary / truncated / mutated / oversized
//! bytes to `open` and `parse_container`. Goal: never panic, always return Err.

use passwdcask_core::crypto::{KdfParams, SymKey, DEFAULT_P, DEFAULT_T, SALT_LEN};
use passwdcask_core::format::{open, parse_container, seal};
use passwdcask_core::vault::{Category, Field, FieldKind, Item, Vault};
use proptest::prelude::*;

fn fixed_ak() -> SymKey {
    SymKey::from_bytes([0x42; 32])
}

fn fixed_kdf() -> KdfParams {
    KdfParams::new(65_536, DEFAULT_T, DEFAULT_P, [0xAB; SALT_LEN])
}

fn valid_container_bytes() -> Vec<u8> {
    let mut vault = Vault::new(
        "ffeeddccbbaa99887766554433221100",
        "00112233445566778899aabbccddeeff",
        "Personal",
        1_700_000_000,
    );
    let mut item = Item::new("item-1", "Example", Category::Login, 1_700_000_001);
    item.fields = vec![
        Field::new("f-user", FieldKind::Text, "Username", "alice"),
        Field::new("f-pass", FieldKind::Password, "Password", "fake-secret"),
    ];
    vault.items.push(item);
    seal(&fixed_ak(), &fixed_kdf(), &vault, 1, None)
        .unwrap()
        .to_canonical_bytes()
        .unwrap()
}

fn open_never_panics(bytes: &[u8]) {
    let parsed = std::panic::catch_unwind(|| parse_container(bytes).is_err());
    assert!(
        matches!(parsed, Ok(true)),
        "parse_container must return Err for invalid input"
    );

    open_only_never_panics(bytes);
}

/// Mutating a hex digit of a valid container can yield a different but still
/// structurally canonical container; `parse_container` may accept it, but the
/// AEAD bindings must make `open` reject it without panicking.
fn open_only_never_panics(bytes: &[u8]) {
    let opened = std::panic::catch_unwind(|| open(&fixed_ak(), bytes).is_err());
    assert!(
        matches!(opened, Ok(true)),
        "open must return Err for invalid input"
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn format_prop_arbitrary_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
        open_never_panics(&bytes);
    }

    #[test]
    fn format_prop_arbitrary_utf8_strings_never_panic(
        chars in prop::collection::vec(any::<char>(), 0..512)
    ) {
        let s: String = chars.into_iter().collect();
        open_never_panics(s.as_bytes());
    }

    #[test]
    fn format_prop_arbitrary_json_like_bytes_never_panic(
        bytes in prop::collection::vec(
            prop_oneof![
                Just(b'{'),
                Just(b'}'),
                Just(b'"'),
                Just(b':'),
                Just(b','),
                Just(b'['),
                Just(b']'),
                Just(b'0'),
                Just(b'1'),
                Just(b'n'),
                Just(b'u'),
                Just(b'l'),
                Just(b'P'),
                Just(b'W'),
                Just(b'C'),
                Just(b'K'),
                Just(b' '),
                Just(b'\n'),
                any::<u8>(),
            ],
            0..1024
        )
    ) {
        open_never_panics(&bytes);
    }

    #[test]
    fn format_prop_truncations_never_panic(cut in 0usize..2000) {
        let bytes = valid_container_bytes();
        let cut = cut % bytes.len();
        open_never_panics(&bytes[..cut]);
    }

    #[test]
    fn format_prop_single_mutations_never_panic(
        index in 0usize..2000,
        mask in 1u8..=255,
    ) {
        let mut bytes = valid_container_bytes();
        let index = index % bytes.len();
        bytes[index] ^= mask;
        open_only_never_panics(&bytes);
    }

    #[test]
    fn format_prop_multi_mutations_never_panic(
        edits in prop::collection::vec((0usize..2000, 1u8..=255), 1..8)
    ) {
        let original = valid_container_bytes();
        let len = original.len();
        let mut bytes = original.clone();
        for (index, mask) in edits {
            let index = index % len;
            // Applying the same (index, mask) twice would cancel out; the test
            // still only requires never panicking, so track whether bytes changed.
            bytes[index] ^= mask;
        }
        if bytes != original {
            open_only_never_panics(&bytes);
        }
    }
}

#[test]
fn format_oversized_input_is_rejected_without_panic() {
    // 2 MiB of junk.
    let junk = vec![b'x'; 2 * 1024 * 1024];
    assert!(parse_container(&junk).is_err());
    assert!(open(&fixed_ak(), &junk).is_err());

    // 2 MiB of zeros.
    let zeros = vec![0u8; 2 * 1024 * 1024];
    assert!(parse_container(&zeros).is_err());
    assert!(open(&fixed_ak(), &zeros).is_err());

    // Large but syntactically JSON-ish input (deeply invalid container).
    let mut json_like = Vec::with_capacity(1024 * 1024);
    json_like.push(b'{');
    json_like.extend(std::iter::repeat(b' ').take(1024 * 1024));
    json_like.push(b'}');
    assert!(parse_container(&json_like).is_err());
    assert!(open(&fixed_ak(), &json_like).is_err());
}

#[test]
fn format_empty_and_tiny_inputs_are_rejected_without_panic() {
    for input in [b"".as_slice(), b"{", b"}", b"{}", b"null", b"[]", b"\0"] {
        assert!(parse_container(input).is_err(), "{input:?}");
        assert!(open(&fixed_ak(), input).is_err(), "{input:?}");
    }
}
