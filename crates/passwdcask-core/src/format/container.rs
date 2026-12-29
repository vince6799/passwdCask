//! Container structures, canonical JSON encoding, and strict parsing (v1).

use crate::crypto::aead::{open_sealed, seal as aead_seal, Sealed, NONCE_LEN};
use crate::crypto::kdf::KdfParams;
use crate::crypto::keys::{unwrap_key, wrap_key, SymKey};
use crate::format::FormatError;
use crate::vault::{Vault, VAULT_SCHEMA_VERSION};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

/// Container magic string.
pub const MAGIC: &str = "PWCK";
/// Supported container format version.
pub const FORMAT_VERSION: u32 = 1;

const HEX_ACCOUNT_ID_LEN: usize = 32;
const HEX_HASH_LEN: usize = 64;

mod hex_nonce {
    use super::*;

    pub fn serialize<S: Serializer>(
        nonce: &[u8; NONCE_LEN],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(nonce))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<[u8; NONCE_LEN], D::Error> {
        let raw = String::deserialize(deserializer)?;
        let bytes = hex::decode(&raw).map_err(serde::de::Error::custom)?;
        let arr: [u8; NONCE_LEN] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| serde::de::Error::custom("nonce must be 24 bytes"))?;
        Ok(arr)
    }
}

mod hex_ciphertext {
    use super::*;

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let raw = String::deserialize(deserializer)?;
        hex::decode(&raw).map_err(serde::de::Error::custom)
    }
}

/// AEAD-wrapped vault key (VK), stored as hex in JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyWrap {
    /// 24-byte XChaCha20-Poly1305 nonce (hex in JSON).
    #[serde(with = "hex_nonce")]
    pub nonce: [u8; NONCE_LEN],
    /// Wrapped key bytes including the 16-byte tag (hex in JSON).
    #[serde(with = "hex_ciphertext")]
    pub ciphertext: Vec<u8>,
}

impl KeyWrap {
    /// Build from the AEAD output of `wrap_key`.
    pub fn from_sealed(sealed: &Sealed) -> Self {
        Self {
            nonce: *sealed.nonce(),
            ciphertext: sealed.ciphertext().to_vec(),
        }
    }

    /// Convert back to the AEAD representation for `unwrap_key`.
    pub fn to_sealed(&self) -> Sealed {
        Sealed::from_parts(self.nonce, self.ciphertext.clone())
    }
}

/// Encrypted vault payload, stored as hex in JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PayloadBlob {
    /// 24-byte XChaCha20-Poly1305 nonce (hex in JSON).
    #[serde(with = "hex_nonce")]
    pub nonce: [u8; NONCE_LEN],
    /// Ciphertext including the 16-byte tag (hex in JSON).
    #[serde(with = "hex_ciphertext")]
    pub ciphertext: Vec<u8>,
}

impl PayloadBlob {
    /// Build from the AEAD output of `seal`.
    pub fn from_sealed(sealed: &Sealed) -> Self {
        Self {
            nonce: *sealed.nonce(),
            ciphertext: sealed.ciphertext().to_vec(),
        }
    }

    /// Convert back to the AEAD representation for `open_sealed`.
    pub fn to_sealed(&self) -> Sealed {
        Sealed::from_parts(self.nonce, self.ciphertext.clone())
    }

    /// SHA-256 of the payload ciphertext bytes (not the nonce; used as `prev`
    /// in the next container version).
    pub fn payload_hash(&self) -> [u8; 32] {
        Sha256::digest(&self.ciphertext).into()
    }

    /// Lowercase hex form of [`Self::payload_hash`].
    pub fn payload_hash_hex(&self) -> String {
        hex::encode(self.payload_hash())
    }
}

/// Container header fields. The canonical JSON encoding of this struct is the
/// input to `header_hash` (T2.1c) and is used as AEAD AAD for both `key_wrap`
/// and `payload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerHeader {
    /// Magic string; must equal [`MAGIC`].
    pub magic: String,
    /// Container format version; must equal [`FORMAT_VERSION`].
    pub format: u32,
    /// Account identifier (32 lowercase hex chars).
    pub account_id: String,
    /// Vault identifier (32 lowercase hex chars).
    pub vault_id: String,
    /// Monotonic version sequence number (starts at 1).
    pub seq: u64,
    /// Previous payload ciphertext SHA-256 (64 lowercase hex chars), or `null`
    /// for the first version.
    pub prev: Option<String>,
    /// Argon2id parameters bound into the header hash.
    pub kdf: KdfParams,
}

impl ContainerHeader {
    /// Construct a header with the current magic and format version.
    pub fn new(
        account_id: impl Into<String>,
        vault_id: impl Into<String>,
        seq: u64,
        prev: Option<String>,
        kdf: KdfParams,
    ) -> Self {
        Self {
            magic: MAGIC.to_string(),
            format: FORMAT_VERSION,
            account_id: account_id.into(),
            vault_id: vault_id.into(),
            seq,
            prev,
            kdf,
        }
    }

    /// Canonical compact JSON bytes of this header (field order fixed, no whitespace).
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, FormatError> {
        serde_json::to_vec(self).map_err(|e| FormatError::InvalidJson(e.to_string()))
    }

    /// SHA-256 of the canonical header JSON: `header_hash`.
    ///
    /// This value is the AEAD AAD for both `key_wrap` and `payload`, covering
    /// `magic, format, account_id, vault_id, seq, prev, kdf`.
    pub fn header_hash(&self) -> Result<[u8; 32], FormatError> {
        Ok(Sha256::digest(self.to_canonical_bytes()?).into())
    }

    /// Lowercase hex form of [`Self::header_hash`].
    pub fn header_hash_hex(&self) -> Result<String, FormatError> {
        Ok(hex::encode(self.header_hash()?))
    }

    /// Check magic, format version, and field encodings.
    pub fn validate(&self) -> Result<(), FormatError> {
        if self.magic != MAGIC {
            return Err(FormatError::BadMagic);
        }
        if self.format != FORMAT_VERSION {
            return Err(FormatError::BadFormat(self.format));
        }
        validate_hex_id("account_id", &self.account_id)?;
        validate_hex_id("vault_id", &self.vault_id)?;
        if let Some(prev) = &self.prev {
            if prev.len() != HEX_HASH_LEN || !is_lower_hex(prev) {
                return Err(FormatError::InvalidLength(format!(
                    "prev must be {HEX_HASH_LEN} lowercase hex chars"
                )));
            }
        }
        Ok(())
    }
}

/// Full v1 vault container. Field order here is the wire order and must not be
/// changed without bumping the container format version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultContainer {
    /// Magic string; must equal [`MAGIC`].
    pub magic: String,
    /// Container format version; must equal [`FORMAT_VERSION`].
    pub format: u32,
    /// Account identifier (32 lowercase hex chars).
    pub account_id: String,
    /// Vault identifier (32 lowercase hex chars).
    pub vault_id: String,
    /// Monotonic version sequence number (starts at 1).
    pub seq: u64,
    /// Previous payload ciphertext SHA-256, or `null` for the first version.
    pub prev: Option<String>,
    /// Argon2id parameters bound into the header hash.
    pub kdf: KdfParams,
    /// Wrapped vault key.
    pub key_wrap: KeyWrap,
    /// Encrypted vault payload.
    pub payload: PayloadBlob,
}

impl VaultContainer {
    /// Construct a container from its header plus wrapped key and payload.
    pub fn new(header: ContainerHeader, key_wrap: KeyWrap, payload: PayloadBlob) -> Self {
        Self {
            magic: header.magic,
            format: header.format,
            account_id: header.account_id,
            vault_id: header.vault_id,
            seq: header.seq,
            prev: header.prev,
            kdf: header.kdf,
            key_wrap,
            payload,
        }
    }

    /// Borrow the header fields as a [`ContainerHeader`].
    pub fn header(&self) -> ContainerHeader {
        ContainerHeader {
            magic: self.magic.clone(),
            format: self.format,
            account_id: self.account_id.clone(),
            vault_id: self.vault_id.clone(),
            seq: self.seq,
            prev: self.prev.clone(),
            kdf: self.kdf.clone(),
        }
    }

    /// Validate header fields (magic, format, id/prev encodings).
    pub fn validate_header(&self) -> Result<(), FormatError> {
        self.header().validate()
    }

    /// Canonical compact JSON bytes of the whole container (no trailing newline).
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, FormatError> {
        serde_json::to_vec(self).map_err(|e| FormatError::InvalidJson(e.to_string()))
    }

    /// `header_hash` of this container's header fields (see [`ContainerHeader::header_hash`]).
    pub fn header_hash(&self) -> Result<[u8; 32], FormatError> {
        self.header().header_hash()
    }

    /// Lowercase hex form of [`Self::header_hash`].
    pub fn header_hash_hex(&self) -> Result<String, FormatError> {
        Ok(hex::encode(self.header_hash()?))
    }

    /// `payload_hash` of the encrypted payload (SHA-256 of payload ciphertext bytes).
    pub fn payload_hash(&self) -> [u8; 32] {
        self.payload.payload_hash()
    }

    /// Lowercase hex form of [`Self::payload_hash`].
    pub fn payload_hash_hex(&self) -> String {
        self.payload.payload_hash_hex()
    }

    /// `rev` of this container: SHA-256 of the canonical container file bytes.
    pub fn rev(&self) -> Result<[u8; 32], FormatError> {
        Ok(container_rev(&self.to_canonical_bytes()?))
    }

    /// Lowercase hex form of [`Self::rev`].
    pub fn rev_hex(&self) -> Result<String, FormatError> {
        Ok(hex::encode(self.rev()?))
    }
}

/// `rev` (raw): SHA-256 of the entire container file bytes as stored/transferred.
pub fn container_rev(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// `rev` (lowercase hex): SHA-256 of the entire container file bytes.
pub fn container_rev_hex(bytes: &[u8]) -> String {
    hex::encode(container_rev(bytes))
}

/// Seal a vault payload into a new v1 container.
///
/// Steps: build and validate the header → compute `header_hash` → generate a
/// fresh random Vault Key (VK) → wrap VK under `ak` (AEAD AAD = `header_hash`)
/// → serialize `vault` as compact JSON → seal it under VK (same AAD) →
/// assemble. The VK is zeroized on drop.
///
/// `kdf` is stored in the header (and therefore covered by `header_hash`);
/// callers must validate it with [`KdfParams::validate`] before sealing.
///
/// `prev` is the previous container's `payload_hash` (hex), or `None` for the
/// first version.
pub fn seal(
    ak: &SymKey,
    kdf: &KdfParams,
    vault: &Vault,
    seq: u64,
    prev: Option<&str>,
) -> Result<VaultContainer, FormatError> {
    vault
        .validate()
        .map_err(|e| FormatError::BadPayload(format!("vault validation failed: {e}")))?;
    let header = ContainerHeader::new(
        vault.account_id.clone(),
        vault.id.clone(),
        seq,
        prev.map(str::to_string),
        kdf.clone(),
    );
    header.validate()?;
    let header_hash = header.header_hash()?;

    let vk = SymKey::random()
        .map_err(|e| FormatError::BadKeyWrap(format!("vault key generation failed: {e}")))?;
    let wrapped = wrap_key(ak, &vk, &header_hash)
        .map_err(|e| FormatError::BadKeyWrap(format!("vault key wrap failed: {e}")))?;

    let plaintext =
        serde_json::to_vec(vault).map_err(|e| FormatError::InvalidJson(e.to_string()))?;
    let sealed_payload = aead_seal(&vk, &plaintext, &header_hash)
        .map_err(|e| FormatError::BadPayload(format!("payload seal failed: {e}")))?;

    Ok(VaultContainer::new(
        header,
        KeyWrap::from_sealed(&wrapped),
        PayloadBlob::from_sealed(&sealed_payload),
    ))
}

/// Deterministic sealing for fixtures and known-answer tests only.
///
/// Identical inputs (including the injected VK and nonces) always produce the
/// same container bytes. **Never use this for real data**: repeated nonces under
/// the same key destroy AEAD confidentiality. Production code must use [`seal`].
#[doc(hidden)]
#[allow(clippy::too_many_arguments)] // fixture-only API: explicit VK + nonces keep test vectors obvious
pub fn seal_deterministic(
    ak: &SymKey,
    kdf: &KdfParams,
    vault: &Vault,
    seq: u64,
    prev: Option<&str>,
    vk: &SymKey,
    wrap_nonce: &[u8; NONCE_LEN],
    payload_nonce: &[u8; NONCE_LEN],
) -> Result<VaultContainer, FormatError> {
    vault
        .validate()
        .map_err(|e| FormatError::BadPayload(format!("vault validation failed: {e}")))?;
    let header = ContainerHeader::new(
        vault.account_id.clone(),
        vault.id.clone(),
        seq,
        prev.map(str::to_string),
        kdf.clone(),
    );
    header.validate()?;
    let header_hash = header.header_hash()?;

    let wrapped = crate::crypto::aead::seal_with_nonce(ak, wrap_nonce, vk.expose(), &header_hash)
        .map_err(|e| FormatError::BadKeyWrap(format!("vault key wrap failed: {e}")))?;
    let plaintext =
        serde_json::to_vec(vault).map_err(|e| FormatError::InvalidJson(e.to_string()))?;
    let sealed_payload =
        crate::crypto::aead::seal_with_nonce(vk, payload_nonce, &plaintext, &header_hash)
            .map_err(|e| FormatError::BadPayload(format!("payload seal failed: {e}")))?;

    Ok(VaultContainer::new(
        header,
        KeyWrap::from_sealed(&wrapped),
        PayloadBlob::from_sealed(&sealed_payload),
    ))
}

/// Decrypt a container's payload back to plaintext bytes using `ak`.
///
/// This is the low-level half of `open` (T2.2b): it validates the header,
/// unwraps the VK with `header_hash` as AAD, and opens the payload with the
/// same AAD. It does not parse the payload JSON or compare ids yet.
pub fn decrypt_payload(ak: &SymKey, container: &VaultContainer) -> Result<Vec<u8>, FormatError> {
    container.validate_header()?;
    let header_hash = container.header_hash()?;
    let vk = unwrap_key(ak, &container.key_wrap.to_sealed(), &header_hash)
        .map_err(|e| FormatError::BadKeyWrap(e.to_string()))?;
    open_sealed(&vk, &container.payload.to_sealed(), &header_hash)
        .map_err(|e| FormatError::BadPayload(e.to_string()))
}

/// Result of successfully opening a container with [`open`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedContainer {
    /// Decrypted, validated vault payload.
    pub vault: Vault,
    /// Container sequence number (`seq`).
    pub seq: u64,
    /// Previous version's `payload_hash` (hex), or `None` for the first version.
    pub prev: Option<String>,
    /// `payload_hash` of this container (lowercase hex, SHA-256 of payload ciphertext).
    pub payload_hash: String,
    /// `rev` of this container (lowercase hex, SHA-256 of the whole file bytes).
    pub rev: String,
}

/// Strictly parse, decrypt and validate a container with account key `ak`.
///
/// Steps: strict canonical parse + header validation → `rev`/`header_hash` →
/// unwrap VK with `header_hash` AAD → decrypt payload with same AAD → strict
/// parse of the vault payload JSON → verify `schema`, `vault_id` and
/// `account_id`. The intermediate plaintext buffer is zeroized.
pub fn open(ak: &SymKey, bytes: &[u8]) -> Result<OpenedContainer, FormatError> {
    let container = parse_container(bytes)?;
    let rev = container_rev_hex(bytes);

    let mut plaintext = decrypt_payload(ak, &container)?;
    let parsed = serde_json::from_slice::<Vault>(&plaintext);
    plaintext.zeroize();
    let vault =
        parsed.map_err(|e| FormatError::BadPayload(format!("invalid vault payload: {e}")))?;

    if vault.schema != VAULT_SCHEMA_VERSION {
        return Err(FormatError::BadPayload(format!(
            "unsupported vault schema version: {}",
            vault.schema
        )));
    }
    vault
        .validate()
        .map_err(|e| FormatError::BadPayload(format!("vault validation failed: {e}")))?;
    if vault.id != container.vault_id || vault.account_id != container.account_id {
        return Err(FormatError::BadPayload(
            "vault id/account_id does not match container header".into(),
        ));
    }

    Ok(OpenedContainer {
        vault,
        seq: container.seq,
        prev: container.prev.clone(),
        payload_hash: container.payload_hash_hex(),
        rev,
    })
}

/// Strictly parse and validate canonical v1 container bytes.
///
/// Rejects unknown fields, unknown enum variants, trailing bytes, and any
/// non-canonical encoding (extra whitespace or different field order).
pub fn parse_container(bytes: &[u8]) -> Result<VaultContainer, FormatError> {
    let container: VaultContainer =
        serde_json::from_slice(bytes).map_err(|e| FormatError::InvalidJson(e.to_string()))?;
    container.validate_header()?;
    let canonical = container.to_canonical_bytes()?;
    if canonical != bytes {
        return Err(FormatError::InvalidJson(
            "non-canonical container encoding".into(),
        ));
    }
    Ok(container)
}

fn validate_hex_id(field: &str, value: &str) -> Result<(), FormatError> {
    if value.len() != HEX_ACCOUNT_ID_LEN || !is_lower_hex(value) {
        return Err(FormatError::InvalidLength(format!(
            "{field} must be {HEX_ACCOUNT_ID_LEN} lowercase hex chars"
        )));
    }
    Ok(())
}

fn is_lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{KdfParams, DEFAULT_P, DEFAULT_T, SALT_LEN};
    use crate::vault::{Category, Field, FieldKind, Item, Vault};

    fn sample_account() -> String {
        "00112233445566778899aabbccddeeff".to_string()
    }

    fn sample_vault_id() -> String {
        "ffeeddccbbaa99887766554433221100".to_string()
    }

    fn sample_kdf() -> KdfParams {
        KdfParams::new(65_536, DEFAULT_T, DEFAULT_P, [0xAB; SALT_LEN])
    }

    fn sample_vault_payload() -> Vault {
        let mut vault = Vault::new(
            sample_vault_id(),
            sample_account(),
            "Personal",
            1_700_000_000,
        );
        let mut item = Item::new("item-1", "Example", Category::Login, 1_700_000_001);
        item.fields = vec![
            Field::new("f-user", FieldKind::Text, "Username", "alice"),
            Field::new(
                "f-pass",
                FieldKind::Password,
                "Password",
                "not-a-real-secret",
            ),
        ];
        item.tags = vec!["work".into()];
        vault.items.push(item);
        vault.updated_at = 1_700_000_001;
        vault
    }

    fn sample_header() -> ContainerHeader {
        ContainerHeader::new(sample_account(), sample_vault_id(), 1, None, sample_kdf())
    }

    fn sample_container() -> VaultContainer {
        VaultContainer::new(
            sample_header(),
            KeyWrap {
                nonce: [0x11; NONCE_LEN],
                ciphertext: vec![0x22; 48],
            },
            PayloadBlob {
                nonce: [0x33; NONCE_LEN],
                ciphertext: vec![0x44; 70],
            },
        )
    }

    #[test]
    fn canonical_json_has_fixed_field_order_and_no_whitespace() {
        let container = sample_container();
        let json = String::from_utf8(container.to_canonical_bytes().unwrap()).unwrap();

        let expected = format!(
            concat!(
                r#"{{"magic":"PWCK","format":1,"#,
                r#""account_id":"00112233445566778899aabbccddeeff","#,
                r#""vault_id":"ffeeddccbbaa99887766554433221100","#,
                r#""seq":1,"prev":null,"#,
                r#""kdf":{{"m_kib":65536,"t":3,"p":4,"salt":"abababababababababababababababab"}},"#,
                r#""key_wrap":{{"nonce":"{kw_nonce}","ciphertext":"{kw}"}},"#,
                r#""payload":{{"nonce":"{payload_nonce}","ciphertext":"{payload}"}}}}"#,
            ),
            kw_nonce = "11".repeat(NONCE_LEN),
            kw = "22".repeat(48),
            payload_nonce = "33".repeat(NONCE_LEN),
            payload = "44".repeat(70),
        );
        assert_eq!(json, expected);
        assert!(!json.contains(' '));
        assert!(!json.contains('\n'));
        assert!(json.ends_with('}'));
    }

    #[test]
    fn header_canonical_bytes_cover_first_seven_fields() {
        let header = sample_header();
        let json = String::from_utf8(header.to_canonical_bytes().unwrap()).unwrap();
        let expected = concat!(
            r#"{"magic":"PWCK","format":1,"#,
            r#""account_id":"00112233445566778899aabbccddeeff","#,
            r#""vault_id":"ffeeddccbbaa99887766554433221100","#,
            r#""seq":1,"prev":null,"#,
            r#""kdf":{"m_kib":65536,"t":3,"p":4,"salt":"abababababababababababababababab"}}"#,
        );
        assert_eq!(json, expected);
        assert!(!json.contains("key_wrap"));
        assert!(!json.contains("payload"));
    }

    #[test]
    fn canonical_round_trip_parse() {
        let container = sample_container();
        let bytes = container.to_canonical_bytes().unwrap();
        let parsed = parse_container(&bytes).unwrap();
        assert_eq!(parsed, container);
        assert_eq!(parsed.header(), sample_header());
        assert_eq!(
            parsed.to_canonical_bytes().unwrap(),
            bytes,
            "re-encoding must be byte-identical"
        );
    }

    #[test]
    fn parse_rejects_unknown_fields() {
        let container = sample_container();
        let json = String::from_utf8(container.to_canonical_bytes().unwrap()).unwrap();

        let top_level = json.replace(r#""seq":1"#, r#""seq":1,"future":true"#);
        let err = parse_container(top_level.as_bytes()).unwrap_err();
        assert!(matches!(err, FormatError::InvalidJson(_)), "{err}");

        let kdf_extra = json.replace(r#""p":4"#, r#""p":4,"future":0"#);
        let err = parse_container(kdf_extra.as_bytes()).unwrap_err();
        assert!(matches!(err, FormatError::InvalidJson(_)), "{err}");

        let key_wrap_extra = json.replace(
            r#""key_wrap":{"nonce""#,
            r#""key_wrap":{"future":0,"nonce""#,
        );
        let err = parse_container(key_wrap_extra.as_bytes()).unwrap_err();
        assert!(matches!(err, FormatError::InvalidJson(_)), "{err}");
    }

    #[test]
    fn parse_rejects_trailing_bytes_and_truncation() {
        let container = sample_container();
        let bytes = container.to_canonical_bytes().unwrap();

        let mut with_newline = bytes.clone();
        with_newline.push(b'\n');
        assert!(matches!(
            parse_container(&with_newline),
            Err(FormatError::InvalidJson(_))
        ));

        let mut trailing_garbage = bytes.clone();
        trailing_garbage.extend_from_slice(b"{}");
        assert!(matches!(
            parse_container(&trailing_garbage),
            Err(FormatError::InvalidJson(_))
        ));

        assert!(matches!(
            parse_container(&bytes[..bytes.len() - 1]),
            Err(FormatError::InvalidJson(_))
        ));
        assert!(matches!(
            parse_container(b""),
            Err(FormatError::InvalidJson(_))
        ));
    }

    #[test]
    fn parse_rejects_non_canonical_json() {
        let container = sample_container();
        let json = String::from_utf8(container.to_canonical_bytes().unwrap()).unwrap();

        // extra whitespace after a colon
        let spaced = json.replace(r#""magic":"PWCK""#, r#""magic": "PWCK""#);
        assert!(matches!(
            parse_container(spaced.as_bytes()),
            Err(FormatError::InvalidJson(_))
        ));

        // pretty-printed with newlines/indentation
        let pretty = serde_json::to_string_pretty(&container).unwrap();
        assert!(matches!(
            parse_container(pretty.as_bytes()),
            Err(FormatError::InvalidJson(_))
        ));

        // different field order
        let reordered = json.replace(
            r#"{"magic":"PWCK","format":1,"account_id":"00112233445566778899aabbccddeeff""#,
            r#"{"format":1,"magic":"PWCK","account_id":"00112233445566778899aabbccddeeff""#,
        );
        assert!(matches!(
            parse_container(reordered.as_bytes()),
            Err(FormatError::InvalidJson(_))
        ));
    }

    #[test]
    fn validate_header_errors() {
        let mut header = sample_header();
        header.magic = "PCAS".into();
        assert_eq!(header.validate(), Err(FormatError::BadMagic));

        let mut header = sample_header();
        header.format = 2;
        assert_eq!(header.validate(), Err(FormatError::BadFormat(2)));

        let mut header = sample_header();
        header.account_id = "not-hex".into();
        assert!(matches!(
            header.validate(),
            Err(FormatError::InvalidLength(_))
        ));

        let mut header = sample_header();
        header.vault_id = "A".repeat(32);
        assert!(matches!(
            header.validate(),
            Err(FormatError::InvalidLength(_))
        ));

        let mut header = sample_header();
        header.prev = Some("ab".repeat(31));
        assert!(matches!(
            header.validate(),
            Err(FormatError::InvalidLength(_))
        ));

        let mut header = sample_header();
        header.prev = Some("ab".repeat(32));
        assert_eq!(header.validate(), Ok(()));
    }

    #[test]
    fn parse_maps_bad_magic_and_bad_format() {
        let container = sample_container();
        let json = String::from_utf8(container.to_canonical_bytes().unwrap()).unwrap();

        let bad_magic = json.replace(r#""magic":"PWCK""#, r#""magic":"PCAS""#);
        assert_eq!(
            parse_container(bad_magic.as_bytes()),
            Err(FormatError::BadMagic)
        );

        let bad_format = json.replace(r#""format":1"#, r#""format":2"#);
        assert_eq!(
            parse_container(bad_format.as_bytes()),
            Err(FormatError::BadFormat(2))
        );
    }

    #[test]
    fn header_hash_fixed_vector() {
        let header = sample_header();
        assert_eq!(header.seq, 1);
        assert_eq!(header.prev, None);
        assert_eq!(
            header.header_hash_hex().unwrap(),
            "921cf21925298e395e33fa15914838c884a31010456a223b690513d232bfa060"
        );
        assert_eq!(
            header.header_hash().unwrap(),
            container_rev(header.to_canonical_bytes().unwrap().as_slice())
        );
    }

    #[test]
    fn header_hash_changes_with_every_header_field() {
        let base = sample_header();
        let base_hash = base.header_hash().unwrap();

        let mut seq = base.clone();
        seq.seq += 1;
        assert_ne!(seq.header_hash().unwrap(), base_hash);

        let mut prev = base.clone();
        prev.prev = Some("ab".repeat(32));
        assert_ne!(prev.header_hash().unwrap(), base_hash);

        let mut account = base.clone();
        account.account_id = "00000000000000000000000000000000".into();
        assert_ne!(account.header_hash().unwrap(), base_hash);

        let mut vault = base.clone();
        vault.vault_id = "00000000000000000000000000000000".into();
        assert_ne!(vault.header_hash().unwrap(), base_hash);

        let mut kdf = base.clone();
        kdf.kdf.m_kib += 1;
        assert_ne!(kdf.header_hash().unwrap(), base_hash);

        let mut kdf_salt = base.clone();
        kdf_salt.kdf.salt[0] ^= 0x01;
        assert_ne!(kdf_salt.header_hash().unwrap(), base_hash);

        let mut magic = base.clone();
        magic.magic = "XCWP".into();
        assert_ne!(magic.header_hash().unwrap(), base_hash);

        let mut format = base.clone();
        format.format = 2;
        assert_ne!(format.header_hash().unwrap(), base_hash);
    }

    #[test]
    fn payload_hash_fixed_vector_and_field_sensitivity() {
        let blob = PayloadBlob {
            nonce: [0x33; NONCE_LEN],
            ciphertext: vec![0x44; 70],
        };
        assert_eq!(
            blob.payload_hash_hex(),
            "288ee68caf2301bbf6eee2e5ec088d579a9210ad37196fefeac3d7f2cec02266"
        );

        // nonce is not part of payload_hash
        let mut other_nonce = blob.clone();
        other_nonce.nonce = [0x99; NONCE_LEN];
        assert_eq!(other_nonce.payload_hash(), blob.payload_hash());

        // ciphertext byte change alters the hash
        let mut flipped = blob.clone();
        flipped.ciphertext[0] ^= 0x01;
        assert_ne!(flipped.payload_hash(), blob.payload_hash());

        // truncation alters the hash
        let mut truncated = blob.clone();
        truncated.ciphertext.pop();
        assert_ne!(truncated.payload_hash(), blob.payload_hash());
    }

    #[test]
    fn container_hash_accessors_agree() {
        let container = sample_container();
        assert_eq!(
            container.header_hash_hex().unwrap(),
            container.header().header_hash_hex().unwrap()
        );
        assert_eq!(
            container.payload_hash_hex(),
            container.payload.payload_hash_hex()
        );
    }

    #[test]
    fn rev_fixed_vector_is_sha256_of_whole_file_bytes() {
        let container = sample_container();
        let bytes = container.to_canonical_bytes().unwrap();
        assert_eq!(bytes.len(), 628);
        assert_eq!(
            container_rev_hex(&bytes),
            "93bba5acacbfdc0da11321e5e2f4019c357ea62f68de40c52277c582a6480bf4"
        );
        assert_eq!(container.rev_hex().unwrap(), container_rev_hex(&bytes));

        // Any byte change in the serialized file changes rev, even a harmless-looking one.
        let mut changed = bytes.clone();
        changed.push(b' ');
        assert_ne!(container_rev(&changed), container_rev(&bytes));
    }

    #[test]
    fn prev_semantics_link_to_previous_payload_hash() {
        let previous = sample_container();
        let prev_hash = previous.payload_hash_hex();
        let mut next = sample_container();
        next.seq = 2;
        next.prev = Some(prev_hash.clone());

        let next_bytes = next.to_canonical_bytes().unwrap();
        let parsed = parse_container(&next_bytes).unwrap();
        assert_eq!(parsed.seq, 2);
        assert_eq!(parsed.prev.as_deref(), Some(prev_hash.as_str()));
        // The prev field participates in header_hash.
        assert_ne!(parsed.header_hash(), previous.header_hash());
        // First version has prev = null.
        assert_eq!(previous.prev, None);
    }

    #[test]
    fn prev_some_round_trips() {
        let header = ContainerHeader::new(
            sample_account(),
            sample_vault_id(),
            2,
            Some("cd".repeat(32)),
            sample_kdf(),
        );
        let container = VaultContainer::new(
            header.clone(),
            KeyWrap {
                nonce: [0u8; NONCE_LEN],
                ciphertext: vec![1; 48],
            },
            PayloadBlob {
                nonce: [0u8; NONCE_LEN],
                ciphertext: vec![2; 16],
            },
        );
        let bytes = container.to_canonical_bytes().unwrap();
        let parsed = parse_container(&bytes).unwrap();
        assert_eq!(parsed.seq, 2);
        assert_eq!(parsed.prev, Some("cd".repeat(32)));
        assert_eq!(parsed.header(), header);
    }

    #[test]
    fn key_wrap_and_payload_blob_hex_round_trip() {
        let (nonce, ciphertext) = ([7u8; NONCE_LEN], vec![9u8; 48]);
        let kw = KeyWrap { nonce, ciphertext };
        let json = serde_json::to_string(&kw).unwrap();
        let back: KeyWrap = serde_json::from_str(&json).unwrap();
        assert_eq!(back, kw);
        assert_eq!(back.to_sealed().nonce(), &nonce);
        assert_eq!(back.to_sealed().ciphertext(), kw.ciphertext.as_slice());
        assert_eq!(KeyWrap::from_sealed(&back.to_sealed()), kw);

        let pb = PayloadBlob {
            nonce: [8u8; NONCE_LEN],
            ciphertext: vec![10u8; 32],
        };
        let json = serde_json::to_string(&pb).unwrap();
        let back: PayloadBlob = serde_json::from_str(&json).unwrap();
        assert_eq!(back, pb);
        assert_eq!(PayloadBlob::from_sealed(&back.to_sealed()), pb);

        // wrong nonce length rejected
        let bad = json.replace(&"08".repeat(24), &"08".repeat(23));
        assert!(serde_json::from_str::<PayloadBlob>(&bad).is_err());
    }

    #[test]
    fn seal_produces_valid_container_and_decrypts_back_to_vault() {
        let ak = SymKey::random().unwrap();
        let kdf = sample_kdf();
        let vault = sample_vault_payload();

        let container = seal(&ak, &kdf, &vault, 1, None).unwrap();
        assert_eq!(container.magic, MAGIC);
        assert_eq!(container.format, FORMAT_VERSION);
        assert_eq!(container.account_id, vault.account_id);
        assert_eq!(container.vault_id, vault.id);
        assert_eq!(container.seq, 1);
        assert_eq!(container.prev, None);
        assert_eq!(container.kdf, kdf);
        assert_eq!(container.key_wrap.ciphertext.len(), 32 + 16);
        assert_eq!(container.header(), {
            let mut h = ContainerHeader::new(
                vault.account_id.clone(),
                vault.id.clone(),
                1,
                None,
                kdf.clone(),
            );
            h.magic = MAGIC.into();
            h.format = FORMAT_VERSION;
            h
        });

        // Canonical serialization parses strictly back to the same container.
        let bytes = container.to_canonical_bytes().unwrap();
        assert_eq!(parse_container(&bytes).unwrap(), container);

        // Manually verify the crypto layering: VK unwrap uses header_hash as AAD.
        let header_hash = container.header_hash().unwrap();
        let vk = unwrap_key(&ak, &container.key_wrap.to_sealed(), &header_hash).unwrap();
        let plaintext = open_sealed(&vk, &container.payload.to_sealed(), &header_hash).unwrap();
        let opened: Vault = serde_json::from_slice(&plaintext).unwrap();
        assert_eq!(opened, vault);

        // The convenience helper does the same.
        let helper_plain = decrypt_payload(&ak, &container).unwrap();
        assert_eq!(helper_plain, plaintext);
        assert_eq!(
            serde_json::from_slice::<Vault>(&helper_plain).unwrap(),
            vault
        );
    }

    #[test]
    fn seal_uses_fresh_random_vk_and_nonces_each_call() {
        let ak = SymKey::random().unwrap();
        let kdf = sample_kdf();
        let vault = sample_vault_payload();

        let first = seal(&ak, &kdf, &vault, 1, None).unwrap();
        let second = seal(&ak, &kdf, &vault, 1, None).unwrap();

        assert_eq!(first.header_hash().unwrap(), second.header_hash().unwrap());
        assert_ne!(first.key_wrap, second.key_wrap);
        assert_ne!(first.payload, second.payload);
        assert_ne!(first.key_wrap.nonce, second.key_wrap.nonce);
        assert_ne!(first.payload.nonce, second.payload.nonce);
        assert_ne!(
            first.payload_hash(),
            second.payload_hash(),
            "fresh VK/nonce must change payload ciphertext"
        );
        // Both still decrypt to the same vault under the same AK.
        assert_eq!(
            decrypt_payload(&ak, &first).unwrap(),
            decrypt_payload(&ak, &second).unwrap()
        );
    }

    #[test]
    fn seal_records_prev_payload_hash_for_next_version() {
        let ak = SymKey::random().unwrap();
        let kdf = sample_kdf();
        let mut vault = sample_vault_payload();

        let v1 = seal(&ak, &kdf, &vault, 1, None).unwrap();
        let prev = v1.payload_hash_hex();

        vault.items[0].title = "Example v2".into();
        vault.updated_at += 1;
        let v2 = seal(&ak, &kdf, &vault, 2, Some(&prev)).unwrap();
        assert_eq!(v2.seq, 2);
        assert_eq!(v2.prev.as_deref(), Some(prev.as_str()));
        assert_ne!(v2.header_hash().unwrap(), v1.header_hash().unwrap());
        assert_eq!(
            serde_json::from_slice::<Vault>(&decrypt_payload(&ak, &v2).unwrap()).unwrap(),
            vault
        );
    }

    #[test]
    fn sealed_container_rejects_wrong_ak_header_tamper_and_payload_tamper() {
        let ak = SymKey::random().unwrap();
        let kdf = sample_kdf();
        let vault = sample_vault_payload();
        let container = seal(&ak, &kdf, &vault, 1, None).unwrap();

        // Wrong AK fails at VK unwrap.
        let other_ak = SymKey::random().unwrap();
        assert!(matches!(
            decrypt_payload(&other_ak, &container),
            Err(FormatError::BadKeyWrap(_))
        ));

        // Tampering any header field breaks the header_hash AAD → BadKeyWrap.
        let mut seq_changed = container.clone();
        seq_changed.seq += 1;
        assert!(matches!(
            decrypt_payload(&ak, &seq_changed),
            Err(FormatError::BadKeyWrap(_))
        ));
        let mut kdf_changed = container.clone();
        kdf_changed.kdf.m_kib += 1;
        assert!(matches!(
            decrypt_payload(&ak, &kdf_changed),
            Err(FormatError::BadKeyWrap(_))
        ));

        // Tampering key_wrap ciphertext fails unwrap.
        let mut kw_tampered = container.clone();
        kw_tampered.key_wrap.ciphertext[0] ^= 0x01;
        assert!(matches!(
            decrypt_payload(&ak, &kw_tampered),
            Err(FormatError::BadKeyWrap(_))
        ));

        // Tampering payload ciphertext fails payload open.
        let mut payload_tampered = container.clone();
        payload_tampered.payload.ciphertext[0] ^= 0x01;
        assert!(matches!(
            decrypt_payload(&ak, &payload_tampered),
            Err(FormatError::BadPayload(_))
        ));

        // Valid container still decrypts.
        assert!(decrypt_payload(&ak, &container).is_ok());
    }

    #[test]
    fn seal_rejects_invalid_header_fields() {
        let ak = SymKey::random().unwrap();
        let kdf = sample_kdf();

        let mut bad_vault_id = sample_vault_payload();
        bad_vault_id.id = "vault-1".into();
        assert!(matches!(
            seal(&ak, &kdf, &bad_vault_id, 1, None),
            Err(FormatError::InvalidLength(_))
        ));

        let mut bad_account = sample_vault_payload();
        bad_account.account_id = "not-hex".into();
        assert!(matches!(
            seal(&ak, &kdf, &bad_account, 1, None),
            Err(FormatError::InvalidLength(_))
        ));

        let vault = sample_vault_payload();
        assert!(matches!(
            seal(&ak, &kdf, &vault, 1, Some("short")),
            Err(FormatError::InvalidLength(_))
        ));
    }

    #[test]
    fn seal_accepts_empty_vault() {
        let ak = SymKey::random().unwrap();
        let kdf = sample_kdf();
        let vault = Vault::new(sample_vault_id(), sample_account(), "Empty", 42);
        let container = seal(&ak, &kdf, &vault, 1, None).unwrap();
        let opened: Vault =
            serde_json::from_slice(&decrypt_payload(&ak, &container).unwrap()).unwrap();
        assert_eq!(opened, vault);
    }

    fn seal_raw(ak: &SymKey, header: ContainerHeader, payload_plaintext: &[u8]) -> VaultContainer {
        let header_hash = header.header_hash().unwrap();
        let vk = SymKey::random().unwrap();
        let kw = KeyWrap::from_sealed(&wrap_key(ak, &vk, &header_hash).unwrap());
        let payload =
            PayloadBlob::from_sealed(&aead_seal(&vk, payload_plaintext, &header_hash).unwrap());
        VaultContainer::new(header, kw, payload)
    }

    fn seal_header_plus_vault(
        ak: &SymKey,
        header: ContainerHeader,
        vault: &Vault,
    ) -> VaultContainer {
        seal_raw(ak, header, &serde_json::to_vec(vault).unwrap())
    }

    #[test]
    fn open_round_trip_returns_vault_and_metadata() {
        let ak = SymKey::random().unwrap();
        let kdf = sample_kdf();
        let vault = sample_vault_payload();
        let container = seal(&ak, &kdf, &vault, 1, None).unwrap();
        let bytes = container.to_canonical_bytes().unwrap();

        let opened = open(&ak, &bytes).unwrap();
        assert_eq!(opened.vault, vault);
        assert_eq!(opened.seq, 1);
        assert_eq!(opened.prev, None);
        assert_eq!(opened.payload_hash, container.payload_hash_hex());
        assert_eq!(opened.rev, container_rev_hex(&bytes));
        assert_eq!(opened.rev, container.rev_hex().unwrap());
    }

    #[test]
    fn open_reports_prev_for_second_version() {
        let ak = SymKey::random().unwrap();
        let kdf = sample_kdf();
        let vault = sample_vault_payload();

        let v1 = seal(&ak, &kdf, &vault, 1, None).unwrap();
        let opened_v1 = open(&ak, &v1.to_canonical_bytes().unwrap()).unwrap();
        let v2 = seal(&ak, &kdf, &vault, 2, Some(&opened_v1.payload_hash)).unwrap();
        let opened_v2 = open(&ak, &v2.to_canonical_bytes().unwrap()).unwrap();
        assert_eq!(opened_v2.seq, 2);
        assert_eq!(
            opened_v2.prev.as_deref(),
            Some(opened_v1.payload_hash.as_str())
        );
        assert_ne!(opened_v1.rev, opened_v2.rev);
    }

    #[test]
    fn open_rejects_wrong_account_key() {
        let ak = SymKey::random().unwrap();
        let container = seal(&ak, &sample_kdf(), &sample_vault_payload(), 1, None).unwrap();
        let bytes = container.to_canonical_bytes().unwrap();

        let other = SymKey::random().unwrap();
        assert!(matches!(
            open(&other, &bytes),
            Err(FormatError::BadKeyWrap(_))
        ));
    }

    #[test]
    fn open_rejects_header_and_ciphertext_tampering() {
        let ak = SymKey::random().unwrap();
        let container = seal(&ak, &sample_kdf(), &sample_vault_payload(), 1, None).unwrap();
        let valid_bytes = container.to_canonical_bytes().unwrap();
        assert!(open(&ak, &valid_bytes).is_ok());

        // Header field mutation breaks header_hash AAD.
        for mutate in [
            (|c: &mut VaultContainer| c.seq += 1) as fn(&mut VaultContainer),
            |c: &mut VaultContainer| c.account_id = "00000000000000000000000000000000".into(),
            |c: &mut VaultContainer| c.vault_id = "00000000000000000000000000000000".into(),
            |c: &mut VaultContainer| c.kdf.m_kib += 1,
            |c: &mut VaultContainer| c.kdf.salt[0] ^= 0x01,
        ] {
            let mut mutated = container.clone();
            mutate(&mut mutated);
            let bytes = mutated.to_canonical_bytes().unwrap();
            assert!(
                matches!(open(&ak, &bytes), Err(FormatError::BadKeyWrap(_))),
                "header tamper must fail VK unwrap"
            );
        }

        // key_wrap ciphertext mutation fails VK unwrap.
        let mut kw = container.clone();
        kw.key_wrap.ciphertext[10] ^= 0x80;
        assert!(matches!(
            open(&ak, &kw.to_canonical_bytes().unwrap()),
            Err(FormatError::BadKeyWrap(_))
        ));

        // payload ciphertext mutation fails payload open.
        let mut pl = container.clone();
        pl.payload.ciphertext[10] ^= 0x80;
        assert!(matches!(
            open(&ak, &pl.to_canonical_bytes().unwrap()),
            Err(FormatError::BadPayload(_))
        ));

        // Truncated / trailing / non-canonical bytes fail parse.
        assert!(matches!(
            open(&ak, &valid_bytes[..valid_bytes.len() - 1]),
            Err(FormatError::InvalidJson(_))
        ));
        let mut with_nl = valid_bytes.clone();
        with_nl.push(b'\n');
        assert!(matches!(
            open(&ak, &with_nl),
            Err(FormatError::InvalidJson(_))
        ));

        // Magic / format tamper.
        let json = String::from_utf8(valid_bytes.clone()).unwrap();
        let bad_magic = json.replace(r#""magic":"PWCK""#, r#""magic":"PCAS""#);
        assert_eq!(open(&ak, bad_magic.as_bytes()), Err(FormatError::BadMagic));
        let bad_format = json.replace(r#""format":1"#, r#""format":9"#);
        assert_eq!(
            open(&ak, bad_format.as_bytes()),
            Err(FormatError::BadFormat(9))
        );
    }

    #[test]
    fn open_rejects_vault_id_and_account_mismatch() {
        let ak = SymKey::random().unwrap();
        let header = sample_header();

        let mut wrong_vault_id = sample_vault_payload();
        wrong_vault_id.id = "00000000000000000000000000000001".into();
        let container = seal_header_plus_vault(&ak, header.clone(), &wrong_vault_id);
        assert!(matches!(
            open(&ak, &container.to_canonical_bytes().unwrap()),
            Err(FormatError::BadPayload(_))
        ));

        let mut wrong_account = sample_vault_payload();
        wrong_account.account_id = "00000000000000000000000000000001".into();
        let container = seal_header_plus_vault(&ak, header, &wrong_account);
        assert!(matches!(
            open(&ak, &container.to_canonical_bytes().unwrap()),
            Err(FormatError::BadPayload(_))
        ));

        // Sanity: matching ids still open.
        let container = seal_header_plus_vault(&ak, sample_header(), &sample_vault_payload());
        assert_eq!(
            open(&ak, &container.to_canonical_bytes().unwrap())
                .unwrap()
                .vault,
            sample_vault_payload()
        );
    }

    #[test]
    fn open_rejects_unsupported_schema_and_malformed_payload() {
        let ak = SymKey::random().unwrap();
        let kdf = sample_kdf();

        let mut future_vault = sample_vault_payload();
        future_vault.schema = VAULT_SCHEMA_VERSION + 1;
        let container = seal(&ak, &kdf, &future_vault, 1, None).unwrap();
        assert!(matches!(
            open(&ak, &container.to_canonical_bytes().unwrap()),
            Err(FormatError::BadPayload(_))
        ));

        // Payload JSON with unknown field is rejected strictly.
        let json = String::from_utf8(serde_json::to_vec(&sample_vault_payload()).unwrap()).unwrap();
        let with_extra = json.replace(r#""schema":1"#, r#""schema":1,"future":true"#);
        let container = seal_raw(&ak, sample_header(), with_extra.as_bytes());
        assert!(matches!(
            open(&ak, &container.to_canonical_bytes().unwrap()),
            Err(FormatError::BadPayload(_))
        ));

        // Payload that is not JSON at all.
        let container = seal_raw(&ak, sample_header(), b"not json");
        assert!(matches!(
            open(&ak, &container.to_canonical_bytes().unwrap()),
            Err(FormatError::BadPayload(_))
        ));

        // Payload JSON missing required fields.
        let container = seal_raw(&ak, sample_header(), br#"{"id":"x"}"#);
        assert!(matches!(
            open(&ak, &container.to_canonical_bytes().unwrap()),
            Err(FormatError::BadPayload(_))
        ));
    }

    #[test]
    fn seal_deterministic_is_repeatable_and_decrypts() {
        let ak = SymKey::random().unwrap();
        let kdf = sample_kdf();
        let vault = sample_vault_payload();
        let vk = SymKey::from_bytes([0x56; 32]);
        let wrap_nonce = [0x11; NONCE_LEN];
        let payload_nonce = [0x22; NONCE_LEN];

        let a = seal_deterministic(&ak, &kdf, &vault, 1, None, &vk, &wrap_nonce, &payload_nonce)
            .unwrap();
        let b = seal_deterministic(&ak, &kdf, &vault, 1, None, &vk, &wrap_nonce, &payload_nonce)
            .unwrap();
        assert_eq!(a, b);
        assert_eq!(a.key_wrap.nonce, wrap_nonce);
        assert_eq!(a.payload.nonce, payload_nonce);
        assert_eq!(
            a.to_canonical_bytes().unwrap(),
            b.to_canonical_bytes().unwrap()
        );

        let opened = open(&ak, &a.to_canonical_bytes().unwrap()).unwrap();
        assert_eq!(opened.vault, vault);

        // Different injected nonce -> different ciphertext bytes.
        let other_nonce = seal_deterministic(
            &ak,
            &kdf,
            &vault,
            1,
            None,
            &vk,
            &[0x99; NONCE_LEN],
            &payload_nonce,
        )
        .unwrap();
        assert_ne!(other_nonce, a);
        assert_eq!(
            other_nonce.header_hash().unwrap(),
            a.header_hash().unwrap(),
            "nonces are not part of header_hash"
        );

        // Deterministic sealing still validates the vault.
        let mut bad = vault.clone();
        bad.name = "n".repeat(crate::vault::MAX_VAULT_NAME_LEN + 1);
        assert!(matches!(
            seal_deterministic(&ak, &kdf, &bad, 1, None, &vk, &wrap_nonce, &payload_nonce),
            Err(FormatError::BadPayload(_))
        ));
    }
}
