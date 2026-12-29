//! Container structures, canonical JSON encoding, and strict parsing (v1).

use crate::crypto::aead::{Sealed, NONCE_LEN};
use crate::crypto::kdf::KdfParams;
use crate::format::FormatError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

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

    fn sample_account() -> String {
        "00112233445566778899aabbccddeeff".to_string()
    }

    fn sample_vault() -> String {
        "ffeeddccbbaa99887766554433221100".to_string()
    }

    fn sample_kdf() -> KdfParams {
        KdfParams::new(65_536, DEFAULT_T, DEFAULT_P, [0xAB; SALT_LEN])
    }

    fn sample_header() -> ContainerHeader {
        ContainerHeader::new(sample_account(), sample_vault(), 1, None, sample_kdf())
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
            sample_vault(),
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
}
