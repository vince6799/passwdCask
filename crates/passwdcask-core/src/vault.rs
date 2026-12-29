//! Vault payload model (the plaintext structure encrypted as the container payload).
//!
//! The payload is serialized as compact JSON and encrypted as a single AEAD
//! message under the Vault Key (see `docs/FORMAT.md`). Deserialization is
//! strict: unknown fields and unknown enum variants are rejected so that a
//! container written by a newer, incompatible version fails loudly instead of
//! silently dropping data.
//!
//! Timestamps are Unix seconds (UTC). `deleted_at` marks a tombstone used by
//! the sync merge; `conflict_of` / `conflict` mark a preserved conflicting
//! copy (see `T6.3b`).

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Current vault payload schema version written into [`Vault::schema`].
pub const VAULT_SCHEMA_VERSION: u32 = 1;

fn default_schema() -> u32 {
    VAULT_SCHEMA_VERSION
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
}

/// Maximum number of items in a vault (including tombstones).
pub const MAX_ITEMS: usize = 50_000;
/// Maximum number of fields in a single item.
pub const MAX_FIELDS_PER_ITEM: usize = 200;
/// Maximum serialized size of a single item in bytes (100 KiB).
pub const MAX_ITEM_SERIALIZED_BYTES: usize = 100 * 1024;
/// Maximum vault name length in UTF-8 bytes.
pub const MAX_VAULT_NAME_LEN: usize = 256;
/// Maximum identifier length (`vault.id`, `account_id`, `item.id`, `field.id`) in UTF-8 bytes.
pub const MAX_ID_LEN: usize = 64;
/// Maximum item title length in UTF-8 bytes.
pub const MAX_TITLE_LEN: usize = 1024;
/// Maximum item notes length in UTF-8 bytes.
pub const MAX_NOTES_LEN: usize = 16 * 1024;
/// Maximum field label length in UTF-8 bytes.
pub const MAX_FIELD_LABEL_LEN: usize = 256;
/// Maximum field value length in UTF-8 bytes.
pub const MAX_FIELD_VALUE_LEN: usize = 64 * 1024;
/// Maximum tag length in UTF-8 bytes.
pub const MAX_TAG_LEN: usize = 128;

/// Validation errors for vault payload limits (see [`Vault::validate`]).
///
/// Error messages report lengths/counts and field names only, never values.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VaultError {
    /// The vault has more than [`MAX_ITEMS`] items.
    #[error("too many items: {count} exceeds max {max}")]
    TooManyItems {
        /// Actual item count.
        count: usize,
        /// Allowed maximum.
        max: usize,
    },
    /// An item has more than [`MAX_FIELDS_PER_ITEM`] fields.
    #[error("item {item_id}: too many fields ({count} exceeds max {max})")]
    TooManyFields {
        /// Item identifier (not secret).
        item_id: String,
        /// Actual field count.
        count: usize,
        /// Allowed maximum.
        max: usize,
    },
    /// A single item serializes to more than [`MAX_ITEM_SERIALIZED_BYTES`].
    #[error("item {item_id}: serialized size {size} exceeds max {max} bytes")]
    ItemTooLarge {
        /// Item identifier (not secret).
        item_id: String,
        /// Actual serialized size in bytes.
        size: usize,
        /// Allowed maximum.
        max: usize,
    },
    /// A string exceeds its length limit (UTF-8 bytes).
    #[error("{field} too long: {len} bytes exceeds max {max}")]
    StringTooLong {
        /// Name/path of the offending field.
        field: &'static str,
        /// Actual length in UTF-8 bytes.
        len: usize,
        /// Allowed maximum.
        max: usize,
    },
    /// Serializing an item for the size check failed.
    #[error("item serialization failed: {0}")]
    Serialize(String),
}

fn check_str_len(field: &'static str, value: &str, max: usize) -> Result<(), VaultError> {
    let len = value.len();
    if len > max {
        return Err(VaultError::StringTooLong { field, len, max });
    }
    Ok(())
}

/// Built-in item categories (serialized as `snake_case`; unknown values are rejected).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// Website or app login (username + password + optional TOTP).
    #[default]
    Login,
    /// Standalone password without a login identity.
    Password,
    /// Free-form secure note.
    SecureNote,
    /// Payment card details.
    CreditCard,
    /// Personal identity record.
    Identity,
    /// API key / token / credential set.
    ApiCredential,
    /// SSH key pair and metadata.
    SshKey,
    /// Software license key and purchase details.
    SoftwareLicense,
    /// Database connection credentials.
    Database,
    /// Passkey / WebAuthn credential (reserved for v2).
    Passkey,
}

/// Kind of a [`Field`] value (serialized as `snake_case`; unknown values are rejected).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldKind {
    /// Plain text displayed as-is.
    #[default]
    Text,
    /// Hidden value (masked until explicitly revealed).
    Concealed,
    /// URL; UIs must confirm before opening.
    Url,
    /// Email address.
    Email,
    /// Phone number.
    Phone,
    /// Date value (ISO-8601 date string).
    Date,
    /// One-time password field; `value` holds an `otpauth://` URI or `key=value` pairs.
    Totp,
    /// Password value (masked like `Concealed`).
    Password,
    /// Attachment reference (file content is not stored in the payload).
    Attachment,
}

/// A single named value inside an [`Item`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Field {
    /// Stable field identifier (unique within the item).
    pub id: String,
    /// How the value should be rendered and handled.
    #[serde(default)]
    pub kind: FieldKind,
    /// Human-readable label (may be localized or user-defined).
    #[serde(default)]
    pub label: String,
    /// Field value; interpretation depends on `kind`.
    #[serde(default)]
    pub value: String,
}

impl Field {
    /// Construct a field with all fields populated.
    pub fn new(
        id: impl Into<String>,
        kind: FieldKind,
        label: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            kind,
            label: label.into(),
            value: value.into(),
        }
    }
}

/// A single vault entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Item {
    /// Stable item identifier (unique within the vault).
    pub id: String,
    /// Display title.
    pub title: String,
    /// Item category.
    #[serde(default)]
    pub category: Category,
    /// Ordered list of fields.
    #[serde(default)]
    pub fields: Vec<Field>,
    /// Free-form tags used for filtering.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Whether the item is marked as a favorite.
    #[serde(default)]
    pub favorite: bool,
    /// Free-form notes.
    #[serde(default)]
    pub notes: String,
    /// Creation time (Unix seconds, UTC).
    #[serde(default)]
    pub created_at: u64,
    /// Last modification time (Unix seconds, UTC); merge uses this for last-writer-wins.
    #[serde(default)]
    pub updated_at: u64,
    /// Tombstone timestamp (Unix seconds, UTC); `None` means the item is live.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<u64>,
    /// Identifier of the original item this copy conflicts with (sync merge marker).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_of: Option<String>,
    /// Whether this item is a preserved conflict copy (sync merge marker).
    #[serde(default, skip_serializing_if = "is_false")]
    pub conflict: bool,
}

impl Item {
    /// Construct a live item with the given creation/modification time.
    pub fn new(
        id: impl Into<String>,
        title: impl Into<String>,
        category: Category,
        now: u64,
    ) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            category,
            fields: Vec::new(),
            tags: Vec::new(),
            favorite: false,
            notes: String::new(),
            created_at: now,
            updated_at: now,
            deleted_at: None,
            conflict_of: None,
            conflict: false,
        }
    }

    /// Returns `true` when the item is a tombstone (soft-deleted).
    pub fn is_deleted(&self) -> bool {
        self.deleted_at.is_some()
    }
}

/// Vault payload encrypted inside the container payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vault {
    /// Payload schema version; must equal [`VAULT_SCHEMA_VERSION`] for this build.
    #[serde(default = "default_schema")]
    pub schema: u32,
    /// Vault identifier; must match the container `vault_id`.
    pub id: String,
    /// Account identifier; must match the container `account_id`.
    pub account_id: String,
    /// Human-readable vault name.
    pub name: String,
    /// All items, including tombstones.
    #[serde(default)]
    pub items: Vec<Item>,
    /// Creation time (Unix seconds, UTC).
    #[serde(default)]
    pub created_at: u64,
    /// Last modification time (Unix seconds, UTC).
    #[serde(default)]
    pub updated_at: u64,
}

impl Vault {
    /// Construct an empty vault with the current schema version.
    pub fn new(
        id: impl Into<String>,
        account_id: impl Into<String>,
        name: impl Into<String>,
        now: u64,
    ) -> Self {
        Self {
            schema: VAULT_SCHEMA_VERSION,
            id: id.into(),
            account_id: account_id.into(),
            name: name.into(),
            items: Vec::new(),
            created_at: now,
            updated_at: now,
        }
    }

    /// Find an item by id (including tombstones).
    pub fn item(&self, id: &str) -> Option<&Item> {
        self.items.iter().find(|item| item.id == id)
    }

    /// Find an item by id for modification.
    pub fn item_mut(&mut self, id: &str) -> Option<&mut Item> {
        self.items.iter_mut().find(|item| item.id == id)
    }

    /// Best-effort in-memory zeroization of decrypted vault contents.
    ///
    /// Zeroizes all strings/vectors that may contain user data, then clears
    /// items/fields/tags. Intended for session lock/drop (`T5.3b`); does not
    /// change on-disk data (only ciphertext is ever stored there).
    pub fn zeroize(&mut self) {
        self.id.zeroize();
        self.account_id.zeroize();
        self.name.zeroize();
        for item in &mut self.items {
            item.id.zeroize();
            item.title.zeroize();
            item.notes.zeroize();
            if let Some(conflict_of) = &mut item.conflict_of {
                conflict_of.zeroize();
            }
            item.conflict_of = None;
            for field in &mut item.fields {
                field.id.zeroize();
                field.label.zeroize();
                field.value.zeroize();
            }
            for tag in &mut item.tags {
                tag.zeroize();
            }
            item.fields.clear();
            item.tags.clear();
        }
        self.items.clear();
    }

    /// Validate structural limits (see the `MAX_*` constants).
    ///
    /// Checks (in order): item count, vault string lengths, then for each item
    /// its string lengths, field count, and serialized size. The serialized
    /// size check uses compact JSON (the same encoding stored in a container).
    pub fn validate(&self) -> Result<(), VaultError> {
        if self.items.len() > MAX_ITEMS {
            return Err(VaultError::TooManyItems {
                count: self.items.len(),
                max: MAX_ITEMS,
            });
        }
        check_str_len("vault.id", &self.id, MAX_ID_LEN)?;
        check_str_len("vault.account_id", &self.account_id, MAX_ID_LEN)?;
        check_str_len("vault.name", &self.name, MAX_VAULT_NAME_LEN)?;

        for item in &self.items {
            check_str_len("item.id", &item.id, MAX_ID_LEN)?;
            check_str_len("item.title", &item.title, MAX_TITLE_LEN)?;
            check_str_len("item.notes", &item.notes, MAX_NOTES_LEN)?;
            for tag in &item.tags {
                check_str_len("item.tag", tag, MAX_TAG_LEN)?;
            }
            if item.fields.len() > MAX_FIELDS_PER_ITEM {
                return Err(VaultError::TooManyFields {
                    item_id: item.id.clone(),
                    count: item.fields.len(),
                    max: MAX_FIELDS_PER_ITEM,
                });
            }
            for field in &item.fields {
                check_str_len("field.id", &field.id, MAX_ID_LEN)?;
                check_str_len("field.label", &field.label, MAX_FIELD_LABEL_LEN)?;
                check_str_len("field.value", &field.value, MAX_FIELD_VALUE_LEN)?;
            }
            let size = serde_json::to_vec(item)
                .map_err(|e| VaultError::Serialize(e.to_string()))?
                .len();
            if size > MAX_ITEM_SERIALIZED_BYTES {
                return Err(VaultError::ItemTooLarge {
                    item_id: item.id.clone(),
                    size,
                    max: MAX_ITEM_SERIALIZED_BYTES,
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn category_serde_names_and_default() {
        let pairs = [
            (Category::Login, "login"),
            (Category::Password, "password"),
            (Category::SecureNote, "secure_note"),
            (Category::CreditCard, "credit_card"),
            (Category::Identity, "identity"),
            (Category::ApiCredential, "api_credential"),
            (Category::SshKey, "ssh_key"),
            (Category::SoftwareLicense, "software_license"),
            (Category::Database, "database"),
            (Category::Passkey, "passkey"),
        ];
        for (variant, name) in pairs {
            assert_eq!(
                serde_json::to_string(&variant).unwrap(),
                format!("\"{name}\"")
            );
            let back: Category = serde_json::from_str(&format!("\"{name}\"")).unwrap();
            assert_eq!(back, variant);
        }
        assert_eq!(Category::default(), Category::Login);

        let err = serde_json::from_str::<Category>("\"alien\"").unwrap_err();
        assert!(err.to_string().contains("unknown variant"), "{err}");
    }

    #[test]
    fn field_kind_serde_names_and_default() {
        let pairs = [
            (FieldKind::Text, "text"),
            (FieldKind::Concealed, "concealed"),
            (FieldKind::Url, "url"),
            (FieldKind::Email, "email"),
            (FieldKind::Phone, "phone"),
            (FieldKind::Date, "date"),
            (FieldKind::Totp, "totp"),
            (FieldKind::Password, "password"),
            (FieldKind::Attachment, "attachment"),
        ];
        for (variant, name) in pairs {
            assert_eq!(
                serde_json::to_string(&variant).unwrap(),
                format!("\"{name}\"")
            );
            let back: FieldKind = serde_json::from_str(&format!("\"{name}\"")).unwrap();
            assert_eq!(back, variant);
        }
        assert_eq!(FieldKind::default(), FieldKind::Text);

        let err = serde_json::from_str::<FieldKind>("\"magic\"").unwrap_err();
        assert!(err.to_string().contains("unknown variant"), "{err}");
    }

    #[test]
    fn minimal_documents_apply_defaults() {
        let vault: Vault =
            serde_json::from_str(r#"{"id":"vault-1","account_id":"acc-1","name":"Personal"}"#)
                .unwrap();
        assert_eq!(vault.schema, VAULT_SCHEMA_VERSION);
        assert!(vault.items.is_empty());
        assert_eq!(vault.created_at, 0);
        assert_eq!(vault.updated_at, 0);

        let item: Item = serde_json::from_str(r#"{"id":"item-1","title":"Example"}"#).unwrap();
        assert_eq!(item.category, Category::Login);
        assert!(item.fields.is_empty());
        assert!(item.tags.is_empty());
        assert!(!item.favorite);
        assert!(item.notes.is_empty());
        assert_eq!(item.created_at, 0);
        assert_eq!(item.updated_at, 0);
        assert_eq!(item.deleted_at, None);
        assert_eq!(item.conflict_of, None);
        assert!(!item.conflict);
        assert!(!item.is_deleted());

        let field: Field = serde_json::from_str(r#"{"id":"f-1"}"#).unwrap();
        assert_eq!(field.kind, FieldKind::Text);
        assert!(field.label.is_empty());
        assert!(field.value.is_empty());
    }

    #[test]
    fn missing_required_fields_rejected() {
        assert!(serde_json::from_str::<Vault>(r#"{"account_id":"a","name":"n"}"#).is_err());
        assert!(serde_json::from_str::<Vault>(r#"{"id":"v","name":"n"}"#).is_err());
        assert!(serde_json::from_str::<Vault>(r#"{"id":"v","account_id":"a"}"#).is_err());
        assert!(serde_json::from_str::<Item>(r#"{"title":"t"}"#).is_err());
        assert!(serde_json::from_str::<Item>(r#"{"id":"i"}"#).is_err());
        assert!(serde_json::from_str::<Field>(r#"{"label":"l"}"#).is_err());
    }

    #[test]
    fn unknown_fields_rejected() {
        let vault_err = serde_json::from_str::<Vault>(
            r#"{"id":"v","account_id":"a","name":"n","future":true}"#,
        )
        .unwrap_err();
        assert!(
            vault_err.to_string().contains("unknown field"),
            "{vault_err}"
        );

        let item_err =
            serde_json::from_str::<Item>(r#"{"id":"i","title":"t","future":1}"#).unwrap_err();
        assert!(item_err.to_string().contains("unknown field"), "{item_err}");

        let field_err = serde_json::from_str::<Field>(r#"{"id":"f","future":"x"}"#).unwrap_err();
        assert!(
            field_err.to_string().contains("unknown field"),
            "{field_err}"
        );
    }

    #[test]
    fn full_round_trip() {
        let mut vault = Vault::new("vault-1", "account-1", "Personal", 1_700_000_000);
        let mut item = Item::new("item-1", "Example", Category::Login, 1_700_000_001);
        item.updated_at = 1_700_000_005;
        item.fields = vec![
            Field::new("f-username", FieldKind::Text, "Username", "alice"),
            Field::new(
                "f-password",
                FieldKind::Password,
                "Password",
                "not-a-real-secret",
            ),
            Field::new(
                "f-totp",
                FieldKind::Totp,
                "2FA",
                "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example",
            ),
        ];
        item.tags = vec!["work".into(), "example".into()];
        item.favorite = true;
        item.notes = "synthetic test note".into();
        vault.items.push(item);

        let mut tombstone = Item::new("item-2", "Old", Category::SecureNote, 1_700_000_010);
        tombstone.deleted_at = Some(1_700_000_020);
        vault.items.push(tombstone);

        vault.updated_at = 1_700_000_020;

        let json = serde_json::to_string(&vault).unwrap();
        let back: Vault = serde_json::from_str(&json).unwrap();
        assert_eq!(back, vault);
        assert_eq!(back.schema, VAULT_SCHEMA_VERSION);
        assert!(back.item("item-1").is_some());
        assert!(back.item("item-2").unwrap().is_deleted());
        assert!(back.item("missing").is_none());
    }

    #[test]
    fn optional_fields_omitted_from_serialized_json() {
        let item = Item::new("item-1", "Example", Category::Login, 10);
        let json = serde_json::to_string(&item).unwrap();
        assert!(!json.contains("deleted_at"), "{json}");
        assert!(!json.contains("conflict_of"), "{json}");
        assert!(!json.contains("conflict"), "{json}");

        let mut deleted = item.clone();
        deleted.deleted_at = Some(42);
        deleted.conflict = true;
        deleted.conflict_of = Some("item-0".into());
        let json = serde_json::to_string(&deleted).unwrap();
        assert!(json.contains(r#""deleted_at":42"#), "{json}");
        assert!(json.contains(r#""conflict":true"#), "{json}");
        assert!(json.contains(r#""conflict_of":"item-0""#), "{json}");
        let back: Item = serde_json::from_str(&json).unwrap();
        assert_eq!(back, deleted);
    }

    #[test]
    fn constructors_and_lookup_helpers() {
        let mut vault = Vault::new("v", "a", "n", 100);
        assert_eq!(vault.schema, VAULT_SCHEMA_VERSION);
        assert_eq!(vault.created_at, 100);
        assert_eq!(vault.updated_at, 100);

        let item = Item::new("i1", "t1", Category::ApiCredential, 101);
        vault.items.push(item.clone());
        assert_eq!(vault.item("i1"), Some(&item));
        vault.item_mut("i1").unwrap().title = "renamed".into();
        assert_eq!(vault.item("i1").unwrap().title, "renamed");
        assert!(vault.item_mut("nope").is_none());
    }

    #[test]
    fn field_constructor_sets_values() {
        let field = Field::new("f", FieldKind::Email, "Mail", "a@example.invalid");
        assert_eq!(field.id, "f");
        assert_eq!(field.kind, FieldKind::Email);
        assert_eq!(field.label, "Mail");
        assert_eq!(field.value, "a@example.invalid");
    }

    #[test]
    fn validate_accepts_fixture_and_enforces_field_count_limit() {
        let mut vault = Vault::new("vault-1", "account-1", "Personal", 1);
        let mut item = Item::new("item-1", "Example", Category::Login, 1);
        item.fields = (0..MAX_FIELDS_PER_ITEM)
            .map(|i| Field::new(format!("f{i}"), FieldKind::Text, "l", ""))
            .collect();
        vault.items.push(item);
        assert_eq!(vault.validate(), Ok(()));

        let extra = Field::new("f-extra", FieldKind::Text, "l", "");
        vault.items[0].fields.push(extra);
        assert_eq!(
            vault.validate(),
            Err(VaultError::TooManyFields {
                item_id: "item-1".into(),
                count: MAX_FIELDS_PER_ITEM + 1,
                max: MAX_FIELDS_PER_ITEM,
            })
        );
    }

    #[test]
    fn validate_enforces_serialized_item_size_limit() {
        let mut vault = Vault::new("vault-1", "account-1", "Personal", 1);
        let mut item = Item::new("item-1", "Big", Category::SecureNote, 1);
        item.fields = (0..90)
            .map(|i| Field::new(format!("f{i}"), FieldKind::Text, "l", "x".repeat(1000)))
            .collect();
        vault.items.push(item.clone());
        assert_eq!(vault.validate(), Ok(()));

        // 150 fields × ~1 KB exceed 100 KiB while staying under the per-field/count limits.
        item.fields = (0..150)
            .map(|i| Field::new(format!("f{i}"), FieldKind::Text, "l", "x".repeat(1000)))
            .collect();
        vault.items[0] = item;
        match vault.validate() {
            Err(VaultError::ItemTooLarge { item_id, size, max }) => {
                assert_eq!(item_id, "item-1");
                assert_eq!(max, MAX_ITEM_SERIALIZED_BYTES);
                assert!(size > MAX_ITEM_SERIALIZED_BYTES);
                assert_eq!(size, serde_json::to_vec(&vault.items[0]).unwrap().len());
            }
            other => panic!("expected ItemTooLarge, got {other:?}"),
        }
    }

    #[test]
    fn validate_enforces_item_count_limit() {
        let mut vault = Vault::new("vault-1", "account-1", "Personal", 1);
        vault.items = (0..MAX_ITEMS)
            .map(|i| Item::new(format!("i{i}"), "t", Category::Login, 1))
            .collect();
        assert_eq!(vault.validate(), Ok(()));

        vault
            .items
            .push(Item::new("one-too-many", "t", Category::Login, 1));
        assert_eq!(
            vault.validate(),
            Err(VaultError::TooManyItems {
                count: MAX_ITEMS + 1,
                max: MAX_ITEMS,
            })
        );
    }

    fn assert_string_limit(field: &'static str, max: usize, build: impl Fn(usize) -> Vault) {
        assert_eq!(
            build(max).validate(),
            Ok(()),
            "{field} at limit {} must pass",
            max
        );
        match build(max + 1).validate() {
            Err(VaultError::StringTooLong {
                field: got,
                len,
                max: got_max,
            }) => {
                assert_eq!(got, field);
                assert_eq!(len, max + 1);
                assert_eq!(got_max, max);
            }
            other => panic!("expected StringTooLong for {field}, got {other:?}"),
        }
    }

    #[test]
    fn validate_enforces_all_string_length_limits() {
        assert_string_limit("vault.id", MAX_ID_LEN, |n| {
            Vault::new("v".repeat(n), "a", "n", 1)
        });
        assert_string_limit("vault.account_id", MAX_ID_LEN, |n| {
            Vault::new("v", "a".repeat(n), "n", 1)
        });
        assert_string_limit("vault.name", MAX_VAULT_NAME_LEN, |n| {
            Vault::new("v", "a", "n".repeat(n), 1)
        });
        assert_string_limit("item.id", MAX_ID_LEN, |n| {
            let mut vault = Vault::new("v", "a", "n", 1);
            vault
                .items
                .push(Item::new("i".repeat(n), "t", Category::Login, 1));
            vault
        });
        assert_string_limit("item.title", MAX_TITLE_LEN, |n| {
            let mut vault = Vault::new("v", "a", "n", 1);
            vault
                .items
                .push(Item::new("i", "t".repeat(n), Category::Login, 1));
            vault
        });
        assert_string_limit("item.notes", MAX_NOTES_LEN, |n| {
            let mut vault = Vault::new("v", "a", "n", 1);
            let mut item = Item::new("i", "t", Category::Login, 1);
            item.notes = "n".repeat(n);
            vault.items.push(item);
            vault
        });
        assert_string_limit("item.tag", MAX_TAG_LEN, |n| {
            let mut vault = Vault::new("v", "a", "n", 1);
            let mut item = Item::new("i", "t", Category::Login, 1);
            item.tags.push("x".repeat(n));
            vault.items.push(item);
            vault
        });
        assert_string_limit("field.id", MAX_ID_LEN, |n| {
            let mut vault = Vault::new("v", "a", "n", 1);
            let mut item = Item::new("i", "t", Category::Login, 1);
            item.fields
                .push(Field::new("f".repeat(n), FieldKind::Text, "l", ""));
            vault.items.push(item);
            vault
        });
        assert_string_limit("field.label", MAX_FIELD_LABEL_LEN, |n| {
            let mut vault = Vault::new("v", "a", "n", 1);
            let mut item = Item::new("i", "t", Category::Login, 1);
            item.fields
                .push(Field::new("f", FieldKind::Text, "l".repeat(n), ""));
            vault.items.push(item);
            vault
        });
        assert_string_limit("field.value", MAX_FIELD_VALUE_LEN, |n| {
            let mut vault = Vault::new("v", "a", "n", 1);
            let mut item = Item::new("i", "t", Category::Login, 1);
            item.fields
                .push(Field::new("f", FieldKind::Concealed, "l", "v".repeat(n)));
            vault.items.push(item);
            vault
        });
    }

    #[test]
    fn validate_measures_utf8_bytes_not_characters() {
        // 85 CJK chars = 255 bytes (passes 256-byte limit); 86 chars = 258 bytes (fails).
        let mut pass = Vault::new("v", "a", "密".repeat(85), 1);
        assert_eq!(pass.validate(), Ok(()));

        pass.name = "密".repeat(86);
        match pass.validate() {
            Err(VaultError::StringTooLong { field, len, max }) => {
                assert_eq!(field, "vault.name");
                assert_eq!(len, 258);
                assert_eq!(max, MAX_VAULT_NAME_LEN);
            }
            other => panic!("expected StringTooLong, got {other:?}"),
        }
    }

    #[test]
    fn validate_errors_do_not_include_field_values() {
        let secret = "VERY-LONG-FAKE-SECRET-1234567890";
        let mut vault = Vault::new("v", "a", "n", 1);
        let mut item = Item::new("i", "t", Category::Login, 1);
        item.fields.push(Field::new(
            "f",
            FieldKind::Password,
            "l",
            format!("{secret}{}", "x".repeat(MAX_FIELD_VALUE_LEN)),
        ));
        vault.items.push(item);
        let err = vault.validate().unwrap_err();
        let text = err.to_string();
        assert!(!text.contains(secret), "{text}");
        assert!(!text.contains("xxxx"), "{text}");
        assert!(text.contains("field.value"), "{text}");
    }

    #[test]
    fn zeroize_clears_vault_items_fields_and_strings() {
        let mut vault = Vault::new("vault-1", "account-1", "Personal", 1);
        let mut item = Item::new("item-1", "Title", Category::Login, 1);
        item.fields = vec![
            Field::new("f1", FieldKind::Text, "Label", "secret-value"),
            Field::new("f2", FieldKind::Password, "Password", "secret-password"),
        ];
        item.tags = vec!["tag1".into(), "tag2".into()];
        item.notes = "secret note".into();
        item.conflict_of = Some("other-item".into());
        vault.items.push(item);

        vault.zeroize();
        assert!(vault.items.is_empty());
        assert!(vault.id.is_empty());
        assert!(vault.account_id.is_empty());
        assert!(vault.name.is_empty());
        // Idempotent.
        vault.zeroize();
        assert!(vault.items.is_empty());
    }
}
