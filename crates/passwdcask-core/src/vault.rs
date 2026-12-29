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

/// Current vault payload schema version written into [`Vault::schema`].
pub const VAULT_SCHEMA_VERSION: u32 = 1;

fn default_schema() -> u32 {
    VAULT_SCHEMA_VERSION
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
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
}
