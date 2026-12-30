//! Non-secret device configuration (`~/.config/passwdcask/config.toml`).
//!
//! The TOML config holds only non-secret fields: `account_id`, `vault_id` and a
//! `remotes[]` list. It must never contain the master password, Secret Key, any
//! key material or any remote token/password (see `docs/PLAN.md` §7.4). Secrets
//! live in the OS keyring (or are entered on unlock). Files are written with
//! owner-only permissions (0600 on Unix) via [`write_private_file`].
//!
//! MVP-0 allows at most one remote per vault; the list structure is reserved
//! for a future primary + backup setup.

use crate::store::paths::{ensure_private_dir, write_private_file, AppPaths, PathError};
use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;

/// Errors from loading, validating or saving [`DeviceConfig`].
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Filesystem/path error (missing dir, bad permissions, I/O).
    #[error("path error: {0}")]
    Path(#[from] PathError),
    /// TOML parsing failed. The message contains only TOML syntax/field
    /// information, never secret values from elsewhere.
    #[error("could not parse config TOML: {0}")]
    Parse(String),
    /// TOML serialization failed.
    #[error("could not serialize config TOML: {0}")]
    Serialize(String),
    /// Semantic validation failed.
    #[error("invalid config: {0}")]
    Invalid(String),
}

/// Non-secret remote endpoint descriptor.
///
/// T5.5a intentionally keeps this a thin placeholder (`kind` only); the
/// concrete Local/WebDAV/Git fields are defined in T6.2a. Unknown fields are
/// rejected (`deny_unknown_fields`) so a token/password cannot silently land in
/// the TOML file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteConfig {
    /// Remote backend kind, e.g. `local`, `webdav`, `github`.
    pub kind: String,
}

/// Non-secret device configuration persisted as TOML.
///
/// Unknown fields are rejected so secret material (master password, Secret Key,
/// tokens) cannot be added to the config file without a schema change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceConfig {
    /// Account id (32 hex chars), non-secret.
    pub account_id: String,
    /// Active vault id, non-secret.
    pub vault_id: String,
    /// Remote endpoints; MVP-0 permits at most one entry (`[]` or `[1]`).
    #[serde(default)]
    pub remotes: Vec<RemoteConfig>,
}

/// Maximum remotes per vault in MVP-0.
pub const MAX_REMOTES_PER_VAULT: usize = 1;

impl DeviceConfig {
    /// Construct a config with no remotes.
    pub fn new(account_id: impl Into<String>, vault_id: impl Into<String>) -> Self {
        Self {
            account_id: account_id.into(),
            vault_id: vault_id.into(),
            remotes: Vec::new(),
        }
    }

    /// Validate non-secret invariants (non-empty ids, ≤1 remote, known-ish kind).
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.account_id.trim().is_empty() {
            return Err(ConfigError::Invalid("account_id must not be empty".into()));
        }
        if self.vault_id.trim().is_empty() {
            return Err(ConfigError::Invalid("vault_id must not be empty".into()));
        }
        if self.remotes.len() > MAX_REMOTES_PER_VAULT {
            return Err(ConfigError::Invalid(format!(
                "at most {MAX_REMOTES_PER_VAULT} remote is allowed per vault"
            )));
        }
        for remote in &self.remotes {
            if remote.kind.trim().is_empty() {
                return Err(ConfigError::Invalid("remote kind must not be empty".into()));
            }
        }
        Ok(())
    }

    /// Serialize to TOML (validated first).
    pub fn to_toml(&self) -> Result<String, ConfigError> {
        self.validate()?;
        toml::to_string_pretty(self).map_err(|e| ConfigError::Serialize(e.to_string()))
    }

    /// Parse TOML and validate.
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(text).map_err(|e| ConfigError::Parse(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Load and parse the config at `path`.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| {
            ConfigError::Path(PathError::Io {
                path: path.to_path_buf(),
                source,
            })
        })?;
        Self::from_toml(&text)
    }

    /// Load from `<config_dir>/config.toml`.
    pub fn load_from_paths(paths: &AppPaths) -> Result<Self, ConfigError> {
        Self::load(&paths.config_file())
    }

    /// Atomically-ish write to `path` with 0600 permissions (parent must exist).
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        let text = self.to_toml()?;
        write_private_file(path, text.as_bytes())?;
        Ok(())
    }

    /// Ensure the config dir exists (0700) and save to
    /// `<config_dir>/config.toml` (0600).
    pub fn save_to_paths(&self, paths: &AppPaths) -> Result<(), ConfigError> {
        ensure_private_dir(&paths.config_dir)?;
        self.save(&paths.config_file())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempHome(std::path::PathBuf);

    impl TempHome {
        fn new(name: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "passwdcask-config-{name}-{}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempHome {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn roundtrip_toml_with_no_remotes() {
        let cfg = DeviceConfig::new("0123456789abcdef0123456789abcdef", "vault-1");
        let text = cfg.to_toml().unwrap();
        assert!(text.contains("account_id"));
        assert!(text.contains("vault_id"));
        // Empty list is serialized explicitly as `remotes = []`.
        assert!(text.contains("remotes = []"));
        assert_eq!(DeviceConfig::from_toml(&text).unwrap(), cfg);
    }

    #[test]
    fn roundtrip_toml_with_one_remote() {
        let mut cfg = DeviceConfig::new("acct", "vault");
        cfg.remotes.push(RemoteConfig {
            kind: "local".into(),
        });
        let text = cfg.to_toml().unwrap();
        assert!(text.contains("[[remotes]]"));
        assert_eq!(DeviceConfig::from_toml(&text).unwrap(), cfg);
    }

    #[test]
    fn rejects_unknown_or_secret_fields() {
        for text in [
            "account_id = \"a\"\nvault_id = \"v\"\npassword = \"hunter2\"\n",
            "account_id = \"a\"\nvault_id = \"v\"\nsecret_key = \"k\"\n",
            "account_id = \"a\"\nvault_id = \"v\"\ntoken = \"t\"\n",
            "account_id = \"a\"\nvault_id = \"v\"\n\n[[remotes]]\nkind = \"local\"\ntoken = \"t\"\n",
        ] {
            assert!(matches!(
                DeviceConfig::from_toml(text),
                Err(ConfigError::Parse(_))
            ));
        }
    }

    #[test]
    fn schema_contains_only_allowed_non_secret_fields() {
        // Serialized field names are exactly the non-secret allow-list.
        let mut cfg = DeviceConfig::new("a", "v");
        cfg.remotes.push(RemoteConfig {
            kind: "local".into(),
        });
        let text = cfg.to_toml().unwrap();
        let lower = text.to_ascii_lowercase();
        for forbidden in [
            "password",
            "secret_key",
            "secret-key",
            "token",
            "private_key",
            "master_key",
            "recovery",
        ] {
            assert!(!lower.contains(forbidden), "unexpected field {forbidden}");
        }
        let parsed: toml::Value = toml::from_str(&text).unwrap();
        let table = parsed.as_table().unwrap();
        let mut keys: Vec<_> = table.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["account_id", "remotes", "vault_id"]);
        let remote_table = table["remotes"].as_array().unwrap()[0].as_table().unwrap();
        let remote_keys: Vec<_> = remote_table.keys().map(String::as_str).collect();
        assert_eq!(remote_keys, ["kind"]);
    }

    #[test]
    fn rejects_more_than_one_remote() {
        let text = "account_id = \"a\"\nvault_id = \"v\"\n\n[[remotes]]\nkind = \"local\"\n\n[[remotes]]\nkind = \"local\"\n";
        let err = DeviceConfig::from_toml(text).unwrap_err();
        assert!(matches!(err, ConfigError::Invalid(_)), "{err:?}");
    }

    #[test]
    fn rejects_empty_ids_and_bad_kind() {
        assert!(matches!(
            DeviceConfig::from_toml("account_id = \"\"\nvault_id = \"v\"\n"),
            Err(ConfigError::Invalid(_))
        ));
        assert!(matches!(
            DeviceConfig::from_toml("account_id = \"a\"\nvault_id = \"\"\n"),
            Err(ConfigError::Invalid(_))
        ));
        assert!(matches!(
            DeviceConfig::from_toml(
                "account_id = \"a\"\nvault_id = \"v\"\n\n[[remotes]]\nkind = \"\"\n"
            ),
            Err(ConfigError::Invalid(_))
        ));
    }

    #[test]
    fn save_creates_0600_config_and_loads_back() {
        let home = TempHome::new("save");
        let paths = AppPaths::resolve(Some(&home.0)).unwrap();
        let mut cfg = DeviceConfig::new("acct", "vault");
        cfg.remotes.push(RemoteConfig {
            kind: "webdav".into(),
        });
        cfg.save_to_paths(&paths).unwrap();

        let file = paths.config_file();
        assert!(file.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let dir_mode = fs::metadata(&paths.config_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
        }
        let loaded = DeviceConfig::load_from_paths(&paths).unwrap();
        assert_eq!(loaded, cfg);
    }

    #[test]
    fn load_missing_file_errors() {
        let home = TempHome::new("missing");
        let paths = AppPaths::resolve(Some(&home.0)).unwrap();
        let err = DeviceConfig::load_from_paths(&paths).unwrap_err();
        assert!(matches!(err, ConfigError::Path(PathError::Io { .. })));
    }
}
