//! Non-secret remote backend configuration (`T6.2a`).
//!
//! Credentials (GitHub PAT, WebDAV password) are never stored here: they live
//! in the OS keyring via [`CredStore`] with explicit-opt-in env fallback
//! (`PASSWDCASK_GITHUB_TOKEN`, `PASSWDCASK_WEBDAV_PASSWORD`).
//!
//! Git backends use a generic shape (`provider`, optional `api_base`, owner,
//! repo, branch, path). MVP-0 only implements GitHub; GitLab/Gitea are
//! reserved in the config and rejected with [`RemoteError::Unsupported`] at
//! construction/use time (`docs/PLAN.md` §7.2, `T6.2b`).

use super::RemoteError;
use crate::store::creds::{
    resolve_credential, CredError, CredStore, GITHUB_TOKEN_CRED, WEBDAV_PASSWORD_CRED,
};
use secrecy::SecretBox;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default Git branch when not specified.
pub const DEFAULT_GIT_BRANCH: &str = "main";
/// Default blob path template for Git/WebDAV remotes.
pub const DEFAULT_BLOB_PATH_TEMPLATE: &str = "vaults/<vault_id>.cblob";

fn default_branch() -> String {
    DEFAULT_GIT_BRANCH.to_string()
}

fn default_path() -> String {
    DEFAULT_BLOB_PATH_TEMPLATE.to_string()
}

/// Git provider kind. MVP-0 supports only `GitHub`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GitProvider {
    /// github.com (or a GitHub Enterprise `api_base`)
    #[serde(rename = "github")]
    GitHub,
    /// GitLab (reserved, unsupported in MVP-0)
    #[serde(rename = "gitlab")]
    GitLab,
    /// Gitea (reserved, unsupported in MVP-0)
    #[serde(rename = "gitea")]
    Gitea,
}

/// Errors from remote config validation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RemoteConfigError {
    /// A required non-secret field is empty or malformed.
    #[error("invalid remote config: {0}")]
    Invalid(String),
}

/// Non-secret remote endpoint configuration.
///
/// Serialized as a tagged TOML table (`kind = "local" | "webdav" | "git"`).
/// Unknown fields are rejected so tokens/passwords cannot be stored in TOML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum RemoteConfig {
    /// Local folder / NAS mount / consumer cloud sync folder.
    Local {
        /// Root directory that contains `vaults/<vault_id>.cblob`.
        path: String,
    },
    /// WebDAV server (Nextcloud / ownCloud / self-hosted).
    #[serde(rename = "webdav")]
    WebDav {
        /// Base URL of the WebDAV directory.
        url: String,
        /// WebDAV username (password is in the keyring/env).
        username: String,
    },
    /// Git repository (generic config; MVP-0 only GitHub is supported).
    Git {
        /// Provider; GitLab/Gitea are reserved and return `Unsupported`.
        provider: GitProvider,
        /// Optional API base URL (GitHub Enterprise / self-hosted).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        api_base: Option<String>,
        /// Repository owner/namespace.
        owner: String,
        /// Repository name.
        repo: String,
        /// Branch to read/write.
        #[serde(default = "default_branch")]
        branch: String,
        /// Blob path or path template containing `<vault_id>`.
        #[serde(default = "default_path")]
        path: String,
    },
}

/// Validate a non-empty string field.
fn require_non_empty(field: &str, value: &str) -> Result<(), RemoteConfigError> {
    if value.trim().is_empty() {
        return Err(RemoteConfigError::Invalid(format!(
            "{field} must not be empty"
        )));
    }
    Ok(())
}

/// Validate a basic HTTP(S) URL prefix (non-empty & scheme).
fn require_http_url(field: &str, value: &str) -> Result<(), RemoteConfigError> {
    require_non_empty(field, value)?;
    let lower = value.to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) {
        return Err(RemoteConfigError::Invalid(format!(
            "{field} must be an http(s) URL"
        )));
    }
    Ok(())
}

impl RemoteConfig {
    /// Backend kind label (`local` / `webdav` / `git`).
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Local { .. } => "local",
            Self::WebDav { .. } => "webdav",
            Self::Git { .. } => "git",
        }
    }

    /// Validate required non-secret fields.
    pub fn validate(&self) -> Result<(), RemoteConfigError> {
        match self {
            Self::Local { path } => require_non_empty("path", path),
            Self::WebDav { url, username } => {
                require_http_url("url", url)?;
                require_non_empty("username", username)
            }
            Self::Git {
                provider,
                api_base,
                owner,
                repo,
                branch,
                path,
            } => {
                let _ = provider;
                if let Some(base) = api_base {
                    require_http_url("api_base", base)?;
                }
                require_non_empty("owner", owner)?;
                require_non_empty("repo", repo)?;
                require_non_empty("branch", branch)?;
                require_non_empty("path", path)?;
                Ok(())
            }
        }
    }

    /// Return `Err(RemoteError::Unsupported)` for providers not implemented in
    /// MVP-0 (currently GitLab/Gitea). Local/WebDAV/GitHub are supported.
    pub fn ensure_supported(&self) -> Result<(), RemoteError> {
        match self {
            Self::Git { provider, .. } => match provider {
                GitProvider::GitHub => Ok(()),
                GitProvider::GitLab => Err(RemoteError::Unsupported(
                    "gitlab provider is not implemented in MVP-0".into(),
                )),
                GitProvider::Gitea => Err(RemoteError::Unsupported(
                    "gitea provider is not implemented in MVP-0".into(),
                )),
            },
            _ => Ok(()),
        }
    }

    /// Credential key used in the keyring for this remote, if the backend
    /// needs one (GitHub token, WebDAV password). Local folders need none.
    pub fn credential_key(&self) -> Option<&'static str> {
        match self {
            Self::Local { .. } => None,
            Self::WebDav { .. } => Some(WEBDAV_PASSWORD_CRED),
            Self::Git { .. } => Some(GITHUB_TOKEN_CRED),
        }
    }

    /// Resolve the remote credential from the keyring, optionally falling back
    /// to the backend's environment variable when `allow_env` is true.
    ///
    /// Local folders return `Ok(None)`. Credentials are never read from TOML.
    pub fn resolve_credential(
        &self,
        store: &dyn CredStore,
        allow_env: bool,
    ) -> Result<Option<SecretBox<str>>, CredError> {
        match self.credential_key() {
            Some(key) => resolve_credential(store, key, allow_env),
            None => Ok(None),
        }
    }

    /// Expand the blob path template for a vault id.
    ///
    /// `vaults/<vault_id>.cblob` with `vault_id = abc` becomes
    /// `vaults/abc.cblob`. Without a `<vault_id>` placeholder the path is
    /// returned unchanged.
    pub fn blob_path_for(&self, vault_id: &str) -> Option<String> {
        let template = match self {
            Self::Local { path } => {
                return Some(format!(
                    "{}/vaults/{vault_id}.cblob",
                    path.trim_end_matches('/')
                ))
            }
            Self::WebDav { url, .. } => {
                return Some(format!(
                    "{}/vaults/{vault_id}.cblob",
                    url.trim_end_matches('/')
                ))
            }
            Self::Git { path, .. } => path,
        };
        Some(template.replace("<vault_id>", vault_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::creds::MemoryCredStore;
    use secrecy::ExposeSecret;

    #[test]
    fn local_config_roundtrip_and_validation() {
        let cfg = RemoteConfig::Local {
            path: "/tmp/cask".into(),
        };
        cfg.validate().unwrap();
        cfg.ensure_supported().unwrap();
        assert_eq!(cfg.kind(), "local");
        assert!(cfg.credential_key().is_none());
        let store = MemoryCredStore::new();
        assert!(cfg.resolve_credential(&store, true).unwrap().is_none());
        assert_eq!(
            cfg.blob_path_for("v1").as_deref(),
            Some("/tmp/cask/vaults/v1.cblob")
        );
        assert!(RemoteConfig::Local { path: " ".into() }.validate().is_err());
    }

    #[test]
    fn webdav_config_validation_and_credential_resolution() {
        let cfg = RemoteConfig::WebDav {
            url: "https://dav.example.invalid/base".into(),
            username: "alice".into(),
        };
        cfg.validate().unwrap();
        cfg.ensure_supported().unwrap();
        assert_eq!(cfg.credential_key(), Some(WEBDAV_PASSWORD_CRED));
        assert_eq!(
            cfg.blob_path_for("v1").as_deref(),
            Some("https://dav.example.invalid/base/vaults/v1.cblob")
        );
        assert!(RemoteConfig::WebDav {
            url: "ftp://bad".into(),
            username: "a".into()
        }
        .validate()
        .is_err());
        assert!(RemoteConfig::WebDav {
            url: "https://x".into(),
            username: "".into()
        }
        .validate()
        .is_err());

        let store = MemoryCredStore::new();
        store.set(WEBDAV_PASSWORD_CRED, "keyring-pass").unwrap();
        let resolved = cfg.resolve_credential(&store, false).unwrap().unwrap();
        assert_eq!(resolved.expose_secret(), "keyring-pass");
    }

    #[test]
    fn git_config_defaults_and_support_matrix() {
        let text = "kind = \"git\"\nprovider = \"github\"\nowner = \"o\"\nrepo = \"r\"\n";
        let cfg: RemoteConfig = toml::from_str(text).unwrap();
        match &cfg {
            RemoteConfig::Git {
                provider,
                api_base,
                owner,
                repo,
                branch,
                path,
            } => {
                assert_eq!(*provider, GitProvider::GitHub);
                assert_eq!(api_base, &None);
                assert_eq!(owner, "o");
                assert_eq!(repo, "r");
                assert_eq!(branch, DEFAULT_GIT_BRANCH);
                assert_eq!(path, DEFAULT_BLOB_PATH_TEMPLATE);
            }
            other => panic!("unexpected config: {other:?}"),
        }
        cfg.validate().unwrap();
        cfg.ensure_supported().unwrap();
        assert_eq!(cfg.credential_key(), Some(GITHUB_TOKEN_CRED));
        assert_eq!(cfg.blob_path_for("v1").as_deref(), Some("vaults/v1.cblob"));

        for provider in ["gitlab", "gitea"] {
            let cfg: RemoteConfig = toml::from_str(&format!(
                "kind = \"git\"\nprovider = \"{provider}\"\nowner = \"o\"\nrepo = \"r\"\n"
            ))
            .unwrap();
            cfg.validate().unwrap();
            assert!(matches!(
                cfg.ensure_supported().unwrap_err(),
                RemoteError::Unsupported(_)
            ));
        }

        // GitHub Enterprise api_base is preserved.
        let cfg: RemoteConfig = toml::from_str(
            "kind = \"git\"\nprovider = \"github\"\napi_base = \"https://ghe.example.invalid/api/v3\"\nowner = \"o\"\nrepo = \"r\"\nbranch = \"trunk\"\npath = \"data/<vault_id>.cblob\"\n",
        )
        .unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.blob_path_for("v1").as_deref(), Some("data/v1.cblob"));
        let roundtrip: RemoteConfig = toml::from_str(&toml::to_string(&cfg).unwrap()).unwrap();
        assert_eq!(roundtrip, cfg);
    }

    #[test]
    fn git_config_rejects_missing_required_fields() {
        for text in [
            "kind = \"git\"\nprovider = \"github\"\nowner = \"\"\nrepo = \"r\"\n",
            "kind = \"git\"\nprovider = \"github\"\nowner = \"o\"\nrepo = \"\"\n",
            "kind = \"git\"\nprovider = \"github\"\nowner = \"o\"\nrepo = \"r\"\nbranch = \"\"\n",
            "kind = \"git\"\nprovider = \"github\"\nowner = \"o\"\nrepo = \"r\"\npath = \"\"\n",
            "kind = \"git\"\nprovider = \"github\"\nowner = \"o\"\nrepo = \"r\"\napi_base = \"not-a-url\"\n",
        ] {
            let cfg: RemoteConfig = toml::from_str(text).unwrap();
            assert!(cfg.validate().is_err(), "expected invalid: {text}");
        }
        assert!(toml::from_str::<RemoteConfig>(
            "kind = \"git\"\nprovider = \"bitbucket\"\nowner = \"o\"\nrepo = \"r\"\n"
        )
        .is_err());
    }

    #[test]
    fn remote_credential_resolution_uses_keyring_then_env_extras() {
        let _env_lock = crate::test_support::lock_env();
        let _env_guard = crate::test_support::EnvGuard::new(&["PASSWDCASK_GITHUB_TOKEN"]);
        let cfg = RemoteConfig::Git {
            provider: GitProvider::GitHub,
            api_base: None,
            owner: "o".into(),
            repo: "r".into(),
            branch: "main".into(),
            path: DEFAULT_BLOB_PATH_TEMPLATE.into(),
        };
        let store = MemoryCredStore::new();
        std::env::set_var("PASSWDCASK_GITHUB_TOKEN", "env-gh-token");
        assert!(cfg.resolve_credential(&store, false).unwrap().is_none());
        let resolved = cfg.resolve_credential(&store, true).unwrap().unwrap();
        assert_eq!(resolved.expose_secret(), "env-gh-token");
        std::env::remove_var("PASSWDCASK_GITHUB_TOKEN");
    }
}
