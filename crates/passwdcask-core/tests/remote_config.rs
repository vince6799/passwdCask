//! Integration tests for remote configuration (`T6.2b`): no secrets or built-in
//! default repository in TOML, explicit env fallback, non-GitHub providers are
//! `Unsupported`.

use passwdcask_core::config::DeviceConfig;
use passwdcask_core::remote::{
    GitProvider, RemoteConfig, RemoteError, DEFAULT_BLOB_PATH_TEMPLATE, DEFAULT_GIT_BRANCH,
};
use passwdcask_core::store::creds::{
    CredStore, MemoryCredStore, GITHUB_TOKEN_CRED, WEBDAV_PASSWORD_CRED,
};
use secrecy::ExposeSecret;

fn github_cfg() -> RemoteConfig {
    RemoteConfig::Git {
        provider: GitProvider::GitHub,
        api_base: None,
        owner: "user-filled-owner".into(),
        repo: "user-filled-repo".into(),
        branch: DEFAULT_GIT_BRANCH.into(),
        path: DEFAULT_BLOB_PATH_TEMPLATE.into(),
    }
}

#[test]
fn serialized_remote_configs_never_contain_credentials_or_default_repo() {
    let configs = [
        RemoteConfig::Local {
            path: "/home/alice/cask".into(),
        },
        RemoteConfig::WebDav {
            url: "https://dav.example.invalid/passwdcask".into(),
            username: "alice".into(),
        },
        github_cfg(),
    ];
    let forbidden = [
        "token",
        "password",
        "secret_key",
        "secret-key",
        "api_key",
        "private_key",
        "vince6799",
        "caskdb",
    ];
    for remote in &configs {
        // Serialize inside a full DeviceConfig as it would be on disk.
        let mut device = DeviceConfig::new("acct", "vault");
        device.remotes.push(remote.clone());
        let text = device.to_toml().unwrap();
        let lower = text.to_ascii_lowercase();
        for needle in forbidden {
            assert!(
                !lower.contains(needle),
                "config for {:?} unexpectedly contains {needle}:\n{text}",
                remote.kind()
            );
        }
        // Round-trips through TOML.
        assert_eq!(DeviceConfig::from_toml(&text).unwrap(), device);
    }

    // Default git values have no personal/account identifiers.
    assert!(!DEFAULT_BLOB_PATH_TEMPLATE.contains("caskdb"));
    assert!(!DEFAULT_BLOB_PATH_TEMPLATE.contains("vince6799"));
    assert!(!DEFAULT_GIT_BRANCH.contains("caskdb"));
}

#[test]
fn secret_like_toml_fields_are_rejected_for_all_backends() {
    for text in [
        "account_id = \"a\"\nvault_id = \"v\"\n\n[[remotes]]\nkind = \"local\"\npath = \"/tmp/x\"\ntoken = \"t\"\n",
        "account_id = \"a\"\nvault_id = \"v\"\n\n[[remotes]]\nkind = \"webdav\"\nurl = \"https://x\"\nusername = \"u\"\npassword = \"p\"\n",
        "account_id = \"a\"\nvault_id = \"v\"\n\n[[remotes]]\nkind = \"git\"\nprovider = \"github\"\nowner = \"o\"\nrepo = \"r\"\ntoken = \"t\"\n",
        "account_id = \"a\"\nvault_id = \"v\"\n\n[[remotes]]\nkind = \"git\"\nprovider = \"github\"\nowner = \"o\"\nrepo = \"r\"\npassword = \"p\"\n",
    ] {
        assert!(DeviceConfig::from_toml(text).is_err(), "accepted: {text}");
    }
}

#[test]
fn git_config_requires_user_supplied_owner_and_repo_without_defaults() {
    let missing_owner = "account_id = \"a\"\nvault_id = \"v\"\n\n[[remotes]]\nkind = \"git\"\nprovider = \"github\"\nrepo = \"r\"\n";
    assert!(DeviceConfig::from_toml(missing_owner).is_err());
    let missing_repo = "account_id = \"a\"\nvault_id = \"v\"\n\n[[remotes]]\nkind = \"git\"\nprovider = \"github\"\nowner = \"o\"\n";
    assert!(DeviceConfig::from_toml(missing_repo).is_err());
    let empty_owner = "account_id = \"a\"\nvault_id = \"v\"\n\n[[remotes]]\nkind = \"git\"\nprovider = \"github\"\nowner = \"\"\nrepo = \"r\"\n";
    assert!(DeviceConfig::from_toml(empty_owner).is_err());

    // Explicit user values are preserved; missing branch/path use neutral defaults.
    let minimal = "account_id = \"a\"\nvault_id = \"v\"\n\n[[remotes]]\nkind = \"git\"\nprovider = \"github\"\nowner = \"my-org\"\nrepo = \"my-private-vault\"\n";
    let cfg = DeviceConfig::from_toml(minimal).unwrap();
    match &cfg.remotes[0] {
        RemoteConfig::Git {
            provider,
            owner,
            repo,
            branch,
            path,
            ..
        } => {
            assert_eq!(*provider, GitProvider::GitHub);
            assert_eq!(owner, "my-org");
            assert_eq!(repo, "my-private-vault");
            assert_eq!(branch, "main");
            assert_eq!(path, "vaults/<vault_id>.cblob");
        }
        other => panic!("unexpected remote: {other:?}"),
    }
}

#[test]
fn non_github_providers_return_unsupported() {
    for provider in [GitProvider::GitLab, GitProvider::Gitea] {
        let cfg = RemoteConfig::Git {
            provider,
            api_base: Some("https://git.example.invalid/api".into()),
            owner: "o".into(),
            repo: "r".into(),
            branch: "main".into(),
            path: DEFAULT_BLOB_PATH_TEMPLATE.into(),
        };
        let err = cfg.ensure_supported().unwrap_err();
        assert!(matches!(err, RemoteError::Unsupported(_)), "{err:?}");
    }
    github_cfg().ensure_supported().unwrap();
    RemoteConfig::Local {
        path: "/tmp/x".into(),
    }
    .ensure_supported()
    .unwrap();
    RemoteConfig::WebDav {
        url: "https://x".into(),
        username: "u".into(),
    }
    .ensure_supported()
    .unwrap();
}

#[test]
fn credential_resolution_prefers_keyring_and_env_is_explicit_opt_in() {
    let store = MemoryCredStore::new();
    let gh = github_cfg();
    let dav = RemoteConfig::WebDav {
        url: "https://dav.example.invalid".into(),
        username: "alice".into(),
    };
    let local = RemoteConfig::Local {
        path: "/tmp/x".into(),
    };

    std::env::set_var("PASSWDCASK_GITHUB_TOKEN", "env-gh-secret");
    std::env::set_var("PASSWDCASK_WEBDAV_PASSWORD", "env-dav-secret");

    // Explicit opt-in required.
    assert!(gh.resolve_credential(&store, false).unwrap().is_none());
    assert!(dav.resolve_credential(&store, false).unwrap().is_none());
    assert!(local.resolve_credential(&store, true).unwrap().is_none());

    let gh_env = gh.resolve_credential(&store, true).unwrap().unwrap();
    assert_eq!(gh_env.expose_secret(), "env-gh-secret");
    let dav_env = dav.resolve_credential(&store, true).unwrap().unwrap();
    assert_eq!(dav_env.expose_secret(), "env-dav-secret");

    // Keyring wins over env.
    store.set(GITHUB_TOKEN_CRED, "keyring-gh").unwrap();
    store.set(WEBDAV_PASSWORD_CRED, "keyring-dav").unwrap();
    assert_eq!(
        gh.resolve_credential(&store, true)
            .unwrap()
            .unwrap()
            .expose_secret(),
        "keyring-gh"
    );
    assert_eq!(
        dav.resolve_credential(&store, true)
            .unwrap()
            .unwrap()
            .expose_secret(),
        "keyring-dav"
    );

    // Empty env is treated as unset.
    std::env::remove_var("PASSWDCASK_GITHUB_TOKEN");
    std::env::set_var("PASSWDCASK_WEBDAV_PASSWORD", "");
    let empty_store = MemoryCredStore::new();
    assert!(gh.resolve_credential(&empty_store, true).unwrap().is_none());
    assert!(dav
        .resolve_credential(&empty_store, true)
        .unwrap()
        .is_none());

    std::env::remove_var("PASSWDCASK_WEBDAV_PASSWORD");
}
