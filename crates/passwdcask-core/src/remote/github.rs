//! GitHub Contents API remote store (`T7.3a`–`T7.3e`).
//!
//! Only the user's own private repository is used: `owner`, `repo`, `branch`
//! and `path` come from [`GitHubConfig`] (mapped from [`RemoteConfig::Git`] with
//! `provider = github`); there is no built-in default repository
//! (`docs/PLAN.md` §7.2). The PAT is supplied separately (keyring/env) and is
//! only ever sent in the `Authorization` header; it is never logged or stored in
//! config.

use super::{RemoteConfig, RemoteError, RemoteHead, RemoteStore};
use crate::format::parse_container;
use base64::Engine as _;
use secrecy::{ExposeSecret, SecretBox};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::thread;
use std::time::Duration;

/// Default GitHub REST API base URL (override for GitHub Enterprise).
pub const DEFAULT_GITHUB_API_BASE: &str = "https://api.github.com";
/// Default branch when the user does not configure one.
pub const DEFAULT_GITHUB_BRANCH: &str = "main";
/// Default blob path template (contains `<vault_id>`).
pub const DEFAULT_GITHUB_PATH_TEMPLATE: &str = "vaults/<vault_id>.cblob";
/// Files at or below this size (1 MiB) use the simple Contents API PUT path.
pub const SMALL_FILE_LIMIT: usize = 1024 * 1024;
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const USER_AGENT: &str = concat!("passwdcask/", env!("CARGO_PKG_VERSION"));
/// Maximum HTTP retries after the initial attempt for retryable responses (429).
pub const MAX_HTTP_RETRIES: usize = 3;
/// Base exponential-backoff delay when the server gives no `Retry-After`.
pub const RETRY_BASE_DELAY: Duration = Duration::from_millis(250);

/// Non-secret GitHub remote configuration. All repository fields are supplied
/// by the user; no `default_preset()` / built-in account repository exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubConfig {
    /// Repository owner/namespace.
    pub owner: String,
    /// Repository name.
    pub repo: String,
    /// Branch to read/write.
    pub branch: String,
    /// Blob path or path template containing `<vault_id>`.
    pub path: String,
    /// GitHub API base URL (`https://api.github.com` or GHE override).
    pub api_base: String,
}

impl GitHubConfig {
    /// Construct a GitHub config for `owner`/`repo` using neutral defaults for
    /// branch (`main`), path (`vaults/<vault_id>.cblob`) and api_base.
    pub fn new(owner: impl Into<String>, repo: impl Into<String>) -> Result<Self, RemoteError> {
        let cfg = Self {
            owner: owner.into(),
            repo: repo.into(),
            branch: DEFAULT_GITHUB_BRANCH.to_string(),
            path: DEFAULT_GITHUB_PATH_TEMPLATE.to_string(),
            api_base: DEFAULT_GITHUB_API_BASE.to_string(),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Override the branch.
    pub fn with_branch(mut self, branch: impl Into<String>) -> Result<Self, RemoteError> {
        self.branch = branch.into();
        self.validate()?;
        Ok(self)
    }

    /// Override the blob path/template.
    pub fn with_path(mut self, path: impl Into<String>) -> Result<Self, RemoteError> {
        self.path = path.into();
        self.validate()?;
        Ok(self)
    }

    /// Override the API base URL (e.g. GitHub Enterprise).
    pub fn with_api_base(mut self, api_base: impl Into<String>) -> Result<Self, RemoteError> {
        self.api_base = api_base.into();
        self.validate()?;
        Ok(self)
    }

    /// Validate required fields (owner/repo/branch/path non-empty, no path
    /// traversal, api_base is an http(s) URL).
    pub fn validate(&self) -> Result<(), RemoteError> {
        for (name, value) in [
            ("owner", &self.owner),
            ("repo", &self.repo),
            ("branch", &self.branch),
            ("path", &self.path),
        ] {
            if value.trim().is_empty() {
                return Err(RemoteError::Other(format!(
                    "invalid GitHub config: {name} must not be empty"
                )));
            }
        }
        if self.owner.contains('/') || self.repo.contains('/') {
            return Err(RemoteError::Other(
                "invalid GitHub config: owner/repo must not contain '/'".into(),
            ));
        }
        if self.path.starts_with('/') || self.path.split('/').any(|seg| seg == "..") {
            return Err(RemoteError::Other(
                "invalid GitHub config: path must be repo-relative without '..'".into(),
            ));
        }
        let lower = self.api_base.to_ascii_lowercase();
        if !(lower.starts_with("https://") || lower.starts_with("http://")) {
            return Err(RemoteError::Other(
                "invalid GitHub config: api_base must be an http(s) URL".into(),
            ));
        }
        Ok(())
    }

    /// Map a generic [`RemoteConfig::Git`] into a GitHub config, rejecting
    /// non-GitHub providers with [`RemoteError::Unsupported`].
    pub fn from_remote_config(cfg: &RemoteConfig) -> Result<Self, RemoteError> {
        match cfg {
            RemoteConfig::Git {
                provider,
                api_base,
                owner,
                repo,
                branch,
                path,
            } => {
                if *provider != super::GitProvider::GitHub {
                    return Err(RemoteError::Unsupported(
                        "only the github provider is implemented in MVP-0".into(),
                    ));
                }
                let out = Self {
                    owner: owner.clone(),
                    repo: repo.clone(),
                    branch: branch.clone(),
                    path: path.clone(),
                    api_base: api_base
                        .clone()
                        .unwrap_or_else(|| DEFAULT_GITHUB_API_BASE.to_string()),
                };
                out.validate()?;
                Ok(out)
            }
            other => Err(RemoteError::Unsupported(format!(
                "remote kind '{}' is not a GitHub config",
                other.kind()
            ))),
        }
    }

    /// Resolve the blob path for `vault_id`.
    pub fn blob_path(&self, vault_id: &str) -> String {
        self.path.replace("<vault_id>", vault_id)
    }
}

#[derive(Debug, Serialize)]
struct PutFileBody<'a> {
    message: &'a str,
    content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha: Option<&'a str>,
    branch: &'a str,
}

#[derive(Debug, Deserialize)]
struct PutResponse {
    content: Option<PutResponseContent>,
}

#[derive(Debug, Deserialize)]
struct PutResponseContent {
    sha: String,
}

#[derive(Debug, Deserialize)]
struct RefResponse {
    object: RefObject,
}

#[derive(Debug, Deserialize)]
struct RefObject {
    sha: String,
}

#[derive(Debug, Deserialize)]
struct CommitResponse {
    tree: CommitTree,
}

#[derive(Debug, Deserialize)]
struct CommitTree {
    sha: String,
}

#[derive(Debug, Deserialize)]
struct CurrentFileResponse {
    sha: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ContentsFile {
    content: Option<String>,
    encoding: Option<String>,
    sha: String,
    #[serde(default)]
    size: Option<u64>,
}

/// GitHub Contents API backend for one vault.
pub struct GitHubStore {
    config: GitHubConfig,
    vault_id: String,
    token: SecretBox<str>,
    client: reqwest::blocking::Client,
    retry_base_delay: Duration,
}

impl fmt::Debug for GitHubStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitHubStore")
            .field("owner", &self.config.owner)
            .field("repo", &self.config.repo)
            .field("branch", &self.config.branch)
            .field("path", &self.config.blob_path(&self.vault_id))
            .field("api_base", &self.config.api_base)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

impl GitHubStore {
    /// Create a GitHub backend for `vault_id` using the user-provided PAT.
    pub fn new(
        config: GitHubConfig,
        vault_id: impl Into<String>,
        token: impl Into<String>,
    ) -> Result<Self, RemoteError> {
        config.validate()?;
        let vault_id = vault_id.into();
        if vault_id.is_empty() {
            return Err(RemoteError::Other("vault id must not be empty".into()));
        }
        let token: String = token.into();
        if token.trim().is_empty() {
            return Err(RemoteError::Auth("GitHub token is empty".into()));
        }
        let client = reqwest::blocking::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .build()
            .map_err(|e| RemoteError::Other(format!("HTTP client error: {e}")))?;
        Ok(Self {
            config,
            vault_id,
            token: SecretBox::from(token.into_boxed_str()),
            client,
            retry_base_delay: RETRY_BASE_DELAY,
        })
    }

    /// Override the retry backoff base delay (used by tests to avoid sleeping).
    pub fn with_retry_base_delay(mut self, delay: Duration) -> Self {
        self.retry_base_delay = delay;
        self
    }

    /// Configured owner/repo/branch/path/api_base.
    pub fn config(&self) -> &GitHubConfig {
        &self.config
    }

    fn contents_url(&self) -> String {
        format!(
            "{}/repos/{}/{}/contents/{}",
            self.config.api_base.trim_end_matches('/'),
            self.config.owner,
            self.config.repo,
            self.config.blob_path(&self.vault_id)
        )
    }

    fn request(&self, method: reqwest::Method, url: &str) -> reqwest::blocking::RequestBuilder {
        self.client
            .request(method, url)
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Bearer {}", self.token.expose_secret()),
            )
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .header(reqwest::header::USER_AGENT, USER_AGENT)
    }

    fn map_send_error(&self, err: reqwest::Error) -> RemoteError {
        if err.is_timeout() || err.is_connect() {
            RemoteError::Network(err.to_string())
        } else {
            RemoteError::Other(format!("GitHub request failed: {err}"))
        }
    }

    fn map_status_error(
        &self,
        status: reqwest::StatusCode,
        retry_after: Option<&str>,
    ) -> RemoteError {
        match status.as_u16() {
            401 | 403 => RemoteError::Auth(format!("GitHub returned HTTP {}", status.as_u16())),
            404 => RemoteError::NotFound,
            409 | 422 => RemoteError::Conflict {
                expected: None,
                actual: None,
            },
            429 => {
                let retry_after_secs = retry_after.and_then(|s| s.parse().ok());
                RemoteError::RateLimited { retry_after_secs }
            }
            code => RemoteError::Other(format!("GitHub returned HTTP {code}")),
        }
    }

    fn map_put_status(&self, base_rev: Option<&str>, status: reqwest::StatusCode) -> RemoteError {
        match status.as_u16() {
            401 | 403 => RemoteError::Auth(format!("GitHub returned HTTP {}", status.as_u16())),
            404 => RemoteError::NotFound,
            409 | 422 => RemoteError::Conflict {
                expected: base_rev.map(str::to_string),
                actual: None,
            },
            429 => RemoteError::RateLimited {
                retry_after_secs: None,
            },
            code => RemoteError::Other(format!("GitHub returned HTTP {code}")),
        }
    }

    fn retry_delay(&self, attempt: usize, retry_after_secs: Option<u64>) -> Duration {
        match retry_after_secs {
            Some(secs) => Duration::from_secs(secs),
            None => {
                let multiplier = 1u32.checked_shl(attempt as u32).unwrap_or(u32::MAX);
                self.retry_base_delay
                    .checked_mul(multiplier)
                    .unwrap_or(self.retry_base_delay)
            }
        }
    }

    fn parse_retry_after(headers: &reqwest::header::HeaderMap) -> Option<u64> {
        headers
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse().ok())
    }

    fn git_url(&self, suffix: &str) -> String {
        format!(
            "{}/repos/{}/{}/{}",
            self.config.api_base.trim_end_matches('/'),
            self.config.owner,
            self.config.repo,
            suffix
        )
    }

    /// Send a request created by `make`, retrying 429 responses up to
    /// [`MAX_HTTP_RETRIES`] times with exponential backoff / `Retry-After`.
    fn send_retrying<F>(&self, mut make: F) -> Result<reqwest::blocking::Response, RemoteError>
    where
        F: FnMut() -> reqwest::blocking::RequestBuilder,
    {
        let mut attempt = 0usize;
        loop {
            match make().send() {
                Ok(response) => {
                    if response.status().as_u16() == 429 {
                        let retry_after = Self::parse_retry_after(response.headers());
                        if attempt >= MAX_HTTP_RETRIES {
                            return Err(RemoteError::RateLimited {
                                retry_after_secs: retry_after,
                            });
                        }
                        let delay = self.retry_delay(attempt, retry_after);
                        if !delay.is_zero() {
                            thread::sleep(delay);
                        }
                        attempt += 1;
                        continue;
                    }
                    return Ok(response);
                }
                Err(err) => return Err(self.map_send_error(err)),
            }
        }
    }

    fn current_file_sha(&self) -> Result<Option<String>, RemoteError> {
        let url = self.contents_url();
        let response = self.send_retrying(|| {
            self.request(reqwest::Method::GET, &url)
                .query(&[("ref", self.config.branch.as_str())])
        })?;
        let status = response.status();
        if status.as_u16() == 404 {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(self.map_put_status(None, status));
        }
        let parsed: CurrentFileResponse = response
            .json()
            .map_err(|e| RemoteError::Other(format!("invalid GitHub contents JSON: {e}")))?;
        let sha = parsed
            .sha
            .ok_or_else(|| RemoteError::Other("GitHub contents response missing sha".into()))?;
        if sha.trim().is_empty() {
            return Err(RemoteError::Other(
                "GitHub contents response has empty sha".into(),
            ));
        }
        Ok(Some(sha))
    }

    fn get_ref_head(&self) -> Result<String, RemoteError> {
        let url = self.git_url(&format!("git/ref/heads/{}", self.config.branch));
        let response = self.send_retrying(|| self.request(reqwest::Method::GET, &url))?;
        if !response.status().is_success() {
            return Err(self.map_put_status(None, response.status()));
        }
        let parsed: RefResponse = response
            .json()
            .map_err(|e| RemoteError::Other(format!("invalid GitHub ref JSON: {e}")))?;
        if parsed.object.sha.trim().is_empty() {
            return Err(RemoteError::Other("GitHub ref has empty sha".into()));
        }
        Ok(parsed.object.sha)
    }

    fn post_git_json(
        &self,
        url: &str,
        body: &serde_json::Value,
        base_rev: Option<&str>,
    ) -> Result<serde_json::Value, RemoteError> {
        let response =
            self.send_retrying(|| self.request(reqwest::Method::POST, url).json(body))?;
        if !response.status().is_success() {
            return Err(self.map_put_status(base_rev, response.status()));
        }
        response
            .json()
            .map_err(|e| RemoteError::Other(format!("invalid GitHub git JSON: {e}")))
    }

    fn put_large(
        &self,
        base_rev: Option<&str>,
        blob: &[u8],
        message: &str,
    ) -> Result<RemoteHead, RemoteError> {
        let container = parse_container(blob).map_err(|e| {
            RemoteError::Other(format!("GitHub put blob is not a valid container: {e}"))
        })?;
        let file_path = self.config.blob_path(&self.vault_id);

        // Conditional check against the current file blob sha.
        let current = self.current_file_sha()?;
        match (base_rev, current.as_deref()) {
            (None, Some(actual)) => {
                return Err(RemoteError::Conflict {
                    expected: None,
                    actual: Some(actual.to_string()),
                })
            }
            (Some(expected), None) => {
                return Err(RemoteError::Conflict {
                    expected: Some(expected.to_string()),
                    actual: None,
                })
            }
            (Some(expected), Some(actual)) if expected != actual => {
                return Err(RemoteError::Conflict {
                    expected: Some(expected.to_string()),
                    actual: Some(actual.to_string()),
                })
            }
            _ => {}
        }

        // Read current branch head commit and its tree.
        let head_commit = self.get_ref_head()?;
        let commit_url = self.git_url(&format!("git/commits/{head_commit}"));
        let commit_resp = self.send_retrying(|| self.request(reqwest::Method::GET, &commit_url))?;
        if !commit_resp.status().is_success() {
            return Err(self.map_put_status(base_rev, commit_resp.status()));
        }
        let commit_parsed: CommitResponse = commit_resp
            .json()
            .map_err(|e| RemoteError::Other(format!("invalid GitHub commit JSON: {e}")))?;
        let base_tree_sha = commit_parsed.tree.sha;

        // blob -> tree -> commit
        let blob_resp = self.post_git_json(
            &self.git_url("git/blobs"),
            &serde_json::json!({
                "content": base64::engine::general_purpose::STANDARD.encode(blob),
                "encoding": "base64"
            }),
            base_rev,
        )?;
        let new_blob_sha = blob_resp
            .get("sha")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| RemoteError::Other("GitHub blob response missing sha".into()))?
            .to_string();

        let tree_resp = self.post_git_json(
            &self.git_url("git/trees"),
            &serde_json::json!({
                "base_tree": base_tree_sha,
                "tree": [{
                    "path": file_path,
                    "mode": "100644",
                    "type": "blob",
                    "sha": new_blob_sha,
                }]
            }),
            base_rev,
        )?;
        let new_tree_sha = tree_resp
            .get("sha")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| RemoteError::Other("GitHub tree response missing sha".into()))?
            .to_string();

        let message = if message.is_empty() {
            "passwdcask sync"
        } else {
            message
        };
        let commit_new_resp = self.post_git_json(
            &self.git_url("git/commits"),
            &serde_json::json!({
                "message": message,
                "tree": new_tree_sha,
                "parents": [head_commit],
            }),
            base_rev,
        )?;
        let new_commit_sha = commit_new_resp
            .get("sha")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| RemoteError::Other("GitHub commit response missing sha".into()))?
            .to_string();

        // Re-check branch head before updating the ref (detect concurrent pushes).
        let head_now = self.get_ref_head()?;
        if head_now != head_commit {
            return Err(RemoteError::Conflict {
                expected: Some(
                    base_rev
                        .map(str::to_string)
                        .unwrap_or_else(|| head_commit.clone()),
                ),
                actual: Some(head_now),
            });
        }

        let ref_url = self.git_url(&format!("git/refs/heads/{}", self.config.branch));
        let patch = self.send_retrying(|| {
            self.request(reqwest::Method::PATCH, &ref_url)
                .json(&serde_json::json!({"sha": new_commit_sha, "force": false}))
        })?;
        if !patch.status().is_success() {
            return Err(self.map_put_status(base_rev, patch.status()));
        }
        Ok(RemoteHead::new(
            new_blob_sha,
            container.seq,
            blob.len() as u64,
        ))
    }

    fn put_small(
        &self,
        base_rev: Option<&str>,
        blob: &[u8],
        message: &str,
    ) -> Result<RemoteHead, RemoteError> {
        let container = parse_container(blob).map_err(|e| {
            RemoteError::Other(format!("GitHub put blob is not a valid container: {e}"))
        })?;
        let body = PutFileBody {
            message: if message.is_empty() {
                "passwdcask sync"
            } else {
                message
            },
            content: base64::engine::general_purpose::STANDARD.encode(blob),
            sha: base_rev,
            branch: &self.config.branch,
        };
        let url = self.contents_url();
        let mut attempt = 0usize;
        loop {
            let mut request = self.request(reqwest::Method::PUT, &url).json(&body);
            if base_rev.is_none() {
                // Create-only request; no `sha` is sent for a new file.
                request = request.header("If-None-Match", "*");
            }
            match request.send() {
                Ok(response) => {
                    let status = response.status();
                    if status.as_u16() == 429 {
                        let retry_after = Self::parse_retry_after(response.headers());
                        if attempt >= MAX_HTTP_RETRIES {
                            return Err(RemoteError::RateLimited {
                                retry_after_secs: retry_after,
                            });
                        }
                        let delay = self.retry_delay(attempt, retry_after);
                        if !delay.is_zero() {
                            thread::sleep(delay);
                        }
                        attempt += 1;
                        continue;
                    }
                    if status.is_success() {
                        let parsed: PutResponse = response.json().map_err(|e| {
                            RemoteError::Other(format!("invalid GitHub put response JSON: {e}"))
                        })?;
                        let content = parsed.content.ok_or_else(|| {
                            RemoteError::Other("GitHub put response missing content.sha".into())
                        })?;
                        if content.sha.trim().is_empty() {
                            return Err(RemoteError::Other(
                                "GitHub put response returned empty content.sha".into(),
                            ));
                        }
                        return Ok(RemoteHead::new(
                            content.sha,
                            container.seq,
                            blob.len() as u64,
                        ));
                    }
                    return Err(self.map_put_status(base_rev, status));
                }
                Err(err) => return Err(self.map_send_error(err)),
            }
        }
    }

    fn fetch_contents(&self) -> Result<(ContentsFile, Vec<u8>), RemoteError> {
        let url = self.contents_url();
        let response = self
            .request(reqwest::Method::GET, &url)
            .query(&[("ref", self.config.branch.as_str())])
            .send()
            .map_err(|e| self.map_send_error(e))?;

        let status = response.status();
        if !status.is_success() {
            let retry_after = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            return Err(self.map_status_error(status, retry_after.as_deref()));
        }

        let file: ContentsFile = response
            .json()
            .map_err(|e| RemoteError::Other(format!("invalid GitHub contents JSON: {e}")))?;
        let encoding = file.encoding.as_deref().unwrap_or("");
        if encoding != "base64" {
            return Err(RemoteError::Other(format!(
                "unsupported GitHub contents encoding '{encoding}'"
            )));
        }
        let raw = file.content.as_deref().unwrap_or("");
        let compact: Vec<u8> = raw.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&compact)
            .map_err(|e| RemoteError::Other(format!("invalid GitHub base64 content: {e}")))?;
        if let Some(expected_size) = file.size {
            if expected_size as usize != bytes.len() {
                return Err(RemoteError::Other(format!(
                    "GitHub content size mismatch: expected {expected_size}, got {}",
                    bytes.len()
                )));
            }
        }
        Ok((file, bytes))
    }
}

fn head_from_content(sha: &str, bytes: &[u8]) -> Result<RemoteHead, RemoteError> {
    let container = parse_container(bytes)
        .map_err(|e| RemoteError::Other(format!("GitHub blob is not a valid container: {e}")))?;
    Ok(RemoteHead::new(sha, container.seq, bytes.len() as u64))
}

impl RemoteStore for GitHubStore {
    fn head(&self) -> Result<RemoteHead, RemoteError> {
        let (file, bytes) = self.fetch_contents()?;
        head_from_content(&file.sha, &bytes)
    }

    fn get(&self) -> Result<Vec<u8>, RemoteError> {
        let (_file, bytes) = self.fetch_contents()?;
        Ok(bytes)
    }

    fn put(
        &self,
        base_rev: Option<&str>,
        blob: &[u8],
        message: &str,
    ) -> Result<RemoteHead, RemoteError> {
        if blob.len() > SMALL_FILE_LIMIT {
            self.put_large(base_rev, blob, message)
        } else {
            self.put_small(base_rev, blob, message)
        }
    }

    fn list_history(&self) -> Result<Vec<RemoteHead>, RemoteError> {
        match self.head() {
            Ok(head) => Ok(vec![head]),
            Err(RemoteError::NotFound) => Ok(Vec::new()),
            Err(err) => Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote::conformance_blob;
    use base64::engine::general_purpose::STANDARD;
    use serde_json::json;
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const VAULT_ID: &str = "11223344556677889900aabbccddeeff";

    fn wrapped_base64(bytes: &[u8]) -> String {
        let encoded = STANDARD.encode(bytes);
        let mut out = String::new();
        for chunk in encoded.as_bytes().chunks(60) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        out
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn head_and_get_decode_contents_api_and_send_auth() {
        let server = MockServer::start().await;
        let blob = conformance_blob(3, None);
        Mock::given(method("GET"))
            .and(path(format!(
                "/repos/my-org/my-repo/contents/vaults/{VAULT_ID}.cblob"
            )))
            .and(query_param("ref", "main"))
            .and(header("authorization", "Bearer test-pat"))
            .and(header("accept", "application/vnd.github+json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": format!("{VAULT_ID}.cblob"),
                "path": format!("vaults/{VAULT_ID}.cblob"),
                "sha": "git-sha-abc123",
                "size": blob.len(),
                "encoding": "base64",
                "content": wrapped_base64(&blob),
                "type": "file"
            })))
            .mount(&server)
            .await;

        let server_uri = server.uri();
        let head = tokio::task::spawn_blocking(move || {
            let cfg = GitHubConfig::new("my-org", "my-repo")
                .unwrap()
                .with_api_base(server_uri)
                .unwrap();
            GitHubStore::new(cfg, VAULT_ID, "test-pat").unwrap().head()
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(head.rev, "git-sha-abc123");
        assert_eq!(head.seq, 3);
        assert_eq!(head.size, blob.len() as u64);

        let server_uri = server.uri();
        let blob_for_check = blob.clone();
        let got = tokio::task::spawn_blocking(move || {
            let cfg = GitHubConfig::new("my-org", "my-repo")
                .unwrap()
                .with_api_base(server_uri)
                .unwrap();
            GitHubStore::new(cfg, VAULT_ID, "test-pat").unwrap().get()
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(got, blob_for_check);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn head_and_get_map_not_found_auth_and_bad_content() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/repos/my-org/my-repo/contents/vaults/{VAULT_ID}.cblob"
            )))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({"message":"Not Found"})))
            .mount(&server)
            .await;

        let uri = server.uri();
        let err = tokio::task::spawn_blocking(move || {
            let cfg = GitHubConfig::new("my-org", "my-repo")
                .unwrap()
                .with_api_base(uri)
                .unwrap();
            GitHubStore::new(cfg, VAULT_ID, "test-pat").unwrap().head()
        })
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(err, RemoteError::NotFound);

        let server2 = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(401).set_body_json(json!({"message":"Bad credentials"})),
            )
            .mount(&server2)
            .await;
        let uri = server2.uri();
        let err = tokio::task::spawn_blocking(move || {
            let cfg = GitHubConfig::new("my-org", "my-repo")
                .unwrap()
                .with_api_base(uri)
                .unwrap();
            GitHubStore::new(cfg, VAULT_ID, "bad-token").unwrap().get()
        })
        .await
        .unwrap()
        .unwrap_err();
        assert!(matches!(err, RemoteError::Auth(_)), "{err:?}");

        let server3 = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "sha": "s",
                "size": 10,
                "encoding": "base64",
                "content": "!!!not-base64!!!"
            })))
            .mount(&server3)
            .await;
        let uri = server3.uri();
        let err = tokio::task::spawn_blocking(move || {
            let cfg = GitHubConfig::new("my-org", "my-repo")
                .unwrap()
                .with_api_base(uri)
                .unwrap();
            GitHubStore::new(cfg, VAULT_ID, "test-pat").unwrap().get()
        })
        .await
        .unwrap()
        .unwrap_err();
        assert!(matches!(err, RemoteError::Other(_)), "{err:?}");
    }

    #[test]
    fn config_mapping_from_remote_config_and_validation() {
        let cfg = GitHubConfig::new("org", "repo").unwrap();
        assert_eq!(cfg.branch, "main");
        assert_eq!(cfg.path, "vaults/<vault_id>.cblob");
        assert_eq!(cfg.blob_path("v1"), "vaults/v1.cblob");
        assert!(GitHubConfig::new("", "r").is_err());
        assert!(GitHubConfig::new("o", " ").is_err());
        assert!(GitHubConfig::new("o/r", "r").is_err());
        assert!(cfg.clone().with_branch("").is_err());
        assert!(cfg.clone().with_path("../x").is_err());
        assert!(cfg.clone().with_api_base("ftp://x").is_err());

        let no_defaults = serde_json::json!({
            "kind": "git", "provider": "github", "owner": "u", "repo": "v"
        });
        let text = "kind = \"git\"\nprovider = \"github\"\nowner = \"u\"\nrepo = \"v\"\n";
        let remote: RemoteConfig = toml::from_str(text).unwrap();
        let gh = GitHubConfig::from_remote_config(&remote).unwrap();
        assert_eq!(gh.owner, "u");
        assert_eq!(gh.repo, "v");
        assert_eq!(gh.api_base, DEFAULT_GITHUB_API_BASE);
        let _ = no_defaults;

        for provider in ["gitlab", "gitea"] {
            let cfg: RemoteConfig = toml::from_str(&format!(
                "kind = \"git\"\nprovider = \"{provider}\"\nowner = \"u\"\nrepo = \"v\"\n"
            ))
            .unwrap();
            assert!(matches!(
                GitHubConfig::from_remote_config(&cfg),
                Err(RemoteError::Unsupported(_))
            ));
        }
        let local: RemoteConfig = toml::from_str("kind = \"local\"\npath = \"/tmp\"\n").unwrap();
        assert!(matches!(
            GitHubConfig::from_remote_config(&local),
            Err(RemoteError::Unsupported(_))
        ));
    }

    #[test]
    fn debug_redacts_token_and_no_default_repo_constant() {
        let cfg = GitHubConfig::new("org", "repo").unwrap();
        let store = GitHubStore::new(cfg, VAULT_ID, "super-secret-pat").unwrap();
        let dbg = format!("{store:?}");
        assert!(!dbg.contains("super-secret-pat"));
        assert!(dbg.contains("[REDACTED]"));
    }

    fn body_json_for(blob: &[u8], message: &str) -> serde_json::Value {
        json!({
            "message": message,
            "content": STANDARD.encode(blob),
            "branch": "main"
        })
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn put_small_create_omits_sha_and_sends_if_none_match() {
        let server = MockServer::start().await;
        let blob = conformance_blob(1, None);
        Mock::given(method("PUT"))
            .and(path(format!(
                "/repos/my-org/my-repo/contents/vaults/{VAULT_ID}.cblob"
            )))
            .and(header("authorization", "Bearer test-pat"))
            .and(header("if-none-match", "*"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "content": {"sha": "new-blob-sha", "name": format!("{VAULT_ID}.cblob")},
                "commit": {"sha": "commit-sha"}
            })))
            .mount(&server)
            .await;

        let uri = server.uri();
        let blob_for_call = blob.clone();
        let head = tokio::task::spawn_blocking(move || {
            let cfg = GitHubConfig::new("my-org", "my-repo")
                .unwrap()
                .with_api_base(uri)
                .unwrap();
            GitHubStore::new(cfg, VAULT_ID, "test-pat")
                .unwrap()
                .with_retry_base_delay(Duration::ZERO)
                .put(None, &blob_for_call, "initial import")
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(head.rev, "new-blob-sha");
        assert_eq!(head.seq, 1);
        assert_eq!(head.size, blob.len() as u64);

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        let body: serde_json::Value = requests[0].body_json().unwrap();
        assert_eq!(body["message"], "initial import");
        assert_eq!(body["branch"], "main");
        assert_eq!(body["content"], STANDARD.encode(&blob));
        assert!(body.get("sha").is_none(), "create must omit sha: {body}");
        assert_eq!(body, body_json_for(&blob, "initial import"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn put_small_update_includes_base_rev_as_sha() {
        let server = MockServer::start().await;
        let blob = conformance_blob(2, None);
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content": {"sha": "updated-blob-sha"}
            })))
            .mount(&server)
            .await;

        let uri = server.uri();
        let blob_for_call = blob.clone();
        let head = tokio::task::spawn_blocking(move || {
            let cfg = GitHubConfig::new("my-org", "my-repo")
                .unwrap()
                .with_api_base(uri)
                .unwrap();
            GitHubStore::new(cfg, VAULT_ID, "test-pat")
                .unwrap()
                .with_retry_base_delay(Duration::ZERO)
                .put(Some("old-rev-sha"), &blob_for_call, "sync update")
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(head.rev, "updated-blob-sha");
        assert_eq!(head.seq, 2);

        let requests = server.received_requests().await.unwrap();
        let body: serde_json::Value = requests[0].body_json().unwrap();
        assert_eq!(body["sha"], "old-rev-sha");
        assert!(requests[0].headers.get("if-none-match").is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn put_small_maps_http_errors() {
        let blob = conformance_blob(1, None);
        let cases: &[(u16, &str)] = &[
            (401, "auth"),
            (403, "auth"),
            (404, "notfound"),
            (409, "conflict"),
            (422, "conflict"),
        ];
        for (code, expected) in cases {
            let server = MockServer::start().await;
            Mock::given(method("PUT"))
                .respond_with(ResponseTemplate::new(*code))
                .mount(&server)
                .await;
            let uri = server.uri();
            let blob_for_call = blob.clone();
            let result = tokio::task::spawn_blocking(move || {
                let cfg = GitHubConfig::new("my-org", "my-repo")
                    .unwrap()
                    .with_api_base(uri)
                    .unwrap();
                GitHubStore::new(cfg, VAULT_ID, "test-pat")
                    .unwrap()
                    .with_retry_base_delay(Duration::ZERO)
                    .put(Some("base-sha"), &blob_for_call, "msg")
            })
            .await
            .unwrap();
            let err = result.unwrap_err();
            match *expected {
                "auth" => assert!(matches!(err, RemoteError::Auth(_)), "{code}: {err:?}"),
                "notfound" => assert_eq!(err, RemoteError::NotFound, "{code}"),
                "conflict" => assert!(
                    matches!(
                        err,
                        RemoteError::Conflict {
                            expected: Some(ref e),
                            ..
                        } if e == "base-sha"
                    ),
                    "{code}: {err:?}"
                ),
                _ => unreachable!(),
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn put_small_retries_429_three_times_then_succeeds() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let server = MockServer::start().await;
        let blob = conformance_blob(1, None);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);
        Mock::given(method("PUT"))
            .respond_with(move |_req: &wiremock::Request| {
                let n = calls_clone.fetch_add(1, Ordering::SeqCst);
                if n < MAX_HTTP_RETRIES {
                    ResponseTemplate::new(429).insert_header("Retry-After", "0")
                } else {
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"content": {"sha": "after-retry"}}))
                }
            })
            .mount(&server)
            .await;

        let uri = server.uri();
        let blob_for_call = blob.clone();
        let head = tokio::task::spawn_blocking(move || {
            let cfg = GitHubConfig::new("my-org", "my-repo")
                .unwrap()
                .with_api_base(uri)
                .unwrap();
            GitHubStore::new(cfg, VAULT_ID, "test-pat")
                .unwrap()
                .with_retry_base_delay(Duration::ZERO)
                .put(None, &blob_for_call, "retry")
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(head.rev, "after-retry");
        assert_eq!(calls.load(Ordering::SeqCst), MAX_HTTP_RETRIES + 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn put_small_returns_rate_limited_after_retry_exhaustion() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let server = MockServer::start().await;
        let blob = conformance_blob(1, None);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);
        Mock::given(method("PUT"))
            .respond_with(move |_req: &wiremock::Request| {
                calls_clone.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(429).insert_header("Retry-After", "0")
            })
            .mount(&server)
            .await;
        let uri = server.uri();
        let result = tokio::task::spawn_blocking(move || {
            let cfg = GitHubConfig::new("my-org", "my-repo")
                .unwrap()
                .with_api_base(uri)
                .unwrap();
            GitHubStore::new(cfg, VAULT_ID, "test-pat")
                .unwrap()
                .with_retry_base_delay(Duration::ZERO)
                .put(None, &blob, "retry exhausted")
        })
        .await
        .unwrap();
        assert!(matches!(result, Err(RemoteError::RateLimited { .. })));
        assert_eq!(calls.load(Ordering::SeqCst), MAX_HTTP_RETRIES + 1);
    }

    fn large_blob(seq: u64) -> Vec<u8> {
        use crate::crypto::kdf::KdfParams;
        use crate::crypto::keys::SymKey;
        use crate::format::seal;
        use crate::vault::{Category, Field, FieldKind, Item, Vault};
        let ak = SymKey::from_bytes([0x42; 32]);
        let kdf = KdfParams::new(32_768, 1, 1, [0x11; 16]);
        let mut vault = Vault::new(
            "11223344556677889900aabbccddeeff",
            "ffeeddccbbaa99887766554433221100",
            "Large",
            100,
        );
        for i in 0..17 {
            let mut item = Item::new(format!("i{i}"), "Large Item", Category::SecureNote, 100);
            item.fields = vec![Field::new(
                "f-note",
                FieldKind::Text,
                "Note",
                "x".repeat(65_000),
            )];
            vault.items.push(item);
        }
        let bytes = seal(&ak, &kdf, &vault, seq, None)
            .unwrap()
            .to_canonical_bytes()
            .unwrap();
        assert!(
            bytes.len() > SMALL_FILE_LIMIT,
            "test blob too small: {}",
            bytes.len()
        );
        bytes
    }

    async fn mount_large_success_mocks_async(
        server: &MockServer,
        current_sha: Option<&str>,
        ref_handler: impl Fn(usize) -> String + Send + Sync + 'static,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let file_path = format!("/repos/my-org/my-repo/contents/vaults/{VAULT_ID}.cblob");
        if let Some(sha) = current_sha {
            Mock::given(method("GET"))
                .and(path(file_path.clone()))
                .and(query_param("ref", "main"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"sha": sha, "encoding": "none", "content": ""})),
                )
                .mount(server)
                .await;
        } else {
            Mock::given(method("GET"))
                .and(path(file_path.clone()))
                .and(query_param("ref", "main"))
                .respond_with(ResponseTemplate::new(404))
                .mount(server)
                .await;
        }

        let calls = Arc::new(AtomicUsize::new(0));
        Mock::given(method("GET"))
            .and(path("/repos/my-org/my-repo/git/ref/heads/main"))
            .respond_with(move |_req: &wiremock::Request| {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(json!({"object": {"sha": ref_handler(n)}}))
            })
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/my-org/my-repo/git/commits/commit-1"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"tree": {"sha": "tree-1"}})),
            )
            .mount(server)
            .await;
        Mock::given(method("POST"))
            .and(path("/repos/my-org/my-repo/git/blobs"))
            .respond_with(
                ResponseTemplate::new(201).set_body_json(json!({"sha": "blob-sha-large"})),
            )
            .mount(server)
            .await;
        Mock::given(method("POST"))
            .and(path("/repos/my-org/my-repo/git/trees"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({"sha": "tree-2"})))
            .mount(server)
            .await;
        Mock::given(method("POST"))
            .and(path("/repos/my-org/my-repo/git/commits"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({"sha": "commit-2"})))
            .mount(server)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/repos/my-org/my-repo/git/refs/heads/main"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"object": {"sha": "commit-2"}})),
            )
            .mount(server)
            .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn put_large_uses_git_data_api_and_returns_blob_sha() {
        let server = MockServer::start().await;
        let blob = large_blob(1);
        mount_large_success_mocks_async(&server, None, |_| "commit-1".to_string()).await;
        let uri = server.uri();
        let blob_len = blob.len();
        let blob_for_call = blob.clone();
        let head = tokio::task::spawn_blocking(move || {
            let cfg = GitHubConfig::new("my-org", "my-repo")
                .unwrap()
                .with_api_base(uri)
                .unwrap();
            GitHubStore::new(cfg, VAULT_ID, "test-pat").unwrap().put(
                None,
                &blob_for_call,
                "large create",
            )
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(head.rev, "blob-sha-large");
        assert_eq!(head.seq, 1);
        assert_eq!(head.size, blob_len as u64);

        let requests = server.received_requests().await.unwrap();
        let sequence: Vec<(String, String)> = requests
            .iter()
            .map(|r| (r.method.to_string(), r.url.path().to_string()))
            .collect();
        assert_eq!(
            sequence,
            vec![
                (
                    "GET".into(),
                    format!("/repos/my-org/my-repo/contents/vaults/{VAULT_ID}.cblob")
                ),
                (
                    "GET".into(),
                    "/repos/my-org/my-repo/git/ref/heads/main".into()
                ),
                (
                    "GET".into(),
                    "/repos/my-org/my-repo/git/commits/commit-1".into()
                ),
                ("POST".into(), "/repos/my-org/my-repo/git/blobs".into()),
                ("POST".into(), "/repos/my-org/my-repo/git/trees".into()),
                ("POST".into(), "/repos/my-org/my-repo/git/commits".into()),
                (
                    "GET".into(),
                    "/repos/my-org/my-repo/git/ref/heads/main".into()
                ),
                (
                    "PATCH".into(),
                    "/repos/my-org/my-repo/git/refs/heads/main".into()
                ),
            ]
        );
        let blob_body: serde_json::Value = requests[3].body_json().unwrap();
        assert_eq!(blob_body["encoding"], "base64");
        assert_eq!(
            STANDARD
                .decode(blob_body["content"].as_str().unwrap())
                .unwrap(),
            blob
        );
        let tree_body: serde_json::Value = requests[4].body_json().unwrap();
        assert_eq!(tree_body["base_tree"], "tree-1");
        assert_eq!(
            tree_body["tree"][0]["path"],
            format!("vaults/{VAULT_ID}.cblob")
        );
        assert_eq!(tree_body["tree"][0]["sha"], "blob-sha-large");
        let commit_body: serde_json::Value = requests[5].body_json().unwrap();
        assert_eq!(commit_body["message"], "large create");
        assert_eq!(commit_body["tree"], "tree-2");
        assert_eq!(commit_body["parents"][0], "commit-1");
        let patch_body: serde_json::Value = requests[7].body_json().unwrap();
        assert_eq!(patch_body["sha"], "commit-2");
        assert_eq!(patch_body["force"], false);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn put_large_rejects_stale_file_sha_before_git_calls() {
        let server = MockServer::start().await;
        let blob = large_blob(2);
        mount_large_success_mocks_async(&server, Some("remote-file-sha"), |_| {
            "commit-1".to_string()
        })
        .await;
        let uri = server.uri();
        let result = tokio::task::spawn_blocking(move || {
            let cfg = GitHubConfig::new("my-org", "my-repo")
                .unwrap()
                .with_api_base(uri)
                .unwrap();
            GitHubStore::new(cfg, VAULT_ID, "test-pat").unwrap().put(
                Some("stale-base-sha"),
                &blob,
                "large update",
            )
        })
        .await
        .unwrap();
        assert!(
            matches!(
                result,
                Err(RemoteError::Conflict {
                    expected: Some(ref e),
                    actual: Some(ref a)
                }) if e == "stale-base-sha" && a == "remote-file-sha"
            ),
            "{result:?}"
        );
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1, "must stop after contents CAS check");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn put_large_detects_branch_head_race_before_ref_patch() {
        let server = MockServer::start().await;
        let blob = large_blob(2);
        mount_large_success_mocks_async(&server, Some("base-sha"), |n| {
            if n == 0 {
                "commit-1".to_string()
            } else {
                "commit-raced".to_string()
            }
        })
        .await;
        let uri = server.uri();
        let result = tokio::task::spawn_blocking(move || {
            let cfg = GitHubConfig::new("my-org", "my-repo")
                .unwrap()
                .with_api_base(uri)
                .unwrap();
            GitHubStore::new(cfg, VAULT_ID, "test-pat").unwrap().put(
                Some("base-sha"),
                &blob,
                "large update",
            )
        })
        .await
        .unwrap();
        assert!(
            matches!(result, Err(RemoteError::Conflict { expected: Some(ref e), actual: Some(ref a) }) if e == "base-sha" && a == "commit-raced"),
            "{result:?}"
        );
        let requests = server.received_requests().await.unwrap();
        assert!(
            requests.iter().all(|r| r.method.as_str() != "PATCH"),
            "must not PATCH ref after head race"
        );
    }

    #[test]
    fn from_remote_config_maps_custom_user_fields_without_default_preset() {
        let remote: RemoteConfig = toml::from_str(
            "kind = \"git\"\nprovider = \"github\"\napi_base = \"https://ghe.example.invalid/api/v3\"\nowner = \"user-owner\"\nrepo = \"user-repo\"\nbranch = \"trunk\"\npath = \"custom/<vault_id>.cblob\"\n",
        )
        .unwrap();
        let gh = GitHubConfig::from_remote_config(&remote).unwrap();
        assert_eq!(gh.owner, "user-owner");
        assert_eq!(gh.repo, "user-repo");
        assert_eq!(gh.branch, "trunk");
        assert_eq!(gh.path, "custom/<vault_id>.cblob");
        assert_eq!(gh.api_base, "https://ghe.example.invalid/api/v3");
        assert_eq!(gh.blob_path("v1"), "custom/v1.cblob");

        // No built-in account/repository identifiers in defaults or mapping.
        for s in [
            DEFAULT_GITHUB_API_BASE,
            DEFAULT_GITHUB_BRANCH,
            DEFAULT_GITHUB_PATH_TEMPLATE,
        ] {
            assert!(!s.contains("vince6799"));
            assert!(!s.contains("caskdb"));
        }
        // Missing owner or repo fails validation (JSON deserialization itself
        // already rejects missing required fields).
        assert!(GitHubConfig::new("", "r").is_err());
        assert!(GitHubConfig::new("o", "").is_err());
        let missing: Result<RemoteConfig, _> =
            toml::from_str("kind = \"git\"\nprovider = \"github\"\nrepo = \"r\"\n");
        assert!(missing.is_err());
    }
}
