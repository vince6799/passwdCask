//! WebDAV remote store (`T7.4a`–`T7.4c`).
//!
//! Uses ETag as `rev`, Basic Auth with credentials supplied separately
//! (keyring/env), `HEAD`/`GET` for reads and conditional `PUT`
//! (`If-Match: <etag>` / `If-None-Match: *`) plus `MKCOL` for directories
//! (`T7.4b`). Redirects are followed manually only within the same origin so
//! credentials never leak to another host.

use super::{RemoteConfig, RemoteError, RemoteHead, RemoteStore};
use crate::format::parse_container;
use secrecy::{ExposeSecret, SecretBox};
use std::fmt;
use std::time::Duration;

/// Maximum same-origin redirects followed for a single request.
pub const MAX_REDIRECTS: usize = 5;
/// Default vault directory prefix under the configured WebDAV URL.
pub const WEBDAV_VAULT_DIR: &str = "vaults";
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const USER_AGENT: &str = concat!("passwdcask/", env!("CARGO_PKG_VERSION"));

/// Non-secret WebDAV configuration. `url` is the base collection URL; the blob
/// is stored at `<url>/vaults/<vault_id>.cblob`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebDavConfig {
    /// Base WebDAV directory URL (http/https).
    pub url: String,
    /// Username for Basic Auth (password is supplied separately).
    pub username: String,
}

impl WebDavConfig {
    /// Construct and validate a WebDAV config.
    pub fn new(url: impl Into<String>, username: impl Into<String>) -> Result<Self, RemoteError> {
        let cfg = Self {
            url: url.into(),
            username: username.into(),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate URL scheme and non-empty username.
    pub fn validate(&self) -> Result<(), RemoteError> {
        let lower = self.url.to_ascii_lowercase();
        if !(lower.starts_with("https://") || lower.starts_with("http://")) {
            return Err(RemoteError::Other(
                "invalid WebDAV config: url must be an http(s) URL".into(),
            ));
        }
        if self.username.trim().is_empty() {
            return Err(RemoteError::Other(
                "invalid WebDAV config: username must not be empty".into(),
            ));
        }
        Ok(())
    }

    /// Map a generic [`RemoteConfig::WebDav`] into a WebDAV config.
    pub fn from_remote_config(cfg: &RemoteConfig) -> Result<Self, RemoteError> {
        match cfg {
            RemoteConfig::WebDav { url, username } => Self::new(url.clone(), username.clone()),
            other => Err(RemoteError::Unsupported(format!(
                "remote kind '{}' is not a WebDAV config",
                other.kind()
            ))),
        }
    }

    fn vaults_url(&self) -> String {
        format!("{}/{}", self.url.trim_end_matches('/'), WEBDAV_VAULT_DIR)
    }

    /// Blob URL for `vault_id`.
    pub fn blob_url(&self, vault_id: &str) -> String {
        format!("{}/{}.cblob", self.vaults_url(), vault_id)
    }
}

/// WebDAV backend for one vault.
pub struct WebDavStore {
    config: WebDavConfig,
    vault_id: String,
    password: SecretBox<str>,
    client: reqwest::blocking::Client,
}

impl fmt::Debug for WebDavStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebDavStore")
            .field("url", &self.config.url)
            .field("username", &self.config.username)
            .field("vault_id", &self.vault_id)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

impl WebDavStore {
    /// Create a WebDAV backend with the user-supplied password/app password.
    pub fn new(
        config: WebDavConfig,
        vault_id: impl Into<String>,
        password: impl Into<String>,
    ) -> Result<Self, RemoteError> {
        config.validate()?;
        let vault_id = vault_id.into();
        let valid = !vault_id.is_empty()
            && vault_id.len() <= 64
            && vault_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !valid {
            return Err(RemoteError::Other(
                "invalid vault id for WebDAV path".into(),
            ));
        }
        let password: String = password.into();
        if password.is_empty() {
            return Err(RemoteError::Auth("WebDAV password is empty".into()));
        }
        let client = reqwest::blocking::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| RemoteError::Other(format!("HTTP client error: {e}")))?;
        Ok(Self {
            config,
            vault_id,
            password: SecretBox::from(password.into_boxed_str()),
            client,
        })
    }

    /// Configured base URL/username.
    pub fn config(&self) -> &WebDavConfig {
        &self.config
    }

    /// Blob URL.
    pub fn blob_url(&self) -> String {
        self.config.blob_url(&self.vault_id)
    }

    fn request(&self, method: reqwest::Method, url: &str) -> reqwest::blocking::RequestBuilder {
        self.client
            .request(method, url)
            .basic_auth(&self.config.username, Some(self.password.expose_secret()))
            .header(reqwest::header::USER_AGENT, USER_AGENT)
    }

    fn map_send_error(&self, err: reqwest::Error) -> RemoteError {
        if err.is_timeout() || err.is_connect() {
            RemoteError::Network(err.to_string())
        } else {
            RemoteError::Other(format!("WebDAV request failed: {err}"))
        }
    }

    fn map_status(
        &self,
        status: reqwest::StatusCode,
        headers: Option<&reqwest::header::HeaderMap>,
    ) -> RemoteError {
        match status.as_u16() {
            401 | 403 => RemoteError::Auth(format!("WebDAV returned HTTP {}", status.as_u16())),
            404 => RemoteError::NotFound,
            409 | 412 => RemoteError::Conflict {
                expected: None,
                actual: None,
            },
            429 => {
                let retry_after_secs = headers
                    .and_then(|h| h.get(reqwest::header::RETRY_AFTER))
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse().ok());
                RemoteError::RateLimited { retry_after_secs }
            }
            code => RemoteError::Other(format!("WebDAV returned HTTP {code}")),
        }
    }

    fn resolve_same_origin(&self, current: &str, location: &str) -> Result<String, RemoteError> {
        let base = reqwest::Url::parse(&self.config.url)
            .map_err(|e| RemoteError::Other(format!("invalid WebDAV base URL: {e}")))?;
        let current_url = reqwest::Url::parse(current)
            .map_err(|e| RemoteError::Other(format!("invalid WebDAV URL: {e}")))?;
        let next = current_url
            .join(location)
            .map_err(|e| RemoteError::Other(format!("invalid redirect location: {e}")))?;
        let same_origin = next.scheme() == base.scheme()
            && next.host_str() == base.host_str()
            && next.port_or_known_default() == base.port_or_known_default();
        if !same_origin {
            return Err(RemoteError::Auth(
                "refusing cross-origin WebDAV redirect".into(),
            ));
        }
        Ok(next.to_string())
    }

    /// Send a request, manually following same-origin redirects up to
    /// [`MAX_REDIRECTS`], rebuilding method/body via `build`.
    fn send_following<F>(
        &self,
        initial_method: reqwest::Method,
        initial_url: String,
        mut build: F,
    ) -> Result<reqwest::blocking::Response, RemoteError>
    where
        F: FnMut(&reqwest::Method, &str) -> reqwest::blocking::RequestBuilder,
    {
        let mut method = initial_method;
        let mut url = initial_url;
        for _ in 0..=MAX_REDIRECTS {
            let response = build(&method, &url)
                .send()
                .map_err(|e| self.map_send_error(e))?;
            let status = response.status();
            if !status.is_redirection() {
                return Ok(response);
            }
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    RemoteError::Other("WebDAV redirect missing Location header".into())
                })?
                .to_string();
            let next = self.resolve_same_origin(&url, &location)?;
            if status == reqwest::StatusCode::SEE_OTHER {
                method = reqwest::Method::GET;
            }
            url = next;
        }
        Err(RemoteError::Other("too many WebDAV redirects".into()))
    }

    fn fetch_bytes(&self) -> Result<(Vec<u8>, String), RemoteError> {
        let url = self.blob_url();
        let response = self.send_following(reqwest::Method::GET, url.clone(), |m, u| {
            self.request(m.clone(), u)
        })?;
        let status = response.status();
        if !status.is_success() {
            return Err(self.map_status(status, Some(response.headers())));
        }
        let etag = response
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let bytes = response
            .bytes()
            .map_err(|e| RemoteError::Network(e.to_string()))?
            .to_vec();
        let rev = etag.unwrap_or_else(|| crate::format::container_rev_hex(&bytes));
        Ok((bytes, rev))
    }
}

impl RemoteStore for WebDavStore {
    fn head(&self) -> Result<RemoteHead, RemoteError> {
        // HEAD first to honor WebDAV HEAD semantics and observe ETag, then GET
        // the ciphertext to read the container seq (never decrypted).
        let url = self.blob_url();
        let head_response = self.send_following(reqwest::Method::HEAD, url, |m, u| {
            self.request(m.clone(), u)
        })?;
        let status = head_response.status();
        if !status.is_success() {
            return Err(self.map_status(status, Some(head_response.headers())));
        }
        let head_etag = head_response
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let (bytes, get_rev) = self.fetch_bytes()?;
        let container = parse_container(&bytes).map_err(|e| {
            RemoteError::Other(format!("WebDAV blob is not a valid container: {e}"))
        })?;
        let rev = head_etag.unwrap_or(get_rev);
        Ok(RemoteHead::new(rev, container.seq, bytes.len() as u64))
    }

    fn get(&self) -> Result<Vec<u8>, RemoteError> {
        let (bytes, _rev) = self.fetch_bytes()?;
        Ok(bytes)
    }

    fn put(
        &self,
        base_rev: Option<&str>,
        blob: &[u8],
        _message: &str,
    ) -> Result<RemoteHead, RemoteError> {
        let container = parse_container(blob).map_err(|e| {
            RemoteError::Other(format!("WebDAV put blob is not a valid container: {e}"))
        })?;
        let seq = container.seq;

        // Ensure the `vaults/` collection exists via MKCOL (405 = already exists).
        let mkcol_method =
            reqwest::Method::from_bytes(b"MKCOL").expect("MKCOL is a valid method token");
        let dir_url = format!(
            "{}/{}",
            self.config.url.trim_end_matches('/'),
            WEBDAV_VAULT_DIR
        );
        let mkcol_resp =
            self.send_following(mkcol_method, dir_url, |m, u| self.request(m.clone(), u))?;
        let mkcol_status = mkcol_resp.status();
        if !mkcol_status.is_success() && mkcol_status.as_u16() != 405 {
            return Err(self.map_status(mkcol_status, Some(mkcol_resp.headers())));
        }
        drop(mkcol_resp);

        let url = self.blob_url();
        let response = self.send_following(reqwest::Method::PUT, url, |m, u| {
            let mut req = self
                .request(m.clone(), u)
                .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                .body(blob.to_vec());
            match base_rev {
                Some(etag) => {
                    req = req.header(reqwest::header::IF_MATCH, etag);
                }
                None => {
                    req = req.header(reqwest::header::IF_NONE_MATCH, "*");
                }
            }
            req
        })?;
        let status = response.status();
        if !status.is_success() {
            let actual = response
                .headers()
                .get(reqwest::header::ETAG)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            return match status.as_u16() {
                409 | 412 => Err(RemoteError::Conflict {
                    expected: base_rev.map(str::to_string),
                    actual,
                }),
                401 | 403 => Err(RemoteError::Auth(format!(
                    "WebDAV returned HTTP {}",
                    status.as_u16()
                ))),
                404 => Err(RemoteError::NotFound),
                429 => Err(self.map_status(status, Some(response.headers()))),
                code => Err(RemoteError::Other(format!("WebDAV returned HTTP {code}"))),
            };
        }
        let etag = response
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        drop(response);

        let rev = match etag {
            Some(rev) if !rev.is_empty() => rev,
            _ => self.head()?.rev,
        };
        Ok(RemoteHead::new(rev, seq, blob.len() as u64))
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
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const VAULT_ID: &str = "11223344556677889900aabbccddeeff";

    fn store_for(uri: &str, password: &str) -> WebDavStore {
        let cfg = WebDavConfig::new(format!("{uri}/dav"), "alice").unwrap();
        WebDavStore::new(cfg, VAULT_ID, password).unwrap()
    }

    fn basic_auth_value() -> String {
        format!("Basic {}", base64_encode("alice:app-pass"))
    }

    fn base64_encode(s: &str) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(s.as_bytes())
    }

    fn blob_path() -> String {
        format!("/dav/vaults/{VAULT_ID}.cblob")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn head_and_get_use_etag_and_basic_auth() {
        let server = MockServer::start().await;
        let blob = conformance_blob(2, None);
        Mock::given(method("HEAD"))
            .and(path(blob_path()))
            .and(header("authorization", basic_auth_value()))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("ETag", "\"etag-v2\"")
                    .insert_header("Content-Length", blob.len().to_string().as_str()),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(blob_path()))
            .and(header("authorization", basic_auth_value()))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("ETag", "\"etag-v2\"")
                    .set_body_bytes(blob.clone()),
            )
            .mount(&server)
            .await;

        let uri = server.uri();
        let blob_len = blob.len() as u64;
        let blob_for_check = blob.clone();
        let (head, got) = tokio::task::spawn_blocking(move || {
            let store = store_for(&uri, "app-pass");
            (store.head(), store.get())
        })
        .await
        .unwrap();
        let head = head.unwrap();
        assert_eq!(head.rev, "\"etag-v2\"");
        assert_eq!(head.seq, 2);
        assert_eq!(head.size, blob_len);
        assert_eq!(got.unwrap(), blob_for_check);

        let requests = server.received_requests().await.unwrap();
        let methods: Vec<&str> = requests.iter().map(|r| r.method.as_str()).collect();
        assert_eq!(methods, vec!["HEAD", "GET", "GET"]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn missing_file_and_auth_errors_are_mapped() {
        let server = MockServer::start().await;
        Mock::given(method("HEAD"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let uri = server.uri();
        let err = tokio::task::spawn_blocking(move || store_for(&uri, "p").head())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(err, RemoteError::NotFound);

        let server401 = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server401)
            .await;
        let uri = server401.uri();
        let err = tokio::task::spawn_blocking(move || store_for(&uri, "bad").get())
            .await
            .unwrap()
            .unwrap_err();
        assert!(matches!(err, RemoteError::Auth(_)), "{err:?}");

        let server403 = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&server403)
            .await;
        let uri = server403.uri();
        let err = tokio::task::spawn_blocking(move || store_for(&uri, "bad").get())
            .await
            .unwrap()
            .unwrap_err();
        assert!(matches!(err, RemoteError::Auth(_)), "{err:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn same_origin_redirect_is_followed_and_cross_origin_is_rejected() {
        let server = MockServer::start().await;
        let blob = conformance_blob(1, None);
        Mock::given(method("GET"))
            .and(path("/old/location"))
            .respond_with(
                ResponseTemplate::new(301)
                    .insert_header("Location", format!("/dav/vaults/{VAULT_ID}.cblob").as_str()),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(blob_path()))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(blob.clone()))
            .mount(&server)
            .await;
        let uri = server.uri();
        let got = tokio::task::spawn_blocking(move || {
            let store = store_for(&uri, "p");
            // Point at redirecting URL by issuing a raw path via a custom config
            // is unnecessary: test resolve_same_origin + send_following through
            // get by mounting redirect on the actual blob path instead.
            // Here we test the helper directly on the mounted redirect URL.
            store
                .send_following(
                    reqwest::Method::GET,
                    format!("{uri}/old/location"),
                    |m, u| store.request(m.clone(), u),
                )
                .and_then(|resp| {
                    let status = resp.status();
                    if status.is_success() {
                        Ok(resp.bytes().unwrap().to_vec())
                    } else {
                        Err(store.map_status(status, Some(resp.headers())))
                    }
                })
        })
        .await
        .unwrap();
        assert_eq!(got.unwrap(), blob);

        let server2 = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", "https://evil.example.invalid/x"),
            )
            .mount(&server2)
            .await;
        let uri2 = server2.uri();
        let err = tokio::task::spawn_blocking(move || store_for(&uri2, "p").get())
            .await
            .unwrap()
            .unwrap_err();
        assert!(matches!(err, RemoteError::Auth(_)), "{err:?}");
    }

    #[test]
    fn config_validation_and_remote_config_mapping() {
        assert!(WebDavConfig::new("ftp://host", "u").is_err());
        assert!(WebDavConfig::new("https://host", " ").is_err());
        let cfg = WebDavConfig::new("https://dav.example.invalid/base/", "alice").unwrap();
        assert_eq!(
            cfg.blob_url(VAULT_ID),
            format!("https://dav.example.invalid/base/vaults/{VAULT_ID}.cblob")
        );

        let remote: RemoteConfig = toml::from_str(
            "kind = \"webdav\"\nurl = \"https://dav.example.invalid/base\"\nusername = \"bob\"\n",
        )
        .unwrap();
        let mapped = WebDavConfig::from_remote_config(&remote).unwrap();
        assert_eq!(mapped.username, "bob");
        let local: RemoteConfig = toml::from_str("kind = \"local\"\npath = \"/tmp/x\"\n").unwrap();
        assert!(matches!(
            WebDavConfig::from_remote_config(&local),
            Err(RemoteError::Unsupported(_))
        ));

        let cfg = WebDavConfig::new("https://dav.example.invalid", "alice").unwrap();
        let store = WebDavStore::new(cfg, VAULT_ID, "top-secret-password").unwrap();
        let dbg = format!("{store:?}");
        assert!(!dbg.contains("top-secret-password"));
        assert!(dbg.contains("[REDACTED]"));
    }

    fn blob_path_for(prefix: &str) -> String {
        format!("/{prefix}/vaults/{VAULT_ID}.cblob")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn put_create_uses_mkcol_and_if_none_match() {
        let server = MockServer::start().await;
        let blob = conformance_blob(1, None);
        Mock::given(method("MKCOL"))
            .and(path("/dav/vaults"))
            .and(header("authorization", basic_auth_value()))
            .respond_with(ResponseTemplate::new(201))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path(blob_path()))
            .and(header("authorization", basic_auth_value()))
            .and(header("if-none-match", "*"))
            .respond_with(ResponseTemplate::new(201).insert_header("ETag", "\"etag-new\""))
            .mount(&server)
            .await;

        let uri = server.uri();
        let blob_for_call = blob.clone();
        let len = blob.len() as u64;
        let head = tokio::task::spawn_blocking(move || {
            store_for(&uri, "app-pass").put(None, &blob_for_call, "create")
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(head.rev, "\"etag-new\"");
        assert_eq!(head.seq, 1);
        assert_eq!(head.size, len);
        let requests = server.received_requests().await.unwrap();
        let methods: Vec<&str> = requests.iter().map(|r| r.method.as_str()).collect();
        assert_eq!(methods, vec!["MKCOL", "PUT"]);
        assert_eq!(requests[1].body, blob);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn put_update_sends_if_match_and_accepts_existing_mkcol_405() {
        let server = MockServer::start().await;
        let blob = conformance_blob(2, None);
        Mock::given(method("MKCOL"))
            .and(path("/dav/vaults"))
            .respond_with(ResponseTemplate::new(405))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path(blob_path()))
            .and(header("if-match", "\"etag-old\""))
            .and(header("authorization", basic_auth_value()))
            .respond_with(ResponseTemplate::new(200).insert_header("ETag", "\"etag-updated\""))
            .mount(&server)
            .await;
        let uri = server.uri();
        let blob_for_call = blob.clone();
        let head = tokio::task::spawn_blocking(move || {
            store_for(&uri, "app-pass").put(Some("\"etag-old\""), &blob_for_call, "update")
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(head.rev, "\"etag-updated\"");
        assert_eq!(head.seq, 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn put_maps_412_409_404_and_mkcol_auth() {
        let blob = conformance_blob(2, None);
        // 412 conflict echoes expected rev and actual ETag if present.
        let server = MockServer::start().await;
        Mock::given(method("MKCOL"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(412).insert_header("ETag", "\"actual-etag\""))
            .mount(&server)
            .await;
        let uri = server.uri();
        let blob_c = blob.clone();
        let err = tokio::task::spawn_blocking(move || {
            store_for(&uri, "app-pass").put(Some("\"old-etag\""), &blob_c, "x")
        })
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(
            err,
            RemoteError::Conflict {
                expected: Some("\"old-etag\"".into()),
                actual: Some("\"actual-etag\"".into())
            }
        );

        for (code, check) in [(409u16, "conflict"), (404, "notfound")] {
            let server = MockServer::start().await;
            Mock::given(method("MKCOL"))
                .respond_with(ResponseTemplate::new(201))
                .mount(&server)
                .await;
            Mock::given(method("PUT"))
                .respond_with(ResponseTemplate::new(code))
                .mount(&server)
                .await;
            let uri = server.uri();
            let blob_c = blob.clone();
            let result = tokio::task::spawn_blocking(move || {
                store_for(&uri, "app-pass").put(None, &blob_c, "x")
            })
            .await
            .unwrap();
            match check {
                "conflict" => assert!(matches!(result, Err(RemoteError::Conflict { .. }))),
                "notfound" => assert_eq!(result.unwrap_err(), RemoteError::NotFound),
                _ => unreachable!(),
            }
        }

        // MKCOL 401 -> Auth.
        let server = MockServer::start().await;
        Mock::given(method("MKCOL"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        let uri = server.uri();
        let err = tokio::task::spawn_blocking(move || store_for(&uri, "bad").put(None, &blob, "x"))
            .await
            .unwrap()
            .unwrap_err();
        assert!(matches!(err, RemoteError::Auth(_)), "{err:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn put_follows_same_origin_redirect_resending_body() {
        let server = MockServer::start().await;
        let blob = conformance_blob(2, None);
        Mock::given(method("MKCOL"))
            .and(path("/dav/vaults"))
            .respond_with(ResponseTemplate::new(201))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path(blob_path()))
            .respond_with(ResponseTemplate::new(307).insert_header(
                "Location",
                "/moved/vaults/11223344556677889900aabbccddeeff.cblob",
            ))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path(blob_path_for("moved")))
            .and(header("if-none-match", "*"))
            .and(header("authorization", basic_auth_value()))
            .respond_with(ResponseTemplate::new(201).insert_header("ETag", "\"etag-redirected\""))
            .mount(&server)
            .await;

        let uri = server.uri();
        let blob_for_call = blob.clone();
        let head = tokio::task::spawn_blocking(move || {
            store_for(&uri, "app-pass").put(None, &blob_for_call, "redirected")
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(head.rev, "\"etag-redirected\"");
        let requests = server.received_requests().await.unwrap();
        let put_requests: Vec<_> = requests
            .iter()
            .filter(|r| r.method.as_str() == "PUT")
            .collect();
        assert_eq!(put_requests.len(), 2);
        assert_eq!(put_requests[1].body, blob);
        assert_eq!(
            put_requests[1].headers.get("authorization").unwrap(),
            &basic_auth_value()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn put_without_etag_header_falls_back_to_head() {
        let server = MockServer::start().await;
        let blob = conformance_blob(1, None);
        Mock::given(method("MKCOL"))
            .respond_with(ResponseTemplate::new(201))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Mock::given(method("HEAD"))
            .respond_with(ResponseTemplate::new(200).insert_header("ETag", "\"head-etag\""))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(blob.clone()))
            .mount(&server)
            .await;
        let uri = server.uri();
        let head = tokio::task::spawn_blocking(move || {
            store_for(&uri, "app-pass").put(None, &blob, "fallback head")
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(head.rev, "\"head-etag\"");
        assert_eq!(head.seq, 1);
    }
}
