//! Offline wiremock test suite for `GitHubStore` (`T7.3d`): first write,
//! conditional-write conflict, large-file Git Data API path, 429 retry,
//! 401 Auth and 404 NotFound.

use passwdcask_core::crypto::{KdfParams, SymKey};
use passwdcask_core::format::seal;
use passwdcask_core::remote::{
    conformance_blob, GitHubConfig, GitHubStore, RemoteError, RemoteStore, SMALL_FILE_LIMIT,
};
use passwdcask_core::vault::{Category, Field, FieldKind, Item, Vault};
use std::time::Duration;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const VAULT_ID: &str = "11223344556677889900aabbccddeeff";

fn store_for(uri: String, token: &str) -> GitHubStore {
    let cfg = GitHubConfig::new("my-org", "my-repo")
        .unwrap()
        .with_api_base(uri)
        .unwrap();
    GitHubStore::new(cfg, VAULT_ID, token)
        .unwrap()
        .with_retry_base_delay(Duration::ZERO)
}

async fn run_blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_write_small_file_creates_via_contents_api() {
    let server = MockServer::start().await;
    let blob = conformance_blob(1, None);

    Mock::given(method("PUT"))
        .and(path(format!(
            "/repos/my-org/my-repo/contents/vaults/{VAULT_ID}.cblob"
        )))
        .and(header("authorization", "Bearer pat"))
        .and(header("if-none-match", "*"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "content": {"sha": "first-blob-sha"}
        })))
        .mount(&server)
        .await;

    let blob_len = blob.len() as u64;
    let uri = server.uri();
    let blob_clone = blob.clone();
    let head = run_blocking(move || {
        let store = store_for(uri, "pat");
        assert_eq!(store.head().unwrap_err(), RemoteError::NotFound);
        store.put(None, &blob_clone, "first write")
    })
    .await
    .unwrap();
    assert_eq!(head.rev, "first-blob-sha");
    assert_eq!(head.seq, 1);
    assert_eq!(head.size, blob_len);

    let requests = server.received_requests().await.unwrap();
    let put_req = requests
        .iter()
        .find(|r| r.method.as_str() == "PUT")
        .expect("PUT request recorded");
    let body: serde_json::Value = put_req.body_json().unwrap();
    assert!(body.get("sha").is_none());
    assert_eq!(body["branch"], "main");
    assert_eq!(body["message"], "first write");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conditional_write_conflict_maps_409_and_422() {
    let blob = conformance_blob(2, None);
    for status in [409u16, 422u16] {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(status))
            .mount(&server)
            .await;
        let uri = server.uri();
        let blob_clone = blob.clone();
        let result = run_blocking(move || {
            store_for(uri, "pat").put(Some("stale-sha"), &blob_clone, "conflict")
        })
        .await;
        match result {
            Err(RemoteError::Conflict {
                expected: Some(expected),
                ..
            }) => assert_eq!(expected, "stale-sha", "status {status}"),
            other => panic!("status {status}: unexpected {other:?}"),
        }
        let requests = server.received_requests().await.unwrap();
        let body: serde_json::Value = requests[0].body_json().unwrap();
        assert_eq!(body["sha"], "stale-sha");
    }
}

fn large_blob(seq: u64) -> Vec<u8> {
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
    assert!(bytes.len() > SMALL_FILE_LIMIT);
    bytes
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_file_uses_git_data_api_and_patches_ref() {
    let server = MockServer::start().await;
    let blob = large_blob(1);
    let blob_len = blob.len() as u64;

    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/my-org/my-repo/contents/vaults/{VAULT_ID}.cblob"
        )))
        .and(query_param("ref", "main"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/my-org/my-repo/git/ref/heads/main"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({"object": {"sha": "commit-1"}})),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/my-org/my-repo/git/commits/commit-1"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({"tree": {"sha": "tree-1"}})),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/my-org/my-repo/git/blobs"))
        .respond_with(
            ResponseTemplate::new(201).set_body_json(serde_json::json!({"sha": "blob-large-sha"})),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/my-org/my-repo/git/trees"))
        .respond_with(
            ResponseTemplate::new(201).set_body_json(serde_json::json!({"sha": "tree-2"})),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/my-org/my-repo/git/commits"))
        .respond_with(
            ResponseTemplate::new(201).set_body_json(serde_json::json!({"sha": "commit-2"})),
        )
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/repos/my-org/my-repo/git/refs/heads/main"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({"object": {"sha": "commit-2"}})),
        )
        .mount(&server)
        .await;

    let uri = server.uri();
    let blob_clone = blob.clone();
    let head = run_blocking(move || store_for(uri, "pat").put(None, &blob_clone, "large write"))
        .await
        .unwrap();
    assert_eq!(head.rev, "blob-large-sha");
    assert_eq!(head.seq, 1);
    assert_eq!(head.size, blob_len);

    let requests = server.received_requests().await.unwrap();
    let methods: Vec<&str> = requests.iter().map(|r| r.method.as_str()).collect();
    assert_eq!(
        methods,
        vec!["GET", "GET", "GET", "POST", "POST", "POST", "GET", "PATCH"]
    );
    assert_eq!(
        requests[7].url.path(),
        "/repos/my-org/my-repo/git/refs/heads/main"
    );
    let patch_body: serde_json::Value = requests[7].body_json().unwrap();
    assert_eq!(patch_body["sha"], "commit-2");
    assert_eq!(patch_body["force"], false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rate_limit_429_is_retried_and_then_succeeds() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    let server = MockServer::start().await;
    let blob = conformance_blob(1, None);
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_clone = Arc::clone(&attempts);
    Mock::given(method("PUT"))
        .respond_with(move |_req: &wiremock::Request| {
            let n = attempts_clone.fetch_add(1, Ordering::SeqCst);
            if n < 2 {
                ResponseTemplate::new(429).insert_header("Retry-After", "0")
            } else {
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"content": {"sha": "retried-sha"}}))
            }
        })
        .mount(&server)
        .await;

    let uri = server.uri();
    let head = run_blocking(move || store_for(uri, "pat").put(None, &blob, "retry"))
        .await
        .unwrap();
    assert_eq!(head.rev, "retried-sha");
    assert_eq!(attempts.load(Ordering::SeqCst), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_401_and_not_found_404_are_mapped() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(401)
                .set_body_json(serde_json::json!({"message": "Bad credentials"})),
        )
        .mount(&server)
        .await;
    let uri = server.uri();
    let err = run_blocking(move || store_for(uri, "bad-pat").head())
        .await
        .unwrap_err();
    assert!(matches!(err, RemoteError::Auth(_)), "{err:?}");

    let server404 = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server404)
        .await;
    let uri = server404.uri();
    let err = run_blocking(move || store_for(uri, "pat").head())
        .await
        .unwrap_err();
    assert_eq!(err, RemoteError::NotFound);
}
