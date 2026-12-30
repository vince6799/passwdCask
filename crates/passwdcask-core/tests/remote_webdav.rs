//! Offline wiremock test suite for `WebDavStore` (`T7.4c`): MKCOL, conditional
//! PUT (`If-Match` / `If-None-Match`), ETag change conflict, 404/412 and
//! HEAD/GET ETag behavior.

use passwdcask_core::remote::{
    conformance_blob, RemoteError, RemoteStore, WebDavConfig, WebDavStore,
};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const VAULT_ID: &str = "11223344556677889900aabbccddeeff";

fn store_for(uri: &str) -> WebDavStore {
    let cfg = WebDavConfig::new(format!("{uri}/dav"), "alice").unwrap();
    WebDavStore::new(cfg, VAULT_ID, "app-pass").unwrap()
}

fn blob_path() -> String {
    format!("/dav/vaults/{VAULT_ID}.cblob")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_accepts_mkcol_405_and_sends_if_none_match() {
    let server = MockServer::start().await;
    let blob = conformance_blob(1, None);
    Mock::given(method("MKCOL"))
        .and(path("/dav/vaults"))
        .respond_with(ResponseTemplate::new(405))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(blob_path()))
        .and(header("if-none-match", "*"))
        .respond_with(ResponseTemplate::new(201).insert_header("ETag", "\"etag-1\""))
        .mount(&server)
        .await;

    let uri = server.uri();
    let blob_call = blob.clone();
    let head = tokio::task::spawn_blocking(move || store_for(&uri).put(None, &blob_call, "create"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(head.rev, "\"etag-1\"");
    assert_eq!(head.seq, 1);
    assert_eq!(head.size, blob.len() as u64);
    let requests = server.received_requests().await.unwrap();
    let methods: Vec<&str> = requests.iter().map(|r| r.method.as_str()).collect();
    assert_eq!(methods, vec!["MKCOL", "PUT"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_sends_if_match_and_412_on_etag_change_is_conflict() {
    let server = MockServer::start().await;
    let blob = conformance_blob(2, None);
    Mock::given(method("MKCOL"))
        .and(path("/dav/vaults"))
        .respond_with(ResponseTemplate::new(201))
        .mount(&server)
        .await;
    // 412 with a new ETag: server state changed since base_rev.
    Mock::given(method("PUT"))
        .and(path(blob_path()))
        .and(header("if-match", "\"etag-old\""))
        .respond_with(ResponseTemplate::new(412).insert_header("ETag", "\"etag-changed\""))
        .mount(&server)
        .await;

    let uri = server.uri();
    let blob_call = blob.clone();
    let err = tokio::task::spawn_blocking(move || {
        store_for(&uri).put(Some("\"etag-old\""), &blob_call, "update")
    })
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(
        err,
        RemoteError::Conflict {
            expected: Some("\"etag-old\"".into()),
            actual: Some("\"etag-changed\"".into())
        }
    );

    // Successful update path returns the new ETag.
    let server2 = MockServer::start().await;
    Mock::given(method("MKCOL"))
        .respond_with(ResponseTemplate::new(405))
        .mount(&server2)
        .await;
    Mock::given(method("PUT"))
        .and(path(blob_path()))
        .and(header("if-match", "\"etag-old\""))
        .respond_with(ResponseTemplate::new(200).insert_header("ETag", "\"etag-next\""))
        .mount(&server2)
        .await;
    let uri2 = server2.uri();
    let head = tokio::task::spawn_blocking(move || {
        store_for(&uri2).put(Some("\"etag-old\""), &blob, "update ok")
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(head.rev, "\"etag-next\"");
    assert_eq!(head.seq, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn head_and_get_report_etag_and_map_404() {
    let server = MockServer::start().await;
    let blob = conformance_blob(3, None);
    Mock::given(method("HEAD"))
        .and(path(blob_path()))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    let uri = server.uri();
    let err = tokio::task::spawn_blocking(move || store_for(&uri).head())
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(err, RemoteError::NotFound);

    let server2 = MockServer::start().await;
    Mock::given(method("HEAD"))
        .and(path(blob_path()))
        .respond_with(ResponseTemplate::new(200).insert_header("ETag", "\"etag-3\""))
        .mount(&server2)
        .await;
    Mock::given(method("GET"))
        .and(path(blob_path()))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("ETag", "\"etag-3\"")
                .set_body_bytes(blob.clone()),
        )
        .mount(&server2)
        .await;
    let uri2 = server2.uri();
    let blob_check = blob.clone();
    let (head, got) = tokio::task::spawn_blocking(move || {
        let store = store_for(&uri2);
        (store.head(), store.get())
    })
    .await
    .unwrap();
    let head = head.unwrap();
    assert_eq!(head.rev, "\"etag-3\"");
    assert_eq!(head.seq, 3);
    assert_eq!(head.size, blob.len() as u64);
    assert_eq!(got.unwrap(), blob_check);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn put_404_when_mkcol_reports_not_found() {
    let server = MockServer::start().await;
    let blob = conformance_blob(1, None);
    Mock::given(method("MKCOL"))
        .and(path("/dav/vaults"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    let uri = server.uri();
    let err = tokio::task::spawn_blocking(move || store_for(&uri).put(None, &blob, "x"))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(err, RemoteError::NotFound);
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].method.as_str(), "MKCOL");
}
