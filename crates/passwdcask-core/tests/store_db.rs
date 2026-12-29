//! T5.2c: migration idempotency, reopen persistence and transaction rollback.

use passwdcask_core::store::{
    ensure_private_dir, get_attempts, get_blob, get_sync_state, latest_blob, migrate, open,
    open_in_memory, prune_history, recent_blobs, record_attempt_failure, save_blob, set_sync_state,
    write_private_file, AppPaths, AttemptState, BlobRecord, BlobSource, SyncState, SCHEMA_VERSION,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "passwdcask-store-db-{name}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn user_version(conn: &rusqlite::Connection) -> i64 {
    conn.query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap()
}

fn table_names(conn: &rusqlite::Connection) -> Vec<String> {
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        .unwrap();
    stmt.query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
}

#[test]
fn store_db_migration_is_idempotent_and_reopen_persists_all_tables() {
    let home = TempDir::new("reopen");
    let paths = AppPaths::resolve(Some(home.path())).unwrap();
    paths.ensure_dirs().unwrap();
    let db_path = paths.database_file();

    let blob1 = BlobRecord {
        vault_id: "vault-1".into(),
        rev: "rev-1".into(),
        seq: 1,
        source: BlobSource::Local,
        created_at: 100,
        bytes: vec![0u8, 1, 2, 3, 255],
    };
    let blob2 = BlobRecord {
        vault_id: "vault-1".into(),
        rev: "rev-2".into(),
        seq: 2,
        source: BlobSource::Remote,
        created_at: 200,
        bytes: b"second-ciphertext".to_vec(),
    };
    let sync = SyncState {
        vault_id: "vault-1".into(),
        last_rev: Some("rev-2".into()),
        last_seq: 2,
        dirty: false,
        last_sync_at: Some(250),
    };

    {
        let mut conn = open(&db_path).unwrap();
        assert_eq!(user_version(&conn), i64::from(SCHEMA_VERSION));
        assert_eq!(
            table_names(&conn),
            vec!["attempts", "blobs", "meta", "sync_state"]
        );
        // Calling migrate again on an up-to-date database is a no-op.
        migrate(&mut conn).unwrap();
        migrate(&mut conn).unwrap();

        save_blob(&conn, &blob1).unwrap();
        save_blob(&conn, &blob2).unwrap();
        set_sync_state(&conn, &sync).unwrap();
        let _ = record_attempt_failure(&conn, "unlock", 1_000).unwrap();
    }

    // Reopen: schema and data survive; migrations remain idempotent.
    let mut conn = open(&db_path).unwrap();
    migrate(&mut conn).unwrap();
    assert_eq!(user_version(&conn), i64::from(SCHEMA_VERSION));
    assert_eq!(
        table_names(&conn),
        vec!["attempts", "blobs", "meta", "sync_state"]
    );
    assert_eq!(
        get_blob(&conn, "vault-1", "rev-1").unwrap(),
        Some(blob1.clone())
    );
    assert_eq!(latest_blob(&conn, "vault-1").unwrap(), Some(blob2.clone()));
    assert_eq!(
        recent_blobs(&conn, "vault-1", 10).unwrap(),
        vec![blob2.clone(), blob1.clone()]
    );
    assert_eq!(get_sync_state(&conn, "vault-1").unwrap(), Some(sync));
    assert_eq!(
        get_attempts(&conn, "unlock").unwrap(),
        Some(AttemptState {
            scope: "unlock".into(),
            failures: 1,
            last_failed_at: 1_000,
            locked_until: 0,
        })
    );
    // History pruning survives too.
    assert_eq!(prune_history(&conn, "vault-1", 1).unwrap(), 1);
    assert_eq!(get_blob(&conn, "vault-1", "rev-1").unwrap(), None);
    assert_eq!(get_blob(&conn, "vault-1", "rev-2").unwrap(), Some(blob2));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[test]
fn store_db_open_creates_missing_schema_on_empty_precreated_file() {
    let home = TempDir::new("empty-file");
    let paths = AppPaths::resolve(Some(home.path())).unwrap();
    paths.ensure_dirs().unwrap();
    let db_path = paths.database_file();

    // Pre-create an empty 0600 file (as other tools might); open must migrate it.
    write_private_file(&db_path, b"").unwrap();
    assert_eq!(fs::metadata(&db_path).unwrap().len(), 0);

    let conn = open(&db_path).unwrap();
    assert_eq!(user_version(&conn), i64::from(SCHEMA_VERSION));
    assert_eq!(
        table_names(&conn),
        vec!["attempts", "blobs", "meta", "sync_state"]
    );
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM blobs", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&db_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn store_db_transaction_rollback_discards_dao_writes() {
    let mut conn = open_in_memory().unwrap();
    let blob = BlobRecord {
        vault_id: "v".into(),
        rev: "rolled-back".into(),
        seq: 1,
        source: BlobSource::Local,
        created_at: 10,
        bytes: b"ciphertext".to_vec(),
    };
    let sync = SyncState {
        vault_id: "v".into(),
        last_rev: Some("rolled-back".into()),
        last_seq: 1,
        dirty: true,
        last_sync_at: None,
    };

    {
        let tx = conn.transaction().unwrap();
        save_blob(&tx, &blob).unwrap();
        set_sync_state(&tx, &sync).unwrap();
        record_attempt_failure(&tx, "scope", 55).unwrap();
        // Drop without commit -> implicit rollback.
        drop(tx);
    }
    assert_eq!(get_blob(&conn, "v", "rolled-back").unwrap(), None);
    assert_eq!(latest_blob(&conn, "v").unwrap(), None);
    assert_eq!(get_sync_state(&conn, "v").unwrap(), None);
    assert_eq!(get_attempts(&conn, "scope").unwrap(), None);

    {
        let tx = conn.transaction().unwrap();
        save_blob(&tx, &blob).unwrap();
        set_sync_state(&tx, &sync).unwrap();
        record_attempt_failure(&tx, "scope", 56).unwrap();
        tx.commit().unwrap();
    }
    assert_eq!(get_blob(&conn, "v", "rolled-back").unwrap(), Some(blob));
    assert_eq!(get_sync_state(&conn, "v").unwrap(), Some(sync));
    assert_eq!(get_attempts(&conn, "scope").unwrap().unwrap().failures, 1);

    // Explicit rollback after a successful write inside a transaction.
    {
        let tx = conn.transaction().unwrap();
        save_blob(
            &tx,
            &BlobRecord {
                vault_id: "v".into(),
                rev: "explicit-rollback".into(),
                seq: 2,
                source: BlobSource::Local,
                created_at: 20,
                bytes: b"more".to_vec(),
            },
        )
        .unwrap();
        tx.rollback().unwrap();
    }
    assert_eq!(get_blob(&conn, "v", "explicit-rollback").unwrap(), None);
    assert_eq!(
        recent_blobs(&conn, "v", 10).unwrap().len(),
        1,
        "only the committed blob remains"
    );
}

#[test]
fn store_db_fresh_file_database_and_memory_database_have_same_schema() {
    let home = TempDir::new("same-schema");
    let paths = AppPaths::resolve(Some(home.path())).unwrap();
    paths.ensure_dirs().unwrap();
    let file_conn = open(&paths.database_file()).unwrap();
    let mem_conn = open_in_memory().unwrap();

    assert_eq!(user_version(&file_conn), user_version(&mem_conn));
    assert_eq!(table_names(&file_conn), table_names(&mem_conn));
    assert_eq!(user_version(&file_conn), i64::from(SCHEMA_VERSION));
}

#[test]
fn store_db_ensure_private_dir_parent_required() {
    // Document that open() expects the data directory to already exist/private.
    let home = TempDir::new("parent");
    let missing_dir = home.path().join("missing");
    assert!(open(&missing_dir.join("passwdcask.db")).is_err());

    ensure_private_dir(&missing_dir).unwrap();
    let conn = open(&missing_dir.join("passwdcask.db")).unwrap();
    assert_eq!(user_version(&conn), i64::from(SCHEMA_VERSION));
}
