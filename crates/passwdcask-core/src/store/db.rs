//! Local SQLite database schema, connection setup and migrations (T5.2a).
//!
//! Security invariants (`docs/PLAN.md` §7.4):
//! - The database stores only `.cblob` ciphertext blobs and non-secret sync
//!   metadata; plaintext vault data/keys/tokens are never written here.
//! - The database file is tightened to 0600 on Unix and lives in a 0700 data
//!   directory (see `store::paths::AppPaths::ensure_dirs`).
//! - `temp_store=MEMORY` avoids plaintext temp spill; `secure_delete=ON` wipes
//!   deleted pages.

use super::paths::{ensure_private_file_permissions, PathError};
use rusqlite::Connection;
use std::path::Path;
use thiserror::Error;

/// Current SQLite schema version stored in `PRAGMA user_version`.
pub const SCHEMA_VERSION: u32 = 1;

const SCHEMA_V1_SQL: &str = r#"
CREATE TABLE meta (
    key TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL
);

CREATE TABLE blobs (
    vault_id TEXT NOT NULL,
    rev TEXT NOT NULL,
    seq INTEGER NOT NULL CHECK (seq >= 1),
    source TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    bytes BLOB NOT NULL,
    PRIMARY KEY (vault_id, rev)
);
CREATE INDEX idx_blobs_vault_created_at ON blobs (vault_id, created_at DESC);
CREATE INDEX idx_blobs_vault_seq ON blobs (vault_id, seq);

CREATE TABLE sync_state (
    vault_id TEXT PRIMARY KEY NOT NULL,
    last_rev TEXT,
    last_seq INTEGER NOT NULL DEFAULT 0,
    dirty INTEGER NOT NULL DEFAULT 0,
    last_sync_at INTEGER
);

CREATE TABLE attempts (
    scope TEXT PRIMARY KEY NOT NULL,
    failures INTEGER NOT NULL DEFAULT 0,
    last_failed_at INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER NOT NULL DEFAULT 0
);
"#;

/// Errors from SQLite connection setup and migrations.
#[derive(Debug, Error)]
pub enum DbError {
    /// Underlying SQLite error.
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// Filesystem permission/path error.
    #[error("store path error: {0}")]
    Path(#[from] PathError),
    /// Database `user_version` is newer than this build supports.
    #[error("database schema version {found} is newer than supported version {supported}")]
    SchemaTooNew {
        /// Version found in the database.
        found: u32,
        /// Maximum version supported by this build.
        supported: u32,
    },
    /// Database `user_version` is negative/invalid.
    #[error("invalid database schema version: {0}")]
    InvalidSchemaVersion(i64),
}

/// Open a file-backed database, tighten its permissions, apply pragmas and run
/// migrations.
///
/// The parent directory should already exist and be private (0700); use
/// [`super::paths::AppPaths::ensure_dirs`] first.
pub fn open(path: &Path) -> Result<Connection, DbError> {
    let mut conn = Connection::open(path)?;
    ensure_private_file_permissions(path)?;
    configure(&conn)?;
    migrate(&mut conn)?;
    Ok(conn)
}

/// Open an in-memory database with the same pragmas/schema (for tests/tools).
pub fn open_in_memory() -> Result<Connection, DbError> {
    let mut conn = Connection::open_in_memory()?;
    configure(&conn)?;
    migrate(&mut conn)?;
    Ok(conn)
}

fn configure(conn: &Connection) -> Result<(), DbError> {
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;
         PRAGMA temp_store = MEMORY;
         PRAGMA secure_delete = ON;",
    )?;
    Ok(())
}

/// Read `PRAGMA user_version` and migrate a version-0 database to version 1.
///
/// Idempotent: a version-1 database is left untouched. Databases with a newer
/// version are rejected with [`DbError::SchemaTooNew`] (no downgrade).
pub fn migrate(conn: &mut Connection) -> Result<(), DbError> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 0 {
        return Err(DbError::InvalidSchemaVersion(version));
    }
    if version > i64::from(SCHEMA_VERSION) {
        return Err(DbError::SchemaTooNew {
            found: version as u32,
            supported: SCHEMA_VERSION,
        });
    }
    if version == 0 {
        let tx = conn.transaction()?;
        tx.execute_batch(SCHEMA_V1_SQL)?;
        tx.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION};"))?;
        tx.commit()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::paths::ensure_private_dir;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "passwdcask-db-{name}-{}-{nanos}",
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

    fn table_names(conn: &Connection) -> Vec<String> {
        let mut stmt = conn
            .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
            .unwrap();
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        rows
    }

    fn column_names(conn: &Connection, table: &str) -> Vec<String> {
        let mut stmt = conn
            .prepare(&format!("PRAGMA table_info({table})"))
            .unwrap();
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        rows
    }

    fn user_version(conn: &Connection) -> i64 {
        conn.query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap()
    }

    #[test]
    fn open_in_memory_creates_schema_v1() {
        let conn = open_in_memory().unwrap();
        assert_eq!(user_version(&conn), i64::from(SCHEMA_VERSION));
        assert_eq!(
            table_names(&conn),
            vec!["attempts", "blobs", "meta", "sync_state"]
        );

        assert_eq!(column_names(&conn, "meta"), vec!["key", "value"]);
        assert_eq!(
            column_names(&conn, "blobs"),
            vec!["vault_id", "rev", "seq", "source", "created_at", "bytes"]
        );
        assert_eq!(
            column_names(&conn, "sync_state"),
            vec!["vault_id", "last_rev", "last_seq", "dirty", "last_sync_at"]
        );
        assert_eq!(
            column_names(&conn, "attempts"),
            vec!["scope", "failures", "last_failed_at", "locked_until"]
        );

        let foreign_keys: i64 = conn
            .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
            .unwrap();
        assert_eq!(foreign_keys, 1);
        let temp_store: i64 = conn
            .query_row("PRAGMA temp_store", [], |row| row.get(0))
            .unwrap();
        assert_eq!(temp_store, 2, "temp_store must be MEMORY");
        let secure_delete: i64 = conn
            .query_row("PRAGMA secure_delete", [], |row| row.get(0))
            .unwrap();
        assert_eq!(secure_delete, 1);

        let indexes: Vec<String> = {
            let mut stmt = conn
                .prepare("SELECT name FROM sqlite_master WHERE type='index' AND name LIKE 'idx_blobs_%' ORDER BY name")
                .unwrap();
            stmt.query_map([], |row| row.get(0))
                .unwrap()
                .collect::<Result<Vec<String>, _>>()
                .unwrap()
        };
        assert_eq!(
            indexes,
            vec!["idx_blobs_vault_created_at", "idx_blobs_vault_seq"]
        );
    }

    #[cfg(unix)]
    #[test]
    fn file_database_reopen_persists_schema_and_meta() {
        use std::os::unix::fs::PermissionsExt;
        let home = TempDir::new("reopen");
        let paths = crate::store::paths::AppPaths::resolve(Some(home.path())).unwrap();
        paths.ensure_dirs().unwrap();
        let db_path = paths.database_file();

        {
            let conn = open(&db_path).unwrap();
            assert_eq!(user_version(&conn), 1);
            conn.execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2)",
                ("fixture", "present"),
            )
            .unwrap();
        }
        let mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "database file must be owner-only");

        // Loose permissions are tightened on reopen.
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o644)).unwrap();
        let conn = open(&db_path).unwrap();
        assert_eq!(user_version(&conn), 1);
        let value: String = conn
            .query_row("SELECT value FROM meta WHERE key = 'fixture'", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(value, "present");
        assert_eq!(
            fs::metadata(&db_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            column_names(&conn, "blobs"),
            vec!["vault_id", "rev", "seq", "source", "created_at", "bytes"]
        );
    }

    #[test]
    fn migration_is_idempotent() {
        let mut conn = open_in_memory().unwrap();
        // open_in_memory already migrated to v1; migrate again must be a no-op.
        migrate(&mut conn).unwrap();
        migrate(&mut conn).unwrap();
        assert_eq!(user_version(&conn), 1);
        assert_eq!(
            table_names(&conn),
            vec!["attempts", "blobs", "meta", "sync_state"]
        );
    }

    #[test]
    fn future_schema_version_is_rejected_without_downgrade() {
        let home = TempDir::new("too-new");
        let dir = home.path().join("data");
        ensure_private_dir(&dir).unwrap();
        let db_path = dir.join("passwdcask.db");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch("PRAGMA user_version = 2;").unwrap();
        }
        let err = open(&db_path).unwrap_err();
        assert!(
            matches!(
                err,
                DbError::SchemaTooNew {
                    found: 2,
                    supported: SCHEMA_VERSION
                }
            ),
            "{err:?}"
        );
        // Version was not downgraded/modified.
        let conn = Connection::open(&db_path).unwrap();
        assert_eq!(user_version(&conn), 2);
    }

    #[test]
    fn blobs_primary_key_and_checks_are_enforced() {
        let conn = open_in_memory().unwrap();
        conn.execute(
            "INSERT INTO blobs (vault_id, rev, seq, source, created_at, bytes) VALUES (?1,?2,?3,?4,?5,?6)",
            ("v", "rev1", 1, "local", 100, vec![1u8, 2, 3]),
        )
        .unwrap();
        // Duplicate (vault_id, rev) rejected.
        let dup = conn.execute(
            "INSERT INTO blobs (vault_id, rev, seq, source, created_at, bytes) VALUES (?1,?2,?3,?4,?5,?6)",
            ("v", "rev1", 2, "local", 101, vec![4u8]),
        );
        assert!(dup.is_err());
        // seq must be >= 1.
        let bad_seq = conn.execute(
            "INSERT INTO blobs (vault_id, rev, seq, source, created_at, bytes) VALUES (?1,?2,?3,?4,?5,?6)",
            ("v", "rev0", 0, "local", 101, vec![4u8]),
        );
        assert!(bad_seq.is_err());
    }

    #[test]
    fn missing_parent_directory_fails_to_open_file_database() {
        let home = TempDir::new("missing-parent");
        let db_path = home.path().join("no-such-dir").join("passwdcask.db");
        let err = open(&db_path).unwrap_err();
        assert!(matches!(err, DbError::Sqlite(_)), "{err:?}");
        assert!(!db_path.exists());
    }
}
