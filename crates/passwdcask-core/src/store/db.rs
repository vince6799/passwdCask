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
    /// Integer field could not be converted (negative/out of range).
    #[error("invalid integer for {field}: {value}")]
    InvalidInteger {
        /// Column/field name.
        field: &'static str,
        /// Stringified offending value.
        value: String,
    },
    /// Integer value too large to store in SQLite INTEGER.
    #[error("integer overflow storing {field}")]
    IntegerOverflow {
        /// Column/field name.
        field: &'static str,
    },
    /// `blobs.source` contains an unknown value.
    #[error("invalid blob source: {0}")]
    InvalidBlobSource(String),
    /// A row disappeared/corrupted during an operation.
    #[error("corrupt database row: {0}")]
    CorruptRow(String),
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

/// Origin of a locally cached ciphertext blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlobSource {
    /// Created/synced locally.
    Local,
    /// Downloaded from a remote store.
    Remote,
}

impl BlobSource {
    /// Database string representation (`local` / `remote`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Remote => "remote",
        }
    }

    fn parse_db(value: &str) -> Result<Self, DbError> {
        match value {
            "local" => Ok(Self::Local),
            "remote" => Ok(Self::Remote),
            other => Err(DbError::InvalidBlobSource(other.to_string())),
        }
    }
}

/// A locally cached encrypted vault container (`.cblob` bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobRecord {
    /// Vault identifier.
    pub vault_id: String,
    /// Container revision (`sha256` hex of the file bytes).
    pub rev: String,
    /// Container sequence number.
    pub seq: u64,
    /// Where this blob came from.
    pub source: BlobSource,
    /// Creation/import time (Unix seconds).
    pub created_at: u64,
    /// Raw `.cblob` ciphertext bytes (never plaintext).
    pub bytes: Vec<u8>,
}

/// Sync state for one vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncState {
    /// Vault identifier.
    pub vault_id: String,
    /// Last known remote revision, if any.
    pub last_rev: Option<String>,
    /// Last known remote sequence number.
    pub last_seq: u64,
    /// Whether there are local changes not yet pushed.
    pub dirty: bool,
    /// Last successful sync time (Unix seconds), if any.
    pub last_sync_at: Option<u64>,
}

/// Failed-unlock attempt state for a scope (e.g. `"unlock"` or account id).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptState {
    /// Scope key.
    pub scope: String,
    /// Consecutive failure count.
    pub failures: u64,
    /// Time of the last failure (Unix seconds; 0 if never).
    pub last_failed_at: u64,
    /// Time before which another attempt is disallowed (Unix seconds; 0 if none).
    pub locked_until: u64,
}

fn i64_to_u64(field: &'static str, value: i64) -> Result<u64, DbError> {
    u64::try_from(value).map_err(|_| DbError::InvalidInteger {
        field,
        value: value.to_string(),
    })
}

fn u64_to_i64(field: &'static str, value: u64) -> Result<i64, DbError> {
    i64::try_from(value).map_err(|_| DbError::IntegerOverflow { field })
}

fn row_to_blob_record(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<(String, String, i64, String, i64, Vec<u8>)> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
    ))
}

fn convert_blob_row(
    row: (String, String, i64, String, i64, Vec<u8>),
) -> Result<BlobRecord, DbError> {
    let (vault_id, rev, seq, source, created_at, bytes) = row;
    Ok(BlobRecord {
        vault_id,
        rev,
        seq: i64_to_u64("blobs.seq", seq)?,
        source: BlobSource::parse_db(&source)?,
        created_at: i64_to_u64("blobs.created_at", created_at)?,
        bytes,
    })
}

/// Insert a ciphertext blob. Idempotent for an identical `(vault_id, rev)`
/// primary key (existing row is kept via `INSERT OR IGNORE`).
pub fn save_blob(conn: &Connection, blob: &BlobRecord) -> Result<(), DbError> {
    if blob.seq == 0 {
        return Err(DbError::InvalidInteger {
            field: "blobs.seq",
            value: "0".into(),
        });
    }
    conn.execute(
        "INSERT OR IGNORE INTO blobs (vault_id, rev, seq, source, created_at, bytes)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        (
            &blob.vault_id,
            &blob.rev,
            u64_to_i64("blobs.seq", blob.seq)?,
            blob.source.as_str(),
            u64_to_i64("blobs.created_at", blob.created_at)?,
            &blob.bytes,
        ),
    )?;
    Ok(())
}

/// Get a specific blob by `(vault_id, rev)`.
pub fn get_blob(
    conn: &Connection,
    vault_id: &str,
    rev: &str,
) -> Result<Option<BlobRecord>, DbError> {
    let mut stmt = conn.prepare_cached(
        "SELECT vault_id, rev, seq, source, created_at, bytes
         FROM blobs WHERE vault_id = ?1 AND rev = ?2",
    )?;
    let mut rows = stmt.query(rusqlite::params![vault_id, rev])?;
    match rows.next()? {
        Some(row) => Ok(Some(convert_blob_row(row_to_blob_record(row)?)?)),
        None => Ok(None),
    }
}

/// Get the latest blob for `vault_id` (highest `seq`, then newest `created_at`,
/// then lexicographically largest `rev` for determinism).
pub fn latest_blob(conn: &Connection, vault_id: &str) -> Result<Option<BlobRecord>, DbError> {
    let mut stmt = conn.prepare_cached(
        "SELECT vault_id, rev, seq, source, created_at, bytes
         FROM blobs WHERE vault_id = ?1
         ORDER BY seq DESC, created_at DESC, rev DESC LIMIT 1",
    )?;
    let mut rows = stmt.query(rusqlite::params![vault_id])?;
    match rows.next()? {
        Some(row) => Ok(Some(convert_blob_row(row_to_blob_record(row)?)?)),
        None => Ok(None),
    }
}

/// List up to `limit` recent blobs for `vault_id`, newest first
/// (`seq DESC, created_at DESC, rev DESC`).
pub fn recent_blobs(
    conn: &Connection,
    vault_id: &str,
    limit: usize,
) -> Result<Vec<BlobRecord>, DbError> {
    let limit_i64 = u64_to_i64("recent_blobs.limit", limit as u64)?;
    let mut stmt = conn.prepare_cached(
        "SELECT vault_id, rev, seq, source, created_at, bytes
         FROM blobs WHERE vault_id = ?1
         ORDER BY seq DESC, created_at DESC, rev DESC LIMIT ?2",
    )?;
    let raw = stmt
        .query_map(rusqlite::params![vault_id, limit_i64], row_to_blob_record)?
        .collect::<Result<Vec<_>, _>>()?;
    raw.into_iter().map(convert_blob_row).collect()
}

/// Delete blobs beyond the most recent `keep` versions for `vault_id`.
/// Returns the number of deleted rows.
pub fn prune_history(conn: &Connection, vault_id: &str, keep: usize) -> Result<usize, DbError> {
    let keep_i64 = u64_to_i64("prune_history.keep", keep as u64)?;
    let deleted = conn.execute(
        "DELETE FROM blobs WHERE vault_id = ?1 AND rev NOT IN (
            SELECT rev FROM blobs WHERE vault_id = ?1
            ORDER BY seq DESC, created_at DESC, rev DESC LIMIT ?2
        )",
        rusqlite::params![vault_id, keep_i64],
    )?;
    Ok(deleted)
}

/// Delete one blob by `(vault_id, rev)`. Returns `true` if a row was removed.
/// Remote storage is unaffected (local cache only).
pub fn delete_blob(conn: &Connection, vault_id: &str, rev: &str) -> Result<bool, DbError> {
    let deleted = conn.execute(
        "DELETE FROM blobs WHERE vault_id = ?1 AND rev = ?2",
        rusqlite::params![vault_id, rev],
    )?;
    Ok(deleted > 0)
}

/// Get sync state for a vault.
pub fn get_sync_state(conn: &Connection, vault_id: &str) -> Result<Option<SyncState>, DbError> {
    let mut stmt = conn.prepare_cached(
        "SELECT vault_id, last_rev, last_seq, dirty, last_sync_at
         FROM sync_state WHERE vault_id = ?1",
    )?;
    let mut rows = stmt.query(rusqlite::params![vault_id])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let vault_id: String = row.get(0)?;
    let last_rev: Option<String> = row.get(1)?;
    let last_seq: i64 = row.get(2)?;
    let dirty: i64 = row.get(3)?;
    let last_sync_at: Option<i64> = row.get(4)?;
    let last_sync_at = match last_sync_at {
        Some(value) => Some(i64_to_u64("sync_state.last_sync_at", value)?),
        None => None,
    };
    Ok(Some(SyncState {
        vault_id,
        last_rev,
        last_seq: i64_to_u64("sync_state.last_seq", last_seq)?,
        dirty: dirty != 0,
        last_sync_at,
    }))
}

/// Insert or update sync state for a vault.
pub fn set_sync_state(conn: &Connection, state: &SyncState) -> Result<(), DbError> {
    conn.execute(
        "INSERT INTO sync_state (vault_id, last_rev, last_seq, dirty, last_sync_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(vault_id) DO UPDATE SET
            last_rev = excluded.last_rev,
            last_seq = excluded.last_seq,
            dirty = excluded.dirty,
            last_sync_at = excluded.last_sync_at",
        rusqlite::params![
            &state.vault_id,
            &state.last_rev,
            u64_to_i64("sync_state.last_seq", state.last_seq)?,
            if state.dirty { 1i64 } else { 0i64 },
            match state.last_sync_at {
                Some(value) => Some(u64_to_i64("sync_state.last_sync_at", value)?),
                None => None,
            },
        ],
    )?;
    Ok(())
}

/// Get attempt state for a scope, or `None` if no failures were recorded.
pub fn get_attempts(conn: &Connection, scope: &str) -> Result<Option<AttemptState>, DbError> {
    let mut stmt = conn.prepare_cached(
        "SELECT scope, failures, last_failed_at, locked_until
         FROM attempts WHERE scope = ?1",
    )?;
    let mut rows = stmt.query(rusqlite::params![scope])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let scope: String = row.get(0)?;
    let failures: i64 = row.get(1)?;
    let last_failed_at: i64 = row.get(2)?;
    let locked_until: i64 = row.get(3)?;
    Ok(Some(AttemptState {
        scope,
        failures: i64_to_u64("attempts.failures", failures)?,
        last_failed_at: i64_to_u64("attempts.last_failed_at", last_failed_at)?,
        locked_until: i64_to_u64("attempts.locked_until", locked_until)?,
    }))
}

/// Record one failed unlock attempt for `scope` at Unix time `now`, returning
/// the updated state. `locked_until` is preserved for the caller (T5.3b) to
/// compute backoff.
pub fn record_attempt_failure(
    conn: &Connection,
    scope: &str,
    now: u64,
) -> Result<AttemptState, DbError> {
    let now_i64 = u64_to_i64("attempts.last_failed_at", now)?;
    conn.execute(
        "INSERT INTO attempts (scope, failures, last_failed_at, locked_until)
         VALUES (?1, 1, ?2, 0)
         ON CONFLICT(scope) DO UPDATE SET
            failures = failures + 1,
            last_failed_at = excluded.last_failed_at",
        rusqlite::params![scope, now_i64],
    )?;
    get_attempts(conn, scope)?.ok_or_else(|| DbError::CorruptRow("attempts row vanished".into()))
}

/// Set the `locked_until` timestamp for a scope (creates a row if absent).
pub fn set_attempts_locked_until(
    conn: &Connection,
    scope: &str,
    locked_until: u64,
) -> Result<(), DbError> {
    conn.execute(
        "INSERT INTO attempts (scope, failures, last_failed_at, locked_until)
         VALUES (?1, 0, 0, ?2)
         ON CONFLICT(scope) DO UPDATE SET locked_until = excluded.locked_until",
        rusqlite::params![scope, u64_to_i64("attempts.locked_until", locked_until)?],
    )?;
    Ok(())
}

/// Clear failure/lock state for `scope`.
pub fn reset_attempts(conn: &Connection, scope: &str) -> Result<(), DbError> {
    conn.execute(
        "DELETE FROM attempts WHERE scope = ?1",
        rusqlite::params![scope],
    )?;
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

    #[test]
    fn blob_dao_save_get_latest_recent_prune_delete() {
        let conn = open_in_memory().unwrap();
        let blob = |rev: &str, seq: u64, created: u64, source, bytes: &[u8]| BlobRecord {
            vault_id: "vault-1".into(),
            rev: rev.into(),
            seq,
            source,
            created_at: created,
            bytes: bytes.to_vec(),
        };
        let b1 = blob("rev1", 1, 100, BlobSource::Local, &[0u8, 1, 2, 255]);
        let b2 = blob("rev2", 2, 200, BlobSource::Remote, b"ciphertext-two");
        let b3 = blob("rev3", 3, 300, BlobSource::Local, b"ciphertext-three");
        let other = BlobRecord {
            vault_id: "vault-2".into(),
            rev: "other-rev".into(),
            seq: 1,
            source: BlobSource::Local,
            created_at: 50,
            bytes: b"other".to_vec(),
        };
        for b in [&b1, &b2, &b3, &other] {
            save_blob(&conn, b).unwrap();
        }
        // Idempotent insert with same (vault_id, rev) keeps single row.
        save_blob(&conn, &b1).unwrap();

        assert_eq!(
            get_blob(&conn, "vault-1", "rev1").unwrap(),
            Some(b1.clone())
        );
        assert_eq!(get_blob(&conn, "vault-1", "missing").unwrap(), None);
        assert_eq!(get_blob(&conn, "vault-x", "rev1").unwrap(), None);
        assert_eq!(latest_blob(&conn, "vault-1").unwrap(), Some(b3.clone()));
        assert_eq!(latest_blob(&conn, "vault-2").unwrap(), Some(other.clone()));
        assert_eq!(latest_blob(&conn, "missing").unwrap(), None);

        let recent = recent_blobs(&conn, "vault-1", 10).unwrap();
        assert_eq!(recent, vec![b3.clone(), b2.clone(), b1.clone()]);
        let recent2 = recent_blobs(&conn, "vault-1", 2).unwrap();
        assert_eq!(recent2, vec![b3.clone(), b2.clone()]);
        assert_eq!(recent_blobs(&conn, "vault-1", 0).unwrap(), Vec::new());

        // Keep latest 2: rev1 pruned, other vault untouched.
        assert_eq!(prune_history(&conn, "vault-1", 2).unwrap(), 1);
        assert_eq!(get_blob(&conn, "vault-1", "rev1").unwrap(), None);
        assert_eq!(
            get_blob(&conn, "vault-1", "rev2").unwrap(),
            Some(b2.clone())
        );
        assert_eq!(
            get_blob(&conn, "vault-1", "rev3").unwrap(),
            Some(b3.clone())
        );
        assert_eq!(
            get_blob(&conn, "vault-2", "other-rev").unwrap(),
            Some(other.clone())
        );
        assert_eq!(prune_history(&conn, "vault-1", 2).unwrap(), 0);

        assert!(delete_blob(&conn, "vault-1", "rev3").unwrap());
        assert!(!delete_blob(&conn, "vault-1", "rev3").unwrap());
        assert_eq!(latest_blob(&conn, "vault-1").unwrap(), Some(b2.clone()));
        assert_eq!(get_blob(&conn, "vault-1", "rev3").unwrap(), None);
    }

    #[test]
    fn blob_dao_rejects_zero_seq_and_bad_source() {
        let conn = open_in_memory().unwrap();
        let bad_seq = BlobRecord {
            vault_id: "v".into(),
            rev: "r".into(),
            seq: 0,
            source: BlobSource::Local,
            created_at: 1,
            bytes: vec![1],
        };
        assert!(matches!(
            save_blob(&conn, &bad_seq),
            Err(DbError::InvalidInteger {
                field: "blobs.seq",
                ..
            })
        ));

        conn.execute(
            "INSERT INTO blobs (vault_id, rev, seq, source, created_at, bytes)
             VALUES ('v', 'bad', 1, 'carrier-pigeon', 1, x'00')",
            [],
        )
        .unwrap();
        assert!(matches!(
            get_blob(&conn, "v", "bad"),
            Err(DbError::InvalidBlobSource(_))
        ));
        assert!(matches!(
            recent_blobs(&conn, "v", 5),
            Err(DbError::InvalidBlobSource(_))
        ));
    }

    #[test]
    fn sync_state_dao_round_trip_and_upsert() {
        let conn = open_in_memory().unwrap();
        assert_eq!(get_sync_state(&conn, "v1").unwrap(), None);

        let initial = SyncState {
            vault_id: "v1".into(),
            last_rev: None,
            last_seq: 0,
            dirty: true,
            last_sync_at: None,
        };
        set_sync_state(&conn, &initial).unwrap();
        assert_eq!(get_sync_state(&conn, "v1").unwrap(), Some(initial));

        let updated = SyncState {
            vault_id: "v1".into(),
            last_rev: Some("rev-abc".into()),
            last_seq: 7,
            dirty: false,
            last_sync_at: Some(1_700_000_000),
        };
        set_sync_state(&conn, &updated).unwrap();
        assert_eq!(get_sync_state(&conn, "v1").unwrap(), Some(updated.clone()));

        let other = SyncState {
            vault_id: "v2".into(),
            last_rev: Some("rev-other".into()),
            last_seq: 1,
            dirty: false,
            last_sync_at: Some(42),
        };
        set_sync_state(&conn, &other).unwrap();
        assert_eq!(get_sync_state(&conn, "v1").unwrap(), Some(updated));
        assert_eq!(get_sync_state(&conn, "v2").unwrap(), Some(other));
    }

    #[test]
    fn attempts_dao_counts_locks_and_resets() {
        let conn = open_in_memory().unwrap();
        assert_eq!(get_attempts(&conn, "unlock").unwrap(), None);

        let a1 = record_attempt_failure(&conn, "unlock", 1_000).unwrap();
        assert_eq!(
            a1,
            AttemptState {
                scope: "unlock".into(),
                failures: 1,
                last_failed_at: 1_000,
                locked_until: 0,
            }
        );
        let a2 = record_attempt_failure(&conn, "unlock", 1_100).unwrap();
        assert_eq!(a2.failures, 2);
        assert_eq!(a2.last_failed_at, 1_100);

        set_attempts_locked_until(&conn, "unlock", 1_130).unwrap();
        let a3 = get_attempts(&conn, "unlock").unwrap().unwrap();
        assert_eq!(a3.failures, 2);
        assert_eq!(a3.last_failed_at, 1_100);
        assert_eq!(a3.locked_until, 1_130);

        // Another failure preserves the lock timestamp until caller updates it.
        let a4 = record_attempt_failure(&conn, "unlock", 1_110).unwrap();
        assert_eq!(a4.failures, 3);
        assert_eq!(a4.locked_until, 1_130);

        // Separate scope is independent.
        assert_eq!(get_attempts(&conn, "other").unwrap(), None);
        set_attempts_locked_until(&conn, "other", 99).unwrap();
        let other = get_attempts(&conn, "other").unwrap().unwrap();
        assert_eq!(other.failures, 0);
        assert_eq!(other.locked_until, 99);

        reset_attempts(&conn, "unlock").unwrap();
        assert_eq!(get_attempts(&conn, "unlock").unwrap(), None);
        let restarted = record_attempt_failure(&conn, "unlock", 2_000).unwrap();
        assert_eq!(restarted.failures, 1);
        assert_eq!(restarted.locked_until, 0);
        // Other scope still present.
        assert!(get_attempts(&conn, "other").unwrap().is_some());
    }

    #[test]
    fn dao_reports_corrupt_negative_values() {
        let conn = open_in_memory().unwrap();
        conn.execute(
            "INSERT INTO attempts (scope, failures, last_failed_at, locked_until)
             VALUES ('neg', -1, 0, 0)",
            [],
        )
        .unwrap();
        assert!(matches!(
            get_attempts(&conn, "neg"),
            Err(DbError::InvalidInteger {
                field: "attempts.failures",
                ..
            })
        ));
    }
}
