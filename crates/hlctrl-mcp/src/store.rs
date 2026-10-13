//! The server's persistent state: one SQLite database under
//! `HOMELAB_MCP_STATE_DIR`, holding grants, the status reports grants make
//! and the audit log.
//!
//! The database is opened once at startup and its schema brought up to date
//! by [`MIGRATIONS`], tracked in `PRAGMA user_version`. A database whose
//! version is newer than this build knows is refused rather than used: an
//! older server must not read or write tables whose meaning it does not know.
//!
//! Migrations run with foreign-key enforcement off, so that one may rebuild a
//! table other tables reference (SQLite's create-copy-drop-rename procedure);
//! each checks every foreign key (`PRAGMA foreign_key_check`) before it
//! commits, and the connection's setting is restored afterwards.
//!
//! Every database call runs on the blocking pool ([`Store::call`]); the
//! connection is never touched from an async task directly.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use rusqlite::Connection;
use tracing::warn;

/// File name of the database inside the state directory.
pub const DB_FILE: &str = "hlctrl-mcp.sqlite3";

/// Schema migrations, in order. Migration `i` (zero-based) takes the database
/// from `user_version = i` to `i + 1`. Entries are append-only: a released
/// migration is never edited.
const MIGRATIONS: &[&str] = &[
    // 1: grants, audit, sandboxes.
    r#"
    CREATE TABLE grants (
        id            TEXT    PRIMARY KEY,
        label         TEXT    NOT NULL,
        token_sha256  TEXT    NOT NULL UNIQUE,
        spec          TEXT    NOT NULL,
        created_at    INTEGER NOT NULL,
        created_by    TEXT    NOT NULL,
        expires_at    INTEGER NOT NULL,
        revoked_at    INTEGER,
        revoked_by    TEXT,
        revoke_reason TEXT
    ) STRICT;

    CREATE TABLE audit (
        id             INTEGER PRIMARY KEY AUTOINCREMENT,
        at             INTEGER NOT NULL,
        principal_kind TEXT    NOT NULL,
        principal      TEXT    NOT NULL,
        grant_id       TEXT    REFERENCES grants(id),
        tool           TEXT    NOT NULL,
        op             TEXT,
        target         TEXT,
        decision       TEXT    NOT NULL CHECK (decision IN ('allow', 'deny')),
        reason         TEXT
    ) STRICT;
    CREATE INDEX audit_at ON audit(at);
    CREATE INDEX audit_grant ON audit(grant_id, at);

    CREATE TABLE sandboxes (
        name       TEXT    PRIMARY KEY,
        node       TEXT    NOT NULL,
        grant_id   TEXT    REFERENCES grants(id),
        state      TEXT    NOT NULL,
        spec       TEXT    NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
    ) STRICT;
    "#,
    // 2: a grant's expiry becomes optional (`grants` rebuilt, rows kept);
    // grant status reports; the unused `sandboxes` table dropped.
    r#"
    DROP TABLE sandboxes;

    CREATE TABLE grants_v2 (
        id            TEXT    PRIMARY KEY,
        label         TEXT    NOT NULL,
        token_sha256  TEXT    NOT NULL UNIQUE,
        spec          TEXT    NOT NULL,
        created_at    INTEGER NOT NULL,
        created_by    TEXT    NOT NULL,
        expires_at    INTEGER,
        revoked_at    INTEGER,
        revoked_by    TEXT,
        revoke_reason TEXT
    ) STRICT;
    INSERT INTO grants_v2 (id, label, token_sha256, spec, created_at, created_by,
                           expires_at, revoked_at, revoked_by, revoke_reason)
        SELECT id, label, token_sha256, spec, created_at, created_by,
               expires_at, revoked_at, revoked_by, revoke_reason
        FROM grants;
    DROP TABLE grants;
    ALTER TABLE grants_v2 RENAME TO grants;

    CREATE TABLE grant_reports (
        id       INTEGER PRIMARY KEY AUTOINCREMENT,
        grant_id TEXT    NOT NULL REFERENCES grants(id),
        at       INTEGER NOT NULL,
        status   TEXT    NOT NULL CHECK (status IN ('done', 'blocked', 'question')),
        message  TEXT    NOT NULL,
        link     TEXT
    ) STRICT;
    CREATE INDEX grant_reports_grant ON grant_reports(grant_id, at);
    "#,
];

/// The schema version this build migrates to.
pub const SCHEMA_VERSION: u32 = MIGRATIONS.len() as u32;

/// A failure of the state store.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("cannot create state directory {path}")]
    CreateDir {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot open state database {path}")]
    Open {
        path: PathBuf,
        #[source]
        source: rusqlite::Error,
    },
    #[error(
        "state database is at schema version {found}, newer than this build's {supported}; \
         refusing to use it"
    )]
    SchemaTooNew { found: u32, supported: u32 },
    #[error("state database migration to version {version} failed")]
    Migration {
        version: u32,
        #[source]
        source: rusqlite::Error,
    },
    #[error(
        "state database migration to version {version} would leave {violations} row(s) \
         referencing a missing row (first in table {table}); nothing was changed"
    )]
    MigrationForeignKeys {
        version: u32,
        table: String,
        violations: usize,
    },
    #[error("state database query failed")]
    Sqlite(#[from] rusqlite::Error),
    #[error("state database task failed")]
    Join(#[from] tokio::task::JoinError),
}

/// Handle to the state database. Cheap to clone.
#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
    path: PathBuf,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store").field("path", &self.path).finish()
    }
}

impl Store {
    /// Open (creating if needed) the database in `dir` and migrate it to
    /// [`SCHEMA_VERSION`]. `dir` is created with mode 0700 when absent.
    pub async fn open(dir: &Path) -> Result<Self, StoreError> {
        let dir = dir.to_path_buf();
        tokio::task::spawn_blocking(move || Self::open_blocking(&dir)).await?
    }

    fn open_blocking(dir: &Path) -> Result<Self, StoreError> {
        create_state_dir(dir)?;
        let path = dir.join(DB_FILE);
        let mut conn = connect(&path)?;
        migrate(&mut conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            path,
        })
    }

    /// Path of the database file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Run `f` against the connection on the blocking pool.
    ///
    /// A panic inside an earlier `f` does not take the store down with it
    /// (it reaches that caller as [`StoreError::Join`]): the next call
    /// recovers the connection ([`lock_usable`]) instead of refusing every
    /// later request.
    pub async fn call<T, E, F>(&self, f: F) -> Result<T, E>
    where
        F: FnOnce(&mut Connection) -> Result<T, E> + Send + 'static,
        T: Send + 'static,
        E: From<StoreError> + Send + 'static,
    {
        let (conn, path) = (Arc::clone(&self.conn), self.path.clone());
        tokio::task::spawn_blocking(move || {
            let mut guard = lock_usable(&conn, &path)?;
            f(&mut guard)
        })
        .await
        .map_err(StoreError::from)?
    }
}

/// Open the database file with this server's connection settings: a busy
/// timeout, foreign keys enforced, the SQL functions registered and WAL
/// journaling. The schema is [`migrate`]d separately.
fn connect(path: &Path) -> Result<Connection, StoreError> {
    let open_err = |source| StoreError::Open {
        path: path.to_path_buf(),
        source,
    };
    let conn = Connection::open(path).map_err(open_err)?;
    conn.busy_timeout(std::time::Duration::from_secs(5))
        .map_err(open_err)?;
    conn.pragma_update(None, "foreign_keys", true)
        .map_err(open_err)?;
    register_functions(&conn).map_err(open_err)?;
    // `journal_mode` answers with the mode it set, so it is a query.
    conn.query_row("PRAGMA journal_mode = WAL", [], |_| Ok(()))
        .map_err(open_err)?;
    Ok(conn)
}

/// Lock the connection. A lock poisoned by a panic in an earlier call is
/// taken anyway, after the connection is made usable again: a transaction
/// the panic left open is rolled back (rusqlite's `Transaction` rolls back
/// on drop, so this is a second line), and a connection that then fails a
/// trivial query, or is still inside a transaction, is replaced by a fresh
/// one ([`connect`]). The poison is then cleared, so the recovery happens
/// once.
fn lock_usable<'a>(
    conn: &'a Mutex<Connection>,
    path: &Path,
) -> Result<MutexGuard<'a, Connection>, StoreError> {
    let poisoned = match conn.lock() {
        Ok(guard) => return Ok(guard),
        Err(poisoned) => poisoned,
    };
    let mut guard = poisoned.into_inner();
    warn!(
        path = %path.display(),
        "state database lock poisoned by an earlier panic; recovering the connection"
    );
    if !guard.is_autocommit() {
        let _ = guard.execute_batch("ROLLBACK");
    }
    let usable = guard.is_autocommit()
        && guard
            .query_row("SELECT 1", [], |r| r.get::<_, i64>(0))
            .is_ok();
    if !usable {
        *guard = connect(path)?;
    }
    conn.clear_poison();
    Ok(guard)
}

impl Store {
    /// A panic inside `f`, run under the connection lock as [`Self::call`]
    /// runs it: for the poison-recovery tests.
    #[cfg(test)]
    pub(crate) async fn panic_inside(&self, begin_transaction: bool) {
        let conn = Arc::clone(&self.conn);
        let joined = tokio::task::spawn_blocking(move || {
            let guard = conn.lock().unwrap_or_else(|p| p.into_inner());
            if begin_transaction {
                guard.execute_batch("BEGIN").expect("begin");
            }
            panic!("forced panic under the state database lock");
        })
        .await;
        assert!(joined.is_err(), "the closure panicked");
        assert!(self.conn.is_poisoned());
    }

    /// The database's current `user_version`.
    pub async fn schema_version(&self) -> Result<u32, StoreError> {
        self.call(|conn| Ok(user_version(conn)?)).await
    }
}

/// Create the state directory, owner-only, when it does not exist. An
/// existing directory keeps the mode the operator gave it.
fn create_state_dir(dir: &Path) -> Result<(), StoreError> {
    use std::os::unix::fs::DirBuilderExt;
    match std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
    {
        Ok(()) => Ok(()),
        Err(source) => Err(StoreError::CreateDir {
            path: dir.to_path_buf(),
            source,
        }),
    }
}

/// The SQL functions this server's queries use, registered on the
/// connection at open: `sha256_hex(text)`, the lowercase hex SHA-256 of its
/// UTF-8 argument (`grants::spec_sha256`), on which a grant spec update
/// matches.
fn register_functions(conn: &Connection) -> rusqlite::Result<()> {
    use rusqlite::functions::FunctionFlags;
    conn.create_scalar_function(
        "sha256_hex",
        1,
        FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
        |ctx| {
            let text: String = ctx.get(0)?;
            Ok(crate::grants::spec_sha256(&text))
        },
    )
}

fn user_version(conn: &Connection) -> rusqlite::Result<u32> {
    conn.query_row("PRAGMA user_version", [], |r| r.get(0))
}

/// Apply every migration past the database's `user_version`, each in its own
/// transaction together with the version bump. Returns the resulting version.
///
/// Foreign-key enforcement is off while they run (it cannot change inside a
/// transaction, so it is switched around them) and restored to what it was;
/// each migration commits only when `PRAGMA foreign_key_check` finds nothing.
fn migrate(conn: &mut Connection) -> Result<u32, StoreError> {
    let found = user_version(conn)?;
    if found > SCHEMA_VERSION {
        return Err(StoreError::SchemaTooNew {
            found,
            supported: SCHEMA_VERSION,
        });
    }
    if found == SCHEMA_VERSION {
        return Ok(SCHEMA_VERSION);
    }
    let enforced: bool = conn.query_row("PRAGMA foreign_keys", [], |r| r.get(0))?;
    conn.pragma_update(None, "foreign_keys", false)?;
    let applied = apply_migrations(conn, found);
    let restored = conn.pragma_update(None, "foreign_keys", enforced);
    applied?;
    restored?;
    Ok(SCHEMA_VERSION)
}

/// The migrations past `found`, in order; see [`migrate`].
fn apply_migrations(conn: &mut Connection, found: u32) -> Result<(), StoreError> {
    for (i, sql) in MIGRATIONS.iter().enumerate().skip(found as usize) {
        let version = i as u32 + 1;
        let migration = |source| StoreError::Migration { version, source };
        let tx = conn.transaction().map_err(migration)?;
        tx.execute_batch(sql).map_err(migration)?;
        let dangling: Vec<String> = {
            let mut stmt = tx.prepare("PRAGMA foreign_key_check").map_err(migration)?;
            stmt.query_map([], |r| r.get(0))
                .map_err(migration)?
                .collect::<rusqlite::Result<_>>()
                .map_err(migration)?
        };
        if let Some(table) = dangling.first() {
            // Dropping the transaction rolls the migration back.
            return Err(StoreError::MigrationForeignKeys {
                version,
                table: table.clone(),
                violations: dangling.len(),
            });
        }
        tx.pragma_update(None, "user_version", version)
            .map_err(migration)?;
        tx.commit().map_err(migration)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tables(conn: &Connection) -> Vec<String> {
        let mut stmt = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
            .unwrap();
        stmt.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    #[tokio::test]
    async fn open_creates_dir_and_migrates() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("state");
        let store = Store::open(&dir).await.unwrap();
        assert_eq!(store.path(), dir.join(DB_FILE));
        assert_eq!(store.schema_version().await.unwrap(), SCHEMA_VERSION);

        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);

        let names = store
            .call(|c| Ok::<_, StoreError>(tables(c)))
            .await
            .unwrap();
        for t in ["audit", "grant_reports", "grants"] {
            assert!(names.iter().any(|n| n == t), "missing table {t}: {names:?}");
        }
        assert!(!names.iter().any(|n| n == "sandboxes"), "{names:?}");
        assert!(!names.iter().any(|n| n == "grants_v2"), "{names:?}");
    }

    /// A database written at schema version 1 keeps every grant and audit
    /// row through the migration to the current version; `expires_at` may
    /// then be null, the audit table still refers to `grants`, and foreign
    /// keys are enforced again on the reopened store.
    #[tokio::test]
    async fn a_version_1_database_migrates_with_its_rows() {
        let tmp = tempfile::tempdir().unwrap();
        {
            let conn = Connection::open(tmp.path().join(DB_FILE)).unwrap();
            conn.pragma_update(None, "foreign_keys", true).unwrap();
            conn.execute_batch(MIGRATIONS[0]).unwrap();
            conn.pragma_update(None, "user_version", 1).unwrap();
            conn.execute_batch(
                "INSERT INTO grants (id, label, token_sha256, spec, created_at, created_by, \
                   expires_at, revoked_at, revoked_by, revoke_reason) VALUES \
                   ('grt_00000000000000aa', 'one', 'h1', '{}', 10, 'oauth:op', 100, \
                    NULL, NULL, NULL), \
                   ('grt_00000000000000bb', 'two', 'h2', '{}', 20, 'oauth:op', 200, \
                    50, 'oauth:op', 'done'); \
                 INSERT INTO audit (at, principal_kind, principal, grant_id, tool, op, \
                   target, decision, reason) VALUES \
                   (30, 'grant', 'one', 'grt_00000000000000aa', 'homelab_logs', \
                    'logs.read', NULL, 'allow', NULL); \
                 INSERT INTO sandboxes (name, node, grant_id, state, spec, created_at, \
                   expires_at, updated_at) VALUES \
                   ('box', 'charlie', 'grt_00000000000000aa', 'running', '{}', 1, 2, 3);",
            )
            .unwrap();
        }

        let store = Store::open(tmp.path()).await.unwrap();
        assert_eq!(store.schema_version().await.unwrap(), SCHEMA_VERSION);
        let (grants, audit, names, fk_on, audit_sql) = store
            .call(|c| {
                let grants: Vec<(String, Option<i64>, Option<String>)> = c
                    .prepare("SELECT id, expires_at, revoke_reason FROM grants ORDER BY id")?
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                    .collect::<rusqlite::Result<_>>()?;
                let audit: Vec<(String, String)> = c
                    .prepare("SELECT grant_id, tool FROM audit")?
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<_>>()?;
                let fk_on: bool = c.query_row("PRAGMA foreign_keys", [], |r| r.get(0))?;
                let audit_sql: String = c.query_row(
                    "SELECT sql FROM sqlite_master WHERE name = 'audit'",
                    [],
                    |r| r.get(0),
                )?;
                Ok::<_, StoreError>((grants, audit, tables(c), fk_on, audit_sql))
            })
            .await
            .unwrap();
        assert_eq!(
            grants,
            [
                ("grt_00000000000000aa".to_string(), Some(100), None),
                (
                    "grt_00000000000000bb".to_string(),
                    Some(200),
                    Some("done".to_string())
                ),
            ]
        );
        assert_eq!(
            audit,
            [(
                "grt_00000000000000aa".to_string(),
                "homelab_logs".to_string()
            )]
        );
        assert!(!names.iter().any(|n| n == "sandboxes"), "{names:?}");
        assert!(names.iter().any(|n| n == "grant_reports"), "{names:?}");
        assert!(fk_on, "foreign keys are enforced again after the migration");
        assert!(audit_sql.contains("REFERENCES grants(id)"), "{audit_sql}");

        store
            .call(|c| {
                // A grant may now have no expiry.
                c.execute(
                    "INSERT INTO grants (id, label, token_sha256, spec, created_at, \
                     created_by, expires_at) VALUES ('grt_00000000000000cc', 'three', 'h3', \
                     '{}', 0, 'op', NULL)",
                    [],
                )?;
                // The token hash is still unique, and references still hold.
                assert!(
                    c.execute(
                        "INSERT INTO grants (id, label, token_sha256, spec, created_at, \
                         created_by) VALUES ('grt_00000000000000dd', 'x', 'h3', '{}', 0, 'op')",
                        [],
                    )
                    .is_err()
                );
                for sql in [
                    "INSERT INTO audit (at, principal_kind, principal, grant_id, tool, \
                     decision) VALUES (0, 'grant', 'x', 'grt_ffffffffffffffff', 't', 'allow')",
                    "INSERT INTO grant_reports (grant_id, at, status, message) \
                     VALUES ('grt_ffffffffffffffff', 0, 'done', 'm')",
                    "INSERT INTO grant_reports (grant_id, at, status, message) \
                     VALUES ('grt_00000000000000cc', 0, 'finished', 'm')",
                ] {
                    assert!(c.execute(sql, []).is_err(), "{sql}");
                }
                c.execute(
                    "INSERT INTO grant_reports (grant_id, at, status, message) \
                     VALUES ('grt_00000000000000cc', 0, 'done', 'm')",
                    [],
                )?;
                Ok::<_, StoreError>(())
            })
            .await
            .unwrap();
    }

    /// A migration that would leave a dangling reference is rolled back.
    #[test]
    fn a_migration_leaving_a_dangling_reference_is_rolled_back() {
        let tmp = tempfile::tempdir().unwrap();
        let mut conn = Connection::open(tmp.path().join(DB_FILE)).unwrap();
        conn.execute_batch(MIGRATIONS[0]).unwrap();
        conn.pragma_update(None, "user_version", 1).unwrap();
        // Written with enforcement off, as a damaged database could be.
        conn.pragma_update(None, "foreign_keys", false).unwrap();
        conn.execute(
            "INSERT INTO audit (at, principal_kind, principal, grant_id, tool, decision) \
             VALUES (0, 'grant', 'x', 'grt_ffffffffffffffff', 't', 'allow')",
            [],
        )
        .unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        let err = migrate(&mut conn).unwrap_err();
        assert!(
            matches!(&err, StoreError::MigrationForeignKeys { version: 2, table, violations: 1 }
                if table == "audit"),
            "{err:?}"
        );
        assert_eq!(user_version(&conn).unwrap(), 1);
        assert!(tables(&conn).iter().any(|n| n == "sandboxes"));
        let fk_on: bool = conn
            .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
            .unwrap();
        assert!(fk_on);
    }

    #[tokio::test]
    async fn migrations_are_idempotent_across_reopen() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(tmp.path()).await.unwrap();
        store
            .call(|c| {
                c.execute(
                    "INSERT INTO grants (id, label, token_sha256, spec, created_at, \
                     created_by, expires_at) VALUES ('g', 'l', 'h', '{}', 0, 'op', 1)",
                    [],
                )?;
                Ok::<_, StoreError>(())
            })
            .await
            .unwrap();
        drop(store);

        // Reopening runs no migration again and keeps the data.
        let store = Store::open(tmp.path()).await.unwrap();
        assert_eq!(store.schema_version().await.unwrap(), SCHEMA_VERSION);
        let n: i64 = store
            .call(|c| {
                Ok::<_, StoreError>(c.query_row("SELECT count(*) FROM grants", [], |r| r.get(0))?)
            })
            .await
            .unwrap();
        assert_eq!(n, 1);

        // The registered SQL function agrees with the Rust one.
        let hashed: String = store
            .call(|c| {
                Ok::<_, StoreError>(c.query_row(
                    "SELECT sha256_hex(spec) FROM grants",
                    [],
                    |r| r.get(0),
                )?)
            })
            .await
            .unwrap();
        assert_eq!(hashed, crate::grants::spec_sha256("{}"));

        // Migrating an up-to-date connection directly is a no-op.
        let mut conn = Connection::open(tmp.path().join(DB_FILE)).unwrap();
        assert_eq!(migrate(&mut conn).unwrap(), SCHEMA_VERSION);
        assert_eq!(migrate(&mut conn).unwrap(), SCHEMA_VERSION);
    }

    async fn count_grants(store: &Store) -> i64 {
        store
            .call(|c| {
                Ok::<_, StoreError>(c.query_row("SELECT count(*) FROM grants", [], |r| r.get(0))?)
            })
            .await
            .unwrap()
    }

    /// A panic inside a store call, with or without a transaction open,
    /// does not refuse the calls after it: the connection is recovered, the
    /// half-done transaction is gone, and writes work again.
    #[tokio::test]
    async fn a_panic_under_the_lock_does_not_poison_later_calls() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(tmp.path()).await.unwrap();
        for begin_transaction in [false, true] {
            store.panic_inside(begin_transaction).await;
            assert_eq!(count_grants(&store).await, 0, "tx={begin_transaction}");
            assert!(!store.conn.is_poisoned());
            store
                .call(|c| {
                    assert!(c.is_autocommit(), "no transaction left open");
                    Ok::<_, StoreError>(())
                })
                .await
                .unwrap();
        }
        // A panic inside `call` itself is the caller's error, not the next
        // caller's.
        let err = store
            .call(|_c| -> Result<(), StoreError> { panic!("inside call") })
            .await
            .unwrap_err();
        assert!(matches!(err, StoreError::Join(_)), "{err:?}");
        store
            .call(|c| {
                c.execute(
                    "INSERT INTO grants (id, label, token_sha256, spec, created_at, \
                     created_by) VALUES ('g', 'l', 'h', '{}', 0, 'op')",
                    [],
                )?;
                Ok::<_, StoreError>(())
            })
            .await
            .unwrap();
        assert_eq!(count_grants(&store).await, 1);
    }

    #[tokio::test]
    async fn newer_schema_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        {
            let conn = Connection::open(tmp.path().join(DB_FILE)).unwrap();
            conn.pragma_update(None, "user_version", SCHEMA_VERSION + 1)
                .unwrap();
        }
        let err = Store::open(tmp.path()).await.unwrap_err();
        assert!(
            matches!(err, StoreError::SchemaTooNew { found, supported }
                if found == SCHEMA_VERSION + 1 && supported == SCHEMA_VERSION),
            "{err:?}"
        );
    }
}
