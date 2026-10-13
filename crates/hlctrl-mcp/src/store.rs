//! The server's persistent state: one SQLite database under
//! `HOMELAB_MCP_STATE_DIR`, holding grants, the audit log and sandboxes.
//!
//! The database is opened once at startup and its schema brought up to date
//! by [`MIGRATIONS`], tracked in `PRAGMA user_version`. A database whose
//! version is newer than this build knows is refused rather than used: an
//! older server must not read or write tables whose meaning it does not know.
//!
//! Every database call runs on the blocking pool ([`Store::call`]); the
//! connection is never touched from an async task directly.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rusqlite::Connection;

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
    #[error("state database query failed")]
    Sqlite(#[from] rusqlite::Error),
    #[error("state database task failed")]
    Join(#[from] tokio::task::JoinError),
    #[error("state database connection is poisoned by an earlier panic")]
    Poisoned,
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
        let open_err = |source| StoreError::Open {
            path: path.clone(),
            source,
        };
        let mut conn = Connection::open(&path).map_err(open_err)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(open_err)?;
        conn.pragma_update(None, "foreign_keys", true)
            .map_err(open_err)?;
        register_functions(&conn).map_err(open_err)?;
        // `journal_mode` answers with the mode it set, so it is a query.
        conn.query_row("PRAGMA journal_mode = WAL", [], |_| Ok(()))
            .map_err(open_err)?;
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
    pub async fn call<T, E, F>(&self, f: F) -> Result<T, E>
    where
        F: FnOnce(&mut Connection) -> Result<T, E> + Send + 'static,
        T: Send + 'static,
        E: From<StoreError> + Send + 'static,
    {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let mut guard = conn.lock().map_err(|_| StoreError::Poisoned)?;
            f(&mut guard)
        })
        .await
        .map_err(StoreError::from)?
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
fn migrate(conn: &mut Connection) -> Result<u32, StoreError> {
    let found = user_version(conn)?;
    if found > SCHEMA_VERSION {
        return Err(StoreError::SchemaTooNew {
            found,
            supported: SCHEMA_VERSION,
        });
    }
    for (i, sql) in MIGRATIONS.iter().enumerate().skip(found as usize) {
        let version = i as u32 + 1;
        let step = |conn: &mut Connection| -> rusqlite::Result<()> {
            let tx = conn.transaction()?;
            tx.execute_batch(sql)?;
            tx.pragma_update(None, "user_version", version)?;
            tx.commit()
        };
        step(conn).map_err(|source| StoreError::Migration { version, source })?;
    }
    Ok(SCHEMA_VERSION)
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
        for t in ["audit", "grants", "sandboxes"] {
            assert!(names.iter().any(|n| n == t), "missing table {t}: {names:?}");
        }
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
