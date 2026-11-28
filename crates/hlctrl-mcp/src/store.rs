//! The server's persistent state: one SQLite database under
//! `HOMELAB_MCP_STATE_DIR`, holding grants, the status reports grants make,
//! the audit log and the proposals agents make for the owner to decide.
//!
//! The database is opened once at startup and its schema brought up to date
//! by [`MIGRATIONS`], tracked in `PRAGMA user_version`. A database whose
//! version is newer than this build knows is refused rather than used: an
//! older server must not read or write tables whose meaning it does not know.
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
    // 1: grants, audit, grant status reports.
    r#"
    CREATE TABLE grants (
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
    // 2: the OAuth client behind each audit row (NULL for any other principal).
    "ALTER TABLE audit ADD COLUMN client_id TEXT;",
    // 3: the audit rows of each principal in id order, for the per-principal
    // row cap (`audit::prune_rows`; the expression is `audit::OWNER`'s).
    "CREATE INDEX audit_owner ON audit(coalesce(grant_id, principal_kind || ':' || principal), id);",
    // 4: no compose allowance names an image (CLAUDE.md, "Image Tags: The
    // Owner's Policy"). Each stored rule's `compose.image` is dropped, so the
    // rule applies to its services whatever image they run; a `compose` left
    // with nothing but `services` allowed nothing of its own and is dropped
    // whole, as a spec may not hold an empty allowance.
    r#"
    UPDATE grants SET spec = json_set(spec, '$.allow', json((
        SELECT json_group_array(json(
            CASE
                WHEN json_type(r.value, '$.compose.image') IS NULL THEN r.value
                WHEN (SELECT count(*) FROM json_each(
                        json_remove(r.value, '$.compose.image', '$.compose.services'),
                        '$.compose')) = 0
                    THEN json_remove(r.value, '$.compose')
                ELSE json_remove(r.value, '$.compose.image')
            END) ORDER BY r.key)
        FROM json_each(grants.spec, '$.allow') AS r)))
    WHERE EXISTS (
        SELECT 1 FROM json_each(grants.spec, '$.allow') AS r
        WHERE json_type(r.value, '$.compose.image') IS NOT NULL);
    "#,
    // 5: no compose allowance admits the docker socket. The socket (root on
    // the node) reaches a tenant only through the baseline, pinned to the
    // service's definition, so each stored rule's `compose.socket_proxy` is
    // dropped (a grant that carried it keeps every other field; a `compose`
    // left with nothing but `services` is dropped whole, as with 4).
    r#"
    UPDATE grants SET spec = json_set(spec, '$.allow', json((
        SELECT json_group_array(json(
            CASE
                WHEN json_type(r.value, '$.compose.socket_proxy') IS NULL THEN r.value
                WHEN (SELECT count(*) FROM json_each(
                        json_remove(r.value, '$.compose.socket_proxy', '$.compose.services'),
                        '$.compose')) = 0
                    THEN json_remove(r.value, '$.compose')
                ELSE json_remove(r.value, '$.compose.socket_proxy')
            END) ORDER BY r.key)
        FROM json_each(grants.spec, '$.allow') AS r)))
    WHERE EXISTS (
        SELECT 1 FROM json_each(grants.spec, '$.allow') AS r
        WHERE json_type(r.value, '$.compose.socket_proxy') IS NOT NULL);
    "#,
    // 6: durable proposals (`proposals.rs`) and the approver behind an audit
    // row. A proposal is one agent's request to run an ordered list of tool
    // calls (`proposal_steps`), kept until the owner decides it; its
    // timestamps are Unix seconds, as everywhere else in this schema. Its
    // JSON columns are TEXT. At most one proposal per (source, dedupe_key)
    // is pending at a time: the partial unique index is what makes a repeat
    // proposal update the pending one rather than add another.
    r#"
    CREATE TABLE proposals (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        source      TEXT    NOT NULL,
        dedupe_key  TEXT,
        grant_id    TEXT    NOT NULL REFERENCES grants(id),
        proposer    TEXT    NOT NULL,
        rationale   TEXT    NOT NULL,
        evidence    TEXT,
        priority    INTEGER NOT NULL,
        state       TEXT    NOT NULL CHECK (state IN (
            'pending', 'approved', 'executing', 'done', 'failed', 'denied',
            'expired', 'superseded', 'resolved', 'interrupted')),
        failed_step INTEGER,
        decided_by  TEXT,
        decided_at  INTEGER,
        deny_reason TEXT,
        result      TEXT,
        -- Set when its source reported the condition gone while the owner's
        -- approval was already being acted on (`approved`, `executing`): the
        -- run goes on, and its result notes this when it ends.
        cleared_reason TEXT,
        cleared_at     INTEGER,
        created_at  INTEGER NOT NULL,
        updated_at  INTEGER NOT NULL,
        -- The wiki index queue (`proposals::index`): `pending` once the
        -- proposal reached a final state and its document is not yet in the
        -- state repo's `proposals/`, `done` once it is, `none` while there
        -- is nothing to write (open and never written, or the index is off).
        -- A proposal reopened after its document was written is queued
        -- again, so the document stops saying it ended. `index_gen` counts
        -- the times it was queued, so a document written for an earlier
        -- ending never marks a later one done; `index_next_at` is when a
        -- document whose write failed is tried again, and `index_attempts`
        -- how many writes of it in a row failed (the retry delay grows with
        -- it).
        index_state    TEXT    NOT NULL DEFAULT 'none'
            CHECK (index_state IN ('none', 'pending', 'done')),
        index_gen      INTEGER NOT NULL DEFAULT 0,
        index_next_at  INTEGER NOT NULL DEFAULT 0,
        index_attempts INTEGER NOT NULL DEFAULT 0
    ) STRICT;
    CREATE INDEX proposals_state ON proposals(state, priority DESC, created_at);
    CREATE INDEX proposals_index_queue ON proposals(index_state, updated_at, id);
    CREATE INDEX proposals_source_key ON proposals(source, dedupe_key);
    CREATE INDEX proposals_grant ON proposals(grant_id, created_at);
    CREATE UNIQUE INDEX proposals_one_pending_per_key
        ON proposals(source, dedupe_key)
        WHERE state = 'pending' AND dedupe_key IS NOT NULL;

    CREATE TABLE proposal_steps (
        proposal_id     INTEGER NOT NULL REFERENCES proposals(id) ON DELETE CASCADE,
        idx             INTEGER NOT NULL,
        tool            TEXT    NOT NULL,
        args            TEXT    NOT NULL,
        resolved_target TEXT    NOT NULL,
        digest          TEXT    NOT NULL,
        state           TEXT    NOT NULL CHECK (state IN (
            'pending', 'running', 'done', 'failed', 'stale', 'skipped')),
        result          TEXT,
        PRIMARY KEY (proposal_id, idx)
    ) STRICT;

    -- The append-only log of one proposal: its creation, every change of
    -- state and each reopening, written in the transaction of the change.
    CREATE TABLE proposal_log (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        proposal_id INTEGER NOT NULL REFERENCES proposals(id) ON DELETE CASCADE,
        at          INTEGER NOT NULL,
        kind        TEXT    NOT NULL,
        detail      TEXT
    ) STRICT;
    CREATE INDEX proposal_log_proposal ON proposal_log(proposal_id, id);

    -- The search index of finished proposals: one row per proposal, its
    -- rowid the proposal's id, written in the transaction of the change that
    -- finishes it (`proposals.rs`, `ProposalStore::search`).
    CREATE VIRTUAL TABLE proposal_search USING fts5(
        source, dedupe_key, target, rationale, evidence, steps, outcome,
        approver, deny_reason, result,
        tokenize = 'porter unicode61 remove_diacritics 2'
    );

    ALTER TABLE audit ADD COLUMN approver TEXT;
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

/// The migrations that drop a field from every stored grant's compose
/// allowances, by the version they migrate to: a grant they touch loses
/// authority silently unless the owner is told which one.
const STRIPPED_COMPOSE_FIELDS: &[(u32, &str)] = &[(4, "image"), (5, "socket_proxy")];

/// A grant a migration rewrote: it held `field` in a compose allowance.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Stripped {
    version: u32,
    id: String,
    label: String,
    field: &'static str,
}

/// The grants migration `version` is about to rewrite, if it is one of
/// [`STRIPPED_COMPOSE_FIELDS`].
fn grants_to_strip(conn: &Connection, version: u32) -> rusqlite::Result<Vec<Stripped>> {
    let Some(&(_, field)) = STRIPPED_COMPOSE_FIELDS.iter().find(|(v, _)| *v == version) else {
        return Ok(Vec::new());
    };
    let mut q = conn.prepare(
        "SELECT id, label FROM grants WHERE EXISTS (
             SELECT 1 FROM json_each(grants.spec, '$.allow') AS r
             WHERE json_type(r.value, '$.compose.' || ?1) IS NOT NULL)
         ORDER BY id",
    )?;
    q.query_map([field], |r| {
        Ok(Stripped {
            version,
            id: r.get(0)?,
            label: r.get(1)?,
            field,
        })
    })?
    .collect()
}

/// Apply every migration past the database's `user_version`, each in its own
/// transaction together with the version bump. Returns the resulting version.
/// A database newer than [`SCHEMA_VERSION`] is refused untouched.
///
/// A migration that drops a field from stored grants logs, at `warn`, the id
/// and label of each grant it rewrote ([`STRIPPED_COMPOSE_FIELDS`]), so the
/// owner can see which grants lost it. The audit log is not written: it is a
/// layer over this store, and the schema it needs is the one being migrated.
fn migrate(conn: &mut Connection) -> Result<u32, StoreError> {
    let (version, stripped) = migrate_reporting(conn)?;
    for s in &stripped {
        warn!(
            grant_id = %s.id,
            grant_label = %s.label,
            migration = s.version,
            field = s.field,
            "state migration removed compose.{} from the allowances of grant {} ({:?}); \
             the grant no longer carries it",
            s.field,
            s.id,
            s.label,
        );
    }
    Ok(version)
}

/// [`migrate`], answering with the grants the migrations it ran rewrote.
fn migrate_reporting(conn: &mut Connection) -> Result<(u32, Vec<Stripped>), StoreError> {
    let found = user_version(conn)?;
    if found > SCHEMA_VERSION {
        return Err(StoreError::SchemaTooNew {
            found,
            supported: SCHEMA_VERSION,
        });
    }
    let mut stripped = Vec::new();
    for (i, sql) in MIGRATIONS.iter().enumerate().skip(found as usize) {
        let version = i as u32 + 1;
        let migration = |source| StoreError::Migration { version, source };
        let tx = conn.transaction().map_err(migration)?;
        let touched = grants_to_strip(&tx, version).map_err(migration)?;
        tx.execute_batch(sql).map_err(migration)?;
        tx.pragma_update(None, "user_version", version)
            .map_err(migration)?;
        tx.commit().map_err(migration)?;
        stripped.extend(touched);
    }
    Ok((SCHEMA_VERSION, stripped))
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
        for t in [
            "audit",
            "grant_reports",
            "grants",
            "proposal_log",
            "proposal_search",
            "proposal_steps",
            "proposals",
        ] {
            assert!(names.iter().any(|n| n == t), "missing table {t}: {names:?}");
        }
        assert_eq!(SCHEMA_VERSION, 6);
    }

    /// A fresh store enforces the schema's constraints: foreign keys are on,
    /// a grant may have no expiry, the token hash is unique, and audit rows
    /// and grant reports must name an existing grant (reports with a known
    /// status only).
    #[tokio::test]
    async fn the_schema_enforces_its_constraints() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(tmp.path()).await.unwrap();
        let fk_on: bool = store
            .call(|c| Ok::<_, StoreError>(c.query_row("PRAGMA foreign_keys", [], |r| r.get(0))?))
            .await
            .unwrap();
        assert!(fk_on, "foreign keys are enforced");

        store
            .call(|c| {
                // A grant may have no expiry.
                c.execute(
                    "INSERT INTO grants (id, label, token_sha256, spec, created_at, \
                     created_by, expires_at) VALUES ('grt_00000000000000cc', 'three', 'h3', \
                     '{}', 0, 'op', NULL)",
                    [],
                )?;
                // The token hash is unique, and references hold.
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
                    "INSERT INTO audit (at, principal_kind, principal, grant_id, tool, \
                     decision) VALUES (0, 'grant', 'x', 'grt_00000000000000cc', 't', 'maybe')",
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

                // Proposals: a known grant and state only, one pending per
                // (source, dedupe_key), steps with a known state that go
                // with their proposal.
                let proposal = |grant: &str, key: &str, state: &str| {
                    format!(
                        "INSERT INTO proposals (source, dedupe_key, grant_id, proposer, \
                         rationale, priority, state, created_at, updated_at) \
                         VALUES ('triage', {key}, '{grant}', 'p', 'r', 1, '{state}', 0, 0)"
                    )
                };
                for sql in [
                    proposal("grt_ffffffffffffffff", "'k'", "pending"),
                    proposal("grt_00000000000000cc", "'k'", "waiting"),
                ] {
                    assert!(c.execute(&sql, []).is_err(), "{sql}");
                }
                c.execute(&proposal("grt_00000000000000cc", "'k'", "pending"), [])?;
                assert!(
                    c.execute(&proposal("grt_00000000000000cc", "'k'", "pending"), [])
                        .is_err(),
                    "a second pending proposal for the same key"
                );
                // A key with no pending proposal, a different key and no key
                // at all are free.
                c.execute(&proposal("grt_00000000000000cc", "'k'", "denied"), [])?;
                c.execute(&proposal("grt_00000000000000cc", "'other'", "pending"), [])?;
                c.execute(&proposal("grt_00000000000000cc", "NULL", "pending"), [])?;
                c.execute(&proposal("grt_00000000000000cc", "NULL", "pending"), [])?;

                let step = |proposal_id: i64, idx: i64, state: &str| {
                    format!(
                        "INSERT INTO proposal_steps (proposal_id, idx, tool, args, \
                         resolved_target, digest, state) \
                         VALUES ({proposal_id}, {idx}, 't', '{{}}', '{{}}', 'd', '{state}')"
                    )
                };
                for sql in [step(9999, 0, "pending"), step(1, 0, "queued")] {
                    assert!(c.execute(&sql, []).is_err(), "{sql}");
                }
                c.execute(&step(1, 0, "pending"), [])?;
                assert!(
                    c.execute(&step(1, 0, "done"), []).is_err(),
                    "a step index is unique within its proposal"
                );
                // Deleting a proposal takes its steps with it.
                c.execute("DELETE FROM proposals WHERE id = 1", [])?;
                let left: i64 =
                    c.query_row("SELECT count(*) FROM proposal_steps", [], |r| r.get(0))?;
                assert_eq!(left, 0);

                // The audit approver is optional.
                c.execute(
                    "INSERT INTO audit (at, principal_kind, principal, tool, decision, \
                     approver) VALUES (0, 'grant', 'x', 't', 'allow', 'owner')",
                    [],
                )?;
                Ok::<_, StoreError>(())
            })
            .await
            .unwrap();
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

    /// A version-1 database with audit rows keeps them on migration, with no
    /// client id.
    #[test]
    fn the_client_id_migration_keeps_existing_audit_rows() {
        let mut conn = Connection::open_in_memory().unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute_batch(MIGRATIONS[0]).unwrap();
        tx.pragma_update(None, "user_version", 1).unwrap();
        tx.execute(
            "INSERT INTO audit (at, principal_kind, principal, tool, decision) \
             VALUES (0, 'operator', 'oauth:x', 't', 'allow')",
            [],
        )
        .unwrap();
        tx.commit().unwrap();
        assert_eq!(migrate(&mut conn).unwrap(), SCHEMA_VERSION);
        let client: Option<String> = conn
            .query_row("SELECT client_id FROM audit", [], |r| r.get(0))
            .unwrap();
        assert_eq!(client, None);
    }

    /// A version-3 database whose grants name a compose allowance `image`
    /// loses the field on migration: a rule with other fields keeps them, one
    /// left with nothing but `services` loses its `compose`, and every stored
    /// spec then loads. A grant without one is left as it was, byte for byte.
    #[test]
    fn the_image_migration_drops_every_allowance_image() {
        let mut conn = Connection::open_in_memory().unwrap();
        let tx = conn.transaction().unwrap();
        for m in &MIGRATIONS[..3] {
            tx.execute_batch(m).unwrap();
        }
        tx.pragma_update(None, "user_version", 3).unwrap();
        let target = r#"{"type":"project","node":"box4","project":"app"}"#;
        let pinned = format!(
            r#"{{"allow":[{{"ops":["compose.up"],"target":{target},"compose":{{"services":["web"],"networks":["net-a"],"image":"nginx:1"}}}},{{"ops":["compose.restart"],"target":{target}}},{{"ops":["compose.up"],"target":{target},"compose":{{"services":["db"],"image":"postgres"}}}}]}}"#
        );
        let plain = format!(
            r#"{{"allow":[{{"ops":["compose.up"],"target":{target},"compose":{{"networks":["net-b"]}}}}]}}"#
        );
        for (id, spec) in [("pinned", &pinned), ("plain", &plain)] {
            tx.execute(
                "INSERT INTO grants (id, label, token_sha256, spec, created_at, created_by) \
                 VALUES (?1, 'l', ?1, ?2, 0, 'op')",
                rusqlite::params![id, spec],
            )
            .unwrap();
        }
        tx.commit().unwrap();
        let (version, stripped) = migrate_reporting(&mut conn).unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        // Only the grant that held an `image` is reported, by id and label.
        assert_eq!(
            stripped,
            vec![Stripped {
                version: 4,
                id: "pinned".into(),
                label: "l".into(),
                field: "image",
            }]
        );
        let spec = |id: &str| -> String {
            conn.query_row("SELECT spec FROM grants WHERE id = ?1", [id], |r| r.get(0))
                .unwrap()
        };
        let got: serde_json::Value = serde_json::from_str(&spec("pinned")).unwrap();
        let target: serde_json::Value = serde_json::from_str(target).unwrap();
        assert_eq!(
            got,
            serde_json::json!({"allow": [
                {"ops": ["compose.up"], "target": target,
                 "compose": {"services": ["web"], "networks": ["net-a"]}},
                {"ops": ["compose.restart"], "target": target},
                {"ops": ["compose.up"], "target": target},
            ]})
        );
        assert_eq!(spec("plain"), plain);
        for id in ["pinned", "plain"] {
            serde_json::from_str::<crate::grants::GrantSpec>(&spec(id))
                .unwrap_or_else(|e| panic!("{id}: {e}"));
        }
    }

    /// A version-4 database whose grants carry a compose allowance
    /// `socket_proxy` loses the field on migration: a rule with other fields
    /// keeps them, one left with nothing but `services` loses its `compose`,
    /// and every stored spec then loads. A grant without one is left as it
    /// was, byte for byte.
    #[test]
    fn the_socket_proxy_migration_drops_every_allowance_socket_proxy() {
        let mut conn = Connection::open_in_memory().unwrap();
        let tx = conn.transaction().unwrap();
        for m in &MIGRATIONS[..4] {
            tx.execute_batch(m).unwrap();
        }
        tx.pragma_update(None, "user_version", 4).unwrap();
        let target = r#"{"type":"project","node":"box4","project":"app"}"#;
        let proxied = format!(
            r#"{{"allow":[{{"ops":["compose.up"],"target":{target},"compose":{{"services":["web"],"networks":["net-a"],"socket_proxy":"read"}}}},{{"ops":["compose.restart"],"target":{target}}},{{"ops":["compose.up"],"target":{target},"compose":{{"services":["proxy"],"socket_proxy":"write"}}}}]}}"#
        );
        let plain = format!(
            r#"{{"allow":[{{"ops":["compose.up"],"target":{target},"compose":{{"networks":["net-b"]}}}}]}}"#
        );
        for (id, spec) in [("proxied", &proxied), ("plain", &plain)] {
            tx.execute(
                "INSERT INTO grants (id, label, token_sha256, spec, created_at, created_by) \
                 VALUES (?1, 'l', ?1, ?2, 0, 'op')",
                rusqlite::params![id, spec],
            )
            .unwrap();
        }
        tx.commit().unwrap();
        let (version, stripped) = migrate_reporting(&mut conn).unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        assert_eq!(
            stripped,
            vec![Stripped {
                version: 5,
                id: "proxied".into(),
                label: "l".into(),
                field: "socket_proxy",
            }]
        );
        let spec = |id: &str| -> String {
            conn.query_row("SELECT spec FROM grants WHERE id = ?1", [id], |r| r.get(0))
                .unwrap()
        };
        let got: serde_json::Value = serde_json::from_str(&spec("proxied")).unwrap();
        let target: serde_json::Value = serde_json::from_str(target).unwrap();
        assert_eq!(
            got,
            serde_json::json!({"allow": [
                {"ops": ["compose.up"], "target": target,
                 "compose": {"services": ["web"], "networks": ["net-a"]}},
                {"ops": ["compose.restart"], "target": target},
                {"ops": ["compose.up"], "target": target},
            ]})
        );
        assert_eq!(spec("plain"), plain);
        for id in ["proxied", "plain"] {
            serde_json::from_str::<crate::grants::GrantSpec>(&spec(id))
                .unwrap_or_else(|e| panic!("{id}: {e}"));
        }
    }

    /// A `tracing` writer that appends everything to one shared buffer.
    #[derive(Clone, Default)]
    struct LogBuf(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for LogBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuf {
        type Writer = LogBuf;
        fn make_writer(&'a self) -> LogBuf {
            self.clone()
        }
    }

    /// Migrating a stored grant that carries `compose.socket_proxy` (or
    /// `compose.image`) logs one `warn` naming its id and label, so the owner
    /// can see which grants lost it; a grant that carried neither is not named.
    #[test]
    fn a_migration_that_strips_a_field_warns_with_the_grants_id_and_label() {
        let logs = LogBuf::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let mut conn = Connection::open_in_memory().unwrap();
        let tx = conn.transaction().unwrap();
        for m in &MIGRATIONS[..3] {
            tx.execute_batch(m).unwrap();
        }
        tx.pragma_update(None, "user_version", 3).unwrap();
        let target = r#"{"type":"project","node":"box4","project":"app"}"#;
        for (id, label, compose) in [
            (
                "grt_proxied",
                "proxy-agent",
                r#"{"socket_proxy":"read","networks":["n"]}"#,
            ),
            (
                "grt_pinned",
                "pinned-agent",
                r#"{"image":"nginx","networks":["n"]}"#,
            ),
            ("grt_plain", "plain-agent", r#"{"networks":["n"]}"#),
        ] {
            let spec = format!(
                r#"{{"allow":[{{"ops":["compose.up"],"target":{target},"compose":{compose}}}]}}"#
            );
            tx.execute(
                "INSERT INTO grants (id, label, token_sha256, spec, created_at, created_by) \
                 VALUES (?1, ?2, ?1, ?3, 0, 'op')",
                rusqlite::params![id, label, spec],
            )
            .unwrap();
        }
        tx.commit().unwrap();
        assert_eq!(migrate(&mut conn).unwrap(), SCHEMA_VERSION);

        let out = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2, "{out}");
        let line = |id: &str| {
            *lines
                .iter()
                .find(|l| l.contains(id))
                .unwrap_or_else(|| panic!("{id}: {out}"))
        };
        let proxied = line("grt_proxied");
        assert!(proxied.contains("WARN"), "{proxied}");
        assert!(proxied.contains("proxy-agent"), "{proxied}");
        assert!(proxied.contains("socket_proxy"), "{proxied}");
        let pinned = line("grt_pinned");
        assert!(
            pinned.contains("pinned-agent") && pinned.contains("image"),
            "{pinned}"
        );
        assert!(!out.contains("grt_plain"), "{out}");

        // Reopening migrates nothing and logs nothing more.
        assert_eq!(migrate(&mut conn).unwrap(), SCHEMA_VERSION);
        assert_eq!(
            String::from_utf8(logs.0.lock().unwrap().clone()).unwrap(),
            out
        );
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
