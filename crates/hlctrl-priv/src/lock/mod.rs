//! Locks (§9): `flock(2)` on per-key files, sessions (§4.2, §9.4) and
//! `lock.status` (§9.5).
//!
//! # The API ops call
//!
//! A handler that needs locks calls one of:
//!
//! - [`Locker::scope`] with a [`KeySet`] built by [`KeySet::project`] or
//!   [`KeySet::dataset`]. Every key is checked against everything this
//!   process already holds — its session, and any scope still open in this
//!   op: a key held in a covering mode is reused (the same open file
//!   description, never a second one, which would conflict with the first);
//!   a key held only in SH where EX is needed is `lock_violation` / `mode`;
//!   a new key must sort strictly after every held key, or it is
//!   `lock_violation` / `order`. New keys are taken for the scope alone and
//!   released when the last scope using them is dropped.
//! - [`Locker::scope_rollback`] / [`Locker::scope_destroy`] for the
//!   topology-derived sets of §9.3. They always re-check the set after
//!   acquiring it. Their keys exist only as [`RollbackKeys`] /
//!   [`DestroyKeys`], built from a [`DatasetTopology`].
//! - [`Locker::session_only`] / [`Locker::session_only_destroy`] for the
//!   session-only ops of §9.4. They take nothing.
//!
//! `scope` cannot tell a destroy-class set from a plain one: `EX D + SH
//! ancestors` is exactly what `zfs.create` and `zfs.set` need, and only the
//! topology knows whether `D` has descendants. That is why the destroy and
//! rollback sets are separate types with their own entry points.
//!
//! Drop a scope only after any child the op started is gone (§3.5).
//!
//! One `Locker` serves one process: its held set is the process's, and its
//! holder record is named for the process.

mod file;
mod key;
mod record;
mod status;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

pub use file::{LockDirs, MAX_WAIT_MS, POLL_INTERVAL, file_name};
pub use key::{
    DatasetTopology, DestroyKeys, KeySet, LockTarget, RenameKeys, RollbackKeys, Violation,
    ancestors, destroy_keys, is_descendant, mode_satisfies, rename_keys, renamed, rollback_keys,
};
pub use record::{HolderRecord, RecordKey};
pub use status::lock_status;

use file::{TakeError, flock_until, open_lock_file, open_locks_dir};
use key::violation;
pub(crate) use record::now_rfc3339;
use record::{Registry, Taken};

use crate::path::DatasetName;
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::ops::{
    Holder, LockHolder, LockMode, LockSessionParams, LockSessionResult, LockStatus,
    LockStatusParams,
};
use crate::proto::types::LockName;
use crate::server::{CallContext, Dispatcher, SessionGuard, SessionOpener};

/// How long an op waits for keys it takes itself: the `wait_ms` ceiling.
pub const OP_WAIT: Duration = Duration::from_millis(MAX_WAIT_MS as u64);

/// The most keys a `lock.session` declares, or a `lock.status` filters on.
/// A destroy session holds a key per dataset of the tree and per project on
/// it, plus the ancestors; a pool-level destroy on a real node reaches
/// hundreds. 4096 is above that, and still bounds the work and the lock
/// files one session can touch. The request line (§4.4, 2 MiB) fits 4096
/// keys of the longest name.
pub const MAX_KEYS: usize = 4096;

/// Who takes a set of keys, for the holder record (§9.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    pub peer_uid: u32,
    /// The session's holder; `None` for an op's own keys.
    pub holder: Option<Holder>,
}

struct Inner {
    dirs: LockDirs,
    registry: Mutex<Registry>,
}

/// The process's lock service. Cheap to clone; every clone shares one held
/// set and one holder record. Built once in `main` and handed to the server
/// (as the [`SessionOpener`]) and to every handler that locks.
#[derive(Clone)]
pub struct Locker {
    inner: Arc<Inner>,
}

/// Locks used by one op (or, inside a [`LockSessionGuard`], by the whole
/// session). It shares each key's fd with every other scope using that key;
/// a key's flock is released when the last scope using it is dropped.
#[must_use = "dropping a LockScope releases its locks"]
pub struct LockScope {
    fds: Vec<Arc<OwnedFd>>,
    keys: KeySet,
    acquired: KeySet,
    since: String,
    record: Option<u64>,
    locker: Locker,
}

impl LockScope {
    /// Every key the op asked for, whether taken here or reused.
    pub fn keys(&self) -> &KeySet {
        &self.keys
    }

    /// The keys this scope took itself.
    pub fn acquired(&self) -> &KeySet {
        &self.acquired
    }

    /// When this scope was acquired (RFC 3339, UTC).
    pub fn since(&self) -> &str {
        &self.since
    }
}

impl LockScope {
    /// A token that this scope holds project `dir`'s key, in either mode:
    /// what a read of the project's helper-owned state (its baseline) is
    /// made under. `None` when the scope does not hold that key.
    pub fn project_lock(&self, dir: &LockName) -> Option<ProjectLock<'_>> {
        let target = LockTarget::project(dir);
        self.keys.get(&target).map(|_| ProjectLock {
            target,
            _scope: std::marker::PhantomData,
        })
    }

    /// A token that this scope holds project `dir`'s key in EX: what a
    /// write of the project's helper-owned state is made under. `None` when
    /// the scope does not hold that key, or holds it only in SH.
    pub fn exclusive_project_lock(&self, dir: &LockName) -> Option<ExclusiveProjectLock<'_>> {
        let target = LockTarget::project(dir);
        (self.keys.get(&target) == Some(LockMode::Ex)).then_some(ExclusiveProjectLock(
            ProjectLock {
                target,
                _scope: std::marker::PhantomData,
            },
        ))
    }
}

/// Proof that a live [`LockScope`] holds one project's key: only
/// [`LockScope::project_lock`] makes one, and it cannot outlive the scope.
#[derive(Debug)]
pub struct ProjectLock<'s> {
    target: LockTarget,
    _scope: std::marker::PhantomData<&'s LockScope>,
}

impl ProjectLock<'_> {
    /// The project key held.
    pub fn target(&self) -> &LockTarget {
        &self.target
    }
}

/// Proof that a live [`LockScope`] holds one project's key in EX: only
/// [`LockScope::exclusive_project_lock`] makes one.
#[derive(Debug)]
pub struct ExclusiveProjectLock<'s>(ProjectLock<'s>);

impl<'s> ExclusiveProjectLock<'s> {
    /// The same key, as a read token.
    pub fn shared(&self) -> &ProjectLock<'s> {
        &self.0
    }
}

impl Drop for LockScope {
    fn drop(&mut self) {
        // Release first, then stop advertising.
        self.fds.clear();
        let id = self.record.take();
        self.locker.registry().remove(&self.locker.inner.dirs, id);
    }
}

/// An open `lock.session`: its keys, held until the connection ends.
pub struct LockSessionGuard {
    scope: LockScope,
}

impl LockSessionGuard {
    /// The keys the session holds.
    pub fn keys(&self) -> &KeySet {
        self.scope.keys()
    }
}

impl SessionGuard for LockSessionGuard {
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }
}

/// The keys of the session `ctx` runs in, if any.
///
/// # Errors
///
/// `internal` when the connection's session is not a lock session.
pub fn session_keys(ctx: &mut CallContext<'_>) -> Result<Option<KeySet>, HelperError> {
    match ctx.session() {
        None => Ok(None),
        Some(g) => g
            .as_any_mut()
            .downcast_mut::<LockSessionGuard>()
            .map(|s| Some(s.keys().clone()))
            .ok_or_else(|| HelperError::internal("the connection's session is not a lock session")),
    }
}

/// The rule for session-only ops (§9.4): every key of `keys` must be held
/// by `session` in a sufficient mode.
///
/// # Errors
///
/// `lock_violation` with reason `not_held` (no session, or a key it does not
/// hold) or `mode` (held only in SH where EX is needed).
pub fn require_session(session: Option<&KeySet>, keys: &KeySet) -> Result<(), HelperError> {
    for (t, need) in keys.iter() {
        match session.and_then(|s| s.get(t)) {
            Some(h) if mode_satisfies(h, need) => {}
            Some(_) => return Err(violation(t, need, Violation::Mode)),
            None => return Err(violation(t, need, Violation::NotHeld)),
        }
    }
    Ok(())
}

fn schema(field: &str, message: impl Into<String>) -> HelperError {
    HelperError::schema(field, message)
}

/// `lock.session`'s params beyond their serde shape (§11.3).
fn validate_session_params(p: &LockSessionParams) -> Result<KeySet, HelperError> {
    if p.keys.is_empty() || p.keys.len() > MAX_KEYS {
        return Err(schema(
            "keys",
            format!("{} keys; 1..={MAX_KEYS} are allowed", p.keys.len()),
        ));
    }
    if p.wait_ms > MAX_WAIT_MS {
        return Err(schema(
            "wait_ms",
            format!("wait_ms {} exceeds {MAX_WAIT_MS}", p.wait_ms),
        ));
    }
    let op = &p.holder.op;
    if op.is_empty()
        || op.len() > 64
        || !op
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.')
    {
        return Err(schema("holder", "holder.op must match [a-z0-9_.]{1,64}"));
    }
    if p.holder.reason.as_ref().is_some_and(|r| r.len() > 200) {
        return Err(schema("holder", "holder.reason is over 200 bytes"));
    }
    KeySet::from_wire(&p.keys)
}

impl Locker {
    pub fn new(dirs: LockDirs) -> Self {
        Self {
            inner: Arc::new(Inner {
                dirs,
                registry: Mutex::new(Registry::default()),
            }),
        }
    }

    pub fn dirs(&self) -> &LockDirs {
        &self.inner.dirs
    }

    fn registry(&self) -> MutexGuard<'_, Registry> {
        self.inner
            .registry
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Every key this process holds now, with its mode.
    pub fn held(&self) -> KeySet {
        self.registry().held_set()
    }

    /// `locked` for `target`, wanted in `mode` (§9.2): `data.key` is the
    /// busy key with the mode this acquisition needed, `data.holders` every
    /// holder of it from §9.5 (`{key, mode, pid, peer_uid?, holder?: {tool,
    /// op, reason?}, since?}`), and `data.holders_known` whether that list
    /// could be read at all (when not, `holders` is empty and
    /// `data.holders_error` says why).
    fn locked(&self, target: &LockTarget, mode: LockMode) -> HelperError {
        let filter = BTreeSet::from([target.clone()]);
        let e = HelperError::new(
            ErrorKind::Locked,
            format!(
                "{:?} {:?} is held by another holder",
                target.kind(),
                target.name()
            ),
        )
        .with(
            "key",
            serde_json::to_value(target.with_mode(mode)).unwrap_or(serde_json::Value::Null),
        );
        match lock_status(&self.inner.dirs, Some(&filter)) {
            Ok(holders) => e.with("holders_known", true).with(
                "holders",
                serde_json::to_value(holders).unwrap_or(serde_json::Value::Null),
            ),
            Err(status) => e
                .with("holders_known", false)
                .with("holders", serde_json::Value::Array(Vec::new()))
                .with(
                    "holders_error",
                    serde_json::json!({
                        "kind": status.kind.to_string(),
                        "message": status.message,
                    }),
                ),
        }
    }

    /// Take every key of `keys`, in the global order, polling each until
    /// `deadline`. On any failure every key already taken is released.
    fn take(&self, keys: &KeySet, deadline: Instant) -> Result<Vec<Taken>, HelperError> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let dir = open_locks_dir(&self.inner.dirs.locks)?;
        let mut taken = Vec::with_capacity(keys.len());
        for (t, mode) in keys.iter() {
            let fd = open_lock_file(&dir, t)?;
            match flock_until(&fd, mode, deadline) {
                Ok(()) => taken.push(Taken {
                    target: t.clone(),
                    mode,
                    fd: Arc::new(fd),
                }),
                Err(TakeError::Busy) => {
                    drop(fd);
                    drop(taken);
                    return Err(self.locked(t, mode));
                }
                Err(TakeError::Failed(e)) => return Err(e),
            }
        }
        Ok(taken)
    }

    /// Acquire `keys`, waiting up to `wait` for keys this process does not
    /// hold yet. See the module docs for the rules (§9.4).
    ///
    /// # Errors
    ///
    /// `lock_violation` (`mode` or `order`); `locked` when a key is still
    /// busy after `wait`, with `data.holders`; `io` (including a lock
    /// directory that is not on tmpfs, `internal`).
    pub fn acquire(
        &self,
        keys: &KeySet,
        wait: Duration,
        owner: Owner,
    ) -> Result<LockScope, HelperError> {
        self.acquire_until(keys, Instant::now() + wait, owner)
    }

    fn acquire_until(
        &self,
        keys: &KeySet,
        deadline: Instant,
        owner: Owner,
    ) -> Result<LockScope, HelperError> {
        // The registry stays locked through the acquisition, so the held set
        // it was checked against is still the held set when the new keys are
        // recorded. Releases never need it to give up their flocks.
        let mut reg = self.registry();
        let (held, mut live) = reg.live();
        let mut fds = Vec::with_capacity(keys.len());
        let mut extras = KeySet::new();
        for (t, need) in keys.iter() {
            match held.get(t) {
                Some(h) if mode_satisfies(h, need) => match live.remove(t) {
                    Some(fd) => fds.push(fd),
                    None => return Err(HelperError::internal("a held key has no fd")),
                },
                Some(_) => return Err(violation(t, need, Violation::Mode)),
                None => extras.insert(t.clone(), need),
            }
        }
        if let (Some(last), Some((first, need))) = (held.last(), extras.iter().next())
            && first <= last
        {
            return Err(violation(first, need, Violation::Order));
        }

        let taken = self.take(&extras, deadline)?;
        let since = now_rfc3339();
        let record = if taken.is_empty() && owner.holder.is_none() {
            None
        } else {
            Some(reg.add(
                &self.inner.dirs,
                owner.peer_uid,
                owner.holder,
                &since,
                &taken,
            )?)
        };
        drop(live);
        drop(reg);
        fds.extend(taken.into_iter().map(|t| t.fd));
        Ok(LockScope {
            fds,
            keys: keys.clone(),
            acquired: extras,
            since,
            record,
            locker: self.clone(),
        })
    }

    /// [`acquire`](Self::acquire) for a key set derived from live state
    /// (§9.3): `compute` runs before locking and again after. If the second
    /// answer needs a key the first did not, everything this attempt took is
    /// released and the whole thing retried once, within the same deadline;
    /// a second growth is `locked`.
    pub(crate) fn acquire_rechecked(
        &self,
        compute: &mut dyn FnMut() -> Result<KeySet, HelperError>,
        wait: Duration,
        owner: &Owner,
    ) -> Result<LockScope, HelperError> {
        let deadline = Instant::now() + wait;
        for _ in 0..2 {
            let keys = compute()?;
            let scope = self.acquire_until(&keys, deadline, owner.clone())?;
            if keys.covers(&compute()?) {
                return Ok(scope);
            }
            drop(scope);
        }
        Err(HelperError::new(
            ErrorKind::Locked,
            "the keys this op needs kept growing while they were being locked",
        )
        .with("reason", "keys_grew")
        .with("holders_known", false)
        .with("holders", serde_json::Value::Array(Vec::new())))
    }

    fn op_owner(ctx: &CallContext<'_>) -> Owner {
        Owner {
            peer_uid: ctx.peer().uid,
            holder: None,
        }
    }

    /// The op form of [`acquire`](Self::acquire): own keys wait up to
    /// [`OP_WAIT`].
    ///
    /// # Errors
    ///
    /// As [`acquire`](Self::acquire).
    pub fn scope(&self, ctx: &CallContext<'_>, keys: &KeySet) -> Result<LockScope, HelperError> {
        self.acquire(keys, OP_WAIT, Self::op_owner(ctx))
    }

    /// The op form of [`acquire_rechecked`](Self::acquire_rechecked), for an
    /// op whose keys depend on live state (`zfs.create`: the project its
    /// mountpoint lies in).
    ///
    /// # Errors
    ///
    /// As [`scope_rollback`](Self::scope_rollback), with `compute`'s errors.
    pub fn scope_rechecked(
        &self,
        ctx: &CallContext<'_>,
        compute: &mut dyn FnMut() -> Result<KeySet, HelperError>,
    ) -> Result<LockScope, HelperError> {
        self.acquire_rechecked(compute, OP_WAIT, &Self::op_owner(ctx))
    }

    /// `zfs.rollback` on `d` (§9.3): [`rollback_keys`], re-checked after
    /// acquisition.
    ///
    /// # Errors
    ///
    /// As [`acquire`](Self::acquire), plus the topology's errors, and
    /// `locked` when the project set keeps growing.
    pub fn scope_rollback(
        &self,
        ctx: &CallContext<'_>,
        topo: &dyn DatasetTopology,
        d: &DatasetName,
    ) -> Result<LockScope, HelperError> {
        self.acquire_rechecked(
            &mut || rollback_keys(topo, d).map(RollbackKeys::into_keys),
            OP_WAIT,
            &Self::op_owner(ctx),
        )
    }

    /// `zfs.destroy` on `d` (§9.3): [`destroy_keys`], re-checked after
    /// acquisition.
    ///
    /// # Errors
    ///
    /// As [`scope_rollback`](Self::scope_rollback).
    pub fn scope_destroy(
        &self,
        ctx: &CallContext<'_>,
        topo: &dyn DatasetTopology,
        d: &DatasetName,
    ) -> Result<LockScope, HelperError> {
        self.acquire_rechecked(
            &mut || destroy_keys(topo, d).map(DestroyKeys::into_keys),
            OP_WAIT,
            &Self::op_owner(ctx),
        )
    }

    /// The op form of [`require_session`]: for `zfs.release`,
    /// `zfs.unshare`, `zfs.unmount` and `nfsd.unlock_filesystem`.
    ///
    /// # Errors
    ///
    /// As [`require_session`].
    pub fn session_only(ctx: &mut CallContext<'_>, keys: &KeySet) -> Result<(), HelperError> {
        require_session(session_keys(ctx)?.as_ref(), keys)
    }

    /// A real `zfs.destroy` (§9.4): the session must hold the whole
    /// [`destroy_keys`] set as computed now, so a project that appeared on
    /// the tree since the session opened is `not_held`.
    ///
    /// # Errors
    ///
    /// As [`require_session`], plus the topology's errors.
    pub fn session_only_destroy(
        ctx: &mut CallContext<'_>,
        topo: &dyn DatasetTopology,
        d: &DatasetName,
    ) -> Result<(), HelperError> {
        require_session(session_keys(ctx)?.as_ref(), destroy_keys(topo, d)?.keys())
    }

    /// Open a `lock.session` (§4.2, §9.4): validate the params, then take
    /// every declared key, in the global order, within `wait_ms`.
    ///
    /// # Errors
    ///
    /// `schema` for params outside §11.3; `locked`; `io`.
    pub fn open_session(
        &self,
        params: LockSessionParams,
        peer_uid: u32,
    ) -> Result<(LockSessionResult, LockSessionGuard), HelperError> {
        let keys = validate_session_params(&params)?;
        let scope = self.acquire(
            &keys,
            Duration::from_millis(u64::from(params.wait_ms)),
            Owner {
                peer_uid,
                holder: Some(params.holder),
            },
        )?;
        let result = LockSessionResult {
            held: keys.to_wire(),
            since: scope.since().to_string(),
        };
        Ok((result, LockSessionGuard { scope }))
    }

    /// `lock.status` (§9.5) for `params`.
    ///
    /// # Errors
    ///
    /// `schema` for a bad filter; `io`.
    pub fn status(&self, params: &LockStatusParams) -> Result<Vec<LockHolder>, HelperError> {
        let filter = match &params.keys {
            None => None,
            Some(keys) => {
                if keys.is_empty() || keys.len() > MAX_KEYS {
                    return Err(schema(
                        "keys",
                        format!("{} keys; 1..={MAX_KEYS} are allowed", keys.len()),
                    ));
                }
                Some(
                    keys.iter()
                        .map(|k| LockTarget::parse(k.kind, &k.name, "keys"))
                        .collect::<Result<BTreeSet<_>, _>>()?,
                )
            }
        };
        lock_status(&self.inner.dirs, filter.as_ref())
    }
}

impl SessionOpener for Locker {
    fn open(
        &self,
        ctx: &mut CallContext<'_>,
        params: LockSessionParams,
    ) -> Result<(LockSessionResult, Box<dyn SessionGuard>), HelperError> {
        let (result, guard) = self.open_session(params, ctx.peer().uid)?;
        Ok((result, Box::new(guard)))
    }
}

/// Register `lock.status` with `locker`. (`lock.session` is the server's
/// own: pass the locker to `Server::with_sessions`.)
pub fn register(dispatcher: &mut Dispatcher, locker: &Locker) {
    let l = locker.clone();
    dispatcher.register::<LockStatus, _>(move |_ctx, p| l.status(&p));
}
