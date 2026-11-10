//! The admin's compose verdicts: everything short of the floor is admitted.
//!
//! The owner, as sysadmin, mounts host paths, attaches to shared networks,
//! adds capabilities and runs elevated services as a normal sysadmin act.
//! None of it needs a node-policy entry or a grant; whether the owner is
//! asked first is the server's decision per call, not the helper's. Only
//! what cannot be judged at all (`Keep`) is refused, and [`super::decide`]
//! refuses that before this module is reached.
//!
//! This decider takes the entries alone, so no tenant rule, allowance or
//! baseline is reachable from it.

use super::super::judge::{Class, Judged};
use super::Decided;

/// The rule an admitted admin entry reports when it is out of the project's
/// scope or not vouched for: admitted because the caller is the admin.
pub const ADMIN: &str = "admin";

/// Every entry admitted. `rest` holds no entry a `Keep` finding stands on.
pub(super) fn decide(rest: &[(usize, Judged)]) -> Vec<Decided<'_>> {
    rest.iter()
        .map(|(at, j)| (*at, j, Ok(admitted(j))))
        .collect()
}

/// What admits `j`: its own rule when nothing on the trail reaches outside
/// the project (`project_local`, `secrets_delivery`, ...), else [`ADMIN`].
/// The trail read is the one without a `Keep` finding: the narrow one, or
/// the wide one when only the narrow one crosses a check the admin does not
/// need (the secret scan).
fn admitted(j: &Judged) -> String {
    let keep_free = |t: &[Class]| !t.iter().any(Class::is_keep);
    let trail = match j.wide() {
        Some(w) if !keep_free(j.trail()) => w,
        _ => j.trail(),
    };
    match trail {
        [Class::InScope(r)] => r.clone(),
        _ => ADMIN.to_string(),
    }
}
