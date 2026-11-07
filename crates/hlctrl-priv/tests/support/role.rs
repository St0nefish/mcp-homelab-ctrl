//! Test support: requests made as the admin.

use hlctrl_priv::proto::Method;
use serde_json::{Value, json};

/// `params` with `"role": "admin"` added when `method` takes a role and
/// `params` names none. A test about the role itself passes its own.
pub fn as_admin(method: &str, mut params: Value) -> Value {
    let takes = Method::from_wire(method).is_some_and(Method::takes_role);
    if let (true, Some(map)) = (takes, params.as_object_mut()) {
        map.entry("role").or_insert_with(|| json!("admin"));
    }
    params
}
