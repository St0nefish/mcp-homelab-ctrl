//! Reading a node's state back after a removal said it succeeded.
//!
//! A removal op answers whether the node *ran* the removal. That is not the
//! same fact as the thing being gone: a helper can report success and a
//! second process can have recreated the path, or a delete can rewrite a file
//! in place and leave the key in it. Every removal in this crate therefore
//! reads its target back and reports the answer, on both the MCP tool and the
//! `hlctrl` command, from this shared code.
//!
//! Three states, and the difference between the last two matters:
//!
//! - gone: the node was asked and says the target is not there.
//! - still there: the node was asked and says it is. That is
//!   [`HlError::VerifyFailed`] (`verify_failed`), raised by the shared
//!   function, so neither edge can lose it. Nothing was changed by the
//!   read-back and nothing was undone.
//! - no answer: the node could not be asked. The removal stands and the
//!   result carries `null`, because a failed read-back is not a failed call.
//!
//! [`HlError::VerifyFailed`]: crate::error::HlError::VerifyFailed

use serde::Serialize;

/// What a node answered when a removal read its target back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PostState {
    /// Nothing was read back: the op leaves its target in place (a rename, a
    /// create), so the result carries no `exists` field.
    #[default]
    NotRead,
    /// The node could not answer — it was unreachable, or the probe failed for
    /// a reason other than the target being gone. The result carries
    /// `exists: null`; the removal itself succeeded.
    Unknown,
    /// The node's answer: whether the target is still there.
    There(bool),
}

impl PostState {
    /// A read-back that could not be answered.
    pub const UNKNOWN: Self = Self::Unknown;

    /// The answer to a probe that said the target is gone, or still there.
    pub fn there(there: bool) -> Self {
        Self::There(there)
    }

    /// Whether the result carries no `exists` field at all.
    pub fn is_not_read(&self) -> bool {
        matches!(self, Self::NotRead)
    }

    /// What the `exists` field carries: a bool once the node answered, `null`
    /// when it could not. [`PostState::NotRead`] has no field; check
    /// [`PostState::is_not_read`] or use [`PostState::field`].
    pub fn to_value(&self) -> serde_json::Value {
        match self {
            Self::NotRead | Self::Unknown => serde_json::Value::Null,
            Self::There(there) => serde_json::Value::Bool(*there),
        }
    }

    /// The result field for this read-back: `Some` when the node was asked (a
    /// bool, or `null` when it could not answer) and `None` when nothing was
    /// read back, which the result omits. Both ingress edges render it with
    /// this, so they cannot disagree.
    pub fn field(&self) -> Option<serde_json::Value> {
        match self {
            Self::NotRead => None,
            Self::Unknown | Self::There(_) => Some(self.to_value()),
        }
    }
}

impl Serialize for PostState {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::NotRead => s.serialize_unit(),
            Self::Unknown => s.serialize_none(),
            Self::There(there) => s.serialize_bool(*there),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn the_three_states_render_as_absent_null_and_a_bool() {
        assert_eq!(PostState::NotRead.field(), None);
        assert_eq!(PostState::Unknown.field(), Some(json!(null)));
        assert_eq!(PostState::there(false).field(), Some(json!(false)));
        assert_eq!(PostState::there(true).field(), Some(json!(true)));
        assert!(PostState::NotRead.is_not_read());
        assert!(!PostState::Unknown.is_not_read());
    }

    /// A struct field of this type is left out when nothing was read back and
    /// is `null` when the node could not answer, which is what the tools'
    /// `exists` promises.
    #[derive(Serialize)]
    struct Body {
        #[serde(skip_serializing_if = "PostState::is_not_read")]
        exists: PostState,
    }

    #[test]
    fn a_serialized_body_omits_nothing_and_carries_null() {
        assert_eq!(
            serde_json::to_value(Body {
                exists: PostState::NotRead
            })
            .unwrap(),
            json!({})
        );
        assert_eq!(
            serde_json::to_value(Body {
                exists: PostState::Unknown
            })
            .unwrap(),
            json!({ "exists": null })
        );
        assert_eq!(
            serde_json::to_value(Body {
                exists: PostState::there(false)
            })
            .unwrap(),
            json!({ "exists": false })
        );
    }
}
