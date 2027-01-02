//! Scoped grants: a list of operations × targets, with an expiry or none,
//! carried by an opaque bearer token. A grant without an expiry lasts until it
//! is revoked.
//!
//! A [`GrantSpec`] is a list of [`AllowRule`]s. Each rule pairs one or more
//! [`OpKey`]s (the `category.action` namespace of `policy.rs`) with exactly one
//! [`Target`]. Every name in a spec is exact: wildcard characters are rejected,
//! never expanded, and every value is parsed into a validated newtype when the
//! spec is deserialized, so an invalid spec fails as a whole.
//!
//! A call is authorized against what its arguments resolved to, never against
//! the caller's strings: [`GrantSpec::allows`] takes an op key and an
//! [`OpTarget`] and asks whether any rule lists the op and its target
//! [covers](Target::covers) the resolved one.
//!
//! A spec may also carry an `approval` map, tool name to [`Approval`], that
//! overrides whether `tools/list` advertises the tool to this grant with
//! `_meta["anthropic/requiresUserInteraction"]`. Every key must be a tool of
//! `ops::TOOL_OPS` the grant can call; anything else fails the whole spec. A
//! former tool name (`ops::TOOL_ALIASES`) is read as the tool that replaced
//! it, so a spec stored under it keeps loading; the stored text, and so its
//! `spec_hash`, is left as written until the spec is next replaced.
//!
//! A rule may carry its own `approval` map, keyed by an op the rule lists or
//! by the tool one of its ops belongs to. The flag is advertised per tool, so
//! [`GrantSpec::advertises_approval`] folds the rules into it: each op
//! resolves to the rule's op entry, its tool entry, the grant-level entry,
//! then the tool's default, and the tool is flagged when any resolves to
//! required (the stricter wins). It cannot differ by target.
//!
//! [`Approval::Propose`] is a third value: the grant may not call the op
//! directly and may only propose it through `homelab_propose`. It is stricter
//! than `required` where two settings of one key merge, and it is not a flag:
//! [`GrantSpec::advertises_approval`] resolves it to not flagged.
//!
//! A rule on a project, root, container or node may carry a `compose`
//! allowance ([`ComposeAllowance`]): what a tenant may use outside its
//! projects in the compose content of a project the rule covers, for every
//! service or only the ones it names in `services`. It applies whatever ops
//! the rule lists. A rule listing `docker.exec`, `docker.copy_in`,
//! `compose.oneshot` or `compose.job` may set `exec_privileged`, which lets
//! them reach a privileged container.
//! `crate::role` resolves a call's allowance from these. A project target
//! may name its `root`, for a project that does not exist yet. Every one of
//! these is omitted from the stored JSON when unset, so a spec written
//! without them keeps its text and its `spec_hash`.
//!
//! A token is `hlg_` followed by 32 random bytes in lowercase hex. Only its
//! SHA-256 is stored; the token itself exists once, in the [`MintedGrant`]
//! returned by [`GrantStore::create`]. [`GrantStore::verify`] checks expiry and
//! revocation, and reads the spec, on every call; [`GrantStore::lookup`] finds
//! a token's grant whatever its status, for the sidecar's liveness answer.
//! [`Grant`], as returned by list and show, carries no token material.
//!
//! [`GrantStore::update`] replaces an active grant's whole spec in place,
//! compare-and-swap on [`Grant::spec_hash`], the SHA-256 of the stored spec
//! JSON ([`spec_sha256`]). [`GrantSpec::patched`] applies a [`GrantPatch`] to
//! a spec with the checks of a new one, [`diff_specs`] says what changes
//! between two specs, and [`schema`] describes the spec from the code that
//! validates it.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use hlctrl_core::op_target::OpTarget;
use hlctrl_core::priv_client::proto::types::RootName;
use hlctrl_core::priv_client::proto::zfs_ops::Dataset;
use jiff::Timestamp;
use rusqlite::{OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ops::OpClass;
use crate::store::{Store, StoreError};

/// Prefix of every grant token.
pub const TOKEN_PREFIX: &str = "hlg_";
/// Random bytes in a grant token.
const TOKEN_BYTES: usize = 32;
/// Prefix of every grant id.
const ID_PREFIX: &str = "grt_";
/// Random bytes in a grant id.
const ID_BYTES: usize = 8;
/// Upper bound on any name or path in a spec.
const MAX_NAME_LEN: usize = 255;
const MAX_PATH_LEN: usize = 4096;
const MAX_LABEL_LEN: usize = 128;

/// Op keys that no grant may carry: secret writes from 1Password (and their
/// dry run) and the administration of grants and the audit log stay with the
/// operator. The `sandbox` category is reserved the same way, so no grant can
/// ever carry a sandbox lifecycle op, and so is `approval`: running an approved
/// call is the operator's own.
const UNGRANTABLE_OPS: &[&str] = &[
    "secret.set",
    "secret.check",
    // A recursive removal is the admin's `rm -r`; a grant removes files and
    // empty directories one at a time. Its preflight is the same reach.
    "dir.remove_tree",
    "dir.remove_tree_preflight",
    // The project lifecycles that reach beyond a project: traefik, the
    // replica, other projects' references, node policy.
    "project.route",
    "project.teardown",
    "project.teardown_preflight",
    "project.rename",
    "project.rename_preflight",
    // Docker volumes are the operator's: the helper lists them to the admin
    // alone, and a removal destroys data no snapshot covers. Its preflight
    // names the same node-wide state.
    "docker.volume_ls",
    "docker.volume_remove",
    "docker.volume_remove_preflight",
    // A dataset's properties are read as the admin, across the node.
    "describe.dataset",
    // The baseline is the ceiling a grant works up to; only the admin moves it.
    "compose.baseline_set",
    "compose.baseline_add",
    "compose.baseline_remove",
    "compose.baseline_forget",
];
const UNGRANTABLE_CATEGORIES: &[&str] = &["grant", "sandbox", "audit", "approval"];

// ---------------------------------------------------------------------------
// Validation errors
// ---------------------------------------------------------------------------

/// Why a value in a grant spec (or a grant argument) was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidGrant {
    #[error("{kind} {value:?} contains the wildcard character {ch:?}; names must be exact")]
    Wildcard {
        kind: &'static str,
        value: String,
        ch: char,
    },
    #[error("{kind} {value:?} is invalid: {why}")]
    Malformed {
        kind: &'static str,
        value: String,
        why: &'static str,
    },
    #[error("op {op:?} cannot be granted")]
    Ungrantable { op: String },
    #[error("a grant spec needs at least one allow rule")]
    NoRules,
    #[error("allow rule {index} lists no ops")]
    NoOps { index: usize },
    #[error("allow rule {index} lists op {op:?}, which no tool performs")]
    UnknownOp { index: usize, op: String },
    #[error(
        "allow rule {index} lists op {op:?}, but {op:?} (tool {tool}) acts on {acts_on}, \
         which a {rule_kind} target never covers"
    )]
    OpTargetMismatch {
        index: usize,
        op: String,
        tool: &'static str,
        acts_on: &'static str,
        rule_kind: &'static str,
    },
    #[error(
        "allow rule {index} lists op {op:?} on a node target; tool {tool} may be granted \
         only on a rule naming {acts_on}"
    )]
    NodeRuleRefused {
        index: usize,
        op: String,
        tool: &'static str,
        /// The op's target kinds ([`crate::ops::ToolOps::kinds_of`]).
        acts_on: String,
    },
    #[error("approval names {tool:?}, which is not a tool")]
    UnknownTool { tool: String },
    #[error("approval names {tool:?}, which this grant cannot call")]
    ApprovalForHiddenTool { tool: String },
    #[error(
        "allow rule {index} sets approval for {key:?}, which is neither an op the rule lists \
         nor a tool one of its ops belongs to"
    )]
    RuleApprovalNotInRule { index: usize, key: String },
    /// `approval: propose` on a key whose tool is not one a proposal can hold
    /// as a step ([`crate::approval::PROPOSABLE`]): the grant could never
    /// call it and never propose it either. `index` is the rule, or `None`
    /// for the grant-level `approval`.
    #[error(
        "approval `propose` names {key:?}, which is neither a tool a proposal can hold as a \
         step nor one of its ops (the proposable tools are {})",
        crate::approval::PROPOSABLE.join(", ")
    )]
    ProposeNotProposable { index: Option<usize>, key: String },
    #[error(
        "the patch changes nothing: give add_rules, remove_rules, add_deny, remove_deny, \
         set_approval or remove_approval"
    )]
    PatchEmpty,
    #[error("patch add_rules[{index}] lists no ops")]
    PatchRuleNoOps { index: usize },
    #[error("patch remove_rules[{index}] matches no rule's target")]
    PatchRuleNotFound { index: usize },
    #[error("patch remove_approval names {tool:?}, which the spec sets no approval for")]
    PatchApprovalNotFound { tool: String },
    #[error("patch both sets and removes the approval of {tool:?}")]
    PatchApprovalConflict { tool: String },
    /// An `@name` that names no op class ([`crate::ops::OpClass`]).
    #[error(
        "op class {class:?} does not exist; the classes are {}",
        op_class_names()
    )]
    UnknownOpClass { class: String },
    /// A class on a rule none of whose members can take effect on the rule's
    /// target: the rule would never let anything through.
    #[error(
        "allow rule {index} lists op class {class}, but no op of the class can act on a \
         {rule_kind} target"
    )]
    ClassCoversNothing {
        index: usize,
        class: String,
        rule_kind: &'static str,
    },
    /// A deny rule on the `global` target, which no resolved target the
    /// grant could be denied on is (a global call names nothing to exclude).
    #[error(
        "deny rule {index} has a global target; a deny excludes a node, project, container, path, dataset or root"
    )]
    DenyTargetGlobal { index: usize },
    /// A deny rule listing an op no tool performs.
    #[error("deny rule {index} lists op {op:?}, which no tool performs")]
    DenyUnknownOp { index: usize, op: String },
    #[error("patch remove_deny[{index}] matches no deny rule's target")]
    PatchDenyNotFound { index: usize },
    #[error(
        "allow rule {index} carries a compose allowance on a {rule_kind} target; only a \
         project, root, container or node rule may"
    )]
    AllowanceTargetMismatch {
        index: usize,
        rule_kind: &'static str,
    },
    #[error(
        "allow rule {index} narrows its compose allowance with services on a container \
         target, whose service is its container's"
    )]
    AllowanceServicesOnContainer { index: usize },
    #[error("allow rule {index} has a compose allowance that allows nothing")]
    AllowanceEmpty { index: usize },
    #[error(
        "allow rule {index} sets exec_privileged but lists no op it governs: docker.exec, \
         docker.copy_in, compose.oneshot, compose.job, kube.exec, kube.copy_in, kube.job or \
         kube.build"
    )]
    ExecPrivilegedUnused { index: usize },
    #[error(
        "allow rule {index} allows bind source {bind} at or above a projects root; such a \
         bind can reach every project's secrets, so the allowance must also set secret_mounts"
    )]
    SecretMountsRequired { index: usize, bind: String },
}

impl InvalidGrant {
    /// The refusal's code: a stable snake_case name for the variant, which
    /// the tools report beside the message
    /// ([`REFUSAL_CODES`] lists them all).
    pub fn code(&self) -> &'static str {
        match self {
            InvalidGrant::Wildcard { .. } => "wildcard",
            InvalidGrant::Malformed { .. } => "malformed",
            InvalidGrant::Ungrantable { .. } => "ungrantable",
            InvalidGrant::NoRules => "no_rules",
            InvalidGrant::NoOps { .. } => "no_ops",
            InvalidGrant::UnknownOp { .. } => "unknown_op",
            InvalidGrant::OpTargetMismatch { .. } => "op_target_mismatch",
            InvalidGrant::NodeRuleRefused { .. } => "node_rule_refused",
            InvalidGrant::UnknownTool { .. } => "unknown_tool",
            InvalidGrant::ApprovalForHiddenTool { .. } => "approval_for_hidden_tool",
            InvalidGrant::RuleApprovalNotInRule { .. } => "rule_approval_not_in_rule",
            InvalidGrant::ProposeNotProposable { .. } => "propose_not_proposable",
            InvalidGrant::PatchEmpty => "patch_empty",
            InvalidGrant::PatchRuleNoOps { .. } => "patch_rule_no_ops",
            InvalidGrant::PatchRuleNotFound { .. } => "patch_rule_not_found",
            InvalidGrant::PatchApprovalNotFound { .. } => "patch_approval_not_found",
            InvalidGrant::PatchApprovalConflict { .. } => "patch_approval_conflict",
            InvalidGrant::UnknownOpClass { .. } => "unknown_op_class",
            InvalidGrant::ClassCoversNothing { .. } => "class_covers_nothing",
            InvalidGrant::DenyTargetGlobal { .. } => "deny_target_global",
            InvalidGrant::DenyUnknownOp { .. } => "deny_unknown_op",
            InvalidGrant::PatchDenyNotFound { .. } => "patch_deny_not_found",
            InvalidGrant::AllowanceTargetMismatch { .. } => "allowance_target_mismatch",
            InvalidGrant::AllowanceServicesOnContainer { .. } => "allowance_services_on_container",
            InvalidGrant::AllowanceEmpty { .. } => "allowance_empty",
            InvalidGrant::ExecPrivilegedUnused { .. } => "exec_privileged_unused",
            InvalidGrant::SecretMountsRequired { .. } => "secret_mounts_required",
        }
    }

    /// Whether the refusal is of the patch itself (it cannot apply), not of
    /// the spec the patch produced.
    pub fn is_patch_refusal(&self) -> bool {
        matches!(
            self,
            InvalidGrant::PatchEmpty
                | InvalidGrant::PatchRuleNoOps { .. }
                | InvalidGrant::PatchRuleNotFound { .. }
                | InvalidGrant::PatchApprovalNotFound { .. }
                | InvalidGrant::PatchApprovalConflict { .. }
                | InvalidGrant::PatchDenyNotFound { .. }
        )
    }

    /// The index the refusal names, if any: a rule of the spec for the
    /// spec checks, an entry of `add_rules` or `remove_rules` for the patch
    /// checks.
    pub fn index(&self) -> Option<usize> {
        match self {
            InvalidGrant::NoOps { index }
            | InvalidGrant::UnknownOp { index, .. }
            | InvalidGrant::OpTargetMismatch { index, .. }
            | InvalidGrant::NodeRuleRefused { index, .. }
            | InvalidGrant::RuleApprovalNotInRule { index, .. }
            | InvalidGrant::PatchRuleNoOps { index }
            | InvalidGrant::PatchRuleNotFound { index }
            | InvalidGrant::ClassCoversNothing { index, .. }
            | InvalidGrant::DenyTargetGlobal { index }
            | InvalidGrant::DenyUnknownOp { index, .. }
            | InvalidGrant::PatchDenyNotFound { index }
            | InvalidGrant::AllowanceTargetMismatch { index, .. }
            | InvalidGrant::AllowanceServicesOnContainer { index }
            | InvalidGrant::AllowanceEmpty { index }
            | InvalidGrant::ExecPrivilegedUnused { index }
            | InvalidGrant::SecretMountsRequired { index, .. } => Some(*index),
            InvalidGrant::ProposeNotProposable { index, .. } => *index,
            _ => None,
        }
    }
}

/// The code of a spec or patch that does not deserialize: a missing or
/// unknown field, a value of the wrong type, or a value its newtype refuses
/// (a wildcard, a malformed name, an ungrantable op).
pub const MALFORMED_SPEC: &str = "malformed_spec";

/// Every refusal code a spec, a patch or a grant argument can be refused
/// with: [`MALFORMED_SPEC`] and each [`InvalidGrant::code`].
pub const REFUSAL_CODES: &[&str] = &[
    MALFORMED_SPEC,
    "wildcard",
    "malformed",
    "ungrantable",
    "no_rules",
    "no_ops",
    "unknown_op",
    "op_target_mismatch",
    "node_rule_refused",
    "unknown_tool",
    "approval_for_hidden_tool",
    "rule_approval_not_in_rule",
    "propose_not_proposable",
    "patch_empty",
    "patch_rule_no_ops",
    "patch_rule_not_found",
    "patch_approval_not_found",
    "patch_approval_conflict",
    "unknown_op_class",
    "class_covers_nothing",
    "deny_target_global",
    "deny_unknown_op",
    "patch_deny_not_found",
    "allowance_target_mismatch",
    "allowance_services_on_container",
    "allowance_empty",
    "exec_privileged_unused",
    "secret_mounts_required",
];

/// Why a spec or a patch being written was refused: it did not deserialize
/// ([`SpecRefusal::Malformed`], whose message is serde's, carrying a
/// newtype's [`InvalidGrant`] text), or it did and the spec checks refused
/// it ([`SpecRefusal::Invalid`]).
#[derive(Debug, thiserror::Error)]
pub enum SpecRefusal {
    #[error(transparent)]
    Malformed(#[from] serde_json::Error),
    #[error(transparent)]
    Invalid(#[from] InvalidGrant),
}

impl SpecRefusal {
    /// [`MALFORMED_SPEC`] or the [`InvalidGrant::code`].
    pub fn code(&self) -> &'static str {
        match self {
            SpecRefusal::Malformed(_) => MALFORMED_SPEC,
            SpecRefusal::Invalid(e) => e.code(),
        }
    }

    pub fn index(&self) -> Option<usize> {
        match self {
            SpecRefusal::Malformed(_) => None,
            SpecRefusal::Invalid(e) => e.index(),
        }
    }
}

fn malformed(kind: &'static str, value: &str, why: &'static str) -> InvalidGrant {
    InvalidGrant::Malformed {
        kind,
        value: value.to_string(),
        why,
    }
}

fn reject_wildcards(kind: &'static str, value: &str) -> Result<(), InvalidGrant> {
    match value.chars().find(|c| matches!(c, '*' | '?' | '[')) {
        Some(ch) => Err(InvalidGrant::Wildcard {
            kind,
            value: value.to_string(),
            ch,
        }),
        None => Ok(()),
    }
}

/// The rules shared by node, project and container names: non-empty, bounded,
/// no wildcard, no `/`, no whitespace or control character, no leading `-`.
fn validate_name(kind: &'static str, value: &str) -> Result<(), InvalidGrant> {
    reject_wildcards(kind, value)?;
    if value.is_empty() {
        return Err(malformed(kind, value, "empty"));
    }
    if value.len() > MAX_NAME_LEN {
        return Err(malformed(kind, value, "too long"));
    }
    if value.starts_with('-') {
        return Err(malformed(kind, value, "starts with '-'"));
    }
    if value
        .chars()
        .any(|c| c == '/' || c.is_whitespace() || c.is_control())
    {
        return Err(malformed(
            kind,
            value,
            "contains '/', whitespace or a control character",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Validated newtypes
// ---------------------------------------------------------------------------

macro_rules! name_newtype {
    ($(#[$doc:meta])* $name:ident, $kind:literal) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            pub fn parse(value: &str) -> Result<Self, InvalidGrant> {
                validate_name($kind, value)?;
                Ok(Self(value.to_string()))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = InvalidGrant;
            fn try_from(value: String) -> Result<Self, InvalidGrant> {
                validate_name($kind, &value)?;
                Ok(Self(value))
            }
        }

        impl From<$name> for String {
            fn from(v: $name) -> String {
                v.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

name_newtype!(
    /// An inventory node name, exactly as the inventory spells it.
    NodeName,
    "node"
);
name_newtype!(
    /// A compose project name.
    ProjectName,
    "project"
);
name_newtype!(
    /// A container name.
    ContainerName,
    "container"
);
name_newtype!(
    /// A compose service name, in a rule's `compose.services`.
    ServiceName,
    "service"
);

mod allowance;
pub use allowance::{ComposeAllowance, describe_fields, union_fields};

/// A node policy root's name, in the helper's grammar
/// (`hlctrl_priv::proto::types::RootName`: `[a-z][a-z0-9_-]{0,31}`), with
/// wildcards refused by name first.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct GrantRoot(RootName);

impl GrantRoot {
    pub fn parse(value: &str) -> Result<Self, InvalidGrant> {
        reject_wildcards("root", value)?;
        RootName::parse(value)
            .map(Self)
            .map_err(|e| malformed("root", value, e.rule))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// The helper's root name.
    pub fn root_name(&self) -> &RootName {
        &self.0
    }
}

impl TryFrom<String> for GrantRoot {
    type Error = InvalidGrant;
    fn try_from(value: String) -> Result<Self, InvalidGrant> {
        Self::parse(&value)
    }
}

impl From<GrantRoot> for String {
    fn from(v: GrantRoot) -> String {
        v.0.into()
    }
}

impl fmt::Display for GrantRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An operation key, `category.action` (e.g. `compose.restart`), each part
/// `[a-z0-9_]+`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct OpKey(String);

impl OpKey {
    pub fn parse(value: &str) -> Result<Self, InvalidGrant> {
        reject_wildcards("op", value)?;
        let Some((category, action)) = value.split_once('.') else {
            return Err(malformed("op", value, "expected category.action"));
        };
        let part_ok = |p: &str| {
            !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        };
        if !part_ok(category) || !part_ok(action) {
            return Err(malformed(
                "op",
                value,
                "expected category.action, each [a-z0-9_]+",
            ));
        }
        if UNGRANTABLE_OPS.contains(&value) || UNGRANTABLE_CATEGORIES.contains(&category) {
            return Err(InvalidGrant::Ungrantable {
                op: value.to_string(),
            });
        }
        Ok(Self(value.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn category(&self) -> &str {
        self.0.split_once('.').map_or(&self.0, |(c, _)| c)
    }
}

impl TryFrom<String> for OpKey {
    type Error = InvalidGrant;
    fn try_from(value: String) -> Result<Self, InvalidGrant> {
        Self::parse(&value)
    }
}

impl From<OpKey> for String {
    fn from(v: OpKey) -> String {
        v.0
    }
}

impl fmt::Display for OpKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What an `ops` entry of a rule names: one op ([`OpKey`]) or a class of ops
/// (`@read`, [`OpClass`]). A class is resolved when a call is checked
/// ([`OpSel::matches`]), so an op added to it reaches every grant listing it;
/// it can reach only ops a grant may carry ([`OpClass::contains`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum OpSel {
    Op(OpKey),
    Class(OpClass),
}

impl OpSel {
    /// An op key, or a class spelled `@name`. A name that starts with `@`
    /// and is no class is [`InvalidGrant::UnknownOpClass`]; wildcards are
    /// refused as for an op.
    pub fn parse(value: &str) -> Result<Self, InvalidGrant> {
        reject_wildcards("op", value)?;
        if value.starts_with('@') {
            return OpClass::parse(value).map(OpSel::Class).ok_or_else(|| {
                InvalidGrant::UnknownOpClass {
                    class: value.to_string(),
                }
            });
        }
        OpKey::parse(value).map(OpSel::Op)
    }

    /// The spelling in a spec: the op key or `@class`.
    pub fn as_str(&self) -> &str {
        match self {
            OpSel::Op(k) => k.as_str(),
            OpSel::Class(c) => c.name(),
        }
    }

    /// Whether this names `op`: the key itself, or a class containing it now.
    pub fn matches(&self, op: &str) -> bool {
        match self {
            OpSel::Op(k) => k.as_str() == op,
            OpSel::Class(c) => c.contains(op),
        }
    }

    /// The ops this names now: the key, or the class's members.
    pub fn op_names(&self) -> Vec<&str> {
        match self {
            OpSel::Op(k) => vec![k.as_str()],
            OpSel::Class(c) => c.members().collect(),
        }
    }
}

impl TryFrom<String> for OpSel {
    type Error = InvalidGrant;
    fn try_from(value: String) -> Result<Self, InvalidGrant> {
        Self::parse(&value)
    }
}

impl From<OpSel> for String {
    fn from(v: OpSel) -> String {
        v.as_str().to_string()
    }
}

impl From<OpKey> for OpSel {
    fn from(k: OpKey) -> Self {
        OpSel::Op(k)
    }
}

impl fmt::Display for OpSel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The classes a spec may name, for a message.
fn op_class_names() -> String {
    OpClass::ALL
        .iter()
        .map(|c| c.name())
        .collect::<Vec<_>>()
        .join(", ")
}

/// An absolute path in normal form: starts with `/`, no empty, `.` or `..`
/// component, no trailing `/`, not `/` itself, no wildcard or control
/// character. Matching is component-wise ([`GrantPath::covers`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct GrantPath(String);

impl GrantPath {
    pub fn parse(value: &str) -> Result<Self, InvalidGrant> {
        const KIND: &str = "path";
        reject_wildcards(KIND, value)?;
        if value.len() > MAX_PATH_LEN {
            return Err(malformed(KIND, value, "too long"));
        }
        if value.chars().any(char::is_control) {
            return Err(malformed(KIND, value, "contains a control character"));
        }
        let Some(rest) = value.strip_prefix('/') else {
            return Err(malformed(KIND, value, "not absolute"));
        };
        if rest.is_empty() {
            return Err(malformed(
                KIND,
                value,
                "the root directory cannot be granted",
            ));
        }
        if rest
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..")
        {
            return Err(malformed(
                KIND,
                value,
                "not in normal form (empty, '.' or '..' component, or trailing '/')",
            ));
        }
        Ok(Self(value.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether `path` is this path or lies beneath it, comparing whole
    /// components: `/srv/app` covers `/srv/app` and `/srv/app/x`, never
    /// `/srv/app2`.
    pub fn covers(&self, path: &str) -> bool {
        match path.strip_prefix(self.0.as_str()) {
            Some("") => true,
            Some(rest) => rest.starts_with('/'),
            None => false,
        }
    }
}

impl TryFrom<String> for GrantPath {
    type Error = InvalidGrant;
    fn try_from(value: String) -> Result<Self, InvalidGrant> {
        Self::parse(&value)
    }
}

impl From<GrantPath> for String {
    fn from(v: GrantPath) -> String {
        v.0
    }
}

impl fmt::Display for GrantPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A ZFS dataset name a `dataset` rule is scoped to, in the canonical
/// spelling the node helper accepts (`hlctrl_priv`'s `Dataset`): relative,
/// `/`-separated, no empty, `.` or `..` component, no leading or trailing
/// `/`, each component in the ZFS character set and not starting with `-`.
/// No wildcard character. Matching is component-wise and takes in
/// descendants ([`DatasetPrefix::covers`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DatasetPrefix(String);

impl DatasetPrefix {
    pub fn parse(value: &str) -> Result<Self, InvalidGrant> {
        const KIND: &str = "dataset prefix";
        reject_wildcards(KIND, value)?;
        Dataset::parse(value).map_err(|_| {
            malformed(
                KIND,
                value,
                "not a canonical ZFS dataset name (relative, no empty, '.' or '..' component, \
                 no leading or trailing '/', no component starting with '-')",
            )
        })?;
        Ok(Self(value.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The pool: the first component.
    pub fn pool(&self) -> &str {
        self.0.split('/').next().unwrap_or(&self.0)
    }

    /// Whether `dataset` is this dataset or one of its descendants, comparing
    /// whole components: `pool3/test/devbox-a` covers `pool3/test/devbox-a`
    /// and `pool3/test/devbox-a/data`, never `pool3/test/devbox-a2`.
    pub fn covers(&self, dataset: &str) -> bool {
        match dataset.strip_prefix(self.0.as_str()) {
            Some("") => true,
            Some(rest) => rest.starts_with('/'),
            None => false,
        }
    }
}

impl TryFrom<String> for DatasetPrefix {
    type Error = InvalidGrant;
    fn try_from(value: String) -> Result<Self, InvalidGrant> {
        Self::parse(&value)
    }
}

impl From<DatasetPrefix> for String {
    fn from(v: DatasetPrefix) -> String {
        v.0
    }
}

impl fmt::Display for DatasetPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A human-readable grant label: 1 to 128 characters, no control character,
/// no leading or trailing whitespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct GrantLabel(String);

impl GrantLabel {
    pub fn parse(value: &str) -> Result<Self, InvalidGrant> {
        const KIND: &str = "label";
        if value.is_empty() {
            return Err(malformed(KIND, value, "empty"));
        }
        if value.chars().count() > MAX_LABEL_LEN {
            return Err(malformed(KIND, value, "too long"));
        }
        if value.chars().any(char::is_control) {
            return Err(malformed(KIND, value, "contains a control character"));
        }
        if value.trim() != value {
            return Err(malformed(KIND, value, "has leading or trailing whitespace"));
        }
        Ok(Self(value.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for GrantLabel {
    type Error = InvalidGrant;
    fn try_from(value: String) -> Result<Self, InvalidGrant> {
        Self::parse(&value)
    }
}

impl From<GrantLabel> for String {
    fn from(v: GrantLabel) -> String {
        v.0
    }
}

/// A grant id, `grt_` + 16 lowercase hex characters.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct GrantId(String);

impl GrantId {
    pub fn parse(value: &str) -> Result<Self, InvalidGrant> {
        let ok = value
            .strip_prefix(ID_PREFIX)
            .is_some_and(|h| h.len() == ID_BYTES * 2 && is_lower_hex(h));
        if !ok {
            return Err(malformed(
                "grant id",
                value,
                "expected grt_ + 16 hex digits",
            ));
        }
        Ok(Self(value.to_string()))
    }

    fn generate() -> Result<Self, GrantError> {
        Ok(Self(format!("{ID_PREFIX}{}", random_hex::<ID_BYTES>()?)))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for GrantId {
    type Error = InvalidGrant;
    fn try_from(value: String) -> Result<Self, InvalidGrant> {
        Self::parse(&value)
    }
}

impl From<GrantId> for String {
    fn from(v: GrantId) -> String {
        v.0
    }
}

impl fmt::Display for GrantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn random_hex<const N: usize>() -> Result<String, GrantError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(GrantError::Random)?;
    Ok(hex::encode(bytes))
}

// ---------------------------------------------------------------------------
// Spec
// ---------------------------------------------------------------------------

/// What an allow rule applies to. Exactly one type per rule, named by the
/// `type` field. A stored spec written with the field's former name `kind`
/// is read through [`stored_spec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Target {
    /// A compose project on a node. With `root`, the project in that
    /// policy root of the node, which need not exist yet: it also covers the
    /// paths in the root under the project's directory name, so its
    /// directory and files can be created before compose knows the project.
    Project {
        node: NodeName,
        project: ProjectName,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        root: Option<GrantRoot>,
    },
    /// Everything in policy root `root` of a node, as the node's helper
    /// reports roots: every compose project there (projects created after
    /// the grant included), their containers, and every path there, inside
    /// a project or not.
    Root { node: NodeName, root: GrantRoot },
    /// A container on a node.
    Container {
        node: NodeName,
        container: ContainerName,
    },
    /// A path on a node (and everything beneath it), optionally within one
    /// compose project.
    Path {
        node: NodeName,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        project: Option<ProjectName>,
        path: GrantPath,
    },
    /// A ZFS dataset on a node and its descendants.
    Dataset {
        node: NodeName,
        prefix: DatasetPrefix,
    },
    /// An inventory node.
    Node { node: NodeName },
    /// A namespace of a node's k3s: its workloads, pods and jobs, and the
    /// applications whose objects are all in namespaces the grant names.
    Namespace {
        node: NodeName,
        namespace: hlctrl_priv::proto::kube_ops::Namespace,
    },
    /// Not tied to any node (changelog reads, infra issues). A struct variant
    /// rather than a unit one so that `deny_unknown_fields` applies to it and
    /// a stray field (`{"type": "global", "node": ...}`) is refused.
    Global {},
}

/// One allow rule: these ops on this target.
///
/// `approval` is the rule's own approval overrides, each key an op key the
/// rule lists or the name of a tool one of its ops belongs to. It is
/// resolved ahead of the grant-level map (see
/// [`GrantSpec::advertises_approval`]); empty, it is not written, so a rule
/// without one is stored as it always was.
///
/// `compose` is the rule's compose allowance ([`ComposeAllowance`]) and
/// `exec_privileged` whether its `docker.exec`, `docker.copy_in`,
/// `compose.oneshot` and `compose.job` may reach a privileged container.
/// Neither is written when unset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, try_from = "RawRule")]
pub struct AllowRule {
    pub ops: Vec<OpSel>,
    pub target: Target,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub approval: BTreeMap<String, Approval>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose: Option<ComposeAllowance>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub exec_privileged: bool,
}

impl AllowRule {
    /// A rule of `ops` on `target`, with nothing else set.
    pub fn new(ops: Vec<OpSel>, target: Target) -> Self {
        Self {
            ops,
            target,
            approval: BTreeMap::new(),
            compose: None,
            exec_privileged: false,
        }
    }

    /// Whether at least one of the rule's ops (a class's current members
    /// included) takes effect on its target ([`takes_effect`]): a stored node
    /// rule whose every op refuses one authorizes nothing, and allows
    /// nothing either.
    pub fn takes_effect_somewhere(&self) -> bool {
        self.ops
            .iter()
            .any(|o| o.op_names().into_iter().any(|op| takes_effect(self, op)))
    }

    /// Whether the rule lists an op that runs a command in a container.
    pub fn lists_exec(&self) -> bool {
        self.ops
            .iter()
            .any(|o| EXEC_OPS.iter().any(|exec| o.matches(exec)))
    }
}

/// One deny rule: these ops (every op, when `ops` is empty) are refused on
/// this target, whatever an allow rule says. A deny is evaluated after the
/// allow rules and always wins ([`GrantSpec::decide`]). The target may be a
/// node, project, root, container, path or dataset; `global` is refused
/// ([`InvalidGrant::DenyTargetGlobal`]). Not written when the spec has none,
/// so a spec without one keeps its text and `spec_hash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DenyRule {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ops: Vec<OpSel>,
    pub target: Target,
}

impl DenyRule {
    /// Whether the rule refuses `op`: it lists it (a class by membership),
    /// or lists no op, which refuses every op.
    pub fn matches_op(&self, op: &str) -> bool {
        self.ops.is_empty() || self.ops.iter().any(|o| o.matches(op))
    }
}

/// The ops that put something into a container that the container can then
/// run or read: what `exec_privileged` governs.
pub const EXEC_OPS: &[&str] = &[
    "docker.exec",
    "docker.copy_in",
    "compose.oneshot",
    "compose.job",
    "kube.exec",
    "kube.copy_in",
    "kube.job",
    "kube.build",
];

/// An allow rule as written, its target not yet read: a target that names
/// its type under the field's former name `kind` (and has no `type`) is
/// refused with a message saying so, rather than serde's bare "missing
/// field `type`". A stored spec never reaches this with `kind`
/// ([`stored_spec`] renames it first).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    ops: Vec<OpSel>,
    target: serde_json::Value,
    #[serde(default)]
    approval: BTreeMap<String, Approval>,
    #[serde(default)]
    compose: Option<serde_json::Value>,
    #[serde(default)]
    exec_privileged: bool,
}

impl TryFrom<RawRule> for AllowRule {
    type Error = String;
    fn try_from(raw: RawRule) -> Result<Self, String> {
        if let Some(t) = raw.target.as_object()
            && t.contains_key("kind")
            && !t.contains_key("type")
        {
            return Err("a rule target's field `kind` was renamed `type`: \
                        write {\"type\": ...} instead of {\"kind\": ...}"
                .to_string());
        }
        let target = serde_json::from_value(raw.target).map_err(|e| e.to_string())?;
        let compose = raw.compose.map(ComposeAllowance::from_value).transpose()?;
        Ok(Self {
            ops: raw.ops,
            target,
            approval: raw.approval,
            compose,
            exec_privileged: raw.exec_privileged,
        })
    }
}

/// Whether a tool is advertised to a grant as needing the user's approval
/// (`_meta["anthropic/requiresUserInteraction"]`), or whether the grant may
/// only propose it. The flag is honoured by the client; the server only
/// advertises it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Approval {
    /// Advertise the flag, whatever the tool's default.
    Required,
    /// Advertise no flag, whatever the tool's default.
    NotRequired,
    /// The grant may not call the op directly: it may only propose it
    /// through `homelab_propose`, and the owner's approval of the proposal
    /// is what runs it. It is not [`Approval::Required`]: the flag asks the
    /// client's user before a call the grant makes, and a `propose` op is
    /// never a call the grant makes, so
    /// [`GrantSpec::advertises_approval`] does not count it as flagged. A
    /// build that predates this value cannot read a spec that holds it.
    Propose,
}

impl Approval {
    /// How much this setting holds a call back, for merging two settings of
    /// one key: the larger wins ([`Approval::Propose`] over
    /// [`Approval::Required`] over [`Approval::NotRequired`]).
    fn strictness(self) -> u8 {
        match self {
            Approval::NotRequired => 0,
            Approval::Required => 1,
            Approval::Propose => 2,
        }
    }

    /// The stricter of two settings of one key.
    fn stricter_of(self, other: Self) -> Self {
        if other.strictness() > self.strictness() {
            other
        } else {
            self
        }
    }
}

/// A grant's permissions. Construct through [`GrantSpec::new`] (and
/// [`GrantSpec::with_approval`]) or by deserializing, all of which validate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawSpec")]
pub struct GrantSpec {
    allow: Vec<AllowRule>,
    /// Per-tool approval overrides; keys are tools this grant can call.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    approval: BTreeMap<String, Approval>,
    /// Deny rules, evaluated after the allow rules; a deny always wins.
    /// Declared last and not written when empty, so a spec without one
    /// keeps its stored text and `spec_hash`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    deny: Vec<DenyRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSpec {
    allow: Vec<AllowRule>,
    #[serde(default)]
    approval: BTreeMap<String, Approval>,
    #[serde(default)]
    deny: Vec<DenyRule>,
}

impl TryFrom<RawSpec> for GrantSpec {
    type Error = InvalidGrant;
    fn try_from(raw: RawSpec) -> Result<Self, InvalidGrant> {
        Self::new(raw.allow)?
            .with_approval(raw.approval)?
            .with_deny(raw.deny)
    }
}

/// A spec as stored, before validation. A rule target that names its type
/// under the field's former name `kind` (and has no `type`) is read as if
/// it said `type`: serde's `alias` does not apply to an internal tag, so the
/// field is renamed in the JSON before it is deserialized. Only stored
/// specs are read this way; a spec being created or replaced must say
/// `type`, and every spec is written with `type`.
fn stored_spec(text: &str) -> Result<RawSpec, serde_json::Error> {
    let mut v: serde_json::Value = serde_json::from_str(text)?;
    if let Some(rules) = v.get_mut("allow").and_then(|a| a.as_array_mut()) {
        for rule in rules {
            if let Some(target) = rule.get_mut("target").and_then(|t| t.as_object_mut())
                && !target.contains_key("type")
                && let Some(kind) = target.remove("kind")
            {
                target.insert("type".to_string(), kind);
            }
        }
    }
    serde_json::from_value(v)
}

/// `approval` keyed by current tool names: a former name
/// ([`crate::ops::TOOL_ALIASES`]) is read as the tool that replaced it, so a
/// grant stored under it keeps loading. The merged tool performs more ops
/// than the former one did, so a former name never relaxes it on its own:
/// its [`Approval::Required`] (or [`Approval::Propose`]) carries across, and
/// its [`Approval::NotRequired`] applies only when the former names set to it
/// together cover every op of the merged tool
/// ([`crate::ops::former_tool_ops`]); otherwise it is dropped, leaving the
/// tool's default, and returned as a [`DroppedApproval`]. Where two keys land
/// on one tool and disagree, the stricter wins ([`Approval::stricter_of`]):
/// the setting is the tool's.
fn current_approval_keys(
    approval: BTreeMap<String, Approval>,
) -> (BTreeMap<String, Approval>, Vec<DroppedApproval>) {
    let mut out: BTreeMap<String, Approval> = BTreeMap::new();
    // Per current tool: the ops its former names set to `not_required`
    // cover, and those names.
    let mut relaxed: BTreeMap<String, (Vec<&'static str>, Vec<String>)> = BTreeMap::new();
    let merge = |out: &mut BTreeMap<String, Approval>, current: String, a: Approval| {
        out.entry(current)
            .and_modify(|held| *held = held.stricter_of(a))
            .or_insert(a);
    };
    for (tool, a) in approval {
        let current = crate::ops::current_tool_name(&tool).to_string();
        if current == tool || a != Approval::NotRequired {
            merge(&mut out, current, a);
        } else {
            let (ops, names) = relaxed.entry(current).or_default();
            ops.extend_from_slice(crate::ops::former_tool_ops(&tool));
            names.push(tool);
        }
    }
    let mut dropped = Vec::new();
    for (current, (ops, former)) in relaxed {
        let covers =
            crate::ops::for_tool(&current).is_some_and(|e| e.ops.iter().all(|op| ops.contains(op)));
        if covers {
            merge(&mut out, current, Approval::NotRequired);
        } else {
            dropped.push(DroppedApproval { former, current });
        }
    }
    (out, dropped)
}

/// A `not_required` under former tool names that [`current_approval_keys`]
/// dropped: the merged tool `current` performs ops `former` did not, so it
/// keeps its default.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DroppedApproval {
    former: Vec<String>,
    current: String,
}

impl DroppedApproval {
    /// Log the drop: at warn where a person is told once (a spec being
    /// written, and every stored grant at startup,
    /// [`GrantStore::warn_dropped_approvals`]), at debug where a stored spec
    /// is re-read on every call it authenticates.
    fn log(&self, warn: bool, grant: Option<&str>) {
        let (former, current) = (&self.former, &self.current);
        if warn {
            tracing::warn!(
                grant, ?former, %current,
                "grant approval: not_required under a former tool name dropped; \
                 {current} performs ops the former name did not, so it keeps its default"
            );
        } else {
            tracing::debug!(
                grant, ?former, %current,
                "grant approval: not_required under a former tool name dropped"
            );
        }
    }
}

/// How strictly a spec is checked: [`Check::New`] for a spec being created
/// or replaced, [`Check::Stored`] for one read back from the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Check {
    New,
    /// As [`Check::New`], except that a `node` rule listing an op whose tool
    /// refuses one ([`crate::ops::ToolOps::node_rule`]) and an approval
    /// override for a tool only such a rule names are kept rather than
    /// refused, so a grant stored with one still loads (and can be shown,
    /// updated and revoked). Neither ever takes effect: [`GrantSpec`]'s
    /// rule lookups skip the rule for that op.
    Stored,
}

impl GrantSpec {
    /// A spec read back from the store: as deserializing, with
    /// [`Check::Stored`].
    fn from_stored(text: &str) -> Result<Self, CorruptGrant> {
        let raw = stored_spec(text).map_err(CorruptGrant::Spec)?;
        Self::checked(raw.allow, Check::Stored)
            .and_then(|s| s.approval_checked(raw.approval, Check::Stored))
            .and_then(|s| s.deny_checked(raw.deny, Check::Stored))
            .map_err(CorruptGrant::Rules)
    }

    /// A spec of `allow` rules. Every op of every rule must be performed by
    /// some tool of `ops::TOOL_OPS` ([`InvalidGrant::UnknownOp`]), and the
    /// rule's target must be able to cover what that tool acts on
    /// ([`InvalidGrant::OpTargetMismatch`]): a rule that could never let
    /// anything through is refused rather than stored.
    /// A tool that refuses a node rule ([`crate::ops::ToolOps::node_rule`])
    /// may not have its ops on a `node` target
    /// ([`InvalidGrant::NodeRuleRefused`]).
    pub fn new(allow: Vec<AllowRule>) -> Result<Self, InvalidGrant> {
        Self::checked(allow, Check::New)
    }

    fn checked(allow: Vec<AllowRule>, check: Check) -> Result<Self, InvalidGrant> {
        if allow.is_empty() {
            return Err(InvalidGrant::NoRules);
        }
        if let Some(index) = allow.iter().position(|r| r.ops.is_empty()) {
            return Err(InvalidGrant::NoOps { index });
        }
        for (index, rule) in allow.iter().enumerate() {
            for sel in &rule.ops {
                check_rule_sel(index, &rule.target, sel, check)?;
            }
            // A stored rule keeps a key it could no longer be written with,
            // so a grant stored with one still loads; it resolves nothing.
            if check == Check::New {
                check_rule_approval(index, rule)?;
            }
            check_rule_allowance(index, rule)?;
        }
        Ok(Self {
            allow,
            approval: BTreeMap::new(),
            deny: Vec::new(),
        })
    }

    /// Set the deny rules. Each op a deny lists must be performed by some
    /// tool ([`InvalidGrant::DenyUnknownOp`]) or be a class, and no deny may
    /// have a `global` target ([`InvalidGrant::DenyTargetGlobal`]). A deny
    /// may name a node, project, path or anything else that does not exist
    /// (yet): it only ever narrows. A stored spec keeps what it holds
    /// ([`Check::Stored`]).
    pub fn with_deny(self, deny: Vec<DenyRule>) -> Result<Self, InvalidGrant> {
        self.deny_checked(deny, Check::New)
    }

    fn deny_checked(mut self, deny: Vec<DenyRule>, check: Check) -> Result<Self, InvalidGrant> {
        if check == Check::New {
            for (index, rule) in deny.iter().enumerate() {
                if matches!(rule.target, Target::Global {}) {
                    return Err(InvalidGrant::DenyTargetGlobal { index });
                }
                for sel in &rule.ops {
                    if let OpSel::Op(k) = sel
                        && crate::ops::for_op(k.as_str()).is_none()
                    {
                        return Err(InvalidGrant::DenyUnknownOp {
                            index,
                            op: k.as_str().to_string(),
                        });
                    }
                }
            }
        }
        self.deny = deny;
        Ok(self)
    }

    /// Set the per-tool approval overrides. Every key must name a tool of
    /// `ops::TOOL_OPS` that this spec lets the grant call
    /// ([`crate::ops::grant_sees`]); the first that does not fails the whole
    /// spec.
    pub fn with_approval(self, approval: BTreeMap<String, Approval>) -> Result<Self, InvalidGrant> {
        self.approval_checked(approval, Check::New)
    }

    fn approval_checked(
        mut self,
        approval: BTreeMap<String, Approval>,
        check: Check,
    ) -> Result<Self, InvalidGrant> {
        // Every key is checked, under its current name, before any is
        // dropped: a `not_required` under a former name that does not apply
        // must still name a tool this grant can call.
        let named_tools: std::collections::BTreeSet<String> = approval
            .keys()
            .map(|k| crate::ops::current_tool_name(k).to_string())
            .collect();
        for tool in &named_tools {
            if crate::ops::for_tool(tool).is_none() {
                return Err(InvalidGrant::UnknownTool { tool: tool.clone() });
            }
            let named = check == Check::Stored
                && self.allow.iter().any(|r| {
                    crate::ops::for_tool(tool).is_some_and(|e| {
                        r.ops
                            .iter()
                            .any(|o| o.op_names().iter().any(|n| e.ops.contains(n)))
                    })
                });
            if !crate::ops::grant_sees(tool, &self) && !named {
                return Err(InvalidGrant::ApprovalForHiddenTool { tool: tool.clone() });
            }
        }
        // `propose` only where a proposal can hold the tool as a step. A
        // stored grant keeps a value it could no longer be written with.
        if check == Check::New
            && let Some((key, _)) = approval
                .iter()
                .find(|(k, v)| **v == Approval::Propose && !crate::approval::proposable_key(k))
        {
            return Err(InvalidGrant::ProposeNotProposable {
                index: None,
                key: key.clone(),
            });
        }
        let (keys, dropped) = current_approval_keys(approval);
        for d in &dropped {
            d.log(check == Check::New, None);
        }
        self.approval = keys;
        Ok(self)
    }

    /// A spec being created or replaced, from its JSON: deserialized, then
    /// checked as [`Self::new`] and [`Self::with_approval`] check it. The
    /// same checks as deserializing a [`GrantSpec`], with the stage that
    /// refused it kept apart ([`SpecRefusal`]).
    pub fn parse(value: serde_json::Value) -> Result<Self, SpecRefusal> {
        let raw: RawSpec = serde_json::from_value(value)?;
        Ok(Self::new(raw.allow)?
            .with_approval(raw.approval)?
            .with_deny(raw.deny)?)
    }

    /// This spec with `patch` applied, checked as a new spec
    /// ([`Self::new`], [`Self::with_approval`]): the same refusals a whole
    /// spec with the patched rules and approval map gets. In order:
    ///
    /// 1. `remove_rules`: every rule whose target equals the given one is
    ///    removed; a target matching no rule is refused
    ///    ([`InvalidGrant::PatchRuleNotFound`]), never skipped.
    /// 2. `add_rules`: a rule whose target equals an existing rule's has its
    ///    ops added to that rule (each op once) and its rule-level approval
    ///    merged in: where both set a key the stricter setting is kept (a
    ///    patch cannot loosen an entry the rule already has; to replace one,
    ///    remove the rule in step 1 and add it again), and a key only the
    ///    patch sets is added as written; any other rule is appended. Its
    ///    `compose` allowance is unioned field-wise into the existing rule's
    ///    (a patch cannot remove an allowance item: remove the rule and add
    ///    it again) and its `exec_privileged` OR-ed in. A rule whose
    ///    allowance names other `services` than the existing rule's is
    ///    appended as its own rule.
    /// 3. `remove_approval`, then `set_approval`: a tool in both is refused
    ///    ([`InvalidGrant::PatchApprovalConflict`]), and removing an
    ///    override the spec does not set is refused
    ///    ([`InvalidGrant::PatchApprovalNotFound`]).
    /// 4. `remove_deny`: every deny rule whose target equals the given one
    ///    is removed; a target matching none is refused
    ///    ([`InvalidGrant::PatchDenyNotFound`]). Then `add_deny` appends
    ///    each rule not already present.
    ///
    /// An empty patch is refused ([`InvalidGrant::PatchEmpty`]).
    pub fn patched(&self, patch: GrantPatch) -> Result<Self, InvalidGrant> {
        if patch.is_empty() {
            return Err(InvalidGrant::PatchEmpty);
        }
        let mut deny = self.deny.clone();
        for (index, target) in patch.remove_deny.iter().enumerate() {
            let before = deny.len();
            deny.retain(|d| d.target != *target);
            if deny.len() == before {
                return Err(InvalidGrant::PatchDenyNotFound { index });
            }
        }
        for rule in patch.add_deny {
            if !deny.contains(&rule) {
                deny.push(rule);
            }
        }
        let mut allow = self.allow.clone();
        for (index, target) in patch.remove_rules.iter().enumerate() {
            let before = allow.len();
            allow.retain(|r| r.target != *target);
            if allow.len() == before {
                return Err(InvalidGrant::PatchRuleNotFound { index });
            }
        }
        for (index, rule) in patch.add_rules.into_iter().enumerate() {
            if rule.ops.is_empty() {
                return Err(InvalidGrant::PatchRuleNoOps { index });
            }
            match allow.iter_mut().find(|r| r.target == rule.target) {
                Some(existing) if mergeable(existing, &rule) => {
                    for op in rule.ops {
                        if !existing.ops.contains(&op) {
                            existing.ops.push(op);
                        }
                    }
                    existing.approval = stricter(&existing.approval, &rule.approval);
                    existing.exec_privileged |= rule.exec_privileged;
                    existing.compose = match (existing.compose.take(), rule.compose) {
                        (None, c) | (c, None) => c,
                        (Some(mut a), Some(b)) => {
                            union_fields(&mut a.fields, &b.fields);
                            Some(a)
                        }
                    };
                }
                _ => {
                    let mut ops: Vec<OpSel> = Vec::with_capacity(rule.ops.len());
                    for op in rule.ops {
                        if !ops.contains(&op) {
                            ops.push(op);
                        }
                    }
                    allow.push(AllowRule { ops, ..rule });
                }
            }
        }
        let mut approval = self.approval.clone();
        // A stored spec holds current tool names; a former name in the
        // patch is read as the tool that replaced it.
        let set: std::collections::BTreeSet<&str> = patch
            .set_approval
            .keys()
            .map(|t| crate::ops::current_tool_name(t))
            .collect();
        for tool in &patch.remove_approval {
            let current = crate::ops::current_tool_name(tool);
            if set.contains(current) {
                return Err(InvalidGrant::PatchApprovalConflict { tool: tool.clone() });
            }
            if approval.remove(current).is_none() {
                return Err(InvalidGrant::PatchApprovalNotFound { tool: tool.clone() });
            }
        }
        approval.extend(patch.set_approval);
        Self::new(allow)?.with_approval(approval)?.with_deny(deny)
    }

    /// [`spec_sha256`] of this spec's canonical JSON: the `spec_hash` a
    /// grant would carry with it.
    pub fn hash(&self) -> String {
        spec_sha256(&spec_text(self))
    }

    pub fn rules(&self) -> &[AllowRule] {
        &self.allow
    }

    /// What the spec allows and refuses now, with every class expanded to
    /// its current members: for each allow rule the ops that take effect on
    /// its target, and for each deny rule its ops (`null` for every op) and
    /// target. A class is resolved at each call, so this is the answer at the
    /// time it is asked; it changes when an op joins a class.
    pub fn effective(&self) -> serde_json::Value {
        let allow: Vec<serde_json::Value> = self
            .allow
            .iter()
            .map(|r| {
                let mut ops: Vec<&str> = Vec::new();
                for sel in &r.ops {
                    for op in sel.op_names() {
                        let acts = match sel {
                            OpSel::Op(_) => true,
                            // A class's member the target cannot act on is not
                            // among the rule's ops.
                            OpSel::Class(_) => check_rule_op(0, &r.target, op, Check::New).is_ok(),
                        };
                        if acts && takes_effect(r, op) && !ops.contains(&op) {
                            ops.push(op);
                        }
                    }
                }
                serde_json::json!({"ops": ops, "target": r.target})
            })
            .collect();
        let deny: Vec<serde_json::Value> = self
            .deny
            .iter()
            .map(|d| {
                let ops: Option<Vec<&str>> = (!d.ops.is_empty()).then(|| {
                    let mut ops: Vec<&str> = Vec::new();
                    for sel in &d.ops {
                        for op in sel.op_names() {
                            if !ops.contains(&op) {
                                ops.push(op);
                            }
                        }
                    }
                    ops
                });
                serde_json::json!({"ops": ops, "target": d.target})
            })
            .collect();
        serde_json::json!({"allow": allow, "deny": deny})
    }

    /// The approval override for `tool`, if the spec sets one.
    pub fn approval(&self, tool: &str) -> Option<Approval> {
        self.approval.get(tool).copied()
    }

    /// Whether `tool` is advertised to this grant with the approval flag.
    /// `default_required` is the tool's compiled-in default.
    ///
    /// The flag is the tool's, one per tool, so the rules are folded into it.
    /// Each op of `tool` that a rule lists and that takes effect there
    /// resolves, in order, to the rule's entry for the op, the rule's entry
    /// for the tool, the grant-level entry for the tool, then
    /// `default_required`. The tool is flagged when any of them resolves to
    /// [`Approval::Required`]: where rules disagree, the stricter wins. A
    /// tool no rule lists (an every-grant tool) resolves as the grant-level
    /// entry or the default. With no rule-level entries this is the
    /// grant-level entry, else the default.
    ///
    /// [`Approval::Propose`] resolves to not flagged, as
    /// [`Approval::NotRequired`] does: the flag asks the client's user
    /// before a call the grant makes, and the grant makes no direct call of
    /// a `propose` op (the owner's approval is of the proposal, not of a
    /// call), so advertising the flag would promise a prompt that never
    /// comes.
    pub fn advertises_approval(&self, tool: &str, default_required: bool) -> bool {
        let base = match self.approval(tool) {
            Some(Approval::Required) => true,
            Some(Approval::NotRequired | Approval::Propose) => false,
            None => default_required,
        };
        let Some(entry) = crate::ops::for_tool(tool) else {
            return base;
        };
        let mut listed = false;
        for op in entry.ops {
            for rule in self.rules_for(op) {
                listed = true;
                let resolved = match rule.approval.get(*op).or_else(|| rule.approval.get(tool)) {
                    Some(Approval::Required) => true,
                    Some(Approval::NotRequired | Approval::Propose) => false,
                    None => base,
                };
                if resolved {
                    return true;
                }
            }
        }
        if listed { false } else { base }
    }

    /// Whether the grant may only propose `op` of `tool` on `target`
    /// ([`Approval::Propose`]), never call it. Each rule that lists `op` and
    /// covers `target` (every rule listing `op` when `target` is `None`: a
    /// list tool, which has no one target) resolves, in order, to its entry
    /// for the op, its entry for the tool, then the grant-level entry for
    /// the tool; the op is propose-only when any of them resolves to
    /// `propose`: where covering rules disagree, the stricter wins, as it
    /// does for the flag ([`Self::advertises_approval`]). With no such rule
    /// (an every-grant op), the grant-level entry decides. `tool` is `None`
    /// outside a tool call, when only the rules' op entries apply.
    pub fn proposes_only(&self, op: &str, tool: Option<&str>, target: Option<&OpTarget>) -> bool {
        // A preflight changes nothing: it stays directly callable whatever
        // its tool's approval is.
        if crate::approval::PROPOSAL_PREFLIGHT_OPS.contains(&op) {
            return false;
        }
        let spec_level = tool.and_then(|t| self.approval(t));
        let mut covering = self
            .rules_for(op)
            .filter(|r| target.is_none_or(|t| r.target.covers(t)))
            .peekable();
        if covering.peek().is_none() {
            return spec_level == Some(Approval::Propose);
        }
        covering.any(|r| {
            let resolved = r
                .approval
                .get(op)
                .or_else(|| tool.and_then(|t| r.approval.get(t)))
                .copied()
                .or(spec_level);
            resolved == Some(Approval::Propose)
        })
    }

    /// Whether some rule lists `op` and can take effect for it, whatever its
    /// target ([`Self::rules_for`]).
    pub fn has_op(&self, op: &str) -> bool {
        self.rules_for(op).next().is_some()
    }

    /// Whether some rule allows `op` on the resolved `target` and no deny
    /// rule refuses it ([`Self::decide`]); see [`Target::covers`].
    pub fn allows(&self, op: &str, target: &OpTarget) -> bool {
        self.decide(op, target) == Decision::Allowed
    }

    /// What the spec decides for `op` on the resolved `target`: no allow
    /// rule covers it ([`Decision::NoRule`]); one does and a deny rule
    /// covers it too ([`Decision::Denied`], deny always wins); or one does
    /// and none denies ([`Decision::Allowed`]). A class in either kind of
    /// rule is resolved here, at check time.
    pub fn decide(&self, op: &str, target: &OpTarget) -> Decision {
        if !self.rules_for(op).any(|r| r.target.covers(target)) {
            Decision::NoRule
        } else if self.denies(op, target) {
            Decision::Denied
        } else {
            Decision::Allowed
        }
    }

    /// Whether some deny rule refuses `op` on `target`, whatever the allow
    /// rules say.
    pub fn denies(&self, op: &str, target: &OpTarget) -> bool {
        self.deny
            .iter()
            .any(|d| d.matches_op(op) && d.target.refuses(target))
    }

    /// Whether some deny rule refusing `op` is on `node`, whatever its
    /// target: where a listing cannot take a rule on the whole node as
    /// covering every row of it.
    pub fn denies_on_node(&self, op: &str, node: &str) -> bool {
        self.deny.iter().any(|d| {
            d.matches_op(op)
                && d.target.node() == Some(node)
                // Only these can cover a dataset row (by name, or by where it
                // is mounted); a project's or a container's deny cannot.
                && matches!(
                    d.target,
                    Target::Dataset { .. } | Target::Path { project: None, .. }
                )
        })
    }

    /// Whether some `dataset` deny refusing `op` is on `node` and names a
    /// strict descendant of `dataset`: an op that acts on the whole hierarchy
    /// (a recursive destroy) would reach it though the call names only the
    /// ancestor, so the call is refused rather than let through.
    pub fn denies_dataset_beneath(&self, op: &str, node: &str, dataset: &str) -> bool {
        self.deny.iter().any(|d| {
            d.matches_op(op)
                && matches!(&d.target, Target::Dataset { node: n, prefix }
                    if n.as_str() == node
                        && prefix
                            .as_str()
                            .strip_prefix(dataset)
                            .is_some_and(|rest| rest.starts_with('/')))
        })
    }

    /// Whether some deny rule refusing `op` is on `node` and is tied to a
    /// project: it names a project or a policy root, or it is a path deny
    /// inside one. A path whose project could not be resolved might fall
    /// under it, so the call is refused rather than guessed.
    pub fn denies_project_scope_on_node(&self, op: &str, node: &str) -> bool {
        self.deny.iter().any(|d| {
            d.matches_op(op)
                && matches!(
                    d.target,
                    Target::Project { .. }
                        | Target::Root { .. }
                        | Target::Path {
                            project: Some(_),
                            ..
                        }
                )
                && d.target.node() == Some(node)
        })
    }

    // ---- name-level pre-checks: what a call could reach, before any node
    // is asked. Each answers from the spec alone; a call none of them admits
    // is refused without resolving anything.

    /// The rules that list `op` and take effect for it.
    pub fn rules_listing<'s>(&'s self, op: &str) -> impl Iterator<Item = &'s AllowRule> {
        self.rules_for(op)
    }

    /// The nodes some rule lists `op` on.
    pub fn nodes_for(&self, op: &str) -> std::collections::BTreeSet<&str> {
        self.rules_for(op).filter_map(|r| r.target.node()).collect()
    }

    /// Whether some rule listing `op` could cover a path inside compose
    /// project `project` on `node`: a node rule, that project's rule, a
    /// root rule on the node (the project's root is not known by name; the
    /// resolved path's decides), or a path rule on the node not tied to
    /// another project.
    pub fn may_reach_project_paths(&self, op: &str, node: &str, project: &str) -> bool {
        self.rules_for(op).any(|r| match &r.target {
            Target::Node { node: n } | Target::Root { node: n, .. } => n.as_str() == node,
            Target::Project {
                node: n,
                project: p,
                ..
            } => n.as_str() == node && p.as_str() == project,
            Target::Path {
                node: n,
                project: p,
                ..
            } => n.as_str() == node && p.as_ref().is_none_or(|p| p.as_str() == project),
            _ => false,
        })
    }

    /// Whether some rule listing `op` could cover a path addressed through
    /// policy root `root` of `node`: a node rule, a root rule for that root,
    /// a project rule naming that root (its directory there), or a path rule
    /// on the node not tied to a project. A project rule without a root (or
    /// a project-tied path rule) does not admit the root form: its paths
    /// are reached through its service.
    pub fn may_reach_root_paths(&self, op: &str, node: &str, root: &RootName) -> bool {
        self.rules_for(op).any(|r| match &r.target {
            Target::Node { node: n } => n.as_str() == node,
            Target::Root { node: n, root: r }
            | Target::Project {
                node: n,
                root: Some(r),
                ..
            } => n.as_str() == node && r.root_name() == root,
            Target::Path {
                node: n,
                project: None,
                ..
            } => n.as_str() == node,
            _ => false,
        })
    }

    /// The nodes on which some rule listing `op` covers `dataset` by name:
    /// a node rule, or a dataset rule whose prefix covers it. Only `node`,
    /// when given.
    pub fn dataset_nodes(
        &self,
        op: &str,
        node: Option<&str>,
        dataset: &str,
    ) -> std::collections::BTreeSet<&str> {
        self.rules_for(op)
            .filter_map(|r| match &r.target {
                Target::Node { node: n } => Some(n.as_str()),
                Target::Dataset { node: n, prefix } if prefix.covers(dataset) => Some(n.as_str()),
                _ => None,
            })
            .filter(|n| node.is_none_or(|want| want == *n))
            .collect()
    }

    /// The nodes on which some rule listing `op` could cover a dataset of
    /// pool `pool`: a node rule, or a dataset rule whose prefix is in that
    /// pool. Only `node`, when given.
    pub fn pool_nodes(
        &self,
        op: &str,
        node: Option<&str>,
        pool: &str,
    ) -> std::collections::BTreeSet<&str> {
        self.rules_for(op)
            .filter_map(|r| match &r.target {
                Target::Node { node: n } => Some(n.as_str()),
                Target::Dataset { node: n, prefix } if prefix.pool() == pool => Some(n.as_str()),
                _ => None,
            })
            .filter(|n| node.is_none_or(|want| want == *n))
            .collect()
    }

    /// The nodes some rule naming a policy root is on, where it lists `op`
    /// or carries an allowance (which applies whatever ops it lists): where
    /// a project's policy root must be known before a target there, or the
    /// call's allowance, can be decided. A root rule, or a project rule with
    /// a `root`.
    pub fn root_rule_nodes(&self, op: &str) -> std::collections::BTreeSet<&str> {
        fn names_root(t: &Target) -> Option<&str> {
            match t {
                Target::Root { node, .. }
                | Target::Project {
                    node,
                    root: Some(_),
                    ..
                } => Some(node.as_str()),
                _ => None,
            }
        }
        let allowance = self
            .allow
            .iter()
            .filter(|r| r.compose.is_some() || r.exec_privileged)
            .filter_map(|r| names_root(&r.target));
        // A deny rule naming a root is judged by the project's resolved root
        // just as an allow rule is, so the root must be known there too.
        let denied = self
            .deny
            .iter()
            .filter(|d| d.matches_op(op))
            .filter_map(|d| names_root(&d.target));
        self.rules_for(op)
            .filter_map(|r| names_root(&r.target))
            .chain(allowance)
            .chain(denied)
            .collect()
    }

    /// The prefixes of the dataset rules listing `op` on `node`.
    pub fn dataset_prefixes(&self, op: &str, node: &str) -> Vec<&DatasetPrefix> {
        self.rules_for(op)
            .filter_map(|r| match &r.target {
                Target::Dataset { node: n, prefix } if n.as_str() == node => Some(prefix),
                _ => None,
            })
            .collect()
    }

    /// Whether some rule listing `op` covers the whole of `node` (a node
    /// rule), rather than only some of what is on it. A deny rule on the node
    /// that does not cover the node as a whole leaves this true: a listing
    /// then drops the rows it covers ([`Self::denies_on_node`]).
    pub fn covers_node(&self, op: &str, node: &str) -> bool {
        self.allows(
            op,
            &OpTarget::Node {
                node: node.to_string(),
            },
        )
    }

    /// Every node a rule names that takes effect for at least one of its
    /// ops ([`Self::rules_for`]), whatever those ops are. A stored node rule
    /// whose every op refuses one authorizes nothing, so its node is not
    /// named.
    pub fn named_nodes(&self) -> std::collections::BTreeSet<&str> {
        self.allow
            .iter()
            .filter(|r| r.takes_effect_somewhere())
            .filter_map(|r| r.target.node())
            .collect()
    }

    /// The rules that list `op` (a class by membership) and take effect for
    /// it ([`takes_effect`]). Every rule lookup of this type goes through
    /// here, so a class is resolved at the time of the check.
    fn rules_for<'s>(&'s self, op: &str) -> impl Iterator<Item = &'s AllowRule> {
        self.allow
            .iter()
            .filter(move |r| r.ops.iter().any(|o| o.matches(op)) && takes_effect(r, op))
    }
}

/// What a spec decides for one op on one resolved target
/// ([`GrantSpec::decide`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// An allow rule covers it and no deny rule does.
    Allowed,
    /// An allow rule covers it and a deny rule does too.
    Denied,
    /// No allow rule covers it.
    NoRule,
}

/// Two sets of approval overrides as one: a key in both keeps the stricter
/// setting ([`Approval::stricter_of`]); a key in only one is kept as
/// written.
fn stricter(
    a: &BTreeMap<String, Approval>,
    b: &BTreeMap<String, Approval>,
) -> BTreeMap<String, Approval> {
    let mut out = a.clone();
    for (key, value) in b {
        out.entry(key.clone())
            .and_modify(|held| *held = held.stricter_of(*value))
            .or_insert(*value);
    }
    out
}

/// Whether `add` can be merged into `existing` (same target): their
/// allowances, when both have one, name the same `services`.
fn mergeable(existing: &AllowRule, add: &AllowRule) -> bool {
    match (&existing.compose, &add.compose) {
        (Some(a), Some(b)) => {
            let set = |c: &ComposeAllowance| {
                c.services
                    .iter()
                    .map(|s| s.as_str().to_string())
                    .collect::<std::collections::BTreeSet<_>>()
            };
            set(a) == set(b)
        }
        _ => true,
    }
}

/// Whether `rule` takes effect for `op`. A `node` rule takes no effect for
/// an op whose tool refuses one (a [`crate::ops::TOOL_OPS`] entry with
/// [`crate::ops::ToolOps::node_rule`] false): [`GrantSpec::new`] refuses
/// such a rule, and one a stored grant carries ([`Check::Stored`])
/// authorizes nothing. An op with no entry refuses nothing.
fn takes_effect(rule: &AllowRule, op: &str) -> bool {
    crate::ops::for_op(op).is_none_or(|e| e.node_rule)
        || !matches!(rule.target, Target::Node { .. })
}

impl Target {
    /// The node this rule's target is on; `None` for [`Target::Global`].
    pub fn node(&self) -> Option<&str> {
        match self {
            Target::Project { node, .. }
            | Target::Root { node, .. }
            | Target::Container { node, .. }
            | Target::Path { node, .. }
            | Target::Dataset { node, .. }
            | Target::Namespace { node, .. }
            | Target::Node { node } => Some(node.as_str()),
            Target::Global {} => None,
        }
    }

    /// Whether a deny rule on this target refuses a resolved one: what it
    /// [`covers`](Self::covers), and for a `node` everything in its k3s too. An allow rule must name what it opens; a deny that left
    /// something of its node out would be a hole.
    pub fn refuses(&self, target: &OpTarget) -> bool {
        match (self, target) {
            (
                Target::Node { node },
                OpTarget::Pod { node: n, .. } | OpTarget::Namespace { node: n, .. },
            ) => node.as_str() == n,
            _ => self.covers(target),
        }
    }

    /// Whether this rule target covers a resolved target. Every comparison
    /// is exact (a path or a dataset, component-wise), against the names
    /// resolution produced:
    ///
    /// | rule        | covers                                                        |
    /// |-------------|---------------------------------------------------------------|
    /// | `node`      | every target on that node, every dataset included, but nothing of its k3s ([`refuses`](Self::refuses) it in a deny rule) |
    /// | `project`   | the project, its containers, and paths inside its directory; with a `root`, only in that root, and also the root's paths under the project's directory name |
    /// | `root`      | as `project`, for every project whose resolved policy root is it |
    /// | `container` | that container only: never its project, a sibling container or a path |
    /// | `path`      | paths at or beneath it on that node (and in its project, if set); without a project, also mountpoints at or beneath it |
    /// | `dataset`   | that dataset and its descendants on that node                 |
    /// | `namespace` | the pods, workloads and jobs of that k3s namespace, and what an application has there |
    /// | `global`    | the global target only                                        |
    pub fn covers(&self, target: &OpTarget) -> bool {
        match (self, target) {
            (Target::Global {}, OpTarget::Global) => true,
            (Target::Global {}, _) | (_, OpTarget::Global) => false,
            // Not even a node rule: one written for a node's Docker projects
            // must not come to allow its k3s too. A deny does reach them
            // ([`Self::refuses`]).
            (
                Target::Namespace { node, namespace },
                OpTarget::Pod {
                    node: n,
                    namespace: ns,
                    ..
                }
                | OpTarget::Namespace {
                    node: n,
                    namespace: ns,
                    ..
                },
            ) => node.as_str() == n && namespace.as_str() == ns,
            (_, OpTarget::Pod { .. } | OpTarget::Namespace { .. })
            | (Target::Namespace { .. }, _) => false,
            (Target::Node { node }, t) => t.node() == Some(node.as_str()),
            (
                Target::Project {
                    node,
                    project,
                    root: Some(want),
                },
                OpTarget::Project {
                    node: n,
                    project: p,
                    root,
                }
                | OpTarget::Container {
                    node: n,
                    project: p,
                    root,
                    ..
                }
                | OpTarget::Path {
                    node: n,
                    project: Some(p),
                    root,
                    ..
                },
            ) => {
                node.as_str() == n
                    && project.as_str() == p
                    && root.as_deref() == Some(want.as_str())
            }
            (
                Target::Project {
                    node,
                    project,
                    root: Some(want),
                },
                OpTarget::Path {
                    node: n,
                    project: None,
                    root: Some(r),
                    rel_in_root: Some(rel),
                    ..
                },
            ) => {
                node.as_str() == n
                    && want.as_str() == r
                    && rel.split('/').next() == Some(project.as_str())
            }
            (
                Target::Project {
                    node,
                    project,
                    root: None,
                },
                OpTarget::Project {
                    node: n,
                    project: p,
                    ..
                }
                | OpTarget::Container {
                    node: n,
                    project: p,
                    ..
                }
                | OpTarget::Path {
                    node: n,
                    project: Some(p),
                    ..
                },
            ) => node.as_str() == n && project.as_str() == p,
            (
                Target::Root { node, root },
                OpTarget::Project {
                    node: n,
                    root: Some(r),
                    ..
                }
                | OpTarget::Container {
                    node: n,
                    root: Some(r),
                    ..
                }
                | OpTarget::Path {
                    node: n,
                    root: Some(r),
                    ..
                },
            ) => node.as_str() == n && root.as_str() == r,
            (
                Target::Container { node, container },
                OpTarget::Container {
                    node: n,
                    container: c,
                    ..
                },
            ) => node.as_str() == n && container.as_str() == c,
            (
                Target::Path {
                    node,
                    project,
                    path,
                },
                OpTarget::Path {
                    node: n,
                    project: p,
                    path: resolved,
                    ..
                },
            ) => {
                node.as_str() == n
                    && project
                        .as_ref()
                        .is_none_or(|want| p.as_deref() == Some(want.as_str()))
                    && path.covers(resolved)
            }
            (
                Target::Path {
                    node,
                    project: None,
                    path,
                },
                OpTarget::Mountpoint {
                    node: n,
                    path: mountpoint,
                },
            ) => node.as_str() == n && path.covers(mountpoint),
            (
                Target::Dataset { node, prefix },
                OpTarget::Dataset {
                    node: n,
                    dataset: d,
                },
            ) => node.as_str() == n && prefix.covers(d),
            _ => false,
        }
    }
}

/// A change to a stored spec, applied by [`GrantSpec::patched`]. Every field
/// defaults to empty; a patch that sets none is refused.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantPatch {
    /// Rules to add: ops on a target an existing rule names join that rule;
    /// any other rule is appended.
    #[serde(default)]
    pub add_rules: Vec<AllowRule>,
    /// Targets whose rules are removed, compared exactly (every field).
    #[serde(default)]
    pub remove_rules: Vec<Target>,
    /// Approval overrides to set, tool to [`Approval`].
    #[serde(default)]
    pub set_approval: BTreeMap<String, Approval>,
    /// Tools whose approval override is removed.
    #[serde(default)]
    pub remove_approval: Vec<String>,
    /// Deny rules to add (one already present is kept once).
    #[serde(default)]
    pub add_deny: Vec<DenyRule>,
    /// Targets whose deny rules are removed, compared exactly (every
    /// field).
    #[serde(default)]
    pub remove_deny: Vec<Target>,
}

impl GrantPatch {
    /// A patch from its JSON.
    pub fn parse(value: serde_json::Value) -> Result<Self, serde_json::Error> {
        serde_json::from_value(value)
    }

    pub fn is_empty(&self) -> bool {
        self.add_rules.is_empty()
            && self.remove_rules.is_empty()
            && self.set_approval.is_empty()
            && self.remove_approval.is_empty()
            && self.add_deny.is_empty()
            && self.remove_deny.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Tokens and grants
// ---------------------------------------------------------------------------

/// A grant's bearer token. Its `Debug` is redacted; the value is reachable
/// only through [`GrantToken::expose`].
#[derive(Clone, PartialEq, Eq)]
pub struct GrantToken(String);

impl GrantToken {
    fn generate() -> Result<Self, GrantError> {
        Ok(Self(format!(
            "{TOKEN_PREFIX}{}",
            random_hex::<TOKEN_BYTES>()?
        )))
    }

    /// Accept a presented token only in the exact minted shape.
    pub fn parse(value: &str) -> Result<Self, GrantError> {
        let ok = value
            .strip_prefix(TOKEN_PREFIX)
            .is_some_and(|h| h.len() == TOKEN_BYTES * 2 && is_lower_hex(h));
        if ok {
            Ok(Self(value.to_string()))
        } else {
            Err(GrantError::TokenMalformed)
        }
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Lowercase hex SHA-256 of the token: the only form that is stored.
    pub fn sha256_hex(&self) -> String {
        hex::encode(Sha256::digest(self.0.as_bytes()))
    }
}

impl fmt::Debug for GrantToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GrantToken(<redacted>)")
    }
}

/// A revocation record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Revocation {
    pub at: Timestamp,
    pub by: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// A grant's state at a given instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantStatus {
    Active,
    Expired,
    Revoked,
}

/// A stored grant, without token material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Grant {
    pub id: GrantId,
    pub label: GrantLabel,
    pub spec: GrantSpec,
    /// [`spec_sha256`] of the spec as stored: what
    /// [`GrantStore::update`] expects back.
    pub spec_hash: String,
    pub created_at: Timestamp,
    pub created_by: String,
    /// When the grant stops working; `None` (serialized as `null`) for a
    /// grant that lasts until it is revoked.
    pub expires_at: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked: Option<Revocation>,
}

impl Grant {
    /// Revocation wins over expiry; a grant without an expiry never expires.
    pub fn status(&self, now: Timestamp) -> GrantStatus {
        if self.revoked.is_some() {
            GrantStatus::Revoked
        } else if self.expires_at.is_some_and(|at| now >= at) {
            GrantStatus::Expired
        } else {
            GrantStatus::Active
        }
    }
}

/// Lowercase hex SHA-256 of a spec's canonical JSON: the text this module
/// stores, `serde_json` of the validated [`GrantSpec`] (fields in declaration
/// order, the approval map sorted by tool, no whitespace). The state
/// database's `sha256_hex` SQL function computes the same value from the
/// stored column ([`crate::store`]).
pub fn spec_sha256(spec_json: &str) -> String {
    hex::encode(Sha256::digest(spec_json.as_bytes()))
}

/// The canonical JSON text of `spec`, as it is stored and hashed.
fn spec_text(spec: &GrantSpec) -> String {
    serde_json::to_string(spec).expect("a GrantSpec always serializes")
}

/// A spec hash as a caller supplies it: 64 lowercase hex digits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecHash(String);

impl SpecHash {
    pub fn parse(value: &str) -> Result<Self, InvalidGrant> {
        if value.len() == 64 && is_lower_hex(value) {
            Ok(Self(value.to_string()))
        } else {
            Err(malformed(
                "spec hash",
                value,
                "expected 64 lowercase hex digits (a grant's spec_hash)",
            ))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The result of [`GrantStore::update`]: the grant as it was and as it is.
#[derive(Debug, Clone)]
pub struct GrantUpdate {
    pub before: Grant,
    pub after: Grant,
}

/// The result of [`GrantStore::list`]: the grants that read back, and the
/// stored rows that did not.
#[derive(Debug, Clone, Default, Serialize)]
pub struct GrantListing {
    pub grants: Vec<Grant>,
    pub corrupt: Vec<CorruptRow>,
}

/// A stored grant row that does not read back as a grant: its id (empty when
/// even that cannot be read) and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CorruptRow {
    pub id: String,
    pub error: String,
}

/// The result of [`GrantStore::create`]: the grant and its token, which is
/// never retrievable again.
#[derive(Debug)]
pub struct MintedGrant {
    pub grant: Grant,
    pub token: GrantToken,
}

/// Arguments to [`GrantStore::create`].
#[derive(Debug, Clone)]
pub struct NewGrant {
    pub label: GrantLabel,
    pub spec: GrantSpec,
    /// `None`: the grant lasts until it is revoked.
    pub expires_at: Option<Timestamp>,
    /// The principal creating the grant (an OAuth `sub`).
    pub created_by: String,
}

/// A grant operation's failure.
#[derive(Debug, thiserror::Error)]
pub enum GrantError {
    #[error(transparent)]
    Invalid(#[from] InvalidGrant),
    #[error("grant {id} not found")]
    NotFound { id: GrantId },
    #[error("grant {id} is revoked")]
    Revoked { id: GrantId },
    #[error("grant {id} has expired")]
    Expired { id: GrantId },
    #[error("grant {id} has no expiry to extend; it lasts until it is revoked")]
    NoExpiry { id: GrantId },
    #[error(
        "grant {id}'s spec is not the one expected: its spec_hash is now {current}; read it \
         again and resubmit against that"
    )]
    SpecChanged { id: GrantId, current: String },
    #[error("expiry {expires_at} is not after {not_after}")]
    ExpiryNotLater {
        expires_at: Timestamp,
        not_after: Timestamp,
    },
    #[error("grant token is malformed")]
    TokenMalformed,
    #[error("grant token is not known")]
    TokenUnknown,
    #[error("stored grant {id} cannot be read")]
    Corrupt {
        id: String,
        #[source]
        source: CorruptGrant,
    },
    #[error("cannot draw random bytes")]
    Random(#[source] getrandom::Error),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Why a stored grant row could not be turned back into a [`Grant`].
#[derive(Debug, thiserror::Error)]
pub enum CorruptGrant {
    #[error("invalid spec")]
    Spec(#[source] serde_json::Error),
    #[error("invalid spec rules")]
    Rules(#[source] InvalidGrant),
    #[error("invalid field")]
    Field(#[source] InvalidGrant),
    #[error("timestamp {0} out of range")]
    Timestamp(i64),
}

impl From<rusqlite::Error> for GrantError {
    fn from(e: rusqlite::Error) -> Self {
        GrantError::Store(StoreError::Sqlite(e))
    }
}

type Clock = Arc<dyn Fn() -> Timestamp + Send + Sync>;

/// Grant operations over the state [`Store`].
#[derive(Clone)]
pub struct GrantStore {
    store: Arc<Store>,
    clock: Clock,
}

const GRANT_COLUMNS: &str = "id, label, spec, created_at, created_by, expires_at, \
                             revoked_at, revoked_by, revoke_reason";

impl GrantStore {
    pub fn new(store: Arc<Store>) -> Self {
        Self {
            store,
            clock: Arc::new(Timestamp::now),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_clock(store: Arc<Store>, clock: Clock) -> Self {
        Self { store, clock }
    }

    fn now(&self) -> Timestamp {
        (self.clock)()
    }

    /// Mint a grant. An expiry, when it has one, must be in the future; it
    /// is stored to the second. The returned token is the only copy.
    pub async fn create(&self, new: NewGrant) -> Result<MintedGrant, GrantError> {
        let now = truncate(self.now());
        let expires_at = new.expires_at.map(truncate);
        if let Some(at) = expires_at
            && at <= now
        {
            return Err(GrantError::ExpiryNotLater {
                expires_at: at,
                not_after: now,
            });
        }
        let token = GrantToken::generate()?;
        let spec_json = spec_text(&new.spec);
        let grant = Grant {
            id: GrantId::generate()?,
            label: new.label,
            spec_hash: spec_sha256(&spec_json),
            spec: new.spec,
            created_at: now,
            created_by: new.created_by,
            expires_at,
            revoked: None,
        };
        let hash = token.sha256_hex();
        let row = grant.clone();
        self.store
            .call(move |c| {
                c.execute(
                    "INSERT INTO grants (id, label, token_sha256, spec, created_at, created_by, \
                     expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        row.id.as_str(),
                        row.label.as_str(),
                        hash,
                        spec_json,
                        row.created_at.as_second(),
                        row.created_by,
                        row.expires_at.map(|t| t.as_second()),
                    ],
                )?;
                Ok::<_, GrantError>(())
            })
            .await?;
        Ok(MintedGrant { grant, token })
    }

    /// Every grant, newest first; inactive (expired or revoked) ones only when
    /// `include_inactive`. A stored row that no longer reads back as a grant
    /// does not hide the others: it is listed in
    /// [`GrantListing::corrupt`] by its id (whatever its status, which cannot
    /// be told), and every readable grant is still returned.
    pub async fn list(&self, include_inactive: bool) -> Result<GrantListing, GrantError> {
        let now = self.now();
        let (all, corrupt) = self
            .store
            .call(|c| {
                let mut stmt = c.prepare(&format!(
                    "SELECT {GRANT_COLUMNS} FROM grants ORDER BY created_at DESC, id"
                ))?;
                // A row whose columns do not even have their stored types is
                // as corrupt as one whose values do not parse; only its id
                // (column 0) is needed to report it.
                let rows = stmt.query_map([], |r| {
                    Ok(RawGrant::from_row(r).map_err(|e| (r.get::<_, String>(0).ok(), e)))
                })?;
                let (mut out, mut corrupt) = (Vec::new(), Vec::new());
                for r in rows {
                    match r? {
                        Ok(raw) => match raw.into_grant() {
                            Ok(g) => out.push(g),
                            Err(GrantError::Corrupt { id, source }) => corrupt.push(CorruptRow {
                                id,
                                error: source.to_string(),
                            }),
                            Err(e) => return Err(e),
                        },
                        Err((id, e)) => corrupt.push(CorruptRow {
                            id: id.unwrap_or_default(),
                            error: e.to_string(),
                        }),
                    }
                }
                Ok::<_, GrantError>((out, corrupt))
            })
            .await?;
        Ok(GrantListing {
            grants: all
                .into_iter()
                .filter(|g| include_inactive || g.status(now) == GrantStatus::Active)
                .collect(),
            corrupt,
        })
    }

    /// Warn, once, about every not-revoked stored grant whose `approval`
    /// sets `not_required` under a former tool name that no longer applies
    /// ([`current_approval_keys`]); called when the server opens the store.
    /// Returns how many drops were logged. A spec that does not parse is
    /// left to the calls that read it, which report it as corrupt.
    pub async fn warn_dropped_approvals(&self) -> Result<usize, GrantError> {
        let specs: Vec<(String, String)> = self
            .store
            .call(|c| {
                let mut stmt = c.prepare("SELECT id, spec FROM grants WHERE revoked_at IS NULL")?;
                let rows = stmt
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok::<_, GrantError>(rows)
            })
            .await?;
        let mut n = 0;
        for (id, text) in specs {
            let Ok(raw) = stored_spec(&text) else {
                continue;
            };
            for d in current_approval_keys(raw.approval).1 {
                d.log(true, Some(&id));
                n += 1;
            }
        }
        Ok(n)
    }

    /// Warn, once, about every rule of a not-revoked stored grant that
    /// lists an exec op ([`EXEC_OPS`]) without `exec_privileged`:
    /// those ops do not reach a privileged container for a tenant, though
    /// the node default would let them. Called when the server opens the
    /// store; returns how many rules were logged. A spec that does not parse
    /// is left to the calls that read it.
    pub async fn warn_exec_privileged(&self) -> Result<usize, GrantError> {
        let specs: Vec<(String, String)> = self
            .store
            .call(|c| {
                let mut stmt = c.prepare("SELECT id, spec FROM grants WHERE revoked_at IS NULL")?;
                let rows = stmt
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok::<_, GrantError>(rows)
            })
            .await?;
        let mut n = 0;
        for (id, text) in specs {
            let Ok(raw) = stored_spec(&text) else {
                continue;
            };
            for (index, rule) in raw.allow.iter().enumerate() {
                if rule.lists_exec() && !rule.exec_privileged {
                    tracing::warn!(
                        grant = %id, rule = index,
                        "grant rule lists an op that runs a command in a container \
                         without exec_privileged: it no longer reaches a \
                         privileged container; set exec_privileged: true on the rule if it must"
                    );
                    n += 1;
                }
            }
        }
        Ok(n)
    }

    /// One grant, whatever its status.
    pub async fn show(&self, id: &GrantId) -> Result<Grant, GrantError> {
        let key = id.clone();
        let found = self
            .store
            .call(move |c| {
                let raw = c
                    .query_row(
                        &format!("SELECT {GRANT_COLUMNS} FROM grants WHERE id = ?1"),
                        [key.as_str()],
                        RawGrant::from_row,
                    )
                    .optional()?;
                raw.map(RawGrant::into_grant).transpose()
            })
            .await?;
        found.ok_or_else(|| GrantError::NotFound { id: id.clone() })
    }

    /// Revoke a grant. Revoking an already revoked grant changes nothing and
    /// returns it as it is, so a retried revocation succeeds.
    pub async fn revoke(
        &self,
        id: &GrantId,
        by: &str,
        reason: Option<&str>,
    ) -> Result<Grant, GrantError> {
        let now = truncate(self.now()).as_second();
        let (key, by, reason) = (id.clone(), by.to_string(), reason.map(str::to_string));
        // Matching no row is either an unknown id or an earlier revocation;
        // the read below tells them apart.
        self.store
            .call(move |c| {
                c.execute(
                    "UPDATE grants SET revoked_at = ?2, revoked_by = ?3, revoke_reason = ?4 \
                     WHERE id = ?1 AND revoked_at IS NULL",
                    params![key.as_str(), now, by, reason],
                )?;
                Ok::<_, GrantError>(())
            })
            .await?;
        self.show(id).await
    }

    /// Move an active grant's expiry later. A revoked or expired grant cannot
    /// be extended, a grant without an expiry has none to move
    /// ([`GrantError::NoExpiry`]), and the new expiry must be after the
    /// current one.
    pub async fn extend(&self, id: &GrantId, expires_at: Timestamp) -> Result<Grant, GrantError> {
        let grant = self.show(id).await?;
        match grant.status(self.now()) {
            GrantStatus::Active => {}
            GrantStatus::Revoked => return Err(GrantError::Revoked { id: id.clone() }),
            GrantStatus::Expired => return Err(GrantError::Expired { id: id.clone() }),
        }
        let Some(current) = grant.expires_at else {
            return Err(GrantError::NoExpiry { id: id.clone() });
        };
        let expires_at = truncate(expires_at);
        if expires_at <= current {
            return Err(GrantError::ExpiryNotLater {
                expires_at,
                not_after: current,
            });
        }
        let (key, old, new) = (id.clone(), current.as_second(), expires_at.as_second());
        // Conditional on the row being unchanged since it was read, so a
        // concurrent revoke is never overwritten into an extension.
        let changed = self
            .store
            .call(move |c| {
                Ok::<_, GrantError>(c.execute(
                    "UPDATE grants SET expires_at = ?3 \
                     WHERE id = ?1 AND expires_at = ?2 AND revoked_at IS NULL",
                    params![key.as_str(), old, new],
                )?)
            })
            .await?;
        let updated = self.show(id).await?;
        if changed == 0 {
            return match updated.status(self.now()) {
                GrantStatus::Revoked => Err(GrantError::Revoked { id: id.clone() }),
                GrantStatus::Expired => Err(GrantError::Expired { id: id.clone() }),
                GrantStatus::Active => match updated.expires_at {
                    Some(not_after) => Err(GrantError::ExpiryNotLater {
                        expires_at,
                        not_after,
                    }),
                    None => Err(GrantError::NoExpiry { id: id.clone() }),
                },
            };
        }
        Ok(updated)
    }

    /// Replace the whole spec of an active grant, keeping its id, token,
    /// label and expiry. The caller names the spec it is replacing by its
    /// hash (`expected`, a [`Grant::spec_hash`]); the replacement is one
    /// conditional `UPDATE`, matched on the stored spec's hash, on the grant
    /// being unrevoked and on it being unexpired, so of two updates against
    /// the same spec only one applies and the other fails with
    /// [`GrantError::SpecChanged`]. The new spec takes effect on the grant's
    /// next request ([`Self::verify`] reads the store every time).
    pub async fn update(
        &self,
        id: &GrantId,
        spec: GrantSpec,
        expected: &SpecHash,
    ) -> Result<GrantUpdate, GrantError> {
        let before = self.show(id).await?;
        let inactive = |g: &Grant, now| match g.status(now) {
            GrantStatus::Active => None,
            GrantStatus::Revoked => Some(GrantError::Revoked { id: id.clone() }),
            GrantStatus::Expired => Some(GrantError::Expired { id: id.clone() }),
        };
        if let Some(e) = inactive(&before, self.now()) {
            return Err(e);
        }
        // `before` is the spec replaced below only if it is the expected one:
        // the update matches on the expected hash, never on this read.
        if before.spec_hash != expected.as_str() {
            return Err(GrantError::SpecChanged {
                id: id.clone(),
                current: before.spec_hash,
            });
        }
        let now = truncate(self.now()).as_second();
        let (key, text, want) = (id.clone(), spec_text(&spec), expected.as_str().to_string());
        let changed = self
            .store
            .call(move |c| {
                Ok::<_, GrantError>(c.execute(
                    "UPDATE grants SET spec = ?2 \
                     WHERE id = ?1 AND sha256_hex(spec) = ?3 \
                       AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?4)",
                    params![key.as_str(), text, want, now],
                )?)
            })
            .await?;
        let after = self.show(id).await?;
        if changed == 0 {
            return Err(
                inactive(&after, self.now()).unwrap_or_else(|| GrantError::SpecChanged {
                    id: id.clone(),
                    current: after.spec_hash.clone(),
                }),
            );
        }
        Ok(GrantUpdate { before, after })
    }

    /// Resolve a presented token to its grant, whatever the grant's status:
    /// a malformed token is [`GrantError::TokenMalformed`], one no grant has
    /// [`GrantError::TokenUnknown`]. Judging the status is the caller's
    /// ([`Grant::status`] at [`Self::now_utc`]); [`Self::verify`] is this
    /// with the status check.
    pub async fn lookup(&self, presented: &str) -> Result<Grant, GrantError> {
        let token = GrantToken::parse(presented)?;
        let hash = token.sha256_hex();
        self.store
            .call(move |c| {
                let raw = c
                    .query_row(
                        &format!("SELECT {GRANT_COLUMNS} FROM grants WHERE token_sha256 = ?1"),
                        [hash],
                        RawGrant::from_row,
                    )
                    .optional()?;
                raw.map(RawGrant::into_grant).transpose()
            })
            .await?
            .ok_or(GrantError::TokenUnknown)
    }

    /// The instant grant statuses are judged at: the store's clock.
    pub fn now_utc(&self) -> Timestamp {
        self.now()
    }

    /// Resolve a presented token to its grant, checking revocation and expiry
    /// now. Only an active grant is returned.
    pub async fn verify(&self, presented: &str) -> Result<Grant, GrantError> {
        let grant = self.lookup(presented).await?;
        match grant.status(self.now()) {
            GrantStatus::Active => Ok(grant),
            GrantStatus::Revoked => Err(GrantError::Revoked { id: grant.id }),
            GrantStatus::Expired => Err(GrantError::Expired { id: grant.id }),
        }
    }
}

fn truncate(t: Timestamp) -> Timestamp {
    Timestamp::from_second(t.as_second()).expect("a whole-second timestamp of a valid time")
}

/// A `grants` row as stored, before validation.
struct RawGrant {
    id: String,
    label: String,
    spec: String,
    created_at: i64,
    created_by: String,
    expires_at: Option<i64>,
    revoked_at: Option<i64>,
    revoked_by: Option<String>,
    revoke_reason: Option<String>,
}

impl RawGrant {
    fn from_row(r: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get(0)?,
            label: r.get(1)?,
            spec: r.get(2)?,
            created_at: r.get(3)?,
            created_by: r.get(4)?,
            expires_at: r.get(5)?,
            revoked_at: r.get(6)?,
            revoked_by: r.get(7)?,
            revoke_reason: r.get(8)?,
        })
    }

    /// Re-validate the row; a row that no longer parses is an error, never a
    /// grant.
    fn into_grant(self) -> Result<Grant, GrantError> {
        let corrupt = |source| GrantError::Corrupt {
            id: self.id.clone(),
            source,
        };
        let time =
            |secs: i64| Timestamp::from_second(secs).map_err(|_| CorruptGrant::Timestamp(secs));
        let id = GrantId::parse(&self.id).map_err(|e| corrupt(CorruptGrant::Field(e)))?;
        let label = GrantLabel::parse(&self.label).map_err(|e| corrupt(CorruptGrant::Field(e)))?;
        let spec = GrantSpec::from_stored(&self.spec).map_err(corrupt)?;
        let created_at = time(self.created_at).map_err(corrupt)?;
        let expires_at = self.expires_at.map(time).transpose().map_err(corrupt)?;
        let revoked = match self.revoked_at {
            Some(at) => Some(Revocation {
                at: time(at).map_err(corrupt)?,
                by: self.revoked_by.clone().unwrap_or_default(),
                reason: self.revoke_reason.clone(),
            }),
            None => None,
        };
        Ok(Grant {
            id,
            label,
            spec,
            spec_hash: spec_sha256(&self.spec),
            created_at,
            created_by: self.created_by.clone(),
            expires_at,
            revoked,
        })
    }
}

// ---------------------------------------------------------------------------
// Plain-language rendering
// ---------------------------------------------------------------------------

/// What `spec` lets a grant do, in plain language: one line per op of each
/// allow rule, naming the op, the tool that performs it and the target the
/// rule covers, then one line per approval override. Rendered from the
/// spec alone, so the operator reviews what the server will enforce rather
/// than a model's paraphrase of it.
///
/// A validated spec holds no op that no tool performs and no op on a target
/// that never covers its tool's kinds ([`GrantSpec::new`] refuses both), so
/// every line names a tool. A path rule listing `dataset.create` covers the
/// mountpoints a create may set, and says so.
pub fn describe(spec: &GrantSpec) -> String {
    let mut lines = Vec::new();
    for (i, rule) in spec.rules().iter().enumerate() {
        let target = describe_target(&rule.target);
        for sel in &rule.ops {
            let n = i + 1;
            let op = match sel {
                OpSel::Op(k) => k,
                OpSel::Class(c) => {
                    lines.push(format!(
                        "Rule {n}: may every op of class `{class}` that can act on {target}: {ops}. \
                         The class is resolved at each call, so an op added to it later is \
                         allowed here too.",
                        class = c.name(),
                        ops = c
                            .members()
                            .filter(|m| check_rule_op(i, &rule.target, m, Check::New).is_ok())
                            .map(|m| format!("`{m}`"))
                            .collect::<Vec<_>>()
                            .join(", "),
                    ));
                    continue;
                }
            };
            let line = match crate::ops::for_op(op.as_str()) {
                Some(e)
                    if matches!(rule.target, Target::Path { .. })
                        && e.also == Some(crate::ops::TargetKind::Mountpoint) =>
                {
                    format!(
                        "Rule {n}: may `{op}` (tool `{tool}`) with a mountpoint among the {target}.",
                        tool = e.tool,
                    )
                }
                Some(e)
                    if matches!(rule.target, Target::Container { .. })
                        && crate::ops::container_scopable(op.as_str()) =>
                {
                    let dependencies = if matches!(
                        op.as_str(),
                        "compose.up" | "compose.start" | "compose.rebuild"
                    ) {
                        ", and only when every container of the dependencies those services \
                         bring up is covered too"
                    } else {
                        ""
                    };
                    format!(
                        "Rule {n}: may `{op}` (tool `{tool}`) on {target}: only a call naming, in \
                         `services`, the compose services of containers such rules cover, never \
                         the whole compose project{dependencies}.",
                        tool = e.tool,
                    )
                }
                Some(e) if op.as_str() == HOST_LOGS_OP => match &rule.target {
                    Target::Node { node } => format!(
                        "Rule {n}: may `{op}` (tool `{tool}`) on node `{node}`: read its host \
                         journal, any unit, from Loki.",
                        tool = e.tool,
                    ),
                    // Unreachable for a validated spec (a node rule only).
                    _ => format!(
                        "Rule {n}: may `{op}` (tool `{tool}`) on {target}.",
                        tool = e.tool
                    ),
                },
                Some(e) => format!(
                    "Rule {n}: may `{op}` (tool `{tool}`) on {target}.",
                    tool = e.tool
                ),
                // Unreachable for a validated spec; said rather than hidden.
                None => format!("Rule {n}: `{op}` is performed by no tool."),
            };
            lines.push(line);
        }
        let n = i + 1;
        if let Some(c) = &rule.compose {
            let services = if c.services.is_empty() {
                String::new()
            } else {
                format!(
                    " (services {})",
                    c.services
                        .iter()
                        .map(ServiceName::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            };
            lines.push(format!(
                "Rule {n}: + compose: {}{services}: what a tenant may use outside its projects \
                 in the compose content of a project the rule covers, whatever ops it lists.",
                describe_fields(&c.fields)
            ));
        }
        if rule.exec_privileged {
            lines.push(format!(
                "Rule {n}: + exec into privileged containers: its `docker.exec`, \
                 `docker.copy_in`, `compose.oneshot` and `compose.job` may reach a privileged \
                 container."
            ));
        }
        for (key, approval) in &rule.approval {
            lines.push(match approval {
                Approval::Required => format!(
                    "Rule {n}: `{key}` is listed as needing the user's approval, so the tool's \
                     flag is advertised to this grant whatever the grant-level setting or the \
                     tool's default; the flag is one per tool, so it applies to every target \
                     the grant has for the tool."
                ),
                Approval::NotRequired => format!(
                    "Rule {n}: `{key}` is listed without the approval flag; the tool is \
                     advertised without it only if no other rule or op of the tool leaves it \
                     required (the stricter setting wins; the flag is one per tool, so it \
                     cannot differ by target)."
                ),
                Approval::Propose => format!(
                    "Rule {n}: `{key}` is propose-only: the grant may not call it directly, it \
                     may only propose it through `homelab_propose`, and the owner's approval \
                     of the proposal runs it. No approval flag is advertised for it."
                ),
            });
        }
    }
    for (i, rule) in spec.deny.iter().enumerate() {
        let n = i + 1;
        let ops = if rule.ops.is_empty() {
            "every op".to_string()
        } else {
            rule.ops
                .iter()
                .map(|o| format!("`{o}`"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        lines.push(format!(
            "Deny {n}: refuses {ops} on {target}, whatever an allow rule says. A deny always \
             wins; the refusal is the same `forbidden_by_grant` as for anything outside the grant.",
            target = describe_target(&rule.target),
        ));
    }
    for (tool, approval) in &spec.approval {
        lines.push(match approval {
            Approval::Required => format!(
                "Approval: `{tool}` is listed to this grant as needing the user's approval, so \
                 the client asks before every call, whatever the tool's default."
            ),
            Approval::NotRequired => format!(
                "Approval: `{tool}` is listed to this grant without the approval flag, so the \
                 client runs it without asking, whatever the tool's default."
            ),
            Approval::Propose => format!(
                "Approval: `{tool}` is propose-only for this grant: it may not call the tool \
                 directly, only propose it through `homelab_propose`, and the owner's approval \
                 of the proposal runs it."
            ),
        });
    }
    lines.join("\n")
}

/// The op of `homelab_logs` reading a node's host journal: a node rule only
/// ([`crate::ops::ToolOps::op_kinds`]).
const HOST_LOGS_OP: &str = "logs.host_read";

fn describe_target(target: &Target) -> String {
    match target {
        Target::Project {
            node,
            project,
            root: None,
        } => format!(
            "compose project `{project}` on node `{node}`, its containers and the paths inside \
             its directory"
        ),
        Target::Project {
            node,
            project,
            root: Some(root),
        } => format!(
            "compose project `{project}` in policy root `{root}` on node `{node}` (before it \
             exists included), its containers and the paths of its directory in that root"
        ),
        Target::Root { node, root } => format!(
            "every compose project in policy root `{root}` on node `{node}` (projects created \
             later included), their containers and the paths inside their directories"
        ),
        Target::Container { node, container } => {
            format!("container `{container}` on node `{node}`")
        }
        Target::Path {
            node,
            project: Some(project),
            path,
        } => format!(
            "paths at or beneath `{path}` on node `{node}`, within compose project `{project}`"
        ),
        Target::Path {
            node,
            project: None,
            path,
        } => format!("paths at or beneath `{path}` on node `{node}`"),
        Target::Dataset { node, prefix } => {
            format!("ZFS dataset `{prefix}` on node `{node}` and its descendants")
        }
        Target::Node { node } => {
            format!("everything on node `{node}`, every dataset included (nothing of its k3s)")
        }
        Target::Namespace { node, namespace } => format!(
            "k3s namespace `{namespace}` on node `{node}`: its pods, workloads and jobs, and the \
             applications with objects in this grant's namespaces alone"
        ),
        Target::Global {} => {
            "what is tied to no node (changelog, infra issues, its own status report)".to_string()
        }
    }
}

fn describe_kind(kind: crate::ops::TargetKind) -> &'static str {
    use crate::ops::TargetKind as K;
    match kind {
        K::Project => "a compose project",
        K::Container => "a container",
        K::Path => "a path",
        K::Dataset => "a ZFS dataset",
        K::Mountpoint => "a mountpoint",
        K::Node => "a node",
        K::Namespace => "a k3s namespace",
        K::Global => "nothing node-side",
    }
}

fn rule_kind_name(target: &Target) -> &'static str {
    match target {
        Target::Project { .. } => "project",
        Target::Root { .. } => "root",
        Target::Container { .. } => "container",
        Target::Path { .. } => "path",
        Target::Dataset { .. } => "dataset",
        Target::Node { .. } => "node",
        Target::Namespace { .. } => "namespace",
        Target::Global {} => "global",
    }
}

/// Whether a rule with `target` can cover anything of `kind`: the
/// kind-level view of [`Target::covers`].
fn rule_kind_covers(target: &Target, kind: crate::ops::TargetKind) -> bool {
    use crate::ops::TargetKind as K;
    match target {
        Target::Global {} => kind == K::Global,
        Target::Node { .. } => !matches!(kind, K::Global | K::Namespace),
        Target::Namespace { .. } => kind == K::Namespace,
        Target::Project { .. } | Target::Root { .. } => {
            matches!(kind, K::Project | K::Container | K::Path)
        }
        Target::Container { .. } => kind == K::Container,
        Target::Path { project, .. } => {
            kind == K::Path || (kind == K::Mountpoint && project.is_none())
        }
        Target::Dataset { .. } => kind == K::Dataset,
    }
}

/// The check [`GrantSpec::new`] applies to the approval overrides of rule
/// `index`: each key is an op the rule lists, or the tool one of those ops
/// belongs to. A key naming anything else would govern nothing, so it is
/// refused rather than kept; so is `propose` on a key that is not a
/// proposable tool or one of its ops ([`InvalidGrant::ProposeNotProposable`]).
fn check_rule_approval(index: usize, rule: &AllowRule) -> Result<(), InvalidGrant> {
    for key in rule.approval.keys() {
        let names_op = rule.ops.iter().any(|o| o.matches(key));
        let names_tool = rule.ops.iter().any(|o| {
            o.op_names()
                .into_iter()
                .any(|op| crate::ops::for_op(op).is_some_and(|e| e.tool == key))
        });
        if !names_op && !names_tool {
            return Err(InvalidGrant::RuleApprovalNotInRule {
                index,
                key: key.clone(),
            });
        }
    }
    for (key, value) in &rule.approval {
        if *value == Approval::Propose && !crate::approval::proposable_key(key) {
            return Err(InvalidGrant::ProposeNotProposable {
                index: Some(index),
                key: key.clone(),
            });
        }
    }
    Ok(())
}

/// The checks every spec gets of rule `index`'s allowance: a `compose`
/// allowance only on a project, root, container or node rule, never empty,
/// without `services` on a container rule; `exec_privileged` only on a rule
/// listing an exec op ([`EXEC_OPS`]). R9 (a bind at or above a projects
/// root) needs the node's policy and is checked when the spec is written
/// (`admin.rs`).
fn check_rule_allowance(index: usize, rule: &AllowRule) -> Result<(), InvalidGrant> {
    if let Some(c) = &rule.compose {
        match &rule.target {
            Target::Project { .. } | Target::Root { .. } | Target::Node { .. } => {}
            Target::Container { .. } if c.services.is_empty() => {}
            Target::Container { .. } => {
                return Err(InvalidGrant::AllowanceServicesOnContainer { index });
            }
            t => {
                return Err(InvalidGrant::AllowanceTargetMismatch {
                    index,
                    rule_kind: rule_kind_name(t),
                });
            }
        }
        if c.fields.is_empty() {
            return Err(InvalidGrant::AllowanceEmpty { index });
        }
    }
    if rule.exec_privileged && !rule.lists_exec() {
        return Err(InvalidGrant::ExecPrivilegedUnused { index });
    }
    Ok(())
}

/// The check [`GrantSpec::new`] applies to each `ops` entry of rule `index`:
/// an op key is checked by [`check_rule_op`]; a class must have at least one
/// member that `target` can act on ([`InvalidGrant::ClassCoversNothing`]),
/// and its other members, which the target cannot reach, simply take no
/// effect there. A stored class is not checked: the class can gain a member
/// after the grant is written, and a grant that loaded must keep loading.
fn check_rule_sel(
    index: usize,
    target: &Target,
    sel: &OpSel,
    check: Check,
) -> Result<(), InvalidGrant> {
    match sel {
        OpSel::Op(k) => check_rule_op(index, target, k.as_str(), check),
        OpSel::Class(_) if check == Check::Stored => Ok(()),
        OpSel::Class(c) => {
            if c.members()
                .any(|op| check_rule_op(index, target, op, Check::New).is_ok())
            {
                Ok(())
            } else {
                Err(InvalidGrant::ClassCoversNothing {
                    index,
                    class: c.name().to_string(),
                    rule_kind: rule_kind_name(target),
                })
            }
        }
    }
}

/// The check [`GrantSpec::new`] applies to each op of rule `index`: some
/// tool performs `op`, `target` can cover one of the kinds a call performing
/// `op` resolves to ([`crate::ops::ToolOps::kinds_of`]), and `target` is not a node when the tool refuses a node
/// rule ([`crate::ops::ToolOps::node_rule`]) — the last only with
/// [`Check::New`].
fn check_rule_op(
    index: usize,
    target: &Target,
    op: &str,
    check: Check,
) -> Result<(), InvalidGrant> {
    let Some(e) = crate::ops::for_op(op) else {
        return Err(InvalidGrant::UnknownOp {
            index,
            op: op.to_string(),
        });
    };
    if !e.node_rule && matches!(target, Target::Node { .. }) {
        if check == Check::Stored {
            return Ok(());
        }
        return Err(InvalidGrant::NodeRuleRefused {
            index,
            op: op.to_string(),
            tool: e.tool,
            acts_on: e
                .kinds_of(op)
                .into_iter()
                .map(describe_kind)
                .collect::<Vec<_>>()
                .join(" or "),
        });
    }
    let kinds = e.kinds_of(op);
    if kinds.iter().any(|k| rule_kind_covers(target, *k)) {
        Ok(())
    } else {
        Err(InvalidGrant::OpTargetMismatch {
            index,
            op: op.to_string(),
            tool: e.tool,
            acts_on: describe_kind(kinds.first().copied().unwrap_or(e.target)),
            rule_kind: rule_kind_name(target),
        })
    }
}

// ---------------------------------------------------------------------------
// Spec diff
// ---------------------------------------------------------------------------

/// What changes between two specs: the ops each target gains and loses,
/// and every approval override that differs. Rules are compared by target
/// equality and op, so two rules on one target count as one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SpecDiff {
    /// Per target, the ops `after` allows there that `before` does not.
    pub added: Vec<AllowRule>,
    /// Per target, the ops `before` allows there that `after` does not.
    pub removed: Vec<AllowRule>,
    /// Each tool whose approval override differs.
    pub approval_changes: Vec<ApprovalChange>,
    /// Each rule-level approval override that differs, per target and key
    /// (two rules on one target count as one, stricter setting kept).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rule_approval_changes: Vec<RuleApprovalChange>,
    /// Each target whose allowance differs: its rules' `compose`
    /// allowances and `exec_privileged`, before and after.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allowance_changes: Vec<AllowanceChange>,
    /// The deny rules `after` has that `before` does not.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub deny_added: Vec<DenyRule>,
    /// The deny rules `before` had that `after` does not.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub deny_removed: Vec<DenyRule>,
}

/// What the rules on one target allow beyond their ops: their `compose`
/// allowances, in rule order, and whether any sets `exec_privileged`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct TargetAllowance {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub compose: Vec<ComposeAllowance>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub exec_privileged: bool,
}

/// One target's allowance before and after.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AllowanceChange {
    pub target: Target,
    pub before: TargetAllowance,
    pub after: TargetAllowance,
}

/// `spec`'s allowances grouped by target, in first-appearance order;
/// targets with none are left out.
fn allowance_by_target(spec: &GrantSpec) -> Vec<(&Target, TargetAllowance)> {
    let mut out: Vec<(&Target, TargetAllowance)> = Vec::new();
    for rule in spec
        .allow
        .iter()
        .filter(|r| r.compose.is_some() || r.exec_privileged)
    {
        let i = match out.iter().position(|(t, _)| **t == rule.target) {
            Some(i) => i,
            None => {
                out.push((&rule.target, TargetAllowance::default()));
                out.len() - 1
            }
        };
        let held = &mut out[i].1;
        held.compose.extend(rule.compose.clone());
        held.exec_privileged |= rule.exec_privileged;
    }
    out
}

/// One rule-level approval override before and after; `None` (`null`) for
/// no override on that target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleApprovalChange {
    pub target: Target,
    /// An op key or a tool name, as written in the rule.
    pub key: String,
    pub before: Option<Approval>,
    pub after: Option<Approval>,
}

/// One tool whose advertised approval flag differs between two specs: what
/// the grant's `tools/list` carries, after every rule-level and grant-level
/// override is resolved ([`GrantSpec::advertises_approval`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdvertisedChange {
    pub tool: String,
    /// Whether the tool is advertised with the approval flag before: for a
    /// create, the tool's default.
    pub before: bool,
    pub after: bool,
}

/// Each tool `after` shows its grant whose advertised approval flag differs
/// from `before`'s (from the tool's default when there is no `before`, or
/// the tool was not shown by it). `requires_approval` answers whether a tool
/// carries the flag by default. Unlike [`diff_specs`], which compares the
/// overrides as written, this is the resolved effect a reader of an update
/// cares about.
pub fn advertised_changes(
    before: Option<&GrantSpec>,
    after: &GrantSpec,
    requires_approval: impl Fn(&str) -> bool,
) -> Vec<AdvertisedChange> {
    crate::ops::TOOL_OPS
        .iter()
        .filter(|e| crate::ops::grant_sees(e.tool, after))
        .filter_map(|e| {
            let default = requires_approval(e.tool);
            let before_flag = before
                .filter(|b| crate::ops::grant_sees(e.tool, b))
                .map_or(default, |b| b.advertises_approval(e.tool, default));
            let after_flag = after.advertises_approval(e.tool, default);
            (before_flag != after_flag).then(|| AdvertisedChange {
                tool: e.tool.to_string(),
                before: before_flag,
                after: after_flag,
            })
        })
        .collect()
}

/// One tool's approval override before and after; `None` (`null`) for no
/// override, the tool's default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApprovalChange {
    pub tool: String,
    pub before: Option<Approval>,
    pub after: Option<Approval>,
}

/// The diff from `before` (none, for a spec being created: everything is
/// added) to `after`.
pub fn diff_specs(before: Option<&GrantSpec>, after: &GrantSpec) -> SpecDiff {
    let empty = BTreeMap::new();
    let (b_rules, b_approval) = match before {
        Some(s) => (by_target(s), &s.approval),
        None => (Vec::new(), &empty),
    };
    let a_rules = by_target(after);
    let mut tools: std::collections::BTreeSet<&String> = b_approval.keys().collect();
    tools.extend(after.approval.keys());
    let b_rule_approval = before.map(rule_approval_by_target).unwrap_or_default();
    let a_rule_approval = rule_approval_by_target(after);
    let mut rule_approval_changes = Vec::new();
    let empty_rule = BTreeMap::new();
    let mut targets: Vec<&Target> = a_rule_approval.iter().map(|(t, _)| *t).collect();
    for (t, _) in &b_rule_approval {
        if !targets.contains(t) {
            targets.push(*t);
        }
    }
    for target in targets {
        let find = |side: &Vec<(&Target, BTreeMap<String, Approval>)>| {
            side.iter()
                .find(|(t, _)| *t == target)
                .map(|(_, m)| m.clone())
                .unwrap_or_else(|| empty_rule.clone())
        };
        let (b, a) = (find(&b_rule_approval), find(&a_rule_approval));
        let keys: std::collections::BTreeSet<&String> = b.keys().chain(a.keys()).collect();
        for key in keys {
            let (bv, av) = (b.get(key).copied(), a.get(key).copied());
            if bv != av {
                rule_approval_changes.push(RuleApprovalChange {
                    target: target.clone(),
                    key: key.clone(),
                    before: bv,
                    after: av,
                });
            }
        }
    }
    let b_allow = before.map(allowance_by_target).unwrap_or_default();
    let a_allow = allowance_by_target(after);
    let mut allowance_changes = Vec::new();
    let mut targets: Vec<&Target> = a_allow.iter().map(|(t, _)| *t).collect();
    for (t, _) in &b_allow {
        if !targets.contains(t) {
            targets.push(*t);
        }
    }
    for target in targets {
        let find = |side: &Vec<(&Target, TargetAllowance)>| {
            side.iter()
                .find(|(t, _)| *t == target)
                .map(|(_, a)| a.clone())
                .unwrap_or_default()
        };
        let (b, a) = (find(&b_allow), find(&a_allow));
        if b != a {
            allowance_changes.push(AllowanceChange {
                target: target.clone(),
                before: b,
                after: a,
            });
        }
    }
    let b_deny: &[DenyRule] = before.map_or(&[], |s| &s.deny);
    let a_deny: &[DenyRule] = &after.deny;
    SpecDiff {
        rule_approval_changes,
        allowance_changes,
        deny_added: a_deny
            .iter()
            .filter(|d| !b_deny.contains(d))
            .cloned()
            .collect(),
        deny_removed: b_deny
            .iter()
            .filter(|d| !a_deny.contains(d))
            .cloned()
            .collect(),
        added: ops_missing(&a_rules, &b_rules),
        removed: ops_missing(&b_rules, &a_rules),
        approval_changes: tools
            .into_iter()
            .filter_map(|tool| {
                let (b, a) = (
                    b_approval.get(tool).copied(),
                    after.approval.get(tool).copied(),
                );
                (b != a).then(|| ApprovalChange {
                    tool: tool.clone(),
                    before: b,
                    after: a,
                })
            })
            .collect(),
    }
}

/// `spec`'s ops grouped by target, in first-appearance order, each op once.
fn by_target(spec: &GrantSpec) -> Vec<(&Target, Vec<&OpSel>)> {
    let mut out: Vec<(&Target, Vec<&OpSel>)> = Vec::new();
    for rule in &spec.allow {
        let i = match out.iter().position(|(t, _)| **t == rule.target) {
            Some(i) => i,
            None => {
                out.push((&rule.target, Vec::new()));
                out.len() - 1
            }
        };
        for op in &rule.ops {
            if !out[i].1.contains(&op) {
                out[i].1.push(op);
            }
        }
    }
    out
}

/// `spec`'s rule-level approval overrides grouped by target, in
/// first-appearance order; rules on one target merge with the stricter
/// setting kept ([`stricter`]), as [`GrantSpec::patched`] merges them.
/// Targets with no override are left out.
fn rule_approval_by_target(spec: &GrantSpec) -> Vec<(&Target, BTreeMap<String, Approval>)> {
    let mut out: Vec<(&Target, BTreeMap<String, Approval>)> = Vec::new();
    for rule in spec.allow.iter().filter(|r| !r.approval.is_empty()) {
        match out.iter_mut().find(|(t, _)| **t == rule.target) {
            Some((_, held)) => *held = stricter(held, &rule.approval),
            None => out.push((&rule.target, rule.approval.clone())),
        }
    }
    out
}

/// Per target of `from`, the ops `other` does not list on that target.
fn ops_missing(
    from: &[(&Target, Vec<&OpSel>)],
    other: &[(&Target, Vec<&OpSel>)],
) -> Vec<AllowRule> {
    from.iter()
        .filter_map(|(target, ops)| {
            let there = other.iter().find(|(t, _)| t == target).map(|(_, o)| o);
            let missing: Vec<OpSel> = ops
                .iter()
                .filter(|op| there.is_none_or(|o| !o.contains(op)))
                .map(|op| (*op).clone())
                .collect();
            // A rule's approval and allowance are diffed on their own
            // ([`SpecDiff::rule_approval_changes`],
            // [`SpecDiff::allowance_changes`]), not carried here.
            (!missing.is_empty()).then(|| AllowRule::new(missing, (*target).clone()))
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

/// The version of [`schema`]'s document layout. Its content (the ops, the
/// limits) is fingerprinted by `schema_hash` instead.
pub const SCHEMA_VERSION: u32 = 2;

/// One target of every type, its values placeholders: what [`schema`]
/// describes. A path target here has no project, the form that covers the
/// most kinds.
fn every_target_type() -> Vec<Target> {
    let node = || NodeName("n".into());
    vec![
        Target::Project {
            node: node(),
            project: ProjectName("p".into()),
            root: None,
        },
        Target::Root {
            node: node(),
            root: GrantRoot::parse("r").expect("a valid root name"),
        },
        Target::Container {
            node: node(),
            container: ContainerName("c".into()),
        },
        Target::Path {
            node: node(),
            project: None,
            path: GrantPath("/p".into()),
        },
        Target::Dataset {
            node: node(),
            prefix: DatasetPrefix("pool/d".into()),
        },
        Target::Node { node: node() },
        Target::Namespace {
            node: node(),
            namespace: hlctrl_priv::proto::kube_ops::Namespace::parse("n")
                .expect("a valid namespace"),
        },
        Target::Global {},
    ]
}

/// A target type's fields and what a rule of it covers.
fn target_type_schema(target: &Target) -> serde_json::Value {
    use serde_json::json;
    let node = json!({"type": "name", "required": true, "note": "an inventory node, exactly"});
    match target {
        Target::Project { .. } => json!({
            "fields": {"node": node, "project": {"type": "name", "required": true},
                       "root": {"type": "root", "required": false,
                                "note": "the policy root the project is (or will be) in"}},
            "covers": "the compose project, its containers, and the paths inside its directory; \
                       with root, only the project in that root, and also the paths in the \
                       root under the project's directory name (to create it)",
            "must_exist": "the project runs on the node; with root, the root is a projects \
                           root of the node (projects: true) and the project, if it exists, \
                           is in it",
            "allowance": true,
        }),
        Target::Root { .. } => json!({
            "fields": {"node": node, "root": {"type": "root", "required": true}},
            "covers": "as a project target, for every compose project whose policy root on the \
                       node is this root (projects created later included)",
            "must_exist": "the node's helper policy has this root, with projects: true",
            "allowance": true,
        }),
        Target::Container { .. } => json!({
            "fields": {"node": node, "container": {"type": "name", "required": true}},
            "covers": "that container only: never its project, a sibling container or a path",
            "must_exist": "the container exists on the node",
            "allowance": true,
        }),
        Target::Path { .. } => json!({
            "fields": {"node": node, "project": {"type": "name", "required": false},
                       "path": {"type": "path", "required": true}},
            "covers": "paths at or beneath it on the node (and in its project, if set); \
                       without a project, also mountpoints at or beneath it",
            "must_exist": "the node is in the inventory, and the project (if set) runs on it",
        }),
        Target::Dataset { .. } => json!({
            "fields": {"node": node, "prefix": {"type": "dataset", "required": true}},
            "covers": "that ZFS dataset and its descendants on the node",
            "must_exist": "the node is a ZFS node and its helper lists the dataset",
        }),
        Target::Node { .. } => json!({
            "fields": {"node": node},
            "covers": "every target on the node, every dataset included; nothing of its k3s",
            "must_exist": "the node is in the inventory",
            "allowance": true,
        }),
        Target::Namespace { .. } => json!({
            "fields": {"node": node, "namespace": {"type": "name", "required": true}},
            "covers": "the pods, workloads and jobs of that k3s namespace; an application \
                       (a directory of the node's manifests) when every namespace it has \
                       objects in is named by a rule listing the op",
            "must_exist": "the node runs k3s (kubernetes: true in the inventory)",
        }),
        Target::Global {} => json!({
            "fields": {},
            "covers": "what is tied to no node (changelog, infra issues, the grant's own \
                       status report)",
            "must_exist": "nothing",
        }),
    }
}

fn kind_name(kind: crate::ops::TargetKind) -> &'static str {
    use crate::ops::TargetKind as K;
    match kind {
        K::Project => "project",
        K::Container => "container",
        K::Path => "path",
        K::Dataset => "dataset",
        K::Mountpoint => "mountpoint",
        K::Node => "node",
        K::Namespace => "namespace",
        K::Global => "global",
    }
}

/// The grant spec schema, built from the code that validates specs: every
/// target type with its fields, every grantable op with its tool and the
/// target types a rule listing it may name, and the constraints and
/// refusal codes. `requires_approval` answers whether a tool is advertised
/// with the approval flag by default; `max_ttl_minutes` is the longest
/// lifetime a grant may be created with. `schema_hash` is the SHA-256 of
/// the document's JSON without it, so it changes exactly when the content
/// does.
pub fn schema(requires_approval: impl Fn(&str) -> bool, max_ttl_minutes: u32) -> serde_json::Value {
    use serde_json::json;
    let types = every_target_type();
    let target_types: serde_json::Map<String, serde_json::Value> = types
        .iter()
        .map(|t| (rule_kind_name(t).to_string(), target_type_schema(t)))
        .collect();
    let ops: Vec<serde_json::Value> = crate::ops::TOOL_OPS
        .iter()
        .filter(|e| e.grantable)
        .flat_map(|e| e.grantable_ops().map(move |op| (e, op)))
        .map(|(e, op)| {
            let kinds = e.kinds_of(op);
            let accepted: Vec<&str> = types
                .iter()
                .filter(|t| check_rule_op(0, t, op, Check::New).is_ok())
                .map(rule_kind_name)
                .collect();
            json!({
                "op": op,
                "tool": e.tool,
                "acts_on": kinds.iter().map(|k| kind_name(*k)).collect::<Vec<_>>(),
                "target_types": accepted,
                "node_rule": e.node_rule,
                "approval_default":
                    if requires_approval(e.tool) { Approval::Required } else { Approval::NotRequired },
                "every_grant": e.every_grant,
                "grant_only": e.grant_only,
            })
        })
        .collect();
    let op_classes: Vec<serde_json::Value> = OpClass::ALL
        .iter()
        .map(|c| {
            json!({
                "class": c.name(),
                "members": c.members().collect::<Vec<_>>(),
            })
        })
        .collect();
    let compose_fields: serde_json::Map<String, serde_json::Value> = allowance::FIELD_DOCS
        .iter()
        .map(|(k, v)| ((*k).to_string(), json!(v)))
        .collect();
    let mut doc = json!({
        "schema_version": SCHEMA_VERSION,
        "spec": {
            "allow": "array of rules {ops: [op or class], target: target}; at least one \
                      rule, each with at least one op or class; every op must accept the \
                      rule's target type (ops[].target_types), and a class must have at \
                      least one member that does (class_covers_nothing). A class (`@read`, \
                      see op_classes) is resolved at every call, so an op added to it \
                      reaches every grant that lists it",
            "deny": "optional array of deny rules {ops?: [op or class], target: target}, \
                     evaluated after the allow rules; a deny always wins. `ops` omitted or \
                     empty refuses every op. The target is a node, project, root, \
                     container, path or dataset (a global target is refused, \
                     deny_target_global); it is not checked to exist, so a deny may name \
                     what does not exist yet. A refused call is the same \
                     forbidden_by_grant as any call outside the grant; the deny is named \
                     only in the audit log. A deny refuses a call whose resolved target it \
                     covers: node-level reads (host journal, docker usage, locks, helper \
                     status) are refused only by a node deny; a project's own description, \
                     service list and `which` detail only by a project deny; a path deny \
                     drops a dataset mounted beneath it from dataset listings but does not \
                     refuse other dataset ops (pair it with a dataset deny); and no deny \
                     refuses a global op (changelog, infra issues): withhold those by not \
                     granting them",
            "approval": "optional map tool -> approval value; every key a tool this grant can \
                         call (some rule lists one of the tool's ops). The value `propose` \
                         means the grant may only propose the tool's ops through \
                         homelab_propose and never call them directly; the owner's approval \
                         of the proposal runs them. It advertises no approval flag",
            "rule_approval": "optional `approval` map on a rule: key an op the rule lists or \
                              a tool one of its ops belongs to (anything else is refused, \
                              rule_approval_not_in_rule), value an approval value. Resolved \
                              per op: the rule's op entry, its tool entry, the grant-level \
                              entry, the tool's default. The flag is one per tool, so a tool \
                              is advertised with it when any rule resolves it as required \
                              (the stricter wins); it cannot differ by target. The value \
                              `propose` (stricter than required) means the grant may only \
                              propose the op through homelab_propose, never call it directly",
            "compose": "optional object on a rule whose target type has allowance: true \
                        (allowance_target_mismatch otherwise): what a tenant may use outside \
                        its projects in the compose content of a project the rule covers, \
                        whatever ops the rule lists. Its keys are compose_fields, every one \
                        optional, plus `services`: compose service names the fields apply to \
                        (omitted: every service; refused on a container rule, whose service is \
                        its container's, allowance_services_on_container). It must allow \
                        something (allowance_empty). A binds source at or above a projects \
                        root of the node needs secret_mounts (secret_mounts_required). The \
                        server's shared set (server.yaml shared) is added to every tenant's \
                        allowance on its node",
            "exec_privileged": "optional bool on a rule listing docker.exec, docker.copy_in, \
                                compose.oneshot, compose.job, kube.exec, kube.copy_in, \
                                kube.job or kube.build (exec_privileged_unused otherwise): those ops may reach a privileged container. \
                                Default false",
        },
        "compose_fields": compose_fields,
        "patch": {
            "remove_rules": "array of targets; every rule whose target equals one is removed; \
                             a target matching no rule is refused (patch_rule_not_found). \
                             Applied first",
            "add_rules": "array of rules; ops on a target an existing rule names join that \
                          rule (its rule-level approval merged: the stricter setting is \
                          kept where both set a key, a key only the patch sets is added as \
                          written; its compose allowance unioned field by field, \
                          exec_privileged OR-ed; a rule whose compose names other services \
                          is appended as its own rule), any other rule is appended. To replace an entry the \
                          rule already has with a looser one, remove_rules the target and \
                          add_rules it again",
            "remove_approval": "array of tools whose override is removed; one the spec does \
                                not set is refused (patch_approval_not_found)",
            "set_approval": "map tool -> approval value, applied last; a tool also in \
                             remove_approval is refused (patch_approval_conflict)",
            "remove_deny": "array of targets; every deny rule whose target equals one is \
                            removed; a target matching no deny rule is refused \
                            (patch_deny_not_found)",
            "add_deny": "array of deny rules, appended (one already present is kept once), \
                         after remove_deny",
            "result": "the patched spec is checked exactly as a whole spec",
        },
        "op_classes": op_classes,
        "target_types": target_types,
        "values": {
            "name": {
                "max_len": MAX_NAME_LEN,
                "rules": "non-empty, no '/', whitespace or control character, no leading '-'",
                "used_by": ["node", "project", "container"],
            },
            "root": {"pattern": "^[a-z][a-z0-9_-]{0,31}$"},
            "path": {
                "max_len": MAX_PATH_LEN,
                "rules": "absolute, in normal form: no empty, '.' or '..' component, no \
                          trailing '/', not '/' itself, no control character; matched \
                          component-wise",
            },
            "dataset": {
                "rules": "a canonical ZFS dataset name: relative, '/'-separated, no empty, \
                          '.' or '..' component, no leading or trailing '/', no component \
                          starting with '-'; matched component-wise with descendants",
            },
            "op": {"pattern": "^[a-z0-9_]+\\.[a-z0-9_]+$"},
            "op_or_class": {"pattern": "^([a-z0-9_]+\\.[a-z0-9_]+|@[a-z0-9_]+)$"},
        },
        "ops": ops,
        "constraints": {
            "names_exact": "every name is exact; an allow rule's names are checked to \
                            exist when the spec is written, a deny rule's are not; wildcard \
                            characters are refused, never expanded",
            "wildcard_characters": ["*", "?", "["],
            "ungrantable_ops": UNGRANTABLE_OPS,
            "ungrantable_categories": UNGRANTABLE_CATEGORIES,
            "label": {
                "min_chars": 1,
                "max_chars": MAX_LABEL_LEN,
                "rules": "no control character, no leading or trailing whitespace",
            },
            "lifetime": {
                "ttl_minutes": {"min": 1, "max": max_ttl_minutes},
                "no_expiry": "true: the grant has no expiry and lasts until it is revoked",
                "rule": "give exactly one of ttl_minutes and no_expiry: true",
            },
            "approval_values": [Approval::Required, Approval::NotRequired, Approval::Propose],
            "refusal_codes": REFUSAL_CODES,
        },
    });
    let hash = hex::encode(Sha256::digest(doc.to_string().as_bytes()));
    doc["schema_hash"] = json!(hash);
    doc
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use jiff::SignedDuration as Duration;
    use serde_json::json;

    struct Fixture {
        _dir: tempfile::TempDir,
        store: Arc<Store>,
        grants: GrantStore,
        now: Arc<Mutex<Timestamp>>,
    }

    impl Fixture {
        async fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let store = Arc::new(Store::open(dir.path()).await.unwrap());
            let now = Arc::new(Mutex::new(Timestamp::from_second(1_800_000_000).unwrap()));
            let clock_now = Arc::clone(&now);
            let grants = GrantStore::with_clock(
                Arc::clone(&store),
                Arc::new(move || *clock_now.lock().unwrap()),
            );
            Self {
                _dir: dir,
                store,
                grants,
                now,
            }
        }

        fn now(&self) -> Timestamp {
            *self.now.lock().unwrap()
        }

        fn advance(&self, by: Duration) {
            *self.now.lock().unwrap() += by;
        }

        async fn mint(&self, ttl: Duration) -> MintedGrant {
            self.grants
                .create(NewGrant {
                    label: GrantLabel::parse("sandbox jellyfin-fix").unwrap(),
                    spec: sample_spec(),
                    expires_at: Some(self.now() + ttl),
                    created_by: "operator".into(),
                })
                .await
                .unwrap()
        }
    }

    pub(super) fn sample_spec() -> GrantSpec {
        serde_json::from_value(json!({
            "allow": [
                {"ops": ["compose.restart", "file.read"],
                 "target": {"type": "project", "node": "box4", "project": "jellyfin"}},
                {"ops": ["file.edit"],
                 "target": {"type": "path", "node": "box4", "path": "/tank/docker/jellyfin"}},
                {"ops": ["logs.read"],
                 "target": {"type": "container", "node": "box4", "container": "jellyfin"}},
                {"ops": ["dataset.list"], "target": {"type": "node", "node": "box4"}},
                {"ops": ["changelog.list"], "target": {"type": "global"}}
            ]
        }))
        .unwrap()
    }

    pub(super) fn spec_err(v: serde_json::Value) -> String {
        serde_json::from_value::<GrantSpec>(v)
            .unwrap_err()
            .to_string()
    }

    #[tokio::test]
    async fn only_the_token_hash_is_stored() {
        let f = Fixture::new().await;
        let minted = f.mint(Duration::from_hours(1)).await;
        let token = minted.token.expose().to_string();

        assert!(token.starts_with(TOKEN_PREFIX));
        assert_eq!(token.len(), TOKEN_PREFIX.len() + 64);
        assert!(!format!("{:?}", minted.token).contains(&token));

        let stored: Vec<String> = f
            .store
            .call(|c| {
                let mut stmt = c.prepare("SELECT * FROM grants")?;
                let n = stmt.column_count();
                let rows = stmt.query_map([], |r| {
                    let mut cols = Vec::new();
                    for i in 0..n {
                        let v: rusqlite::types::Value = r.get(i)?;
                        cols.push(format!("{v:?}"));
                    }
                    Ok(cols.join("|"))
                })?;
                Ok::<_, GrantError>(rows.collect::<Result<_, _>>()?)
            })
            .await
            .unwrap();
        assert_eq!(stored.len(), 1);
        let hex_part = &token[TOKEN_PREFIX.len()..];
        assert!(!stored[0].contains(hex_part), "token stored: {}", stored[0]);
        assert!(stored[0].contains(&minted.token.sha256_hex()));

        // Nothing returned by list or show carries the token or its hash.
        let listed = serde_json::to_string(&f.grants.list(true).await.unwrap().grants).unwrap();
        let shown = serde_json::to_string(&f.grants.show(&minted.grant.id).await.unwrap()).unwrap();
        for out in [listed, shown] {
            assert!(!out.contains(hex_part));
            assert!(!out.contains(&minted.token.sha256_hex()));
        }

        let verified = f.grants.verify(&token).await.unwrap();
        assert_eq!(verified, minted.grant);
        assert_eq!(verified.spec, sample_spec());
    }

    #[tokio::test]
    async fn unknown_and_malformed_tokens_are_rejected() {
        let f = Fixture::new().await;
        let minted = f.mint(Duration::from_hours(1)).await;
        let other = format!("{TOKEN_PREFIX}{}", "0".repeat(64));
        assert!(matches!(
            f.grants.verify(&other).await,
            Err(GrantError::TokenUnknown)
        ));
        let token = minted.token.expose();
        for bad in [
            "",
            "hlg_",
            &token[..token.len() - 1],
            &token.to_uppercase(),
            &format!("{token} "),
            &token.replacen("hlg_", "hlx_", 1),
        ] {
            assert!(
                matches!(f.grants.verify(bad).await, Err(GrantError::TokenMalformed)),
                "{bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn expiry_is_checked_on_every_verify() {
        let f = Fixture::new().await;
        let minted = f.mint(Duration::from_mins(10)).await;
        let token = minted.token.expose();
        f.grants.verify(token).await.unwrap();

        f.advance(Duration::from_mins(10) - Duration::from_secs(1));
        f.grants.verify(token).await.unwrap();

        f.advance(Duration::from_secs(1));
        assert!(matches!(
            f.grants.verify(token).await,
            Err(GrantError::Expired { id }) if id == minted.grant.id
        ));
        assert!(f.grants.list(false).await.unwrap().grants.is_empty());
        assert_eq!(f.grants.list(true).await.unwrap().grants.len(), 1);
    }

    #[tokio::test]
    async fn create_refuses_a_past_expiry() {
        let f = Fixture::new().await;
        let err = f
            .grants
            .create(NewGrant {
                label: GrantLabel::parse("x").unwrap(),
                spec: sample_spec(),
                expires_at: Some(f.now()),
                created_by: "operator".into(),
            })
            .await
            .unwrap_err();
        assert!(matches!(err, GrantError::ExpiryNotLater { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn revocation_is_checked_and_idempotent() {
        let f = Fixture::new().await;
        let minted = f.mint(Duration::from_hours(1)).await;
        let id = &minted.grant.id;

        let revoked = f
            .grants
            .revoke(id, "operator", Some("task done"))
            .await
            .unwrap();
        let rec = revoked.revoked.clone().unwrap();
        assert_eq!(rec.by, "operator");
        assert_eq!(rec.reason.as_deref(), Some("task done"));
        assert_eq!(revoked.status(f.now()), GrantStatus::Revoked);
        assert!(matches!(
            f.grants.verify(minted.token.expose()).await,
            Err(GrantError::Revoked { .. })
        ));

        // A second revoke keeps the first record.
        f.advance(Duration::from_mins(1));
        let again = f.grants.revoke(id, "someone", None).await.unwrap();
        assert_eq!(again.revoked, Some(rec));

        let missing = GrantId::parse("grt_0000000000000000").unwrap();
        assert!(matches!(
            f.grants.revoke(&missing, "operator", None).await,
            Err(GrantError::NotFound { .. })
        ));
    }

    #[tokio::test]
    async fn extend_moves_expiry_of_active_grants_only() {
        let f = Fixture::new().await;
        let minted = f.mint(Duration::from_mins(10)).await;
        let id = &minted.grant.id;
        let token = minted.token.expose();

        // Not later than the current expiry.
        assert!(matches!(
            f.grants.extend(id, minted.grant.expires_at.unwrap()).await,
            Err(GrantError::ExpiryNotLater { .. })
        ));

        let later = minted.grant.expires_at.unwrap() + Duration::from_hours(1);
        let extended = f.grants.extend(id, later).await.unwrap();
        assert_eq!(extended.expires_at, Some(later));

        // Past the original expiry, the token still verifies.
        f.advance(Duration::from_mins(30));
        f.grants.verify(token).await.unwrap();

        // An expired grant cannot be revived.
        f.advance(Duration::from_hours(1));
        assert!(matches!(
            f.grants.extend(id, later + Duration::from_hours(1)).await,
            Err(GrantError::Expired { .. })
        ));

        // Nor can a revoked one.
        let other = f.mint(Duration::from_hours(1)).await;
        f.grants
            .revoke(&other.grant.id, "operator", None)
            .await
            .unwrap();
        assert!(matches!(
            f.grants
                .extend(&other.grant.id, f.now() + Duration::from_hours(5))
                .await,
            Err(GrantError::Revoked { .. })
        ));
    }

    /// A grant created without an expiry verifies however far the clock
    /// moves, is listed as active, cannot be extended, can be updated, and
    /// ends only when revoked.
    #[tokio::test]
    async fn a_grant_without_expiry_lasts_until_revoked() {
        let f = Fixture::new().await;
        let minted = f
            .grants
            .create(NewGrant {
                label: GrantLabel::parse("long-lived").unwrap(),
                spec: sample_spec(),
                expires_at: None,
                created_by: "operator".into(),
            })
            .await
            .unwrap();
        let id = &minted.grant.id;
        let token = minted.token.expose();
        assert_eq!(minted.grant.expires_at, None);
        let wire = serde_json::to_value(&minted.grant).unwrap();
        assert_eq!(wire["expires_at"], serde_json::Value::Null);
        assert_eq!(f.grants.show(id).await.unwrap().expires_at, None);

        f.advance(Duration::from_hours(24 * 365 * 200));
        let verified = f.grants.verify(token).await.unwrap();
        assert_eq!(verified.status(f.now()), GrantStatus::Active);
        assert_eq!(f.grants.list(false).await.unwrap().grants.len(), 1);

        assert!(matches!(
            f.grants.extend(id, f.now() + Duration::from_hours(1)).await,
            Err(GrantError::NoExpiry { id: got }) if &got == id
        ));
        let updated = f
            .grants
            .update(id, widened_spec(), &hash_of(&minted.grant))
            .await
            .unwrap();
        assert_eq!(updated.after.expires_at, None);

        f.grants.revoke(id, "operator", None).await.unwrap();
        assert!(matches!(
            f.grants.verify(token).await,
            Err(GrantError::Revoked { .. })
        ));
        assert!(f.grants.list(false).await.unwrap().grants.is_empty());
    }

    /// `lookup` finds the grant whatever its status; `verify` is it plus the
    /// status check.
    #[tokio::test]
    async fn lookup_returns_inactive_grants_too() {
        let f = Fixture::new().await;
        let expiring = f.mint(Duration::from_mins(5)).await;
        let revoked = f.mint(Duration::from_hours(1)).await;
        f.grants
            .revoke(&revoked.grant.id, "operator", None)
            .await
            .unwrap();
        f.advance(Duration::from_mins(5));
        for (m, status) in [
            (&expiring, GrantStatus::Expired),
            (&revoked, GrantStatus::Revoked),
        ] {
            let g = f.grants.lookup(m.token.expose()).await.unwrap();
            assert_eq!(g.id, m.grant.id);
            assert_eq!(g.status(f.grants.now_utc()), status);
            assert!(f.grants.verify(m.token.expose()).await.is_err());
        }
        assert!(matches!(
            f.grants.lookup("hlg_nope").await,
            Err(GrantError::TokenMalformed)
        ));
        assert!(matches!(
            f.grants
                .lookup(&format!("{TOKEN_PREFIX}{}", "0".repeat(64)))
                .await,
            Err(GrantError::TokenUnknown)
        ));
    }

    #[test]
    fn wildcards_are_rejected_everywhere() {
        for ch in ['*', '?', '['] {
            let w = format!("jelly{ch}");
            for v in [
                json!({"allow": [{"ops": [format!("compose.{ch}")],
                    "target": {"type": "global"}}]}),
                json!({"allow": [{"ops": ["compose.up"],
                    "target": {"type": "node", "node": w}}]}),
                json!({"allow": [{"ops": ["compose.up"],
                    "target": {"type": "project", "node": "box4", "project": w}}]}),
                json!({"allow": [{"ops": ["logs.read"],
                    "target": {"type": "container", "node": "box4", "container": w}}]}),
                json!({"allow": [{"ops": ["file.read"],
                    "target": {"type": "path", "node": "box4", "path": format!("/srv/{w}")}}]}),
                json!({"allow": [{"ops": ["file.read"],
                    "target": {"type": "path", "node": "box4", "project": w, "path": "/srv"}}]}),
            ] {
                let err = spec_err(v.clone());
                assert!(err.contains("wildcard"), "{v}: {err}");
            }
        }
        assert!(matches!(
            NodeName::parse("at*las"),
            Err(InvalidGrant::Wildcard { ch: '*', .. })
        ));
    }

    #[test]
    fn invalid_specs_fail_closed() {
        // Each rule carries exactly one target; extra keys are refused.
        for v in [
            json!({"allow": []}),
            json!({"allow": [{"ops": [], "target": {"type": "global"}}]}),
            json!({"allow": [{"ops": ["compose.up"]}]}),
            json!({"allow": [{"ops": ["compose.up"], "target": {"type": "global", "node": "box4"}}]}),
            json!({"allow": [{"ops": ["compose.up"],
                "target": {"type": "node", "node": "box4", "project": "x"}}]}),
            json!({"allow": [{"ops": ["compose.up"], "target": {"type": "everything"}}]}),
            json!({"allow": [{"ops": ["compose.up"], "target": {"type": "global"}, "extra": 1}]}),
            json!({"allow": [{"ops": ["compose.up"], "target": {"type": "global"}}], "deny": []}),
            json!({"allow": [{"ops": ["secret.set"], "target": {"type": "global"}}]}),
            json!({"allow": [{"ops": ["grant.create"], "target": {"type": "global"}}]}),
            json!({"allow": [{"ops": ["sandbox.destroy"], "target": {"type": "global"}}]}),
            json!({"allow": [{"ops": ["Compose.up"], "target": {"type": "global"}}]}),
            json!({"allow": [{"ops": ["compose"], "target": {"type": "global"}}]}),
            json!({"allow": [{"ops": ["compose.up"], "target": {"type": "node", "node": ""}}]}),
            json!({"allow": [{"ops": ["compose.up"], "target": {"type": "node", "node": "box4 "}}]}),
            json!({"allow": [{"ops": ["compose.up"], "target": {"type": "node", "node": "-box4"}}]}),
            json!({"allow": [{"ops": ["compose.up"],
                "target": {"type": "project", "node": "box4", "project": "a/b"}}]}),
        ] {
            assert!(
                serde_json::from_value::<GrantSpec>(v.clone()).is_err(),
                "{v}"
            );
        }
        for p in [
            "relative",
            "/",
            "/srv/",
            "/srv//x",
            "/srv/./x",
            "/srv/../etc",
            "/srv/a\nb",
        ] {
            assert!(GrantPath::parse(p).is_err(), "{p:?}");
        }
        assert!(GrantLabel::parse(" padded").is_err());
        assert!(GrantLabel::parse("").is_err());
        assert!(GrantId::parse("grt_xyz").is_err());
    }

    #[test]
    fn spec_roundtrips_through_json() {
        let spec = sample_spec();
        let text = serde_json::to_string(&spec).unwrap();
        assert_eq!(serde_json::from_str::<GrantSpec>(&text).unwrap(), spec);
        // No approval map: none is written, so the stored form is unchanged.
        assert!(!text.contains("approval"), "{text}");

        let with: GrantSpec = serde_json::from_value(json!({
            "allow": sample_spec().rules(),
            "approval": {"homelab_compose": "not_required", "homelab_logs": "required"}
        }))
        .unwrap();
        assert_eq!(
            with.approval("homelab_compose"),
            Some(Approval::NotRequired)
        );
        assert_eq!(with.approval("homelab_logs"), Some(Approval::Required));
        assert_eq!(with.approval("homelab_file_read"), None);
        let text = serde_json::to_string(&with).unwrap();
        assert_eq!(serde_json::from_str::<GrantSpec>(&text).unwrap(), with);
    }

    #[test]
    fn approval_keys_must_be_tools_the_grant_can_call() {
        let rules = sample_spec().rules().to_vec();
        let with = |approval: serde_json::Value| {
            serde_json::from_value::<GrantSpec>(json!({"allow": rules, "approval": approval}))
        };
        with(json!({})).unwrap();
        for (approval, why) in [
            (json!({"homelab_nope": "required"}), "not a tool"),
            // A real tool, but no rule of the spec lists its op.
            (json!({"homelab_compose_remove": "required"}), "cannot call"),
            // Never grantable, whatever the rules say.
            (json!({"homelab_secret_set": "not_required"}), "cannot call"),
            (
                json!({"homelab_grant_create": "not_required"}),
                "cannot call",
            ),
            (json!({"homelab_compose": "maybe"}), "unknown variant"),
            (json!({"homelab_compose": true}), "invalid type"),
        ] {
            let err = with(approval.clone()).unwrap_err().to_string();
            assert!(err.contains(why), "{approval}: {err}");
        }
        assert!(matches!(
            GrantSpec::new(rules.clone())
                .unwrap()
                .with_approval([("homelab_nope".to_string(), Approval::Required)].into()),
            Err(InvalidGrant::UnknownTool { .. })
        ));
        assert!(matches!(
            GrantSpec::new(rules)
                .unwrap()
                .with_approval([("homelab_compose_down".to_string(), Approval::Required)].into()),
            Err(InvalidGrant::ApprovalForHiddenTool { .. })
        ));
    }

    /// A former-name `not_required` that does not cover the merged tool is
    /// returned as dropped (the caller decides how loudly to log it); one
    /// whose former names cover it is applied and not dropped.
    #[test]
    fn a_dropped_former_name_approval_is_reported() {
        let nr = |k: &str| (k.to_string(), Approval::NotRequired);
        // `compose.down` alone does not cover `homelab_compose_remove`.
        let (keys, dropped) = current_approval_keys([nr("homelab_compose_down")].into());
        assert!(keys.is_empty(), "{keys:?}");
        assert_eq!(
            dropped,
            [DroppedApproval {
                former: vec!["homelab_compose_down".to_string()],
                current: "homelab_compose_remove".to_string(),
            }]
        );
        // Both former names of `homelab_docker_usage` cover it: applied.
        let (keys, dropped) =
            current_approval_keys([nr("homelab_docker_df"), nr("homelab_docker_image_ls")].into());
        assert_eq!(
            keys.get("homelab_docker_usage"),
            Some(&Approval::NotRequired)
        );
        assert!(dropped.is_empty(), "{dropped:?}");
    }

    /// At startup every not-revoked stored grant with a dropped override is
    /// counted (and warned about); a revoked one is not.
    #[tokio::test]
    async fn warn_dropped_approvals_scans_the_stored_grants() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).await.unwrap());
        let grants = GrantStore::new(Arc::clone(&store));
        assert_eq!(grants.warn_dropped_approvals().await.unwrap(), 0);
        let stored = r#"{"allow":[{"ops":["compose.down","compose.rm"],"target":{"kind":"node","node":"box4"}}],"approval":{"homelab_compose_down":"not_required"}}"#;
        store
            .call(move |c| {
                for (id, revoked) in [("g1", None), ("g2", Some(1_i64))] {
                    c.execute(
                        "INSERT INTO grants (id, label, token_sha256, spec, created_at, \
                         created_by, revoked_at) VALUES (?1, 'l', ?1, ?2, 0, 'op', ?3)",
                        params![id, stored, revoked],
                    )?;
                }
                Ok::<_, GrantError>(())
            })
            .await
            .unwrap();
        assert_eq!(grants.warn_dropped_approvals().await.unwrap(), 1);
    }

    /// A spec stored with approval keys under former tool names loads, each
    /// key read as the tool that replaced it; two keys that meet on one
    /// tool and disagree resolve to `required`. The stored text is what is
    /// hashed, so its `spec_hash` does not move.
    #[test]
    fn approval_under_former_tool_names_loads_as_the_current_tool() {
        let stored = r#"{"allow":[{"ops":["compose.down","compose.rm","docker.df","docker.image_ls"],"target":{"kind":"node","node":"box4"}}],"approval":{"homelab_compose_down":"not_required","homelab_compose_remove":"required","homelab_docker_df":"not_required","homelab_docker_image_ls":"not_required"}}"#;
        let spec = GrantSpec::from_stored(stored).expect("a spec under former names loads");
        assert_eq!(
            spec.approval("homelab_compose_remove"),
            Some(Approval::Required)
        );
        assert_eq!(
            spec.approval("homelab_docker_usage"),
            Some(Approval::NotRequired)
        );
        assert_eq!(spec.approval("homelab_compose_down"), None);
        assert_eq!(spec.approval("homelab_docker_df"), None);
        // A new spec may name a former tool too; it is stored under the
        // current name.
        let new: GrantSpec = serde_json::from_value(json!({
            "allow": [{"ops": ["changelog.show"], "target": {"type": "global"}}],
            "approval": {"homelab_changelog_show": "required"}
        }))
        .expect("a former name in a new spec");
        assert!(spec_text(&new).contains("\"homelab_changelog_list\":\"required\""));
    }

    /// A `not_required` under a former name never relaxes the merged tool's
    /// other ops: it is dropped unless former names cover every op the
    /// merged tool performs. `required` always carries across.
    #[test]
    fn former_name_not_required_does_not_widen_to_sibling_ops() {
        for (ops, former, current) in [
            (
                json!(["compose.down", "compose.rm", "compose.rmi"]),
                "homelab_compose_down",
                "homelab_compose_remove",
            ),
            (
                json!(["dir.remove", "file.remove"]),
                "homelab_dir_remove",
                "homelab_file_remove",
            ),
            (
                json!(["dataset.inherit", "dataset.set"]),
                "homelab_dataset_inherit",
                "homelab_dataset_set",
            ),
            (
                json!(["docker.df", "docker.image_ls"]),
                "homelab_docker_df",
                "homelab_docker_usage",
            ),
        ] {
            let stored = json!({
                "allow": [{"ops": ops, "target": {"type": "node", "node": "box4"}}],
                "approval": {former: "not_required"}
            })
            .to_string();
            let spec = GrantSpec::from_stored(&stored).expect(former);
            assert_eq!(spec.approval(current), None, "{former} relaxed {current}");
            let stored = json!({
                "allow": [{"ops": ops, "target": {"type": "node", "node": "box4"}}],
                "approval": {former: "required"}
            })
            .to_string();
            let spec = GrantSpec::from_stored(&stored).expect(former);
            assert_eq!(spec.approval(current), Some(Approval::Required), "{former}");
        }
    }

    #[tokio::test]
    async fn approval_is_stored_and_shown_with_the_grant() {
        let f = Fixture::new().await;
        let spec: GrantSpec = serde_json::from_value(json!({
            "allow": sample_spec().rules(),
            "approval": {"homelab_compose": "not_required"}
        }))
        .unwrap();
        let minted = f
            .grants
            .create(NewGrant {
                label: GrantLabel::parse("approval").unwrap(),
                spec: spec.clone(),
                expires_at: Some(f.now() + Duration::from_hours(1)),
                created_by: "operator".into(),
            })
            .await
            .unwrap();
        let shown = f.grants.show(&minted.grant.id).await.unwrap();
        assert_eq!(shown.spec, spec);
        let listed = serde_json::to_value(f.grants.list(false).await.unwrap().grants).unwrap();
        assert_eq!(
            listed[0]["spec"]["approval"],
            json!({"homelab_compose": "not_required"})
        );
        assert_eq!(
            f.grants.verify(minted.token.expose()).await.unwrap().spec,
            spec
        );
    }

    #[test]
    fn paths_match_component_wise() {
        let p = GrantPath::parse("/tank/docker/jellyfin").unwrap();
        assert!(p.covers("/tank/docker/jellyfin"));
        assert!(p.covers("/tank/docker/jellyfin/config.xml"));
        assert!(!p.covers("/tank/docker/jellyfin2"));
        assert!(!p.covers("/tank/docker/jellyfin2/x"));
        assert!(!p.covers("/tank/docker"));
    }

    fn project(node: &str, project: &str) -> OpTarget {
        OpTarget::Project {
            node: node.into(),
            project: project.into(),
            root: None,
        }
    }

    fn path(node: &str, project: &str, p: &str) -> OpTarget {
        OpTarget::Path {
            node: node.into(),
            project: Some(project.into()),
            path: p.into(),
            root: None,
            rel_in_root: None,
        }
    }

    pub(super) fn container(node: &str, project: &str, c: &str) -> OpTarget {
        OpTarget::Container {
            node: node.into(),
            project: project.into(),
            container: c.into(),
            root: None,
        }
    }

    #[test]
    fn allows_checks_op_and_resolved_target_exactly() {
        let spec = sample_spec();
        // The project rule: its project, its containers, paths inside it.
        assert!(spec.allows("compose.restart", &project("box4", "jellyfin")));
        assert!(!spec.allows("compose.restart", &project("box4", "jellyfin2")));
        assert!(!spec.allows("compose.restart", &project("other", "jellyfin")));
        assert!(!spec.allows("compose.up", &project("box4", "jellyfin")));
        assert!(spec.allows(
            "file.read",
            &path("box4", "jellyfin", "/tank/docker/jellyfin/config.xml")
        ));
        assert!(!spec.allows(
            "file.read",
            &path("box4", "jellyfin2", "/tank/docker/jellyfin2/config.xml")
        ));
        // The path rule: component-wise.
        assert!(spec.allows(
            "file.edit",
            &path("box4", "jellyfin", "/tank/docker/jellyfin/config.xml")
        ));
        assert!(!spec.allows(
            "file.edit",
            &path("box4", "jellyfin2", "/tank/docker/jellyfin2/config.xml")
        ));
        // The container rule: that container, not its siblings or project.
        assert!(spec.allows("logs.read", &container("box4", "jellyfin", "jellyfin")));
        assert!(!spec.allows("logs.read", &container("box4", "jellyfin", "jellyfin-db")));
        assert!(!spec.allows("logs.read", &project("box4", "jellyfin")));
        // The node rule: anything on the node, nothing elsewhere.
        assert!(spec.allows(
            "dataset.list",
            &OpTarget::Node {
                node: "box4".into()
            }
        ));
        assert!(!spec.allows(
            "dataset.list",
            &OpTarget::Node {
                node: "box42".into()
            }
        ));
        // The global rule covers only the global target, and nothing else
        // covers it.
        assert!(spec.allows("changelog.list", &OpTarget::Global));
        assert!(!spec.allows("changelog.list", &project("box4", "jellyfin")));
        assert!(!spec.allows("dataset.list", &OpTarget::Global));
    }

    #[test]
    fn a_path_rule_with_a_project_needs_that_project() {
        let spec: GrantSpec = serde_json::from_value(json!({"allow": [
            {"ops": ["file.read"], "target": {"type": "path", "node": "box4",
             "project": "jellyfin", "path": "/tank/docker/jellyfin"}}
        ]}))
        .unwrap();
        assert!(spec.allows(
            "file.read",
            &path("box4", "jellyfin", "/tank/docker/jellyfin/a")
        ));
        assert!(!spec.allows(
            "file.read",
            &path("box4", "other", "/tank/docker/jellyfin/a")
        ));
    }

    #[test]
    fn op_and_node_queries() {
        let spec = sample_spec();
        assert!(spec.has_op("logs.read"));
        assert!(!spec.has_op("compose.up"));
        assert!(spec.nodes_for("dataset.list").contains("box4"));
        assert!(!spec.nodes_for("dataset.list").contains("box42"));
        assert!(!spec.nodes_for("changelog.list").contains("box4"));
    }

    #[tokio::test]
    async fn a_corrupt_row_is_an_error_not_a_grant() {
        let f = Fixture::new().await;
        let minted = f.mint(Duration::from_hours(1)).await;
        let id = minted.grant.id.clone();
        f.store
            .call(move |c| {
                c.execute(
                    "UPDATE grants SET spec = ?2 WHERE id = ?1",
                    params![
                        id.as_str(),
                        r#"{"allow":[{"ops":["*"],"target":{"kind":"global"}}]}"#
                    ],
                )?;
                Ok::<_, GrantError>(())
            })
            .await
            .unwrap();
        assert!(matches!(
            f.grants.verify(minted.token.expose()).await,
            Err(GrantError::Corrupt { .. })
        ));
    }

    /// A stored grant whose node rule lists `docker.exec` (and an approval
    /// override for `homelab_docker_exec`) still loads, so it can be shown,
    /// verified, updated and revoked; that rule authorizes no exec, while its
    /// other ops on the node keep working. A new spec with it is refused.
    #[tokio::test]
    async fn a_stored_node_rule_for_docker_exec_loads_and_authorizes_no_exec() {
        let legacy = r#"{"allow":[{"ops":["docker.exec","logs.read"],"target":{"type":"node","node":"box4"}}],"approval":{"homelab_docker_exec":"not_required"}}"#;
        assert!(matches!(
            serde_json::from_str::<GrantSpec>(legacy),
            Err(e) if e.to_string().contains("a container or a compose project")
        ));

        let f = Fixture::new().await;
        let minted = f.mint(Duration::from_hours(1)).await;
        let id = minted.grant.id.clone();
        let key = id.clone();
        f.store
            .call(move |c| {
                c.execute(
                    "UPDATE grants SET spec = ?2 WHERE id = ?1",
                    params![key.as_str(), legacy],
                )?;
                Ok::<_, GrantError>(())
            })
            .await
            .unwrap();

        let shown = f.grants.show(&id).await.expect("a legacy grant loads");
        let verified = f.grants.verify(minted.token.expose()).await.unwrap();
        for spec in [&shown.spec, &verified.spec] {
            let target = container("box4", "app", "app-1");
            assert!(!spec.allows("docker.exec", &target));
            assert!(!spec.allows("docker.exec", &project("box4", "app")));
            assert!(!spec.has_op("docker.exec"));
            assert!(!crate::ops::grant_sees("homelab_docker_exec", spec));
            assert!(spec.nodes_for("docker.exec").is_empty());
            assert!(spec.allows("logs.read", &target));
        }
        assert!(f.grants.list(true).await.unwrap().corrupt.is_empty());

        let revoked = f.grants.revoke(&id, "op", Some("legacy")).await.unwrap();
        assert!(revoked.revoked.is_some());
    }

    /// Only an op whose `TOOL_OPS` entry refuses a node rule loses one: an
    /// op with no entry keeps it (such a rule never reaches a spec, which
    /// refuses an unknown op, but the default is permissive). A stored node
    /// rule that authorizes nothing names no node; one listing another op
    /// still does.
    #[test]
    fn only_an_entry_refusing_node_rules_drops_one_and_named_nodes_follows() {
        let rule: AllowRule = serde_json::from_value(json!(
            {"ops": ["no_such.op", "docker.exec"], "target": {"type": "node", "node": "box4"}}
        ))
        .unwrap();
        assert!(crate::ops::for_op("no_such.op").is_none());
        assert!(takes_effect(&rule, "no_such.op"));
        assert!(!takes_effect(&rule, "docker.exec"));
        assert!(takes_effect(&rule, "logs.read"));
        let unchecked = GrantSpec {
            allow: vec![rule],
            approval: BTreeMap::new(),
            deny: Vec::new(),
        };
        assert!(unchecked.has_op("no_such.op"));
        assert!(!unchecked.has_op("docker.exec"));

        let only_exec = r#"{"allow":[{"ops":["docker.exec"],"target":{"kind":"node","node":"box4"}},{"ops":["logs.read"],"target":{"kind":"node","node":"box1"}}]}"#;
        let spec = GrantSpec::from_stored(only_exec).expect("a legacy spec loads");
        assert_eq!(spec.named_nodes().into_iter().collect::<Vec<_>>(), ["box1"]);
        let mixed = r#"{"allow":[{"ops":["docker.exec","logs.read"],"target":{"kind":"node","node":"box4"}}]}"#;
        let spec = GrantSpec::from_stored(mixed).expect("a legacy spec loads");
        assert_eq!(spec.named_nodes().into_iter().collect::<Vec<_>>(), ["box4"]);
    }

    /// A row that does not read back as a grant is named in the listing,
    /// never a reason to hide the grants that do.
    #[tokio::test]
    async fn a_corrupt_row_is_listed_by_id_beside_the_valid_ones() {
        let f = Fixture::new().await;
        let good = f.mint(Duration::from_hours(1)).await;
        let bad = f.mint(Duration::from_hours(1)).await;
        let id = bad.grant.id.clone();
        f.store
            .call(move |c| {
                c.execute(
                    "UPDATE grants SET spec = ?2 WHERE id = ?1",
                    params![id.as_str(), "not json"],
                )?;
                Ok::<_, GrantError>(())
            })
            .await
            .unwrap();
        let listing = f.grants.list(true).await.unwrap();
        assert_eq!(
            listing.grants.iter().map(|g| &g.id).collect::<Vec<_>>(),
            [&good.grant.id]
        );
        assert_eq!(listing.corrupt.len(), 1);
        assert_eq!(listing.corrupt[0].id, bad.grant.id.as_str());
        assert!(!listing.corrupt[0].error.is_empty());
    }

    // ---- dataset rules ------------------------------------------------------

    fn dataset(node: &str, d: &str) -> OpTarget {
        OpTarget::Dataset {
            node: node.into(),
            dataset: d.into(),
        }
    }

    #[test]
    fn a_dataset_prefix_matches_whole_components_and_descendants() {
        let p = DatasetPrefix::parse("pool3/test/devbox-a").unwrap();
        assert!(p.covers("pool3/test/devbox-a"));
        assert!(p.covers("pool3/test/devbox-a/data"));
        assert!(p.covers("pool3/test/devbox-a/data/deeper"));
        assert!(!p.covers("pool3/test/devbox-a2"));
        assert!(!p.covers("pool3/test/devbox-a2/data"));
        assert!(!p.covers("pool3/test"));
        assert!(!p.covers("pool3/test/devbox"));
    }

    #[test]
    fn a_dataset_prefix_must_be_an_exact_canonical_name() {
        DatasetPrefix::parse("pool3").unwrap();
        DatasetPrefix::parse("pool3/db:primary").unwrap();
        for ch in ['*', '?', '['] {
            assert!(matches!(
                DatasetPrefix::parse(&format!("pool3/test/devbox{ch}")),
                Err(InvalidGrant::Wildcard { .. })
            ));
        }
        for bad in [
            "",
            "/pool3/test",
            "pool3/test/",
            "pool3//test",
            "pool3/./test",
            "pool3/../etc",
            "pool3/-r",
            "pool3/a@snap",
            "pool3/a\nb",
        ] {
            assert!(DatasetPrefix::parse(bad).is_err(), "{bad:?}");
        }
        assert!(
            serde_json::from_value::<GrantSpec>(json!({"allow": [{"ops": ["dataset.destroy"],
                "target": {"type": "dataset", "node": "box4", "prefix": "pool3/*"}}]}))
            .unwrap_err()
            .to_string()
            .contains("wildcard")
        );
        // A dataset rule takes exactly its two fields.
        assert!(
            serde_json::from_value::<GrantSpec>(json!({"allow": [{"ops": ["dataset.destroy"],
                "target": {"type": "dataset", "node": "box4", "prefix": "pool3/a",
                           "path": "/x"}}]}))
            .is_err()
        );
    }

    #[test]
    fn a_dataset_rule_covers_datasets_on_its_node_only_and_a_node_rule_covers_all() {
        let spec: GrantSpec = serde_json::from_value(json!({"allow": [
            {"ops": ["dataset.destroy", "snapshot.destroy"],
             "target": {"type": "dataset", "node": "box4", "prefix": "pool3/test/devbox-a"}},
            {"ops": ["dataset.list"], "target": {"type": "node", "node": "box4"}}
        ]}))
        .unwrap();
        assert!(spec.allows("dataset.destroy", &dataset("box4", "pool3/test/devbox-a")));
        assert!(spec.allows(
            "snapshot.destroy",
            &dataset("box4", "pool3/test/devbox-a/data")
        ));
        assert!(!spec.allows("dataset.destroy", &dataset("box4", "pool3/test/devbox-a2")));
        assert!(!spec.allows("dataset.destroy", &dataset("other", "pool3/test/devbox-a")));
        assert!(!spec.allows("dataset.set", &dataset("box4", "pool3/test/devbox-a")));
        // A dataset rule covers no node-wide target.
        assert!(!spec.allows(
            "dataset.destroy",
            &OpTarget::Node {
                node: "box4".into()
            }
        ));
        // A node rule covers every dataset on its node.
        assert!(spec.allows("dataset.list", &dataset("box4", "pool3/anything")));
        assert!(spec.nodes_for("dataset.destroy").contains("box4"));
        assert!(!spec.nodes_for("dataset.destroy").contains("other"));
    }

    // ---- update -------------------------------------------------------------

    pub(super) fn widened_spec() -> GrantSpec {
        serde_json::from_value(json!({
            "allow": [
                {"ops": ["compose.restart", "compose.up", "file.read"],
                 "target": {"type": "project", "node": "box4", "project": "jellyfin"}}
            ],
            "approval": {"homelab_compose": "required"}
        }))
        .unwrap()
    }

    fn hash_of(g: &Grant) -> SpecHash {
        SpecHash::parse(&g.spec_hash).unwrap()
    }

    #[tokio::test]
    async fn spec_hash_is_the_sha256_of_the_stored_spec() {
        let f = Fixture::new().await;
        let minted = f.mint(Duration::from_hours(1)).await;
        assert_eq!(
            minted.grant.spec_hash,
            spec_sha256(&serde_json::to_string(&sample_spec()).unwrap())
        );
        let shown = f.grants.show(&minted.grant.id).await.unwrap();
        assert_eq!(shown.spec_hash, minted.grant.spec_hash);
        let wire = serde_json::to_value(&shown).unwrap();
        assert_eq!(wire["spec_hash"], json!(minted.grant.spec_hash));
        for bad in ["", "abc", &"A".repeat(64), &"0".repeat(63)] {
            assert!(SpecHash::parse(bad).is_err(), "{bad:?}");
        }
    }

    /// An update replaces the whole spec in place: same id, same token, the
    /// new spec on the next verify.
    #[tokio::test]
    async fn update_takes_effect_on_the_next_verify_with_the_same_token() {
        let f = Fixture::new().await;
        let minted = f.mint(Duration::from_hours(1)).await;
        let token = minted.token.expose();
        let project = OpTarget::Project {
            node: "box4".into(),
            project: "jellyfin".into(),
            root: None,
        };
        let before = f.grants.verify(token).await.unwrap();
        assert!(!before.spec.allows("compose.up", &project));

        let changed = f
            .grants
            .update(&minted.grant.id, widened_spec(), &hash_of(&minted.grant))
            .await
            .unwrap();
        assert_eq!(changed.before.spec, sample_spec());
        assert_eq!(changed.after.spec, widened_spec());
        assert_ne!(changed.after.spec_hash, changed.before.spec_hash);
        assert_eq!(changed.after.id, minted.grant.id);
        assert_eq!(changed.after.expires_at, minted.grant.expires_at);
        assert_eq!(changed.after.label, minted.grant.label);

        let after = f.grants.verify(token).await.unwrap();
        assert!(after.spec.allows("compose.up", &project));
        assert_eq!(
            after.spec.approval("homelab_compose"),
            Some(Approval::Required)
        );
        // The old rules are gone, not merged.
        assert!(!after.spec.has_op("logs.read"));
    }

    #[tokio::test]
    async fn update_against_a_stale_hash_changes_nothing() {
        let f = Fixture::new().await;
        let minted = f.mint(Duration::from_hours(1)).await;
        let stale = SpecHash::parse(&"0".repeat(64)).unwrap();
        let err = f
            .grants
            .update(&minted.grant.id, widened_spec(), &stale)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, GrantError::SpecChanged { current, .. }
                if *current == minted.grant.spec_hash),
            "{err:?}"
        );
        assert_eq!(
            f.grants.show(&minted.grant.id).await.unwrap().spec,
            sample_spec()
        );

        // Once updated, the original hash is stale too.
        f.grants
            .update(&minted.grant.id, widened_spec(), &hash_of(&minted.grant))
            .await
            .unwrap();
        assert!(matches!(
            f.grants
                .update(&minted.grant.id, sample_spec(), &hash_of(&minted.grant))
                .await,
            Err(GrantError::SpecChanged { .. })
        ));
    }

    /// Two updates against the same spec: exactly one applies.
    #[tokio::test]
    async fn of_two_concurrent_updates_only_one_wins() {
        let f = Fixture::new().await;
        let minted = f.mint(Duration::from_hours(1)).await;
        let expected = hash_of(&minted.grant);
        let narrowed: GrantSpec = serde_json::from_value(json!({"allow": [
            {"ops": ["logs.read"],
             "target": {"type": "container", "node": "box4", "container": "jellyfin"}}
        ]}))
        .unwrap();
        let (a, b) = tokio::join!(
            f.grants.update(&minted.grant.id, widened_spec(), &expected),
            f.grants
                .update(&minted.grant.id, narrowed.clone(), &expected),
        );
        let wins = [a.is_ok(), b.is_ok()];
        assert_eq!(wins.iter().filter(|w| **w).count(), 1, "{a:?} {b:?}");
        let loser = if a.is_ok() { b } else { a };
        assert!(
            matches!(loser, Err(GrantError::SpecChanged { .. })),
            "{loser:?}"
        );
        let stored = f.grants.show(&minted.grant.id).await.unwrap().spec;
        assert!(stored == widened_spec() || stored == narrowed);
    }

    #[tokio::test]
    async fn an_inactive_grant_cannot_be_updated() {
        let f = Fixture::new().await;
        let revoked = f.mint(Duration::from_hours(1)).await;
        f.grants
            .revoke(&revoked.grant.id, "operator", None)
            .await
            .unwrap();
        assert!(matches!(
            f.grants
                .update(&revoked.grant.id, widened_spec(), &hash_of(&revoked.grant))
                .await,
            Err(GrantError::Revoked { .. })
        ));
        let expired = f.mint(Duration::from_mins(5)).await;
        f.advance(Duration::from_mins(5));
        assert!(matches!(
            f.grants
                .update(&expired.grant.id, widened_spec(), &hash_of(&expired.grant))
                .await,
            Err(GrantError::Expired { .. })
        ));
        for g in [&revoked.grant, &expired.grant] {
            assert_eq!(f.grants.show(&g.id).await.unwrap().spec, sample_spec());
        }
        let missing = GrantId::parse("grt_0000000000000000").unwrap();
        assert!(matches!(
            f.grants
                .update(&missing, widened_spec(), &hash_of(&revoked.grant))
                .await,
            Err(GrantError::NotFound { .. })
        ));
    }

    // ---- describe ------------------------------------------------------------

    fn described(spec: serde_json::Value) -> String {
        describe(&serde_json::from_value(spec).expect("spec"))
    }

    #[test]
    fn describe_a_project_rule() {
        assert_eq!(
            described(json!({"allow": [{"ops": ["compose.restart", "logs.read"],
                "target": {"type": "project", "node": "box4", "project": "jellyfin"}}]})),
            "Rule 1: may `compose.restart` (tool `homelab_compose`) on compose project \
             `jellyfin` on node `box4`, its containers and the paths inside its directory.\n\
             Rule 1: may `logs.read` (tool `homelab_logs`) on compose project `jellyfin` on \
             node `box4`, its containers and the paths inside its directory."
        );
    }

    #[test]
    fn describe_a_container_rule() {
        assert_eq!(
            described(json!({"allow": [{"ops": ["logs.read"],
                "target": {"type": "container", "node": "box4", "container": "app"}}]})),
            "Rule 1: may `logs.read` (tool `homelab_logs`) on container `app` on node `box4`."
        );
    }

    /// A compose lifecycle op on a container rule says that it covers only
    /// calls naming the container's service, and for `up` its dependencies.
    #[test]
    fn describe_compose_ops_on_a_container_rule() {
        assert_eq!(
            described(json!({"allow": [{"ops": ["compose.restart", "compose.up"],
                "target": {"type": "container", "node": "box1", "container": "authelia"}}]})),
            "Rule 1: may `compose.restart` (tool `homelab_compose`) on container `authelia` on \
             node `box1`: only a call naming, in `services`, the compose services of \
             containers such rules cover, never the whole compose project.\n\
             Rule 1: may `compose.up` (tool `homelab_compose`) on container `authelia` on node \
             `box1`: only a call naming, in `services`, the compose services of containers \
             such rules cover, never the whole compose project, and only when every container \
             of the dependencies those services bring up is covered too."
        );
    }

    #[test]
    fn describe_path_rules() {
        assert_eq!(
            described(json!({"allow": [
                {"ops": ["file.read"],
                 "target": {"type": "path", "node": "box4", "path": "/srv/app/conf"}},
                {"ops": ["file.edit"],
                 "target": {"type": "path", "node": "box4", "project": "app",
                            "path": "/srv/app/conf"}}]})),
            "Rule 1: may `file.read` (tool `homelab_file_read`) on paths at or beneath \
             `/srv/app/conf` on node `box4`.\n\
             Rule 2: may `file.edit` (tool `homelab_file_edit`) on paths at or beneath \
             `/srv/app/conf` on node `box4`, within compose project `app`."
        );
    }

    #[test]
    fn describe_a_dataset_rule() {
        assert_eq!(
            described(json!({"allow": [{"ops": ["dataset.destroy"],
                "target": {"type": "dataset", "node": "box4", "prefix": "pool3/test/a"}}]})),
            "Rule 1: may `dataset.destroy` (tool `homelab_dataset_destroy`) on ZFS dataset \
             `pool3/test/a` on node `box4` and its descendants."
        );
    }

    #[test]
    fn describe_a_mountpoint_rule() {
        assert_eq!(
            described(json!({"allow": [{"ops": ["dataset.create"],
                "target": {"type": "path", "node": "box4", "path": "/srv/devbox"}}]})),
            "Rule 1: may `dataset.create` (tool `homelab_dataset_create`) with a mountpoint \
             among the paths at or beneath `/srv/devbox` on node `box4`."
        );
    }

    #[test]
    fn describe_a_node_rule() {
        assert_eq!(
            described(json!({"allow": [{"ops": ["docker.df"],
                "target": {"type": "node", "node": "box4"}}]})),
            "Rule 1: may `docker.df` (tool `homelab_docker_usage`) on everything on node \
             `box4`, every dataset included (nothing of its k3s)."
        );
    }

    /// A node rule listing `logs.host_read` reads the node's journal only,
    /// and says so rather than "everything on node".
    #[test]
    fn describe_a_node_rule_for_host_logs() {
        assert_eq!(
            described(json!({"allow": [{"ops": ["logs.host_read"],
                "target": {"type": "node", "node": "box4"}}]})),
            "Rule 1: may `logs.host_read` (tool `homelab_logs`) on node `box4`: read its host \
             journal, any unit, from Loki."
        );
    }

    #[test]
    fn describe_a_global_rule() {
        assert_eq!(
            described(json!({"allow": [{"ops": ["issue.infra_file"],
                "target": {"type": "global"}}]})),
            "Rule 1: may `issue.infra_file` (tool `homelab_infra_issue_file`) on what is tied \
             to no node (changelog, infra issues, its own status report)."
        );
    }

    /// `homelab_logs` narrows its kinds per op: `logs.host_read` (a node's
    /// journal) takes a node rule only, and `logs.read` (a container's logs)
    /// keeps taking a container, project or node rule.
    #[test]
    fn host_logs_take_a_node_rule_only() {
        let parse = |op: &str, target: serde_json::Value| {
            serde_json::from_value::<GrantSpec>(json!({"allow": [{"ops": [op], "target": target}]}))
        };
        for target in [
            json!({"type": "container", "node": "box4", "container": "app"}),
            json!({"type": "project", "node": "box4", "project": "app"}),
            json!({"type": "path", "node": "box4", "path": "/srv"}),
            json!({"type": "global"}),
        ] {
            let e = parse("logs.host_read", target.clone())
                .expect_err("host logs on a narrower rule")
                .to_string();
            assert!(
                e.contains("\"logs.host_read\" (tool homelab_logs) acts on a node")
                    && e.contains("never covers"),
                "{target}: {e}"
            );
        }
        let node = parse("logs.host_read", json!({"type": "node", "node": "box4"}))
            .expect("host logs on a node rule");
        assert!(node.covers_node("logs.host_read", "box4"));
        assert!(!node.covers_node("logs.host_read", "box2"));
        assert!(!node.covers_node("logs.read", "box4"));
        for target in [
            json!({"type": "container", "node": "box4", "container": "app"}),
            json!({"type": "project", "node": "box4", "project": "app"}),
            json!({"type": "node", "node": "box4"}),
        ] {
            parse("logs.read", target.clone()).unwrap_or_else(|e| panic!("{target}: {e}"));
        }
        // A container rule's `logs.read` covers no node-wide target.
        let container = parse(
            "logs.read",
            json!({"type": "container", "node": "box4", "container": "app"}),
        )
        .unwrap();
        assert!(!container.covers_node("logs.read", "box4"));
        assert!(!container.covers_node("logs.host_read", "box4"));
    }

    /// A rule must be able to let something through: an op no tool performs,
    /// or one whose tool acts on what the rule's target kind never covers, is
    /// refused when the spec is read, never stored to grant nothing.
    #[test]
    fn a_rule_that_could_grant_nothing_is_refused() {
        let parse = |v: serde_json::Value| serde_json::from_value::<GrantSpec>(v);
        let e = parse(json!({"allow": [{"ops": ["issue.infra_file", "made.up"],
            "target": {"type": "global"}}]}))
        .unwrap_err()
        .to_string();
        assert!(e.contains("\"made.up\", which no tool performs"), "{e}");
        for (op, target) in [
            (
                "compose.down",
                json!({"type": "container", "node": "box4", "container": "app"}),
            ),
            (
                "secret.list",
                json!({"type": "container", "node": "box4", "container": "app"}),
            ),
            ("changelog.list", json!({"type": "node", "node": "box4"})),
            ("logs.read", json!({"type": "global"})),
            (
                "dataset.destroy",
                json!({"type": "path", "node": "box4", "path": "/srv"}),
            ),
            (
                "dataset.create",
                json!({"type": "path", "node": "box4", "project": "app", "path": "/srv"}),
            ),
        ] {
            let e = parse(json!({"allow": [{"ops": [op], "target": target}]}))
                .expect_err(op)
                .to_string();
            assert!(e.contains("never covers"), "{op}: {e}");
        }
        // The same checks through the constructor, typed.
        let rule = |op: &str| {
            AllowRule::new(
                vec![OpSel::Op(OpKey::parse(op).unwrap())],
                Target::Global {},
            )
        };
        assert!(matches!(
            GrantSpec::new(vec![rule("made.up")]),
            Err(InvalidGrant::UnknownOp { index: 0, .. })
        ));
        assert!(matches!(
            GrantSpec::new(vec![rule("logs.read")]),
            Err(InvalidGrant::OpTargetMismatch { index: 0, .. })
        ));
        assert!(GrantSpec::new(vec![rule("changelog.list")]).is_ok());
    }
    /// The approval key is given under a former tool name and is shown, as
    /// it applies, under the tool that replaced it.
    #[test]
    fn describe_approval_overrides() {
        assert_eq!(
            described(json!({
                "allow": [{"ops": ["compose.down", "logs.read"],
                    "target": {"type": "project", "node": "box4", "project": "app"}}],
                "approval": {"homelab_compose_down": "required",
                             "homelab_logs": "required"}})),
            "Rule 1: may `compose.down` (tool `homelab_compose_remove`) on compose project `app` \
             on node `box4`, its containers and the paths inside its directory.\n\
             Rule 1: may `logs.read` (tool `homelab_logs`) on compose project `app` on node \
             `box4`, its containers and the paths inside its directory.\n\
             Approval: `homelab_compose_remove` is listed to this grant as needing the user's \
             approval, so the client asks before every call, whatever the tool's default.\n\
             Approval: `homelab_logs` is listed to this grant as needing the user's approval, \
             so the client asks before every call, whatever the tool's default."
        );
    }
}

#[cfg(test)]
mod root_tests {
    use super::*;
    use std::sync::Mutex;

    use serde_json::json;

    fn root_spec(ops: &[&str], node: &str, root: &str) -> Result<GrantSpec, serde_json::Error> {
        serde_json::from_value(json!({"allow": [{"ops": ops,
            "target": {"type": "root", "node": node, "root": root}}]}))
    }

    fn project(node: &str, project: &str, root: Option<&str>) -> OpTarget {
        OpTarget::Project {
            node: node.into(),
            project: project.into(),
            root: root.map(str::to_string),
        }
    }

    fn container(node: &str, root: Option<&str>) -> OpTarget {
        OpTarget::Container {
            node: node.into(),
            project: "web".into(),
            container: "web-app-1".into(),
            root: root.map(str::to_string),
        }
    }

    fn path(node: &str, root: Option<&str>) -> OpTarget {
        OpTarget::Path {
            node: node.into(),
            project: Some("web".into()),
            path: "/srv/docker/web/compose.yaml".into(),
            root: root.map(str::to_string),
            rel_in_root: None,
        }
    }

    /// A root rule covers the projects, containers and paths whose resolved
    /// root is its own on its node, and nothing else: not another root,
    /// another node, an unknown root, a dataset, a mountpoint, the node or
    /// the global scope.
    #[test]
    fn a_root_rule_covers_what_a_project_rule_would_in_its_root() {
        let spec = root_spec(
            &["compose.restart", "logs.read", "file.read"],
            "box4",
            "docker",
        )
        .unwrap();
        assert!(spec.allows("compose.restart", &project("box4", "web", Some("docker"))));
        assert!(spec.allows(
            "compose.restart",
            &project("box4", "new-later", Some("docker"))
        ));
        assert!(spec.allows("logs.read", &container("box4", Some("docker"))));
        assert!(spec.allows("file.read", &path("box4", Some("docker"))));
        assert!(!spec.allows("compose.restart", &project("box4", "web", Some("apps"))));
        assert!(!spec.allows("compose.restart", &project("box4", "web", None)));
        assert!(!spec.allows("compose.restart", &project("box1", "web", Some("docker"))));
        assert!(!spec.allows("logs.read", &container("box4", None)));
        assert!(!spec.allows("file.read", &path("box1", Some("docker"))));
        assert!(!spec.allows("compose.up", &project("box4", "web", Some("docker"))));
        let others = [
            OpTarget::Dataset {
                node: "box4".into(),
                dataset: "tank/docker".into(),
            },
            OpTarget::Mountpoint {
                node: "box4".into(),
                path: "/srv/docker".into(),
            },
            OpTarget::Node {
                node: "box4".into(),
            },
            OpTarget::Global,
        ];
        for t in &others {
            assert!(!spec.rules()[0].target.covers(t), "{t}");
        }
        assert_eq!(spec.rules()[0].target.node(), Some("box4"));
    }

    /// A path in no project (reached through a policy root): a root rule
    /// for its root and a path rule not tied to a project cover it; a
    /// project rule, a project-tied path rule and another root's rule do
    /// not.
    #[test]
    fn a_path_in_no_project_is_covered_by_root_and_unscoped_path_rules_only() {
        let target = OpTarget::Path {
            node: "box4".into(),
            project: None,
            path: "/srv/work/runs/out.txt".into(),
            root: Some("work".into()),
            rel_in_root: Some("runs/out.txt".into()),
        };
        let spec = |t: serde_json::Value| -> GrantSpec {
            serde_json::from_value(json!({"allow": [{"ops": ["file.write"], "target": t}]}))
                .unwrap()
        };
        let covering = [
            json!({"type": "root", "node": "box4", "root": "work"}),
            json!({"type": "path", "node": "box4", "path": "/srv/work"}),
            json!({"type": "node", "node": "box4"}),
        ];
        for t in covering {
            assert!(spec(t.clone()).allows("file.write", &target), "{t}");
        }
        let not_covering = [
            json!({"type": "root", "node": "box4", "root": "docker"}),
            json!({"type": "root", "node": "box1", "root": "work"}),
            json!({"type": "project", "node": "box4", "project": "work"}),
            json!({"type": "path", "node": "box4", "project": "web", "path": "/srv/work"}),
            json!({"type": "path", "node": "box4", "path": "/srv/work-old"}),
        ];
        for t in not_covering {
            assert!(!spec(t.clone()).allows("file.write", &target), "{t}");
        }
    }

    /// The root-form pre-check: a node rule, that root's rule or an
    /// unscoped path rule on the node may reach paths in the root; a rule
    /// for another root, node or op, a project rule or a project-tied path
    /// rule may not.
    #[test]
    fn may_reach_root_paths_admits_only_rules_that_could_cover_the_root() {
        let spec = |t: serde_json::Value| -> GrantSpec {
            serde_json::from_value(json!({"allow": [{"ops": ["file.read"], "target": t}]})).unwrap()
        };
        let root = spec(json!({"type": "root", "node": "box4", "root": "work"}));
        assert!(root.may_reach_root_paths("file.read", "box4", &RootName::parse("work").unwrap()));
        assert!(!root.may_reach_root_paths(
            "file.read",
            "box4",
            &RootName::parse("docker").unwrap()
        ));
        assert!(!root.may_reach_root_paths("file.read", "box1", &RootName::parse("work").unwrap()));
        assert!(!root.may_reach_root_paths("file.edit", "box4", &RootName::parse("work").unwrap()));
        let path = spec(json!({"type": "path", "node": "box4", "path": "/srv/work"}));
        assert!(path.may_reach_root_paths("file.read", "box4", &RootName::parse("work").unwrap()));
        let node = spec(json!({"type": "node", "node": "box4"}));
        assert!(node.may_reach_root_paths(
            "file.read",
            "box4",
            &RootName::parse("anything").unwrap()
        ));
        for t in [
            json!({"type": "project", "node": "box4", "project": "web"}),
            json!({"type": "path", "node": "box4", "project": "web", "path": "/srv/work"}),
        ] {
            assert!(
                !spec(t.clone()).may_reach_root_paths(
                    "file.read",
                    "box4",
                    &RootName::parse("work").unwrap()
                ),
                "{t}"
            );
        }
    }

    /// The name-level queries: a root rule names its node, may reach any
    /// project's paths there (the resolved root decides), and is the one
    /// rule that needs a project's root.
    #[test]
    fn name_level_queries_of_a_root_rule() {
        let spec = root_spec(&["file.read"], "box4", "docker").unwrap();
        assert!(spec.nodes_for("file.read").contains("box4"));
        assert!(spec.may_reach_project_paths("file.read", "box4", "anything"));
        assert!(!spec.may_reach_project_paths("file.read", "box1", "anything"));
        assert!(!spec.may_reach_project_paths("file.edit", "box4", "anything"));
        assert_eq!(
            spec.root_rule_nodes("file.read")
                .into_iter()
                .collect::<Vec<_>>(),
            ["box4"]
        );
        assert!(spec.root_rule_nodes("file.edit").is_empty());
        assert!(
            spec.dataset_nodes("file.read", None, "tank/docker")
                .is_empty()
        );
        let project_rule: GrantSpec =
            serde_json::from_value(json!({"allow": [{"ops": ["file.read"],
            "target": {"type": "project", "node": "box4", "project": "web"}}]}))
            .unwrap();
        assert!(project_rule.root_rule_nodes("file.read").is_empty());
    }

    /// The spelling: it round-trips, refuses unknown fields, a missing root,
    /// wildcards and a name outside the helper's root grammar; it takes
    /// project, container and path ops (`docker.exec` included) but no
    /// dataset, host-journal or global op.
    #[test]
    fn a_root_rule_parses_and_is_checked() {
        let spec = root_spec(&["docker.exec", "compose.down"], "box4", "docker").unwrap();
        let text = serde_json::to_string(&spec).unwrap();
        assert!(text.contains(r#""type":"root""#), "{text}");
        assert_eq!(serde_json::from_str::<GrantSpec>(&text).unwrap(), spec);

        let err = |v: serde_json::Value| {
            serde_json::from_value::<GrantSpec>(v)
                .unwrap_err()
                .to_string()
        };
        let e = err(json!({"allow": [{"ops": ["logs.read"],
            "target": {"type": "root", "node": "box4", "root": "docker", "project": "x"}}]}));
        assert!(e.contains("unknown field"), "{e}");
        let e = err(json!({"allow": [{"ops": ["logs.read"],
            "target": {"type": "root", "node": "box4"}}]}));
        assert!(e.contains("missing field `root`"), "{e}");
        for w in ["dock*", "d?", "[d]"] {
            let e = root_spec(&["logs.read"], "box4", w)
                .unwrap_err()
                .to_string();
            assert!(e.contains("wildcard"), "{w}: {e}");
        }
        let long = "r".repeat(33);
        for bad in ["", "Docker", "1docker", "doc ker", "a/b", long.as_str()] {
            let e = root_spec(&["logs.read"], "box4", bad)
                .unwrap_err()
                .to_string();
            assert!(e.contains("root"), "{bad}: {e}");
        }
        for op in ["dataset.list", "changelog.list", "logs.host_read"] {
            let e = root_spec(&[op], "box4", "docker").unwrap_err().to_string();
            assert!(e.contains("never covers"), "{op}: {e}");
            assert!(e.contains("a root target"), "{op}: {e}");
        }
    }

    #[test]
    fn describe_a_root_rule() {
        let spec = root_spec(&["compose.restart"], "box4", "docker").unwrap();
        assert_eq!(
            describe(&spec),
            "Rule 1: may `compose.restart` (tool `homelab_compose`) on every compose project in \
             policy root `docker` on node `box4` (projects created later included), their \
             containers and the paths inside their directories."
        );
    }

    /// A spec being created whose target says `kind` and no `type` is
    /// refused with a message naming the rename; one with neither is
    /// refused as missing `type`.
    #[test]
    fn a_new_spec_with_kind_is_told_of_the_rename() {
        let e = serde_json::from_value::<GrantSpec>(json!({"allow": [{"ops": ["logs.read"],
            "target": {"kind": "node", "node": "box4"}}]}))
        .unwrap_err()
        .to_string();
        assert!(e.contains("`kind` was renamed `type`"), "{e}");
        let e = serde_json::from_value::<GrantSpec>(json!({"allow": [{"ops": ["logs.read"],
            "target": {"node": "box4"}}]}))
        .unwrap_err()
        .to_string();
        assert!(e.contains("missing field `type`"), "{e}");
    }

    /// A grant stored when the target's type field was named `kind` loads,
    /// is shown and verified as it was, and is written back with `type`
    /// when replaced; a spec being created must say `type`; a stored target
    /// naming both fields is corrupt.
    #[tokio::test]
    async fn a_grant_stored_with_kind_still_loads() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).await.unwrap());
        let now = Arc::new(Mutex::new(Timestamp::from_second(1_800_000_000).unwrap()));
        let clock = Arc::clone(&now);
        let grants =
            GrantStore::with_clock(Arc::clone(&store), Arc::new(move || *clock.lock().unwrap()));
        let current = root_spec(&["logs.read"], "box4", "docker").unwrap();
        let minted = grants
            .create(NewGrant {
                label: GrantLabel::parse("legacy").unwrap(),
                spec: current.clone(),
                expires_at: None,
                created_by: "operator".into(),
            })
            .await
            .unwrap();
        let id = minted.grant.id.clone();

        let legacy = r#"{"allow":[{"ops":["compose.restart"],"target":{"kind":"project","node":"box4","project":"jellyfin"}},{"ops":["changelog.list"],"target":{"kind":"global"}}]}"#;
        let e = serde_json::from_str::<GrantSpec>(legacy)
            .unwrap_err()
            .to_string();
        assert!(e.contains("`kind` was renamed `type`"), "{e}");
        let set = |text: &'static str| {
            let key = id.clone();
            store.call(move |c| {
                c.execute(
                    "UPDATE grants SET spec = ?2 WHERE id = ?1",
                    params![key.as_str(), text],
                )?;
                Ok::<_, GrantError>(())
            })
        };
        set(legacy).await.unwrap();

        let shown = grants.show(&id).await.expect("a kind grant loads");
        let verified = grants.verify(minted.token.expose()).await.unwrap();
        for spec in [&shown.spec, &verified.spec] {
            assert!(spec.allows(
                "compose.restart",
                &OpTarget::Project {
                    node: "box4".into(),
                    project: "jellyfin".into(),
                    root: None,
                }
            ));
            assert!(spec.allows("changelog.list", &OpTarget::Global));
        }
        assert_eq!(shown.spec_hash, spec_sha256(legacy));
        let shown_json = serde_json::to_value(&shown.spec).unwrap();
        assert_eq!(shown_json["allow"][0]["target"]["type"], "project");
        assert!(shown_json["allow"][0]["target"].get("kind").is_none());

        let changed = grants
            .update(
                &id,
                current.clone(),
                &SpecHash::parse(&shown.spec_hash).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(changed.after.spec, current);
        let stored: String = store
            .call(move |c| {
                Ok::<_, GrantError>(c.query_row("SELECT spec FROM grants", [], |r| r.get(0))?)
            })
            .await
            .unwrap();
        assert!(stored.contains(r#""type":"root""#), "{stored}");
        assert!(!stored.contains("kind"), "{stored}");

        set(r#"{"allow":[{"ops":["changelog.list"],"target":{"kind":"global","type":"global"}}]}"#)
            .await
            .unwrap();
        assert!(matches!(
            grants.show(&id).await,
            Err(GrantError::Corrupt { .. })
        ));
    }
}

/// Patches, diffs and the schema.
#[cfg(test)]
mod patch_tests {
    use super::tests::{container, sample_spec, spec_err, widened_spec};
    use super::*;

    use serde_json::json;

    fn patch(v: serde_json::Value) -> GrantPatch {
        GrantPatch::parse(v).unwrap()
    }

    fn rules(v: serde_json::Value) -> Vec<AllowRule> {
        serde_json::from_value(v).unwrap()
    }

    /// Ops on a target a rule already names join it; a new target is
    /// appended; a removed target takes every rule naming it; approval
    /// overrides are removed, then set.
    #[test]
    fn a_patch_adds_removes_and_sets_approval() {
        let base = sample_spec();
        let out = base
            .patched(patch(json!({
                "add_rules": [
                    {"ops": ["compose.up", "compose.restart"],
                     "target": {"type": "project", "node": "box4", "project": "jellyfin"}},
                    {"ops": ["logs.read", "logs.read"],
                     "target": {"type": "container", "node": "box4", "container": "sonarr"}}
                ],
                "remove_rules": [{"type": "global"}],
                "set_approval": {"homelab_compose": "required"}
            })))
            .unwrap();
        let want: GrantSpec = serde_json::from_value(json!({
            "allow": [
                {"ops": ["compose.restart", "file.read", "compose.up"],
                 "target": {"type": "project", "node": "box4", "project": "jellyfin"}},
                {"ops": ["file.edit"],
                 "target": {"type": "path", "node": "box4", "path": "/tank/docker/jellyfin"}},
                {"ops": ["logs.read"],
                 "target": {"type": "container", "node": "box4", "container": "jellyfin"}},
                {"ops": ["dataset.list"], "target": {"type": "node", "node": "box4"}},
                {"ops": ["logs.read"],
                 "target": {"type": "container", "node": "box4", "container": "sonarr"}}
            ],
            "approval": {"homelab_compose": "required"}
        }))
        .unwrap();
        assert_eq!(out, want);

        let diff = diff_specs(Some(&base), &out);
        assert_eq!(
            serde_json::to_value(&diff).unwrap(),
            json!({
                "added": [
                    {"ops": ["compose.up"],
                     "target": {"type": "project", "node": "box4", "project": "jellyfin"}},
                    {"ops": ["logs.read"],
                     "target": {"type": "container", "node": "box4", "container": "sonarr"}}
                ],
                "removed": [{"ops": ["changelog.list"], "target": {"type": "global"}}],
                "approval_changes": [
                    {"tool": "homelab_compose", "before": null, "after": "required"}
                ]
            })
        );

        let back = out
            .patched(patch(json!({"remove_approval": ["homelab_compose"]})))
            .unwrap();
        assert_eq!(back.approval("homelab_compose"), None);
        assert_eq!(
            diff_specs(Some(&out), &back).approval_changes,
            [ApprovalChange {
                tool: "homelab_compose".into(),
                before: Some(Approval::Required),
                after: None,
            }]
        );
        // Re-adding what is there changes nothing, and diffs empty.
        let same = base
            .patched(patch(json!({"add_rules": [
                {"ops": ["file.read"],
                 "target": {"type": "project", "node": "box4", "project": "jellyfin"}}]})))
            .unwrap();
        assert_eq!(same, base);
        assert_eq!(same.hash(), base.hash());
        assert_eq!(diff_specs(Some(&base), &same), SpecDiff::default());
    }

    /// A create counts every rule as added.
    #[test]
    fn a_create_diff_adds_everything() {
        let spec = widened_spec();
        let diff = diff_specs(None, &spec);
        assert_eq!(diff.added, spec.rules());
        assert!(diff.removed.is_empty());
        assert_eq!(diff.approval_changes.len(), 1);
    }

    /// A patch whose result breaks a spec rule is refused exactly as the
    /// whole spec with the same rules is; a malformed value in a patch
    /// fails with the same text as in a spec.
    #[test]
    fn patch_refusals_equal_whole_spec_refusals() {
        let base = sample_spec();
        for (rule, code) in [
            (
                json!({"ops": ["no_such.op"],
                       "target": {"type": "container", "node": "box4", "container": "sonarr"}}),
                "unknown_op",
            ),
            (
                json!({"ops": ["file.read"],
                       "target": {"type": "dataset", "node": "box4", "prefix": "tank/x"}}),
                "op_target_mismatch",
            ),
            (
                json!({"ops": ["docker.exec"], "target": {"type": "node", "node": "box1"}}),
                "node_rule_refused",
            ),
        ] {
            let patched = base
                .patched(patch(json!({"add_rules": [rule.clone()]})))
                .unwrap_err();
            let mut whole = base.rules().to_vec();
            whole.extend(rules(json!([rule])));
            let full = GrantSpec::new(whole).unwrap_err();
            assert_eq!(patched, full, "{rule}");
            assert_eq!(patched.code(), code);
            assert_eq!(patched.index(), Some(base.rules().len()));
        }
        // A wildcard: refused while the patch is read, in the spec's words.
        let bad = json!({"ops": ["compose.restart"],
                         "target": {"type": "project", "node": "box4", "project": "jelly*"}});
        let in_patch = GrantPatch::parse(json!({"add_rules": [bad.clone()]}))
            .unwrap_err()
            .to_string();
        let in_spec = spec_err(json!({"allow": [bad]}));
        assert!(in_patch.contains("wildcard") && in_spec.contains("wildcard"));
        assert_eq!(
            SpecRefusal::from(GrantPatch::parse(json!({"add_rules": "x"})).unwrap_err()).code(),
            MALFORMED_SPEC
        );
        assert!(GrantPatch::parse(json!({"add_rule": []})).is_err());
    }

    /// A patch fails closed: nothing to do, a target no rule names, an
    /// override that is not set, a tool both set and removed, an empty
    /// rule, and an override left for a tool the grant can no longer call.
    #[test]
    fn a_patch_that_cannot_apply_is_refused() {
        let base = widened_spec();
        let jellyfin = json!({"type": "project", "node": "box4", "project": "jellyfin"});
        let cases = [
            (json!({}), InvalidGrant::PatchEmpty),
            (
                json!({"remove_rules": [jellyfin, {"type": "global"}]}),
                InvalidGrant::PatchRuleNotFound { index: 1 },
            ),
            (
                json!({"remove_approval": ["homelab_logs"]}),
                InvalidGrant::PatchApprovalNotFound {
                    tool: "homelab_logs".into(),
                },
            ),
            (
                json!({"remove_approval": ["homelab_compose"],
                       "set_approval": {"homelab_compose": "not_required"}}),
                InvalidGrant::PatchApprovalConflict {
                    tool: "homelab_compose".into(),
                },
            ),
            (
                json!({"add_rules": [{"ops": [], "target": {"type": "global"}}]}),
                InvalidGrant::PatchRuleNoOps { index: 0 },
            ),
            (
                json!({"remove_rules": [jellyfin],
                       "add_rules": [{"ops": ["file.read"], "target": jellyfin}]}),
                InvalidGrant::ApprovalForHiddenTool {
                    tool: "homelab_compose".into(),
                },
            ),
            (
                json!({"remove_rules": [jellyfin], "remove_approval": ["homelab_compose"]}),
                InvalidGrant::NoRules,
            ),
        ];
        for (p, want) in cases {
            assert_eq!(base.patched(patch(p.clone())), Err(want), "{p}");
        }
        // A target matches only when every field does.
        let err = sample_spec()
            .patched(patch(json!({"remove_rules": [
                {"type": "path", "node": "box4", "path": "/tank/docker/jellyfin",
                 "project": "jellyfin"}]})))
            .unwrap_err();
        assert_eq!(err, InvalidGrant::PatchRuleNotFound { index: 0 });
    }

    /// A stored spec read leniently can be patched: removing its node rule
    /// for `docker.exec` gives a spec that passes the new-spec checks, and
    /// leaving it is refused as a whole spec with it would be.
    #[test]
    fn a_leniently_stored_spec_can_be_patched_clean() {
        let legacy = r#"{"allow":[{"ops":["docker.exec"],"target":{"type":"node","node":"box4"}},{"ops":["logs.read"],"target":{"type":"container","node":"box4","container":"app"}}],"approval":{"homelab_docker_exec":"not_required"}}"#;
        let stored = GrantSpec::from_stored(legacy).expect("loads leniently");
        let fixed = stored
            .patched(patch(json!({
                "remove_rules": [{"type": "node", "node": "box4"}],
                "add_rules": [{"ops": ["docker.exec"],
                               "target": {"type": "container", "node": "box4", "container": "app"}}]
            })))
            .unwrap();
        assert!(fixed.allows("docker.exec", &container("box4", "app", "app")));
        assert_eq!(
            fixed.approval("homelab_docker_exec"),
            Some(Approval::NotRequired)
        );
        let kept = stored
            .patched(patch(json!({"remove_approval": ["homelab_docker_exec"]})))
            .unwrap_err();
        assert_eq!(kept.code(), "node_rule_refused");
    }

    /// The schema names every target type and every grantable op, the
    /// target types it lists for an op are exactly those a rule may name,
    /// and its hash is stable and follows the content.
    #[test]
    fn the_schema_covers_every_type_and_grantable_op() {
        let doc = schema(|t| t == "homelab_compose_remove", 10080);
        let mut got: Vec<&str> = doc["target_types"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        let mut want: Vec<&str> = every_target_type().iter().map(rule_kind_name).collect();
        got.sort_unstable();
        want.sort_unstable();
        assert_eq!(got, want);
        assert_eq!(want.len(), 8);

        let ops = doc["ops"].as_array().unwrap();
        let listed: Vec<&str> = ops.iter().map(|o| o["op"].as_str().unwrap()).collect();
        let grantable: Vec<&str> = crate::ops::TOOL_OPS
            .iter()
            .flat_map(|e| e.grantable_ops())
            .collect();
        assert_eq!(listed, grantable);
        assert!(!listed.contains(&"dir.remove_tree"));
        assert!(!listed.contains(&"docker.volume_ls") && !listed.contains(&"docker.volume_remove"));
        assert!(!listed.contains(&"secret.set") && !listed.contains(&"grant.create"));
        for o in ops {
            let op = o["op"].as_str().unwrap();
            for t in every_target_type() {
                let name = rule_kind_name(&t);
                let accepted = o["target_types"].as_array().unwrap().contains(&json!(name));
                let spec = GrantSpec::new(vec![AllowRule::new(
                    vec![OpSel::Op(OpKey::parse(op).unwrap())],
                    t.clone(),
                )]);
                assert_eq!(accepted, spec.is_ok(), "{op} on {name}: {spec:?}");
            }
        }
        let by_op = |op: &str| ops.iter().find(|o| o["op"] == op).unwrap().clone();
        assert_eq!(
            by_op("docker.exec")["target_types"],
            json!(["project", "root", "container"])
        );
        assert_eq!(by_op("logs.host_read")["target_types"], json!(["node"]));
        assert_eq!(by_op("compose.down")["approval_default"], "required");
        assert_eq!(by_op("compose.up")["approval_default"], "not_required");

        let codes: Vec<&str> = doc["constraints"]["refusal_codes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap())
            .collect();
        for e in [
            malformed("x", "y", "z"),
            InvalidGrant::Wildcard {
                kind: "x",
                value: "*".into(),
                ch: '*',
            },
            InvalidGrant::Ungrantable { op: "x".into() },
            InvalidGrant::NoRules,
            InvalidGrant::NoOps { index: 0 },
            InvalidGrant::UnknownOp {
                index: 0,
                op: "x".into(),
            },
            InvalidGrant::OpTargetMismatch {
                index: 0,
                op: "x".into(),
                tool: "t",
                acts_on: "a",
                rule_kind: "r",
            },
            InvalidGrant::NodeRuleRefused {
                index: 0,
                op: "x".into(),
                tool: "t",
                acts_on: "a".into(),
            },
            InvalidGrant::UnknownTool { tool: "t".into() },
            InvalidGrant::ApprovalForHiddenTool { tool: "t".into() },
            InvalidGrant::PatchEmpty,
            InvalidGrant::PatchRuleNoOps { index: 0 },
            InvalidGrant::PatchRuleNotFound { index: 0 },
            InvalidGrant::PatchApprovalNotFound { tool: "t".into() },
            InvalidGrant::PatchApprovalConflict { tool: "t".into() },
            InvalidGrant::UnknownOpClass { class: "@x".into() },
            InvalidGrant::ClassCoversNothing {
                index: 0,
                class: "@read".into(),
                rule_kind: "global",
            },
            InvalidGrant::DenyTargetGlobal { index: 0 },
            InvalidGrant::DenyUnknownOp {
                index: 0,
                op: "x".into(),
            },
            InvalidGrant::PatchDenyNotFound { index: 0 },
        ] {
            assert!(codes.contains(&e.code()), "{}", e.code());
        }
        // Every class and what it holds now, so a reader sees the expansion.
        let classes = doc["op_classes"].as_array().unwrap();
        assert_eq!(classes.len(), OpClass::ALL.len());
        assert_eq!(classes[0]["class"], "@read");
        assert!(
            classes[0]["members"]
                .as_array()
                .unwrap()
                .contains(&json!("file.read"))
        );
        assert_eq!(doc["schema_version"], 2);
        assert_eq!(codes.len(), REFUSAL_CODES.len());
        assert!(codes.contains(&MALFORMED_SPEC));

        // Stable, and following the content.
        let hash = doc["schema_hash"].as_str().unwrap();
        assert_eq!(hash.len(), 64);
        assert_eq!(
            schema(|t| t == "homelab_compose_remove", 10080)["schema_hash"],
            doc["schema_hash"]
        );
        let mut without = doc.clone();
        without.as_object_mut().unwrap().remove("schema_hash");
        assert_eq!(hash, hex::encode(Sha256::digest(without.to_string())));
        assert_ne!(schema(|_| false, 10080)["schema_hash"], doc["schema_hash"]);
        assert_ne!(
            schema(|t| t == "homelab_compose_remove", 60)["schema_hash"],
            doc["schema_hash"]
        );
    }

    /// `GrantSpec::parse` keeps the stage apart: a spec that does not
    /// deserialize is `malformed_spec`, one the checks refuse carries their
    /// code and index, and an accepted one equals the deserialized spec.
    #[test]
    fn parse_tells_malformed_from_invalid() {
        let e = GrantSpec::parse(json!({"allow": [], "extra": 1})).unwrap_err();
        assert_eq!(e.code(), MALFORMED_SPEC);
        let e = GrantSpec::parse(json!({"allow": []})).unwrap_err();
        assert_eq!(e.code(), "no_rules");
        let e = GrantSpec::parse(json!({"allow": [
            {"ops": ["changelog.list"], "target": {"type": "global"}},
            {"ops": ["dataset.list"], "target": {"type": "node", "node": "a"}},
            {"ops": ["file.read"], "target": {"type": "global"}}]}))
        .unwrap_err();
        assert_eq!((e.code(), e.index()), ("op_target_mismatch", Some(2)));
        let v = serde_json::to_value(sample_spec()).unwrap();
        assert_eq!(GrantSpec::parse(v).unwrap(), sample_spec());
    }

    /// No allow rule opens a k3s pod, and a deny on its node still refuses
    /// it: what a deny leaves out must not depend on what an allow covers.
    #[test]
    fn a_node_deny_refuses_a_pod_no_allow_covers() {
        let pod = OpTarget::Pod {
            node: "box4".into(),
            namespace: "media".into(),
            pod: "media-5-x".into(),
            container: "media".into(),
        };
        let spec: GrantSpec = serde_json::from_value(serde_json::json!({
            "allow": [{"ops": ["logs.read"], "target": {"type": "node", "node": "box4"}}],
            "deny": [{"target": {"type": "node", "node": "box4"}}],
        }))
        .unwrap();
        assert_eq!(spec.decide("logs.read", &pod), Decision::NoRule);
        assert!(spec.denies("logs.read", &pod));
        let elsewhere: GrantSpec = serde_json::from_value(serde_json::json!({
            "allow": [{"ops": ["logs.read"], "target": {"type": "node", "node": "box4"}}],
            "deny": [{"target": {"type": "node", "node": "box1"}},
                     {"target": {"type": "project", "node": "box4", "project": "media"}}],
        }))
        .unwrap();
        assert!(!elsewhere.denies("logs.read", &pod));
    }
}
