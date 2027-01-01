//! The `kube.*` ops that change what a k3s node runs, and the role every
//! `kube.*` op carries.
//!
//! An application is a directory of the policy's manifests directory that
//! holds a kustomization. The helper renders it, judges it against what
//! runs, and applies it with a credential that may act only in the
//! namespaces a cluster admin bound it to
//! (`packaging/k3s/hlctrl-deploy.yaml`).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::docker_ops::{
    ContainerPath, CopyInMode, CopyInResult, CopyInSize, ExecArg, ExecOutputMax, ExecResult,
    ExecTimeoutSecs, ImageInspect, ImageInspectParams, ImageRef, RenderItem, exec_output_max,
    exec_timeout,
};
use super::frame::limits;
use super::fs_ops::{SecretAlphabet, SecretBytes, SecretInfo, SecretPutResult, SecretSlot};
use super::kube_ops::{
    KubeContainerName, KubeNameError, Namespace, PodName, WorkloadKind, WorkloadName, op,
};
use super::method::Method;
use super::ops::Op;
use super::role::Role;
use super::stream::{Sha256Hex, StreamIn};
use super::types::{Mutated, ProjectName, SecretName};
use crate::env::EnvKey;

/// The most fields of one object a diff lists.
pub const KUBE_FIELDS_MAX: usize = 40;
/// The longest value a diff shows, in characters.
pub const KUBE_VALUE_MAX: usize = 200;
/// The most jobs one namespace holds at once.
pub const KUBE_JOBS_MAX: usize = 16;
/// The most pods a workload is scaled to.
pub const KUBE_REPLICAS_MAX: u32 = 100;

/// Who a `kube.*` request is made for. Its own type rather than the Docker
/// ops' [`Role`](super::role::Role): a namespace is no compose project, and
/// nothing granted for one says anything of the other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum KubeRole {
    /// The owner, as sysadmin.
    Admin,
    /// A grant token, confined to its namespaces.
    Tenant(KubeTenant),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct KubeTenant {
    pub namespaces: BTreeSet<Namespace>,
    /// Whether it may run a command in a pod that reaches the host.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub exec_privileged: bool,
}

/// An application: the name of a directory in the manifests directory.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "String", into = "String")]
pub struct KubeApp(String);

impl KubeApp {
    /// # Errors
    ///
    /// [`KubeNameError`] for a name outside the grammar.
    pub fn parse(s: &str) -> Result<Self, KubeNameError> {
        let ok = (1..=63).contains(&s.len())
            && s.as_bytes()[0].is_ascii_alphanumeric()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
        if ok {
            Ok(Self(s.to_string()))
        } else {
            Err(KubeNameError {
                what: "application",
                got: s.to_string(),
                rule: "1 to 63 letters, digits, `-`, `_` and `.`, starting with a letter or digit",
            })
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for KubeApp {
    type Error = KubeNameError;
    fn try_from(s: String) -> Result<Self, KubeNameError> {
        Self::parse(&s)
    }
}

impl From<KubeApp> for String {
    fn from(v: KubeApp) -> String {
        v.0
    }
}

/// One object of the cluster.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ObjectRef {
    pub kind: String,
    /// Empty for an object of no namespace.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub namespace: String,
    pub name: String,
}

impl std::fmt::Display for ObjectRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.namespace.is_empty() {
            write!(f, "{} {}", self.kind, self.name)
        } else {
            write!(f, "{} {}/{}", self.kind, self.namespace, self.name)
        }
    }
}

op!(
    /// `kube.diff`: what applying an application would change.
    KubeDiff,
    KubeDiffParams,
    KubePlan
);
op!(
    /// `kube.create`: the directory of a new application. Nothing is applied.
    KubeCreate,
    KubeCreateParams,
    KubeCreated
);
op!(
    /// `kube.secret_list`: what an application's `secrets/` directory holds, as
    /// metadata ([`SecretList`](super::fs_ops::SecretList)).
    KubeSecretList,
    KubeSecretListParams,
    KubeSecretListResult
);
op!(
    /// `kube.secret_generate`: a random value, drawn on the node, as a secret of an
    /// application.
    KubeSecretGenerate,
    KubeSecretGenerateParams,
    SecretPutResult
);
op!(
    /// `kube.secret_copy`: a secret's value to a secret of an application on
    /// the same node. It never leaves the helper.
    KubeSecretCopy,
    KubeSecretCopyParams,
    SecretPutResult
);
op!(
    /// `kube.secret_delete`: remove a secret of an application, or one key of
    /// an env file.
    KubeSecretDelete,
    KubeSecretDeleteParams,
    Mutated
);
op!(
    /// `kube.apply`: apply an application.
    KubeApply,
    KubeApplyParams,
    KubeApplied
);
op!(
    /// `kube.remove`: delete an application's objects, or say which they are.
    KubeRemove,
    KubeRemoveParams,
    KubeRemoved
);
op!(
    /// `kube.scale`: restart, stop, start or scale one workload.
    KubeScale,
    KubeScaleParams,
    KubeScaled
);
op!(
    /// `kube.job_start`: run a command in a new pod made as a workload's are.
    KubeJobStart,
    KubeJobStartParams,
    KubeJob
);
op!(
    /// `kube.job_list`: the jobs `kube.job_start` made.
    KubeJobList,
    KubeJobListParams,
    KubeJobListResult
);
op!(
    /// `kube.job_remove`: delete one job `kube.job_start` made, with its pod.
    KubeJobRemove,
    KubeJobRemoveParams,
    KubeJob
);

/// `kube.exec`: run a command in a container, as `docker.exec` does.
pub struct KubeExec;

impl Op for KubeExec {
    const METHOD: Method = Method::KubeExec;
    type Params = KubeExecParams;
    type Result = ExecResult;
    const INPUT_MAX: u64 = limits::STREAM_IN_EXEC;
}

/// `kube.copy_in`: put one file into a container from the input stream, as
/// `docker.copy_in` does. The image must have `tar`.
pub struct KubeCopyIn;

impl Op for KubeCopyIn {
    const METHOD: Method = Method::KubeCopyIn;
    type Params = KubeCopyInParams;
    type Result = CopyInResult;
    const INPUT_MAX: u64 = limits::STREAM_IN_COPY;
}

/// `kube.image`: the image a tag names in k3s's store on the node.
pub struct KubeImage;

impl Op for KubeImage {
    const METHOD: Method = Method::KubeImage;
    type Params = ImageInspectParams;
    type Result = ImageInspect;
}

/// `kube.pull`: pull the images of a workload. Its pods run what they ran
/// until they are made anew.
pub struct KubePull;

impl Op for KubePull {
    const METHOD: Method = Method::KubePull;
    type Params = KubePullParams;
    type Result = KubeImagesResult;
}

/// `kube.image_load`: give k3s the images of a workload that a compose
/// project built with the node's docker.
pub struct KubeImageLoad;

impl Op for KubeImageLoad {
    const METHOD: Method = Method::KubeImageLoad;
    type Params = KubeImageLoadParams;
    type Result = KubeImagesResult;
}

/// `kube.secret_set`: write a secret of an application, whole or one key of
/// an env file. An existing value is replaced.
pub struct KubeSecretSet;

impl Op for KubeSecretSet {
    const METHOD: Method = Method::KubeSecretSet;
    type Params = KubeSecretSetParams;
    type Result = SecretPutResult;
    const INPUT_MAX: u64 = limits::STREAM_IN_CONTENT;
    fn input_stream(p: &KubeSecretSetParams) -> Option<&StreamIn> {
        Some(&p.value)
    }
}

/// A secret of an application: the file `name` in its `secrets/`, or with
/// `key` that key of an env file (`name` then ends `.env`, and a name that
/// does needs a key). kustomize reads such a file literally, so a value is
/// written as it is, without quotes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct KubeSecretSlot {
    pub app: KubeApp,
    pub name: SecretName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<EnvKey>,
}

/// Where a copied value is read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum KubeSecretFrom {
    App(KubeSecretSlot),
    /// A compose project's secret, for a service that moves to k3s. An admin
    /// only: a namespace says nothing of a project.
    Project(SecretSlot),
}

/// The most bytes of manifests a [`KubeCreate`] takes.
pub const KUBE_MANIFESTS_MAX: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct KubeCreateParams {
    pub role: KubeRole,
    /// The name of the directory, which must not be there.
    pub app: KubeApp,
    /// Where the kustomization puts every object.
    pub namespace: Namespace,
    /// The text of `app.yaml`.
    pub manifests: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct KubeCreated {
    /// The application's directory.
    pub dir: String,
    /// The text of its `kustomization.yaml`.
    pub kustomization: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct KubeSecretListParams {
    pub role: KubeRole,
    pub app: KubeApp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct KubeSecretListResult {
    /// The application's directory.
    pub dir: String,
    /// The namespace its kustomization names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub entries: Vec<SecretInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct KubeSecretSetParams {
    pub role: KubeRole,
    pub to: KubeSecretSlot,
    pub value: StreamIn,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct KubeSecretGenerateParams {
    pub role: KubeRole,
    pub to: KubeSecretSlot,
    #[serde(default)]
    pub bytes: SecretBytes,
    #[serde(default)]
    pub alphabet: SecretAlphabet,
    /// Overwrite an existing value; otherwise one is `conflict`, reason
    /// `exists`.
    #[serde(default)]
    pub replace: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct KubeSecretCopyParams {
    pub role: KubeRole,
    /// Of the same shape as `to`: both whole files, or both env keys.
    pub from: KubeSecretFrom,
    pub to: KubeSecretSlot,
    /// As for `kube.secret_generate`.
    #[serde(default)]
    pub replace: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct KubeSecretDeleteParams {
    pub role: KubeRole,
    pub app: KubeApp,
    pub name: SecretName,
    /// Only this key's line of the env file `name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<EnvKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct KubeDiffParams {
    pub role: KubeRole,
    pub app: KubeApp,
    /// Also delete what an earlier apply made and the manifests no longer
    /// hold.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub prune: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct KubeApplyParams {
    pub role: KubeRole,
    pub app: KubeApp,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub prune: bool,
    /// The [`KubePlan::digest`] this apply was decided on: anything else is
    /// `conflict` (`reason` `changed`) and nothing is applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_digest: Option<Sha256Hex>,
}

/// What an application's manifests hold against what runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct KubePlan {
    /// Of the rendered objects, what runs in their place, the new items and
    /// what would be deleted. Keyed, so that it tells nothing of a Secret.
    pub digest: Sha256Hex,
    /// The objects an apply creates or changes. One it leaves alone is not
    /// listed.
    pub changes: Vec<ObjectChange>,
    /// How many objects it leaves as they are.
    pub unchanged: u32,
    /// What a workload would newly reach outside its namespace: an item that
    /// what runs has already is not listed.
    pub items: Vec<RenderItem>,
    /// Objects of the manifests that no helper op applies: a namespace, a
    /// role, a custom resource. A cluster admin applies them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unmanaged: Vec<ObjectRef>,
    /// What an earlier apply made and the manifests no longer hold.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub orphans: Vec<ObjectRef>,
    /// Claims on storage that go with a StatefulSet, data included, because
    /// its `persistentVolumeClaimRetentionPolicy` says so.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub claims: Vec<ObjectRef>,
    /// Every namespace the application has objects in.
    pub namespaces: Vec<String>,
    /// The workloads the apply touches, for what becomes of them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workloads: Vec<ObjectRef>,
    /// What the homelab's standards look at. `kube.diff` alone says it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standards: Option<KubeSources>,
}

/// What the standards check of an application reads: its rendered
/// containers, and the lines of its files that a comment may explain.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct KubeSources {
    pub containers: Vec<RenderedContainer>,
    pub lines: Vec<SourceLine>,
}

/// A container of a workload as the manifests render it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct RenderedContainer {
    pub workload: ObjectRef,
    pub name: String,
    pub image: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub init: bool,
    /// It has a readiness, liveness or startup probe.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub probed: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub privileged: bool,
    /// `allowPrivilegeEscalation: false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_new_privileges: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cap_add: Vec<String>,
}

/// A line of a manifest or a kustomization that names an image, a tag or an
/// added capability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct SourceLine {
    /// Relative to the application's directory.
    pub file: String,
    /// 1-based.
    pub line: u32,
    pub text: String,
    /// The line above, when that is a comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub above: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ObjectChange {
    #[serde(flatten)]
    pub object: ObjectRef,
    pub action: ChangeAction,
    /// What changes, up to [`KUBE_FIELDS_MAX`]. Empty for a new object.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<FieldChange>,
    /// More fields change than are listed. Omitted when 0.
    #[serde(default, skip_serializing_if = "super::docker_ops::is_zero")]
    pub more: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ChangeAction {
    Create,
    Update,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct FieldChange {
    /// `spec.template.spec.containers[web].image`.
    pub path: String,
    /// JSON, cut at [`KUBE_VALUE_MAX`]; absent for a field that is added.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    /// Absent for a field that is removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct KubeApplied {
    /// What was applied, as it was decided on.
    pub plan: KubePlan,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pruned: Vec<ObjectRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct KubeRemoveParams {
    pub role: KubeRole,
    pub app: KubeApp,
    /// Say what would be deleted, and delete nothing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dry_run: bool,
    /// As [`KubeApplyParams::expected_digest`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_digest: Option<Sha256Hex>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct KubeRemoved {
    pub digest: Sha256Hex,
    /// Every namespace the application has objects in.
    pub namespaces: Vec<String>,
    /// What was deleted, or would be.
    pub objects: Vec<ObjectRef>,
    /// As [`KubePlan::claims`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub claims: Vec<ObjectRef>,
    /// Claims on storage: never deleted here, since their data goes with
    /// them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kept: Vec<ObjectRef>,
    /// As [`KubePlan::unmanaged`]: left alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unmanaged: Vec<ObjectRef>,
}

/// What `kube.scale` does to a workload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ScaleAction {
    /// Replace its pods, as the workload's own update strategy does.
    Restart,
    /// No pods, remembering how many there were.
    Stop,
    /// As many pods as before the stop, or one.
    Start,
    To(u32),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct KubeScaleParams {
    pub role: KubeRole,
    pub namespace: Namespace,
    pub kind: WorkloadKind,
    pub name: WorkloadName,
    /// The object the caller resolved: another of the same name is
    /// `conflict` (`reason` `changed`).
    pub uid: String,
    pub action: ScaleAction,
    /// Go on although the StatefulSet deletes claims as it shrinks. Without
    /// it that is `conflict` (`reason` `deletes_claims`, `claims`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub delete_claims: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct KubeScaled {
    /// It already was as asked.
    pub changed: bool,
    /// Absent for a DaemonSet, which has one pod a node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replicas: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct KubeExecParams {
    pub role: KubeRole,
    pub namespace: Namespace,
    pub pod: PodName,
    /// As [`KubeScaleParams::uid`].
    pub uid: String,
    pub container: KubeContainerName,
    /// 1..=64 elements (checked by the handler).
    pub argv: Vec<ExecArg>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stdin: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<ExecTimeoutSecs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_bytes: Option<ExecOutputMax>,
}

impl KubeExecParams {
    pub fn timeout(&self) -> std::time::Duration {
        exec_timeout(self.timeout_secs)
    }

    pub fn output_max(&self) -> usize {
        exec_output_max(self.max_output_bytes)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct KubePullParams {
    pub role: KubeRole,
    pub namespace: Namespace,
    pub kind: WorkloadKind,
    pub name: WorkloadName,
    /// As [`KubeScaleParams::uid`].
    pub uid: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct KubeImageLoadParams {
    pub role: KubeRole,
    pub namespace: Namespace,
    pub kind: WorkloadKind,
    pub name: WorkloadName,
    /// As [`KubeScaleParams::uid`].
    pub uid: String,
    /// The compose project that built them, and the caller's role there.
    pub project: ProjectName,
    pub project_role: Role,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct KubeImagesResult {
    pub images: Vec<KubeImageState>,
    /// The workload's images the project did not build. Omitted when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub left: Vec<ImageRef>,
}

/// An image of a workload, before and after.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct KubeImageState {
    pub image: ImageRef,
    /// Absent when k3s had none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    pub id: String,
    /// The tag names another image than before.
    pub changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct KubeCopyInParams {
    pub role: KubeRole,
    pub namespace: Namespace,
    pub pod: PodName,
    /// As [`KubeScaleParams::uid`].
    pub uid: String,
    pub container: KubeContainerName,
    pub file: KubeCopyFile,
}

/// The file of a `kube.copy_in`, as the input stream carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct KubeCopyFile {
    pub path: ContainerPath,
    /// The exact number of bytes the input stream carries.
    pub size: CopyInSize,
    pub sha256: Sha256Hex,
    /// Absent: the mode of the file that is replaced, else the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<CopyInMode>,
    /// Absent: the owner of the file that is replaced, else the container's
    /// own user. Another owner than that takes a container that runs as root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
    /// Whether a file already at `path` may be replaced.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub overwrite: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct KubeJobStartParams {
    pub role: KubeRole,
    pub namespace: Namespace,
    /// The workload whose pods the job's is made like.
    pub kind: WorkloadKind,
    pub name: WorkloadName,
    pub uid: String,
    /// The container to run as; absent for the workload's only one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<KubeContainerName>,
    /// Run in place of the image's entrypoint and the container's command.
    pub argv: Vec<ExecArg>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct KubeJobListParams {
    pub role: KubeRole,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct KubeJobListResult {
    pub jobs: Vec<KubeJob>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct KubeJobRemoveParams {
    pub role: KubeRole,
    pub namespace: Namespace,
    pub name: WorkloadName,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct KubeJob {
    pub namespace: String,
    pub name: String,
    /// The workload it was made from.
    pub workload: String,
    /// `running`, `succeeded` or `failed`.
    pub state: String,
    /// RFC 3339; empty before the API says.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub started_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub finished_at: String,
}

/// The canonical form of a value, as an item and a diff show it.
pub fn canonical(v: &Value) -> String {
    super::digest::canonical_json(v)
}
