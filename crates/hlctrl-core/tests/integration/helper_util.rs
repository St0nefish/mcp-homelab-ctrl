//! Shared pieces of the helper VM suite (`helper_happy`, `helper_adversarial`).
//!
//! Params are written as JSON and decoded into the op's own params type, so a
//! test reads like the wire request it sends (§4.1) and still goes through the
//! client's typed `call`.

use hlctrl_core::HlError;
use hlctrl_core::priv_client::proto::docker_ops::{ComposeRun, DockerExec, ExecResult};
use hlctrl_core::priv_client::proto::fs_ops::{
    FileRead, FileReadResult, FileWrite, FileWriteResult,
};
use hlctrl_core::priv_client::proto::stream::StreamIn;
use hlctrl_core::priv_client::proto::{Method, Op};
use hlctrl_core::priv_client::{PrivClient, StreamBuffers};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

/// Decode `v` into an op's params type. Panics on a shape the client itself
/// would refuse: those cases go through a raw request instead.
#[track_caller]
pub fn params<P: DeserializeOwned>(v: Value) -> P {
    serde_json::from_value(v.clone()).unwrap_or_else(|e| panic!("params do not decode ({e}): {v}"))
}

/// `v` with `"role": "admin"` added when `method` takes a role and `v`
/// names none: the suite runs as the admin unless a test says otherwise.
pub fn as_admin(method: Method, mut v: Value) -> Value {
    if let (true, Some(m)) = (method.takes_role(), v.as_object_mut()) {
        m.entry("role")
            .or_insert_with(|| json!(crate::common::helper::admin()));
    }
    v
}

/// Decode `v` into `O`'s params, as the admin unless `v` names a role.
#[track_caller]
pub fn params_for<O: Op>(v: Value) -> O::Params {
    params(as_admin(O::METHOD, v))
}

/// One call with no streams.
pub async fn call<O: Op>(client: &PrivClient, v: Value) -> Result<O::Result, HlError> {
    client.call::<O>(&params_for::<O>(v)).await
}

/// One call with `input` as its stream 0 (declared in `v` by the caller) and
/// its output streams collected.
pub async fn call_with_input<O: Op>(
    client: &PrivClient,
    v: Value,
    input: &[u8],
) -> Result<O::Result, HlError> {
    let mut src: &[u8] = input;
    let mut sink = StreamBuffers::default();
    client
        .call_streaming::<O>(&params_for::<O>(v), Some(&mut src), &mut sink)
        .await
}

/// The stream-0 declaration of `content`, as JSON.
pub fn content_decl(content: &[u8]) -> Value {
    serde_json::to_value(StreamIn::for_bytes(content)).expect("StreamIn serializes")
}

/// The sha256 of `content`, lowercase hex.
pub fn sha256_hex(content: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(content)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// `file.write` of `content` to `root:rel`, with `extra` params merged in
/// (`expect` defaults to `{absent: true}`).
pub async fn write_file(
    client: &PrivClient,
    root: &str,
    rel: &str,
    content: &[u8],
    extra: Value,
) -> Result<FileWriteResult, HlError> {
    let mut v = json!({
        "path": {"root": root, "rel": rel},
        "expect": {"absent": true},
        "content": content_decl(content),
    });
    if let (Value::Object(m), Value::Object(e)) = (&mut v, extra) {
        m.extend(e);
    }
    call_with_input::<FileWrite>(client, v, content).await
}

/// `file.read` of `root:rel`: its content and result.
pub async fn read_file(
    client: &PrivClient,
    root: &str,
    rel: &str,
) -> Result<(Vec<u8>, FileReadResult), HlError> {
    let mut sink = StreamBuffers::default();
    let r = client
        .call_streaming::<FileRead>(
            &params_for::<FileRead>(
                json!({"path": {"root": root, "rel": rel}, "max_bytes": 1_048_576}),
            ),
            None,
            &mut sink,
        )
        .await?;
    Ok((sink.out, r))
}

/// A JSON-RPC request line, as the admin unless `params` names a role
/// ([`as_admin`]).
pub fn request_line(id: u64, method: &str, params: Value) -> Vec<u8> {
    let params = match Method::from_wire(method) {
        Some(m) => as_admin(m, params),
        None => params,
    };
    let mut line = serde_json::to_vec(&json!({
        "jsonrpc": "2.0", "id": id, "method": method, "params": params
    }))
    .expect("request serializes");
    line.push(b'\n');
    line
}

/// A `stream.data` notification carrying `bytes` on stream 0 of call `id`.
pub fn stream_data_line(id: u64, bytes: &[u8]) -> Vec<u8> {
    use base64::Engine as _;
    let data = base64::engine::general_purpose::STANDARD.encode(bytes);
    let mut line = serde_json::to_vec(&json!({
        "jsonrpc": "2.0", "method": "stream.data",
        "params": {"id": id, "stream": 0, "data": data}
    }))
    .expect("notification serializes");
    line.push(b'\n');
    line
}

/// The `stream.end` notification for stream 0 of call `id`.
pub fn stream_end_line(id: u64) -> Vec<u8> {
    let mut line = serde_json::to_vec(&json!({
        "jsonrpc": "2.0", "method": "stream.end", "params": {"id": id, "stream": 0}
    }))
    .expect("notification serializes");
    line.push(b'\n');
    line
}

/// A unique suffix for names a test creates, so a rerun on the same VM does
/// not collide with a leftover.
pub fn unique(prefix: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after the epoch")
        .as_nanos();
    format!("{prefix}-{}", nanos % 1_000_000_000)
}

/// A plain `alpine:3.21` container (`sleep 600`) started on the guest as root
/// for one case, removed when dropped. `extra` are further `docker run`
/// options, written by the test itself. Setup only, never the path under
/// test.
pub struct GuestContainer(pub String);

impl GuestContainer {
    pub fn start(prefix: &str, extra: &str) -> Self {
        let name = unique(prefix);
        crate::common::helper::guest_root_ok(&format!(
            "docker run -d --name {name} {extra} alpine:3.21 sleep 600"
        ));
        Self(name)
    }
}

impl Drop for GuestContainer {
    fn drop(&mut self) {
        let _ = crate::common::helper::guest_root(&format!("docker rm -f {}", self.0));
    }
}

/// A project directory `/testpool/hl/apps/<name>` (the `apps` projects
/// root) with a one-service `compose.yaml`, created on the guest as root for
/// one case and removed when dropped, so a container labelled with the
/// project resolves to a project the helper manages. Setup only, never the
/// path under test.
pub struct GuestProject(pub String);

impl GuestProject {
    pub fn create(name: &str) -> Self {
        let dir = format!("/testpool/hl/apps/{name}");
        crate::common::helper::guest_root_ok(&format!(
            "install -d -o root -g root -m 0755 {dir} && \
             printf 'services:\n  app:\n    image: alpine:3.21\n' >{dir}/compose.yaml && \
             chmod 0644 {dir}/compose.yaml"
        ));
        Self(dir)
    }
}

impl Drop for GuestProject {
    fn drop(&mut self) {
        let _ = crate::common::helper::guest_root(&format!("rm -rf {}", self.0));
    }
}

/// `compose.oneshot` with params `v`; its result and the output streams it
/// wrote, exactly.
pub async fn oneshot(
    client: &PrivClient,
    v: Value,
) -> Result<
    (
        hlctrl_core::priv_client::proto::docker_ops::OneshotResult,
        StreamBuffers,
    ),
    HlError,
> {
    let mut sink = StreamBuffers::default();
    let r = client
        .call_streaming::<hlctrl_core::priv_client::proto::docker_ops::ComposeOneshot>(
            &params_for::<hlctrl_core::priv_client::proto::docker_ops::ComposeOneshot>(v),
            None,
            &mut sink,
        )
        .await?;
    Ok((r, sink))
}

/// `docker.exec` with params `v` and no stdin; its result and the output
/// streams it wrote, exactly.
pub async fn exec(client: &PrivClient, v: Value) -> Result<(ExecResult, StreamBuffers), HlError> {
    let mut sink = StreamBuffers::default();
    let r = client
        .call_streaming::<DockerExec>(&params_for::<DockerExec>(v), None, &mut sink)
        .await?;
    Ok((r, sink))
}

/// `compose.run` with params `v` (a `role` member in `v` makes the caller a
/// tenant); its result and the output streams it wrote.
pub async fn compose_run(
    client: &PrivClient,
    v: Value,
) -> Result<(<ComposeRun as Op>::Result, StreamBuffers), HlError> {
    let mut sink = StreamBuffers::default();
    let r = client
        .call_streaming::<ComposeRun>(&params_for::<ComposeRun>(v), None, &mut sink)
        .await?;
    Ok((r, sink))
}

/// Every refusal a `bind_denied` error carries, as `(service, kind, path,
/// rule)`, sorted. Panics on any other error.
#[track_caller]
pub fn bind_denied(e: &HlError) -> Vec<(String, String, String, String)> {
    let d = crate::common::helper::expect_kind(e, "bind_denied");
    let mut v: Vec<(String, String, String, String)> = d
        .get("violations")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("violations: {e:?}"))
        .iter()
        .map(|v| {
            let s = |k: &str| v[k].as_str().unwrap_or_default().to_string();
            (s("service"), s("kind"), s("path"), s("rule"))
        })
        .collect();
    v.sort();
    v
}

/// The ids of every container (running or not) of compose project
/// `project`, read on the guest; empty when there is none.
pub fn project_containers(project: &str) -> String {
    crate::common::helper::guest_root_ok(&format!(
        "docker ps -a -q --filter label=com.docker.compose.project={project}"
    ))
    .trim()
    .to_string()
}

/// The helper's baseline record of `project` on the guest.
pub fn baseline_file(project: &str) -> String {
    format!("/var/lib/hlctrl-priv/baseline/{project}.json")
}

/// Remove the helper's baseline record of `project` on the guest, so a case
/// starts as if no run had recorded one. Setup only.
pub fn clear_baseline(project: &str) {
    let _ = crate::common::helper::guest_root(&format!("rm -f {}", baseline_file(project)));
}

/// Removes every container of a compose project on the guest, and the
/// project's baseline record, when dropped, so a failed assertion leaves
/// nothing a later case would trip over, and an admin run of the case does
/// not leave a baseline that admits what a later tenant case expects
/// refused. Setup only, never the path under test.
pub struct ProjectCleanup(pub &'static str);

impl Drop for ProjectCleanup {
    fn drop(&mut self) {
        let _ = crate::common::helper::guest_root(&format!(
            "docker ps -a -q --filter label=com.docker.compose.project={} | xargs -r docker rm -f",
            self.0
        ));
        clear_baseline(self.0);
    }
}
