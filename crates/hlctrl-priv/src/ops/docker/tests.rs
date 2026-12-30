//! The `docker.*` and `compose.*` ops through the real server, against a
//! fake `docker` (a `/bin/sh` script bound through `Programs::for_tests`)
//! that logs every argv and its cwd, and answers from fixture files.

#![allow(
    clippy::disallowed_methods,
    reason = "test fixtures are built with plain paths in a tempdir"
)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;

use base64::Engine as _;
use serde_json::{Value, json};

use super::{ONEOFF_LABEL, logs_result};
use crate::compose::project::ComposeProjectResolver;
use crate::docker::parse;
use crate::exec::{ChildStatus, ExecError};
use crate::exec::{Program, Programs};
use crate::fsops::accounts::AccountDb;
use crate::fsops::resolve::Roots;
use crate::lock::{LockDirs, Locker};
use crate::ops::{Runtime, RuntimePolicySource, register_all};
use crate::policy::load::parse_policy;
use crate::proto::docker_ops::LogsResult;
use crate::proto::docker_ops::RMI_WITHOUT_PROFILES;
use crate::proto::error::ErrorKind;
use crate::proto::error::HelperError;
use crate::proto::frame::limits;
use crate::proto::ops::{Features, Platform};
use crate::proto::stream::{STREAM_IN, StreamIn, data_notifications, end_notification};
use crate::proto::types::{PathRef, ProjectName, RelPath, RootName};
use crate::proto::wire::Request;
use crate::server::{Dispatcher, NoLog, Server, StaticHost, peer_cred};
use crate::zfs::holders::ContainerLookup as _;
use std::time::Duration;

/// The real resolver, unless `fx/resolve_mode` says otherwise: `missing`
/// answers `not_found` (the project does not resolve); `vanished` resolves to
/// a directory that is not there (gone between resolve and listing).
struct FxResolver {
    inner: ComposeProjectResolver,
    mode: PathBuf,
}

impl crate::ops::project::ProjectResolver for FxResolver {
    fn resolve(&self, roots: &Roots, name: &ProjectName) -> Result<PathRef, HelperError> {
        match std::fs::read_to_string(&self.mode).as_deref() {
            Ok("missing") => Err(HelperError::new(
                crate::proto::error::ErrorKind::NotFound,
                format!("no project {name}"),
            )),
            Ok("vanished") => Ok(PathRef {
                root: RootName::parse("apps").unwrap(),
                rel: RelPath::parse("gone").unwrap(),
            }),
            _ => self.inner.resolve(roots, name),
        }
    }

    fn resolve_ancestors(
        &self,
        roots: &Roots,
        name: &ProjectName,
    ) -> Result<(PathRef, Vec<RelPath>), HelperError> {
        match std::fs::read_to_string(&self.mode).as_deref() {
            Ok("missing" | "vanished") => self.resolve(roots, name).map(|d| (d, Vec::new())),
            _ => self.inner.resolve_ancestors(roots, name),
        }
    }
}

const SCRIPT: &str = r#"#!/bin/sh
T='@T@'
{ printf 'DIR=%s\n' "$(pwd -P)"; for a in "$@"; do printf 'A %s\n' "$a"; done; printf 'END\n'; } >> "$T/argv.log"
case "$1" in
ps) case "$*" in *traefik_enable*) cat "$T/fx/labels_ps.out" ;; *\"mounts\"*) cat "$T/fx/volume_ps.out" ;; *config-hash*) cat "$T/fx/hash_ps.out" ;; *name=*) if [ -e "$T/fx/ps_none" ]; then exit 0; fi; n=; for a in "$@"; do case "$a" in name=*) n=${a#name=} ;; esac; done; printf '{"id":"@JOBID@","names":"%s","state":"exited","status":"Exited (0)","image":"nginx","ports":"","project":"web","service":"web","working_dir":"","config_files":"","created":"2024-05-01 10:20:30 +0200 CEST"}\n' "$n" ;; *) cat "$T/fx/ps.out" ;; esac ;;
inspect)
  case "$*" in
  *'{"pid":'*) cat "$T/fx/pids.out" ;;
  *'"restart_count":'*) cat "$T/fx/detail.out" ;;
  *bbbbbbbbbbbb*) cat "$T/fx/inspect_priv.out" ;;
  *) cat "$T/fx/inspect.out" ;;
  esac ;;
logs)
  if [ -e "$T/fx/logs.flood" ]; then head -c 20000000 /dev/zero; exit 0; fi
  if [ -e "$T/fx/logs.out" ]; then cat "$T/fx/logs.out"; cat "$T/fx/logs.out" >&2; exit 0; fi
  printf 'line1\n'; printf 'err1\n' >&2 ;;
exec)
  case "$*" in
  *' sleepy') exec sleep 30 ;;
  *' flood') head -c 100000 /dev/zero; printf tail >&2; exit 0 ;;
  *' exact') printf 0123456789; exit 0 ;;
  *' leak') cat "$T/fx/leak.out"; exit 0 ;;
  *' leak_split') printf 'pw=hunt'; sleep 0.3; printf 'er22 ok\n'; printf 'err hunter22\n' >&2; exit 0 ;;
  *) cat; exit 3 ;;
  esac ;;
cp)
  # A write (`cp -- - <id>:<dir>`) keeps the tar it was fed and puts it where
  # a read will find it; a read (`cp -- <id>:<path> -`) serves that, or says
  # what docker says when nothing is there. The fixtures that describe what was
  # there before anything was written stop describing it after the write.
  if [ "$3" = "-" ]; then
    if [ -e "$T/fx/cp.fail" ]; then echo 'Error: Cannot create temporary file: permission denied' >&2; exit 1; fi
    cat > "$T/fx/cp_in.bin"
    if [ -e "$T/fx/cp_corrupt" ]; then cat "$T/fx/cp_corrupt" > "$T/fx/cp_out"; else cat "$T/fx/cp_in.bin" > "$T/fx/cp_out"; fi
    rm -f "$T/fx/cp_tail" "$T/fx/cp_absent"
    exit 0
  fi
  if [ -e "$T/fx/cp_in.bin" ] && [ -e "$T/fx/cp_readfail" ]; then echo 'Error: failure' >&2; exit 1; fi
  if [ -e "$T/fx/cp_readall" ]; then echo 'Error: Cannot create temporary file: permission denied' >&2; exit 1; fi
  if [ -e "$T/fx/cp_silent" ]; then exit 0; fi
  if [ -e "$T/fx/cp_absent" ]; then cat "$T/fx/cp_absent" >&2; exit 1; fi
  # The probe's read, dribbled: the first tar block's worth of bytes, a pause,
  # then the rest in one full pipe read.
  if [ -e "$T/fx/cp_tail" ]; then cat "$T/fx/cp_out"; sleep 0.3; dd if="$T/fx/cp_tail" bs=65536 2>/dev/null; exit 0; fi
  if [ -e "$T/fx/cp_out" ]; then cat "$T/fx/cp_out"; exit 0; fi
  # The container is resolved to an id before the probe runs, so a path that is
  # not there is the daemon's own refusal, not the CLI's "No such container:path".
  echo "Error response from daemon: Could not find the file ${3#*:} in container ${3%%:*}" >&2
  exit 1 ;;
image)
  case "$2" in
  inspect) case "$*" in *missing*) echo 'Error: No such image: missing' >&2; exit 1 ;; esac; cat "$T/fx/image.out" ;;
  prune) printf 'Deleted Images:\ndeleted: sha256:ab\n\nTotal reclaimed space: 1GB\n' ;;
  ls) cat "$T/fx/image_ls.out" ;;
  esac ;;
system) case "$*" in *" -v "*) cat "$T/fx/df_v.out" ;; *) cat "$T/fx/df.out" ;; esac ;;
rm) if [ -e "$T/fx/rm.fail" ]; then echo boom >&2; exit 1; fi ;;
stop) if [ -e "$T/fx/stop.fail" ]; then echo boom >&2; exit 1; fi ;;
volume) case "$2" in ls) cat "$T/fx/volume_ls.out" ;; inspect) cat "$T/fx/volume_inspect.out" ;; rm) if [ -e "$T/fx/volume_rm.fail" ]; then echo "Error response from daemon: remove x: volume is in use - [abc]" >&2; exit 1; fi ;; esac ;;
network) case "$2" in
  ls) cat "$T/fx/network_ls.out" ;;
  inspect) case "$*" in *'"containers":'*) cat "$T/fx/networks.out" ;; *) cat "$T/fx/network_inspect.out" ;; esac ;;
  rm) if [ -e "$T/fx/network_rm.fail" ]; then echo 'Error response from daemon: error while removing network: network has active endpoints' >&2; exit 1; fi ;;
  esac ;;
compose)
  secret() {
    [ -e "$T/fx/secret.fail" ] || return 1
    printf 'failed to read %s/apps/web/secrets/db.env: line 1: unexpected character ":" in variable name "PASSWORD: hunter2"\n' "$T" >&2
  }
  case "$*" in
  *" config --format json"*)
    if secret; then exit 15; fi
    if [ -e "$T/fx/config.fail" ]; then echo 'invalid compose file' >&2; if [ -e "$T/fx/config_err.out" ]; then cat "$T/fx/config_err.out" >&2; fi; exit 15; fi
    case "$*" in *' --profile '*) if [ -e "$T/fx/config_profiles.json" ]; then cat "$T/fx/config_profiles.json"; exit 0; fi ;; esac
    cat "$T/fx/config.json" ;;
  *" config --hash "*)
    # By name, as the helper asks: the one line of the service.
    s=; prev=; for a in "$@"; do if [ "$prev" = "--hash" ]; then s=$a; fi; prev=$a; done
    if [ "$s" = "*" ]; then cat "$T/fx/hashes_all.out" 2>/dev/null; else grep "^$s " "$T/fx/hashes.out"; true; fi ;;
  *" config --profiles"*)
    if [ -e "$T/fx/profiles.fail" ]; then echo 'invalid compose file' >&2; exit 15; fi
    if [ -e "$T/fx/profiles.sleep" ]; then sleep "$(cat "$T/fx/profiles.sleep")"; fi
    if [ -e "$T/fx/profiles.out" ]; then cat "$T/fx/profiles.out"; fi ;;
  *" config --services"*)
    case "$*" in *' --profile '*) if [ -e "$T/fx/services_profiles.fail" ]; then echo 'container name "x" is already in use' >&2; exit 15; fi ;; esac
    if [ -e "$T/fx/services.out" ]; then cat "$T/fx/services.out"; else cut -d" " -f1 "$T/fx/hashes.out"; fi ;;
  *" ps -a --format json"*) if secret; then exit 1; fi; cat "$T/fx/compose_ps.out" ;;
  *" run --rm "*)
    case "$*" in
    *' sleepy') exec sleep 30 ;;
    *' flood') head -c 100000 /dev/zero; exit 0 ;;
    *' leak') cat "$T/fx/leak.out"; printf 'e %s\n' "$(cat "$T/fx/leak.out")" >&2; exit 0 ;;
    *) printf 'out\n'; printf 'err\n' >&2; exit 4 ;;
    esac ;;
  # A detached run answers with the container it started, the way
  # `docker compose run -d` does, and says nothing of the job itself.
  *" run -d "*)
    if [ -e "$T/fx/run_d.fail" ]; then echo 'Error: no such image: nginx' >&2; exit 125; fi
    n=; prev=; for a in "$@"; do if [ "$prev" = "--name" ]; then n=$a; fi; prev=$a; done
    printf '%s\n' "$n" ;;
  *) printf '{"status":"ok"}\n'; if [ -e "$T/fx/run.out" ]; then cat "$T/fx/run.out"; cat "$T/fx/run.out" >&2; fi; secret; printf 'progress\n' >&2 ;;
  esac ;;
esac
"#;

fn own_uid() -> u32 {
    let (a, _b) = UnixStream::pair().unwrap();
    peer_cred(&a).unwrap().uid
}

fn id(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}

struct Fx {
    _t: tempfile::TempDir,
    /// The lock directories, which must be on tmpfs; the policy roots cannot be
    /// (`/dev/shm` lies under the forbidden `/dev`).
    _locks: tempfile::TempDir,
    root: PathBuf,
    rt: Arc<Runtime>,
    locker: Locker,
    locks_ok: bool,
}

/// One logged invocation of the fake docker.
#[derive(Debug, Clone)]
struct Run {
    cwd: String,
    argv: Vec<String>,
}

impl Fx {
    fn new() -> Option<Fx> {
        Self::with_policy("")
    }

    /// As [`Fx::new`], with `extra` appended to the node policy.
    fn with_policy(extra: &str) -> Option<Fx> {
        let uid = own_uid();
        if uid == 0 {
            crate::test_require::skip(
                "peer_uid must not be 0: run the test as an unprivileged uid",
            );
            return None;
        }
        let t = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(t.path()).unwrap();
        // The candidate copies go beside the lock directory, which must be
        // private (as `/run/hlctrl-priv` is).
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mk = |p: &str, mode| {
            std::fs::DirBuilder::new()
                .mode(mode)
                .create(root.join(p))
                .unwrap()
        };
        mk("apps", 0o755);
        mk("apps/web", 0o755);
        mk("apps/web/data", 0o755);
        // A directory in a root that holds no projects: a bind of it is out
        // of the project's scope, and not elevated.
        mk("data", 0o755);
        mk("data/shared", 0o755);
        mk("fx", 0o755);
        mk("bin", 0o755);
        std::fs::write(
            root.join("apps/web/compose.yml"),
            "services:\n  web:\n    image: nginx\n    env_file: app.env\n",
        )
        .unwrap();
        std::fs::write(root.join("apps/web/.env"), "A=1\n").unwrap();
        std::fs::write(root.join("apps/web/app.env"), "B=2\n").unwrap();
        let r = root.display().to_string();
        let script = root.join("bin/docker");
        // Not `std::fs::write`: see `write_script` (ETXTBSY under parallel tests).
        let script_body = SCRIPT.replace("@T@", &r).replace("@JOBID@", &id('a'));
        crate::exec::testing::write_script(&script, &script_body);

        let fx =
            |name: &str, body: String| std::fs::write(root.join("fx").join(name), body).unwrap();
        fx(
            "ps.out",
            format!(
                concat!(
                    r#"{{"id":"{a}","names":"web-1","state":"running","status":"Up","image":"nginx","ports":"","project":"web","service":"web","working_dir":"{r}/apps/web","config_files":"{r}/apps/web/compose.yml"}}"#,
                    "\n",
                    r#"{{"id":"{b}","names":"priv-1","state":"running","status":"Up","image":"agent","ports":"","project":"","service":"","working_dir":"","config_files":""}}"#,
                    "\n"
                ),
                a = id('a'),
                b = id('b'),
                r = r,
            ),
        );
        let inspect = |i: &str, privileged: bool| {
            format!(
                r#"{{"id":"{i}","name":"/n","image":"sha256:1","config_image":"nginx","state":"running","pid":42,"privileged":{privileged},"pid_mode":"","network_mode":"bridge","cap_add":null,"devices":null,"mounts":[],"labels":{{"com.docker.compose.project":"web","other":"x"}}}}"#
            )
        };
        fx("inspect.out", inspect(&id('a'), false) + "\n");
        fx("inspect_priv.out", inspect(&id('b'), true) + "\n");
        fx(
            "detail.out",
            format!(
                r#"{{"id":"{}","name":"/web-1","config_image":"nginx","restart_count":2,"state":{{"Status":"running","ExitCode":0,"StartedAt":"t","FinishedAt":"f","OOMKilled":false}},"env":["PW=hunter2","A=1"],"mounts":[],"networks":{{}},"labels":null,"restart_policy":{{"Name":"always"}}}}"#,
                id('a')
            ) + "\n",
        );
        fx(
            "pids.out",
            format!(
                "{{\"pid\":42,\"id\":\"{}\",\"name\":\"/web-1\"}}\n{{\"pid\":0,\"id\":\"{}\",\"name\":\"/priv-1\"}}\n",
                id('a'),
                id('b')
            ),
        );
        fx(
            "image.out",
            r#"{"id":"sha256:ab","repo_digests":["nginx@sha256:cd"],"os":"linux","arch":"amd64","variant":null}"#.to_string() + "\n",
        );
        fx(
            "image_ls.out",
            r#"{"ID":"sha256:ab","Repository":"nginx","Tag":"1","Digest":"sha256:cd","CreatedAt":"2024","Size":"1MB"}"#.to_string() + "\n",
        );
        fx(
            "df.out",
            r#"{"Active":"1","Reclaimable":"0B","Size":"1GB","TotalCount":"2","Type":"Images"}"#
                .to_string()
                + "\n",
        );
        fx("volume_ls.out", String::new());
        fx("volume_inspect.out", String::new());
        fx("network_ls.out", String::new());
        fx("hash_ps.out", String::new());
        fx("hashes.out", String::new());
        fx("network_inspect.out", String::new());
        fx(
            "compose_ps.out",
            r#"{"Name":"web-1","Service":"web","State":"running","Image":"nginx"}"#.to_string()
                + "\n",
        );
        fx("config.json", config_json(&r, "./data"));

        let yaml = format!(
            r#"
version: 1
peer_uid: {uid}
roots:
  apps:
    path: "{r}/apps"
    projects: true
  data:
    path: "{r}/data"
fs:
  allow_paths: ["{r}/apps/**"]
{extra}"#
        );
        let policy = parse_policy(&yaml).unwrap();
        let roots = match Roots::open(&policy) {
            Ok(r) => r,
            Err((name, e)) => {
                crate::test_require::skip(format!("root {name} did not open ({e})"));
                return None;
            }
        };
        let lock_root = crate::test_tmpfs::tmpfs_tempdir();
        for d in ["locks", "holders"] {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(lock_root.path().join(d))
                .unwrap();
        }
        let dirs = LockDirs::new(
            lock_root.path().join("locks"),
            lock_root.path().join("holders"),
        );
        let locks_ok = match dirs.check() {
            Ok(()) => true,
            Err(e) => {
                crate::test_require::skip(format!("the lock directory is not on tmpfs: {e}"));
                false
            }
        };
        let locker = Locker::new(dirs);
        let programs = Arc::new(Programs::for_tests(
            Platform::Debian,
            &[(Program::Docker, script.to_str().unwrap())],
        ));
        let rt = Arc::new(Runtime {
            policy,
            digest: "sha256:00".into(),
            policy_path: "/etc/hlctrl/policy.yaml".into(),
            roots,
            accounts: AccountDb::system(),
            projects: Box::new(FxResolver {
                inner: ComposeProjectResolver::new(programs.clone()),
                mode: root.join("fx/resolve_mode"),
            }),
            locker: locker.clone(),
            programs,
            baseline: crate::baseline::store::BaselineStore::at(root.join("baseline")).unwrap(),
        });
        Some(Fx {
            _t: t,
            _locks: lock_root,
            root,
            rt,
            locker,
            locks_ok,
        })
    }

    fn path(&self, p: &str) -> PathBuf {
        self.root.join(p)
    }

    /// The real path of `data/shared`: inside a policy root, outside every
    /// project.
    fn shared(&self) -> String {
        format!("{}/data/shared", self.root.display())
    }

    fn server(&self) -> Server {
        let mut d = Dispatcher::new();
        register_all(&mut d, &self.rt);
        crate::lock::register(&mut d, &self.locker);
        crate::ops::policy::register(
            &mut d,
            &Arc::new(crate::ops::policy::SyncConfig::new(
                crate::policy::load::LoadConfig::production(),
                self.rt.programs.clone(),
            )),
        );
        Server::new(
            Box::new(RuntimePolicySource(self.rt.clone())),
            Box::new(StaticHost {
                platform: Platform::Debian,
                features: Features::default(),
            }),
            d,
        )
        .with_log(Box::new(NoLog))
        .with_sessions(Box::new(self.locker.clone()))
    }

    /// One call, with optional stream-0 input sent after the request.
    /// Returns the decoded output streams (1 and 2) and the response.
    fn call_in(
        &self,
        method: &str,
        params: Value,
        input: Option<&[u8]>,
    ) -> (Vec<u8>, Vec<u8>, Value) {
        let (mut client, srv) = UnixStream::pair().unwrap();
        let server = self.server();
        let h = thread::spawn(move || {
            let w = srv.try_clone().unwrap();
            server.serve(srv, w);
        });
        let mut line = Request {
            id: 1,
            method: method.into(),
            params: crate::proto::role::as_admin(method, params)
                .as_object()
                .cloned(),
        }
        .to_line();
        if let Some(bytes) = input {
            for n in data_notifications(1, STREAM_IN, bytes) {
                line.extend(n.to_line());
            }
            line.extend(end_notification(1, STREAM_IN).to_line());
        }
        client.write_all(&line).unwrap();
        let mut reader = BufReader::new(client.try_clone().unwrap());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let resp = loop {
            let mut l = String::new();
            assert!(reader.read_line(&mut l).unwrap() > 0, "connection closed");
            let v: Value = serde_json::from_str(&l).unwrap();
            if v.get("id").is_some() {
                break v;
            }
            if v["method"] == "stream.data" {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(v["params"]["data"].as_str().unwrap())
                    .unwrap();
                match v["params"]["stream"].as_u64() {
                    Some(1) => out.extend(bytes),
                    Some(2) => err.extend(bytes),
                    s => panic!("unexpected stream {s:?}"),
                }
            }
        };
        drop(reader);
        drop(client);
        h.join().unwrap();
        (out, err, resp)
    }

    fn call(&self, method: &str, params: Value) -> Value {
        self.call_in(method, params, None).2
    }

    /// One call as `role` (a tenant, or `"admin"`).
    fn call_as(&self, method: &str, params: Value, role: &Value) -> Value {
        self.call(method, as_role(params, role))
    }

    fn runs(&self) -> Vec<Run> {
        let log = std::fs::read_to_string(self.path("argv.log")).unwrap_or_default();
        let mut runs = Vec::new();
        let mut cur: Option<Run> = None;
        for l in log.lines() {
            if let Some(c) = l.strip_prefix("DIR=") {
                cur = Some(Run {
                    cwd: c.to_string(),
                    argv: Vec::new(),
                });
            } else if let Some(a) = l.strip_prefix("A ") {
                cur.as_mut().unwrap().argv.push(a.to_string());
            } else if l == "END" {
                runs.push(cur.take().unwrap());
            }
        }
        runs
    }

    fn last(&self) -> Run {
        self.runs().pop().expect("docker ran")
    }

    fn clear_log(&self) {
        let _ = std::fs::remove_file(self.path("argv.log"));
    }

    fn set_config(&self, body: String) {
        std::fs::write(self.path("fx/config.json"), body).unwrap();
    }
}

/// A rendered config binding `bind_source` into service `web`, with an
/// interpolated secret value that must never leave the helper.
fn config_json(root: &str, bind_source: &str) -> String {
    let source = if bind_source.starts_with('/') {
        bind_source.to_string()
    } else {
        format!("{root}/apps/web/{}", bind_source.trim_start_matches("./"))
    };
    json!({
        "name": "web",
        "services": {
            "web": {
                "image": "nginx",
                "environment": {"PW": "hunter2-rendered"},
                "env_file": [{"path": format!("{root}/apps/web/app.env"), "required": true}],
                "volumes": [{"type": "bind", "source": source, "target": "/data"}]
            }
        }
    })
    .to_string()
}

fn ok(v: &Value) -> &Value {
    assert!(v.get("error").is_none(), "unexpected error: {v}");
    &v["result"]
}

fn err_kind(v: &Value) -> &str {
    v["error"]["data"]["kind"].as_str().unwrap_or("<none>")
}

/// The wire role of a tenant confined to `projects`, with `exec_privileged`
/// in its allowance when asked.
fn tenant(projects: &[&str], exec_privileged: bool) -> Value {
    let mut t = json!({"projects": projects});
    if exec_privileged {
        t["allowance"] = json!({"exec_privileged": true});
    }
    json!({"tenant": t})
}

/// The wire role of a tenant confined to `projects`, holding `allowance`,
/// written as `all` (fields for every service), `services` (each service's
/// own fields) and `exec_privileged`: one wire entry for `all` and one per
/// service ([`Allowance::from_parts`](crate::proto::role::Allowance::from_parts)).
fn tenant_allowance(projects: &[&str], allowance: Value) -> Value {
    let mut entries = Vec::new();
    if let Some(all) = allowance.get("all") {
        entries.push(json!({ "fields": all }));
    }
    if let Some(services) = allowance.get("services").and_then(Value::as_object) {
        for (svc, fields) in services {
            entries.push(json!({ "services": [svc], "fields": fields }));
        }
    }
    let mut wire = json!({ "entries": entries });
    if let Some(x) = allowance.get("exec_privileged") {
        wire["exec_privileged"] = x.clone();
    }
    json!({"tenant": {"projects": projects, "allowance": wire}})
}

/// As [`tenant_allowance`], for an allowance of only `all` fields.
fn tenant_holding(projects: &[&str], all: Value) -> Value {
    tenant_allowance(projects, json!({ "all": all }))
}

/// The tenant of project `web` with an empty allowance: refused whatever
/// reaches outside its project.
fn web_tenant() -> Value {
    tenant(&["web"], false)
}

/// The admin role.
fn admin() -> Value {
    json!("admin")
}

/// `params` sent as `role`.
fn as_role(mut params: Value, role: &Value) -> Value {
    params["role"] = role.clone();
    params
}

/// The inspect fixture of `web-1` (project `web`), privileged or not.
fn web_inspect(privileged: bool) -> String {
    format!(
        r#"{{"id":"{}","name":"/web-1","image":"sha256:1","config_image":"nginx","state":"running","pid":42,"privileged":{privileged},"pid_mode":"","network_mode":"bridge","cap_add":null,"devices":null,"mounts":[],"labels":{{"com.docker.compose.project":"web"}}}}"#,
        id('a')
    ) + "\n"
}

fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_string()).collect()
}

/// A helper built as `main` builds it serves the whole catalogue: the client
/// treats an op of `Method::ALL` that `meta.hello` omits as missing (§4.6),
/// so a same-build helper must list every one.
#[test]
fn a_full_helper_serves_every_catalogue_op() {
    let Some(fx) = Fx::new() else { return };
    let served = fx.server().ops();
    let missing: Vec<&str> = crate::proto::method::Method::ALL
        .iter()
        .filter(|m| !served.contains(m))
        .map(|m| m.as_str())
        .collect();
    assert!(missing.is_empty(), "not served: {missing:?}");
}

// ---------------------------------------------------------------------------
// docker.*
// ---------------------------------------------------------------------------

#[test]
fn ps_argv_and_filters() {
    let Some(fx) = Fx::new() else { return };
    let r = fx.call("docker.ps", json!({"filter": {"project": "web"}}));
    assert_eq!(ok(&r).as_array().unwrap().len(), 2);
    assert_eq!(
        fx.last().argv,
        [
            "ps",
            "--filter",
            "label=com.docker.compose.project=web",
            "--no-trunc",
            "--format",
            parse::PS_FORMAT
        ]
    );
    let r = fx.call(
        "docker.ps",
        json!({"filter": {"name": "priv-1"}, "include_stopped": true}),
    );
    let rows = ok(&r).as_array().unwrap();
    assert_eq!(rows.len(), 1, "the name filter is exact, in the helper");
    assert_eq!(rows[0]["id"], id('b'));
    assert_eq!(
        fx.last().argv,
        ["ps", "-a", "--no-trunc", "--format", parse::PS_FORMAT]
    );
    let r = fx.call("docker.ps", json!({"filter": {"service": "-x"}}));
    assert_eq!(err_kind(&r), "schema");
}

#[test]
fn container_inspect_resolves_through_ps() {
    let Some(fx) = Fx::new() else { return };
    let r = fx.call("docker.container_inspect", json!({"container": "web-1"}));
    let i = ok(&r);
    assert_eq!(i["id"], id('a'));
    assert_eq!(i["privileged"], false);
    assert!(
        i["labels"].get("other").is_none(),
        "only compose labels: {i}"
    );
    let runs = fx.runs();
    assert_eq!(runs[0].argv[..2], strs(&["ps", "-a"]));
    assert_eq!(
        runs[1].argv,
        [
            "inspect",
            "--type",
            "container",
            "--format",
            parse::INSPECT_FORMAT,
            "--",
            &id('a')
        ]
    );
    // An id prefix resolves; an unknown name is not_found and never reaches
    // docker inspect.
    fx.clear_log();
    let r = fx.call(
        "docker.container_inspect",
        json!({"container": "bbbbbbbbbbbb"}),
    );
    assert_eq!(ok(&r)["privileged"], true);
    fx.clear_log();
    let r = fx.call("docker.container_inspect", json!({"container": "nope"}));
    assert_eq!(err_kind(&r), "not_found");
    assert_eq!(fx.runs().len(), 1);
}

/// `docker.container_detail` resolves as `container_inspect` does, sends only
/// the id found, and returns env unmasked when the project has no secrets
/// (`fs.redact` masking is the controller's).
#[test]
fn container_detail_resolves_through_ps() {
    let Some(fx) = Fx::new() else { return };
    let r = fx.call("docker.container_detail", json!({"container": "web-1"}));
    let d = ok(&r);
    assert_eq!(d["id"], id('a'));
    assert_eq!(d["name"], "web-1");
    assert_eq!(d["state"]["restart_count"], 2);
    assert_eq!(d["env"][0], json!({"name": "PW", "value": "hunter2"}));
    assert_eq!(d["restart_policy"], "always");
    assert!(d.get("health").is_none(), "{d}");
    let runs = fx.runs();
    assert_eq!(runs[0].argv[..2], strs(&["ps", "-a"]));
    assert_eq!(
        runs[1].argv,
        [
            "inspect",
            "--type",
            "container",
            "--format",
            parse::DETAIL_FORMAT,
            "--",
            &id('a')
        ]
    );
    // An unknown name is not_found and never reaches docker inspect; a
    // malformed one is a schema error.
    fx.clear_log();
    let r = fx.call("docker.container_detail", json!({"container": "nope"}));
    assert_eq!(err_kind(&r), "not_found");
    assert_eq!(fx.runs().len(), 1);
    let r = fx.call("docker.container_detail", json!({"container": "-x"}));
    assert_eq!(err_kind(&r), "schema");
}

/// A value whose name the project's `secrets/*.env` assigns never leaves
/// the helper: it comes back empty and `withheld`; the others are returned.
#[test]
fn container_detail_withholds_secret_env_values() {
    let Some(fx) = Fx::new() else { return };
    std::fs::create_dir(fx.path("apps/web/secrets")).unwrap();
    std::fs::write(fx.path("apps/web/secrets/db.env"), "PW=other\n").unwrap();
    // Not an env file: never parsed, so its content cannot fail the scan.
    std::fs::write(fx.path("apps/web/secrets/cert.pem"), "-----BEGIN\n").unwrap();
    let r = fx.call("docker.container_detail", json!({"container": "web-1"}));
    let d = ok(&r);
    assert_eq!(
        d["env"],
        json!([
            {"name": "PW", "value": "", "withheld": true},
            {"name": "A", "value": "1"},
        ])
    );
    assert!(!d.to_string().contains("hunter2"), "{d}");
}

/// The whole `secrets/` tree is scanned: a dotenv file in a subdirectory, and
/// one without an `.env` suffix, withhold their names, and the count is
/// reported. A file that is not dotenv contributes no names.
#[test]
fn container_detail_scans_the_whole_secrets_tree() {
    let Some(fx) = Fx::new() else { return };
    std::fs::create_dir_all(fx.path("apps/web/secrets/sub/deep")).unwrap();
    std::fs::write(fx.path("apps/web/secrets/sub/deep/app.env"), "PW=other\n").unwrap();
    std::fs::write(fx.path("apps/web/secrets/sub/key.pem"), "-----BEGIN\nxx\n").unwrap();
    std::fs::write(fx.path("apps/web/secrets/raw"), "just a password\n").unwrap();
    let r = fx.call("docker.container_detail", json!({"container": "web-1"}));
    let d = ok(&r);
    assert_eq!(
        d["env"],
        json!([
            {"name": "PW", "value": "", "withheld": true},
            {"name": "A", "value": "1"},
        ])
    );
    assert_eq!(d["env_withheld"], 1);
    // Another name, in a file without an `.env` suffix.
    std::fs::write(fx.path("apps/web/secrets/sub/other.conf"), "A=2\n").unwrap();
    let r = fx.call("docker.container_detail", json!({"container": "web-1"}));
    let d = ok(&r);
    assert_eq!(d["env_withheld"], 2);
    assert_eq!(
        d["env"][1],
        json!({"name": "A", "value": "", "withheld": true})
    );
}

/// Nothing withheld: the count is omitted. A file without the `.env` suffix
/// that does not parse as dotenv (an unterminated quote) yields no names
/// rather than withholding all.
#[test]
fn container_detail_reports_no_count_when_nothing_is_withheld() {
    let Some(fx) = Fx::new() else { return };
    std::fs::create_dir(fx.path("apps/web/secrets")).unwrap();
    std::fs::write(fx.path("apps/web/secrets/notes.txt"), "B='open\n").unwrap();
    let r = fx.call("docker.container_detail", json!({"container": "web-1"}));
    let d = ok(&r);
    assert_eq!(d["env"][0], json!({"name": "PW", "value": "hunter2"}));
    assert!(d.get("env_withheld").is_none(), "{d}");
}

/// Assert every env value of `web-1` is withheld (names unknown).
fn assert_all_withheld(fx: &Fx) {
    let r = fx.call("docker.container_detail", json!({"container": "web-1"}));
    let d = ok(&r);
    assert_eq!(
        d["env"],
        json!([
            {"name": "PW", "value": "", "withheld": true},
            {"name": "A", "value": "", "withheld": true},
        ]),
        "{d}"
    );
}

/// Assert `PW` stays readable and `web-1` still answers `docker.exec`.
fn assert_detail_and_exec_work(fx: &Fx) {
    let r = fx.call("docker.container_detail", json!({"container": "web-1"}));
    let d = ok(&r);
    assert_eq!(
        d["env"][0],
        json!({"name": "PW", "value": "hunter2"}),
        "{d}"
    );
    assert_exec_runs(fx);
}

fn assert_exec_runs(fx: &Fx) {
    std::fs::write(fx.path("fx/leak.out"), "plain\n").unwrap();
    let (out, _, r) = fx.call_in(
        "docker.exec",
        json!({"container": "web-1", "argv": ["leak"]}),
        None,
    );
    assert!(r.get("error").is_none(), "{r}");
    assert_eq!(String::from_utf8(out).unwrap(), "plain\n");
}

/// A `*.env` file whose keys cannot be established makes every value
/// withheld, however it fails: a file that does not parse, and one that is
/// not UTF-8, at the top level or nested.
#[test]
fn container_detail_withholds_all_when_an_env_file_does_not_parse() {
    let Some(fx) = Fx::new() else { return };
    std::fs::create_dir_all(fx.path("apps/web/secrets/sub")).unwrap();
    std::fs::write(fx.path("apps/web/secrets/db.env"), "A=1\nB='open\n").unwrap();
    assert_all_withheld(&fx);
    std::fs::write(fx.path("apps/web/secrets/db.env"), [0xff, 0xfe, b'=']).unwrap();
    assert_all_withheld(&fx);
    std::fs::remove_file(fx.path("apps/web/secrets/db.env")).unwrap();
    std::fs::write(fx.path("apps/web/secrets/sub/x.ENV"), "B='open\n").unwrap();
    assert_all_withheld(&fx);
}

fn mkfifo(path: &std::path::Path) {
    let dir = std::fs::File::open(path.parent().unwrap()).unwrap();
    rustix::fs::mknodat(
        &dir,
        path.file_name().unwrap(),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
}

/// A nested symlink or fifo never fails `docker.exec`; the detail is
/// unaffected unless the skipped entry's name ends `.env`.
#[test]
fn nested_symlink_and_fifo_are_skipped_not_fatal() {
    let Some(fx) = Fx::new() else { return };
    std::fs::create_dir_all(fx.path("apps/web/secrets/sub")).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", fx.path("apps/web/secrets/sub/link")).unwrap();
    mkfifo(&fx.path("apps/web/secrets/sub/pipe"));
    assert_detail_and_exec_work(&fx);
    // Skipped `.env` entries make the names unknown: withhold all.
    std::os::unix::fs::symlink("/etc/hostname", fx.path("apps/web/secrets/sub/l.env")).unwrap();
    assert_all_withheld(&fx);
    assert_exec_runs(&fx);
    std::fs::remove_file(fx.path("apps/web/secrets/sub/l.env")).unwrap();
    assert_detail_and_exec_work(&fx);
    mkfifo(&fx.path("apps/web/secrets/sub/p.env"));
    assert_all_withheld(&fx);
    assert_exec_runs(&fx);
}

/// A nested oversized file does not fail `docker.exec`; when it is a `*.env`
/// file the detail withholds all.
#[test]
fn nested_oversized_file_is_skipped_and_an_env_one_withholds_all() {
    let Some(fx) = Fx::new() else { return };
    std::fs::create_dir_all(fx.path("apps/web/secrets/sub")).unwrap();
    let big = vec![b'x'; (1 << 20) + 1];
    std::fs::write(fx.path("apps/web/secrets/sub/big.bin"), &big).unwrap();
    assert_detail_and_exec_work(&fx);
    std::fs::write(fx.path("apps/web/secrets/sub/big.env"), &big).unwrap();
    assert_all_withheld(&fx);
    assert_exec_runs(&fx);
}

/// Past the file cap the walk stops: exec still works with what was read, and
/// the names are unknown, so the detail withholds all.
#[test]
fn secrets_file_cap_withholds_all_names_but_exec_continues() {
    let Some(fx) = Fx::new() else { return };
    std::fs::create_dir_all(fx.path("apps/web/secrets/sub")).unwrap();
    std::fs::write(fx.path("apps/web/secrets/token"), "tok-abcdef-123456\n").unwrap();
    for i in 0..super::super::secret::SECRET_SCAN_MAX {
        std::fs::write(fx.path(&format!("apps/web/secrets/sub/f{i}")), "v\n").unwrap();
    }
    assert_all_withheld(&fx);
    std::fs::write(fx.path("fx/leak.out"), "t tok-abcdef-123456\n").unwrap();
    let (out, _, r) = fx.call_in(
        "docker.exec",
        json!({"container": "web-1", "argv": ["leak"]}),
        None,
    );
    assert!(r.get("error").is_none(), "{r}");
    assert_eq!(String::from_utf8(out).unwrap(), "t <redacted>\n");
}

/// Secrets too large to scrub in full refuse the exec (the output would go
/// out unscrubbed otherwise); the detail still answers, every value withheld.
#[test]
fn secrets_past_the_scrub_byte_cap_refuse_exec_but_not_the_detail() {
    let Some(fx) = Fx::new() else { return };
    std::fs::create_dir_all(fx.path("apps/web/secrets/sub")).unwrap();
    for i in 0..17u8 {
        let body = vec![b'a' + i; 1 << 20];
        std::fs::write(fx.path(&format!("apps/web/secrets/sub/blob{i}")), body).unwrap();
    }
    std::fs::write(fx.path("fx/leak.out"), "plain\n").unwrap();
    let (_, _, r) = fx.call_in(
        "docker.exec",
        json!({"container": "web-1", "argv": ["leak"]}),
        None,
    );
    assert_eq!(err_kind(&r), "limit_exceeded", "{r}");
    // The detail still answers, with nothing that could hold a value.
    assert_all_withheld(&fx);
}

/// Only a project that does not resolve has no `secrets/` to scrub; a
/// resolved project whose directory is gone before it is listed fails
/// `docker.exec` rather than scrubbing nothing.
#[test]
fn exec_fails_when_a_resolved_project_dir_vanishes_but_not_when_unresolved() {
    let Some(fx) = Fx::new() else { return };
    std::fs::write(fx.path("fx/resolve_mode"), "missing").unwrap();
    assert_exec_runs(&fx);
    std::fs::write(fx.path("fx/resolve_mode"), "vanished").unwrap();
    std::fs::write(fx.path("fx/leak.out"), "plain\n").unwrap();
    let (_, _, r) = fx.call_in(
        "docker.exec",
        json!({"container": "web-1", "argv": ["leak"]}),
        None,
    );
    assert!(r.get("error").is_some(), "{r}");
    assert_all_withheld(&fx);
}

/// Nested past the depth cap: skipped, names unknown.
#[test]
fn secrets_depth_cap_withholds_all_names_but_exec_continues() {
    let Some(fx) = Fx::new() else { return };
    let mut deep = String::from("apps/web/secrets");
    for _ in 0..=super::super::secret::SECRET_WALK_DEPTH {
        deep.push_str("/d");
    }
    std::fs::create_dir_all(fx.path(&deep)).unwrap();
    assert_all_withheld(&fx);
    assert_exec_runs(&fx);
}

/// A top-level symlink still fails `docker.exec`, as before.
#[test]
fn a_top_level_special_file_still_fails_exec() {
    let Some(fx) = Fx::new() else { return };
    std::fs::create_dir(fx.path("apps/web/secrets")).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", fx.path("apps/web/secrets/plain")).unwrap();
    let (_, _, r) = fx.call_in(
        "docker.exec",
        json!({"container": "web-1", "argv": ["leak"]}),
        None,
    );
    assert!(r.get("error").is_some(), "{r}");
    // The values are incomplete: the detail withholds every env value.
    assert_all_withheld(&fx);
}

/// The floor matches a `secrets` directory and an `.env` suffix in any case;
/// so does the scan.
#[test]
fn container_detail_secret_scan_ignores_case() {
    let Some(fx) = Fx::new() else { return };
    std::fs::create_dir(fx.path("apps/web/Secrets")).unwrap();
    std::fs::write(fx.path("apps/web/Secrets/DB.ENV"), "PW=x\n").unwrap();
    let r = fx.call("docker.container_detail", json!({"container": "web-1"}));
    let d = ok(&r);
    assert_eq!(
        d["env"][0],
        json!({"name": "PW", "value": "", "withheld": true})
    );
    assert_eq!(d["env"][1], json!({"name": "A", "value": "1"}));
}

/// When the secret names cannot be established, no value is known to be
/// safe: every one is withheld and the rest of the detail still answers.
#[test]
fn container_detail_withholds_every_value_when_secrets_are_unknown() {
    let Some(fx) = Fx::new() else { return };
    let all_withheld = |d: &Value| {
        assert_eq!(
            d["env"],
            json!([
                {"name": "PW", "value": "", "withheld": true},
                {"name": "A", "value": "", "withheld": true},
            ])
        );
        assert_eq!(d["state"]["restart_count"], 2);
    };
    // An env secret that does not parse.
    std::fs::create_dir(fx.path("apps/web/secrets")).unwrap();
    std::fs::write(fx.path("apps/web/secrets/db.env"), "A=1\nB='open\n").unwrap();
    let r = fx.call("docker.container_detail", json!({"container": "web-1"}));
    all_withheld(ok(&r));
    // An env secret that is a symlink.
    std::fs::remove_file(fx.path("apps/web/secrets/db.env")).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", fx.path("apps/web/secrets/db.env")).unwrap();
    let r = fx.call("docker.container_detail", json!({"container": "web-1"}));
    all_withheld(ok(&r));
    // No compose project label.
    let r = fx.call("docker.container_detail", json!({"container": "priv-1"}));
    all_withheld(ok(&r));
    // No compose project label, with a node-wide set that is complete: the
    // names other projects' files assign say nothing of this container's
    // env, so every value is still withheld.
    std::fs::remove_file(fx.path("apps/web/secrets/db.env")).unwrap();
    std::fs::write(fx.path("apps/web/secrets/db.env"), "PW=other\n").unwrap();
    let r = fx.call("docker.container_detail", json!({"container": "priv-1"}));
    all_withheld(ok(&r));
    assert!(ok(&r).get("scrub_incomplete").is_none(), "{r}");
    let r = fx.call("docker.container_detail", json!({"container": "web-1"}));
    assert_eq!(
        ok(&r)["env"],
        json!([
            {"name": "PW", "value": "", "withheld": true},
            {"name": "A", "value": "1"},
        ])
    );
}

#[test]
fn withhold_secret_env_matches_a_cut_name_by_prefix() {
    let var = |name: &str, truncated: bool| crate::proto::docker_ops::EnvVar {
        name: name.into(),
        value: "v".into(),
        truncated,
        withheld: false,
    };
    let cut = "A".repeat(crate::proto::docker_ops::DETAIL_VALUE_MAX);
    let keys: std::collections::BTreeSet<String> =
        [format!("{cut}_LONG"), "SECRET_LONG".to_string()].into();
    let mut env = vec![
        var(&cut, true),
        var(&cut, false),
        var("OTHER", true),
        // Only the value was cut: the short name is a prefix of a secret
        // name but was not itself cut.
        var("SECRET", true),
    ];
    assert_eq!(super::withhold_secret_env(&mut env, Some(&keys)), 1);
    assert!(env[0].withheld && env[0].value.is_empty());
    assert!(!env[1].withheld && env[1].value == "v");
    assert!(!env[2].withheld);
    assert!(!env[3].withheld && env[3].value == "v");
    assert_eq!(super::withhold_secret_env(&mut env, None), 4);
    assert!(env.iter().all(|e| e.withheld && e.value.is_empty()));
}

#[test]
fn image_inspect_argv_and_not_found() {
    let Some(fx) = Fx::new() else { return };
    let r = fx.call("docker.image_inspect", json!({"image": "nginx:1"}));
    assert_eq!(ok(&r)["repo_digests"][0], "nginx@sha256:cd");
    assert_eq!(
        fx.last().argv,
        [
            "image",
            "inspect",
            "--format",
            parse::IMAGE_FORMAT,
            "--",
            "nginx:1"
        ]
    );
    // A missing `Variant` key must render as null, not fail the template.
    assert!(parse::IMAGE_FORMAT.contains(r#""variant":{{json (index . "Variant")}}"#));
    assert!(!parse::IMAGE_FORMAT.contains(".Variant"));
    let r = fx.call("docker.image_inspect", json!({"image": "missing"}));
    assert_eq!(err_kind(&r), "not_found");
    let r = fx.call("docker.image_inspect", json!({"image": "-x"}));
    assert_eq!(err_kind(&r), "schema");
}

#[test]
fn logs_stream_both_outputs() {
    let Some(fx) = Fx::new() else { return };
    let (out, err, r) = fx.call_in(
        "docker.logs",
        json!({"container": "web-1", "tail": 50, "since": "10m", "follow": true}),
        None,
    );
    assert_eq!(ok(&r), &json!({}));
    assert_eq!(out, b"line1\n");
    assert_eq!(err, b"err1\n");
    assert_eq!(
        fx.last().argv,
        [
            "logs",
            "--tail",
            "50",
            "--since",
            "10m",
            "--follow",
            "--",
            &id('a')
        ]
    );
    let r = fx.call("docker.logs", json!({"container": "web-1", "tail": 0}));
    assert_eq!(err_kind(&r), "schema");
    let r = fx.call(
        "docker.logs",
        json!({"container": "web-1", "tail": 1, "since": "1h; rm"}),
    );
    assert_eq!(err_kind(&r), "schema");
}

/// A log read is bounded: past the output cap the child is killed and the
/// result says the output was cut, with exactly the cap streamed.
#[test]
fn logs_past_the_output_cap_end_truncated() {
    let Some(fx) = Fx::new() else { return };
    std::fs::write(fx.path("fx/logs.flood"), "").unwrap();
    let (out, _err, r) = fx.call_in(
        "docker.logs",
        json!({"container": "web-1", "tail": 50}),
        None,
    );
    assert_eq!(ok(&r), &json!({"truncated": true}));
    assert_eq!(out.len(), limits::LOGS_OUTPUT_MAX);
}

/// A time-limit or cap kill is a result with its flag; a plain failure and any
/// other error stay errors.
#[test]
fn a_logs_read_that_hit_a_bound_is_a_result() {
    let p = crate::exec::testing::sh_programs();
    let c = crate::exec::Cmd::new(p.get(Program::Docker).unwrap()).lit("logs");
    let argv = c.summary();
    let killed = Some(ChildStatus::Signaled(9));
    let timeout = ExecError::Timeout {
        program: c.program(),
        argv: argv.clone(),
        timeout: Duration::from_secs(limits::LOGS_TIMEOUT_SECS),
        status: killed,
    };
    let r = logs_result(&c, Err(timeout)).unwrap();
    assert_eq!(
        r,
        LogsResult {
            timed_out: true,
            ..LogsResult::default()
        }
    );
    assert_eq!(serde_json::to_value(r).unwrap(), json!({"timed_out": true}));
    assert_eq!(
        logs_result(&c, Ok(ChildStatus::Exited(0))).unwrap(),
        LogsResult::default()
    );
    let e = logs_result(&c, Ok(ChildStatus::Exited(1))).unwrap_err();
    assert_eq!(e.kind, ErrorKind::CommandFailed);
    let e = logs_result(
        &c,
        Err(ExecError::PeerGone {
            program: c.program(),
        }),
    )
    .unwrap_err();
    assert_ne!(e.kind, ErrorKind::CommandFailed);
}

#[test]
fn exec_pipes_stdin_and_reports_the_exit_code() {
    let Some(fx) = Fx::new() else { return };
    let (out, _err, r) = fx.call_in(
        "docker.exec",
        json!({"container": "web-1", "argv": ["cat", "--", "-n"], "user": "www-data", "workdir": "/app", "stdin": true}),
        Some(b"hello\n"),
    );
    assert_eq!(ok(&r)["exit_code"], 3);
    assert_eq!(out, b"hello\n");
    let argv = fx.last().argv;
    assert_eq!(
        argv,
        [
            "exec",
            "-i",
            "-u",
            "www-data",
            "-w",
            "/app",
            "--",
            &id('a'),
            "cat",
            "--",
            "-n"
        ]
    );
    for flag in ["-t", "--privileged", "-e", "--env-file", "-d"] {
        assert!(!argv[..7].iter().any(|a| a == flag), "{flag} in {argv:?}");
    }
    let (_, _, r) = fx.call_in(
        "docker.exec",
        json!({"container": "web-1", "argv": ["true"]}),
        None,
    );
    assert_eq!(ok(&r)["exit_code"], 3);
    assert_eq!(fx.last().argv, ["exec", "--", &id('a'), "true"]);
    let r = fx.call("docker.exec", json!({"container": "web-1", "argv": []}));
    assert_eq!(err_kind(&r), "schema");
    let r = fx.call(
        "docker.exec",
        json!({"container": "web-1", "argv": ["x"], "user": "-u"}),
    );
    assert_eq!(err_kind(&r), "schema");
}

#[test]
fn exec_reports_a_normal_exit_without_flags() {
    let Some(fx) = Fx::new() else { return };
    let (out, _, r) = fx.call_in(
        "docker.exec",
        json!({"container": "web-1", "argv": ["exact"], "max_output_bytes": 10}),
        None,
    );
    assert_eq!(
        ok(&r),
        &json!({"exit_code": 0}),
        "at the cap is not over it"
    );
    assert_eq!(out, b"0123456789");
}

/// A value held by a file in the project's `secrets/` never leaves in the
/// output, however the command came to print it (`echo true && cat <secret>`
/// is a command, not a pattern: the output is what is matched), and the run
/// says how many it replaced.
#[test]
fn exec_scrubs_the_projects_secret_values_from_the_output() {
    let Some(fx) = Fx::new() else { return };
    std::fs::create_dir(fx.path("apps/web/secrets")).unwrap();
    std::fs::write(
        fx.path("apps/web/secrets/db.env"),
        "PASSWORD=\"hunter22\"\n",
    )
    .unwrap();
    std::fs::write(fx.path("apps/web/secrets/token"), "tok-abcdef-123456\n").unwrap();
    std::fs::write(
        fx.path("fx/leak.out"),
        "true\nPASSWORD=hunter22\nauth: tok-abcdef-123456 end\nplain text\n",
    )
    .unwrap();
    let (out, _, r) = fx.call_in(
        "docker.exec",
        json!({"container": "web-1", "argv": ["leak"]}),
        None,
    );
    let out = String::from_utf8(out).unwrap();
    assert_eq!(
        out,
        "true\nPASSWORD=<redacted>\nauth: <redacted> end\nplain text\n"
    );
    assert_eq!(ok(&r)["redactions"], 2, "{r}");
    assert!(
        !out.contains("hunter22") && !out.contains("abcdef"),
        "{out}"
    );
}

/// An env var the project's `secrets/*.env` assigns is scrubbed in the
/// container whatever its name or value, with no help from the controller:
/// here the container's `PW` is `hunter2` while the file holds another value.
#[test]
fn exec_scrubs_the_container_value_of_every_var_a_secrets_env_file_assigns() {
    let Some(fx) = Fx::new() else { return };
    std::fs::create_dir(fx.path("apps/web/secrets")).unwrap();
    std::fs::write(fx.path("apps/web/secrets/db.env"), "PW=other\n").unwrap();
    std::fs::write(fx.path("fx/leak.out"), "pw is hunter2, a is 1\n").unwrap();
    let (out, _, r) = fx.call_in(
        "docker.exec",
        json!({"container": "web-1", "argv": ["leak"]}),
        None,
    );
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "pw is <redacted>, a is 1\n"
    );
    assert_eq!(ok(&r)["redactions"], 1, "{r}");
}

/// `web`'s detail answers `env` and `mounts` (docker's inspect fields).
fn set_detail(fx: &Fx, env: &[&str], mounts: Value) {
    std::fs::write(
        fx.path("fx/detail.out"),
        json!({
            "id": id('a'), "name": "/web-1", "config_image": "nginx", "restart_count": 0,
            "state": {"Status": "running", "ExitCode": 0, "StartedAt": "t", "FinishedAt": "f", "OOMKilled": false},
            "env": env, "mounts": mounts, "networks": {}, "labels": null,
            "restart_policy": {"Name": "always"}
        })
        .to_string()
            + "\n",
    )
    .unwrap();
}

/// Another project, `db`, with `secrets/db.env` and `secrets/key`.
fn foreign_secrets(fx: &Fx) {
    std::fs::create_dir_all(fx.path("apps/db/secrets")).unwrap();
    std::fs::write(
        fx.path("apps/db/compose.yml"),
        "services:\n  db:\n    image: pg\n",
    )
    .unwrap();
    std::fs::write(
        fx.path("apps/db/secrets/db.env"),
        "DB_PASSWORD=foreign-pw-1\nDB_USER=dbadmin1\n",
    )
    .unwrap();
    std::fs::write(fx.path("apps/db/secrets/key"), "foreign-key-material\n").unwrap();
}

/// MED-S1: what the admin wires into `web` from `db`'s `secrets/` (an
/// `env_file`, a `secrets:` file compose binds) is scrubbed from `web`'s
/// detail, exec and logs, for the admin and for a tenant of `web`.
#[test]
fn values_delivered_from_another_projects_secrets_are_scrubbed() {
    let Some(fx) = Fx::new() else { return };
    foreign_secrets(&fx);
    std::fs::write(
        fx.path("apps/web/compose.yml"),
        "services:\n  web:\n    image: nginx\n    env_file: ../db/secrets/db.env\n",
    )
    .unwrap();
    let r = fx.root.display().to_string();
    set_detail(
        &fx,
        &["DB_PASSWORD=foreign-pw-1", "DB_USER=dbadmin1", "A=1"],
        json!([{"Type": "bind", "Source": format!("{r}/apps/db/secrets/key"),
                "Destination": "/run/secrets/key", "RW": false}]),
    );
    std::fs::write(
        fx.path("fx/leak.out"),
        "pw foreign-pw-1 user dbadmin1 key foreign-key-material a=1\n",
    )
    .unwrap();
    let want = "pw <redacted> user <redacted> key <redacted> a=1\n";
    for role in [admin(), web_tenant()] {
        let r = fx.call_as(
            "docker.container_detail",
            json!({"container": "web-1"}),
            &role,
        );
        let d = ok(&r);
        assert_eq!(
            d["env"],
            json!([
                {"name": "DB_PASSWORD", "value": "", "withheld": true},
                {"name": "DB_USER", "value": "", "withheld": true},
                {"name": "A", "value": "1"},
            ]),
            "{d}"
        );
        assert!(!d.to_string().contains("foreign-key-material"), "{d}");
        let (out, _, r) = fx.call_in(
            "docker.exec",
            as_role(json!({"container": "web-1", "argv": ["leak"]}), &role),
            None,
        );
        assert_eq!(String::from_utf8(out).unwrap(), want, "{r}");
        assert!(ok(&r).get("scrub_incomplete").is_none(), "{r}");
        std::fs::copy(fx.path("fx/leak.out"), fx.path("fx/logs.out")).unwrap();
        let (out, err, r) = fx.call_in(
            "docker.logs",
            as_role(json!({"container": "web-1", "tail": 10}), &role),
            None,
        );
        assert_eq!(String::from_utf8(out).unwrap(), want, "{r}");
        assert_eq!(String::from_utf8(err).unwrap(), want, "{r}");
        std::fs::remove_file(fx.path("fx/logs.out")).unwrap();
        // The Loki path names the container.
        let r = fx.call_as(
            "secret.scrub",
            json!({"project": "web", "container": "web-1",
                   "lines": ["pw foreign-pw-1 key foreign-key-material"]}),
            &role,
        );
        assert_eq!(
            ok(&r)["lines"],
            json!(["pw <redacted> key <redacted>"]),
            "{r}"
        );
    }
}

/// A tenant's compose ops scrub what the project's containers hold from a
/// foreign `env_file` its compose files name, as an op on one of them does,
/// though the tenant's pre-check refuses the file before compose reads it:
/// a second line. A value of the file no container holds is not added (no
/// oracle); with no container, nothing is.
#[test]
fn a_tenants_compose_set_holds_what_its_containers_hold_from_a_foreign_env_file() {
    let Some(fx) = Fx::new() else { return };
    foreign_secrets(&fx);
    std::fs::write(
        fx.path("apps/web/compose.yml"),
        "services:\n  web:\n    image: nginx\n    env_file: ../db/secrets/db.env\n",
    )
    .unwrap();
    set_detail(&fx, &["DB_PASSWORD=foreign-pw-1", "A=1"], json!([]));
    let web = ProjectName::parse("web").unwrap();
    let tenant: crate::proto::role::Role = serde_json::from_value(web_tenant()).unwrap();
    let set =
        crate::ops::compose::project_set(&fx.rt, &crate::ops::caller::Caller::of(&tenant), &web)
            .unwrap();
    assert_eq!(
        set.scrub_str("pw foreign-pw-1 user dbadmin1"),
        "pw <redacted> user dbadmin1"
    );
    // The tenant's ops are refused before compose reads the file, and none
    // returns the value.
    std::fs::write(fx.path("fx/run.out"), "pw foreign-pw-1\n").unwrap();
    let (out, err, r) = fx.call_in(
        "compose.run",
        as_role(json!({"project": "web", "verb": "down"}), &web_tenant()),
        None,
    );
    let all = format!(
        "{} {} {r}",
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap()
    );
    assert!(!all.contains("foreign-pw-1"), "{all}");
    assert_eq!(r["error"]["data"]["kind"], "bind_denied", "{r}");
    // With no container of the project, nothing is added.
    std::fs::write(fx.path("fx/ps.out"), "").unwrap();
    let set =
        crate::ops::compose::project_set(&fx.rt, &crate::ops::caller::Caller::of(&tenant), &web)
            .unwrap();
    assert_eq!(set.scrub_str("pw foreign-pw-1"), "pw foreign-pw-1");
}

/// The compose files are the caller's to write: a foreign `env_file` the
/// container does not get adds none of its values to the set, so a tenant
/// cannot test a guess against another project's secrets by naming one.
#[test]
fn a_named_foreign_env_file_adds_only_what_the_container_holds() {
    let Some(fx) = Fx::new() else { return };
    foreign_secrets(&fx);
    std::fs::write(
        fx.path("apps/web/compose.yml"),
        "services:\n  web:\n    image: nginx\n    env_file: ../db/secrets/db.env\n",
    )
    .unwrap();
    set_detail(&fx, &["A=1"], json!([]));
    std::fs::write(fx.path("fx/leak.out"), "guess foreign-pw-1\n").unwrap();
    let (out, _, r) = fx.call_in(
        "docker.exec",
        as_role(
            json!({"container": "web-1", "argv": ["leak"]}),
            &web_tenant(),
        ),
        None,
    );
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "guess foreign-pw-1\n",
        "{r}"
    );
}

/// LOW: a container labelled with a project outside every root falls back
/// to the node-wide set for the admin; a tenant, which never gets it, is
/// refused rather than served with an empty set.
#[test]
fn a_project_outside_every_root_gets_the_node_set_for_the_admin_only() {
    let Some(fx) = Fx::new() else { return };
    foreign_secrets(&fx);
    std::fs::write(fx.path("fx/resolve_mode"), "missing").unwrap();
    std::fs::write(fx.path("fx/leak.out"), "key foreign-key-material\n").unwrap();
    let (out, _, r) = fx.call_in(
        "docker.exec",
        json!({"container": "web-1", "argv": ["leak"]}),
        None,
    );
    assert_eq!(String::from_utf8(out).unwrap(), "key <redacted>\n", "{r}");
    let (out, _, r) = fx.call_in(
        "docker.exec",
        as_role(
            json!({"container": "web-1", "argv": ["leak"]}),
            &web_tenant(),
        ),
        None,
    );
    assert_eq!(err_kind(&r), "denied", "{r}");
    assert_eq!(r["error"]["data"]["rule"], "tenant_scope", "{r}");
    assert!(out.is_empty());
}

/// A comment and a PEM armor line in a secrets file hold no secret: output
/// that prints them is left alone, while the value next to them is not.
#[test]
fn exec_does_not_scrub_comments_or_pem_armor_from_secret_files() {
    let Some(fx) = Fx::new() else { return };
    std::fs::create_dir(fx.path("apps/web/secrets")).unwrap();
    std::fs::write(
        fx.path("apps/web/secrets/key.pem"),
        "# database credentials\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkq\n-----END PRIVATE KEY-----\n",
    )
    .unwrap();
    std::fs::write(
        fx.path("fx/leak.out"),
        "# database credentials\n-----BEGIN PRIVATE KEY-----\nbody MIIEvQIBADANBgkq\n",
    )
    .unwrap();
    let (out, _, r) = fx.call_in(
        "docker.exec",
        json!({"container": "web-1", "argv": ["leak"]}),
        None,
    );
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "# database credentials\n-----BEGIN PRIVATE KEY-----\nbody <redacted>\n"
    );
    assert_eq!(ok(&r)["redactions"], 1, "{r}");
}

/// A value split across two reads of the pipe is still caught, on stdout and
/// on stderr.
#[test]
fn exec_scrubs_a_value_split_across_reads_on_both_streams() {
    let Some(fx) = Fx::new() else { return };
    std::fs::create_dir(fx.path("apps/web/secrets")).unwrap();
    std::fs::write(fx.path("apps/web/secrets/db.env"), "PW=hunter22\n").unwrap();
    let (out, err, r) = fx.call_in(
        "docker.exec",
        json!({"container": "web-1", "argv": ["leak_split"]}),
        None,
    );
    assert_eq!(String::from_utf8(out).unwrap(), "pw=<redacted> ok\n");
    assert_eq!(String::from_utf8(err).unwrap(), "err <redacted>\n");
    assert_eq!(ok(&r)["redactions"], 2, "{r}");
}

/// The controller names env vars it judged secret; their values come from
/// the container's own env and are scrubbed. A name it does not have scrubs
/// nothing, and the value is never in the request.
#[test]
fn exec_scrubs_the_values_of_the_env_vars_the_controller_names() {
    let Some(fx) = Fx::new() else { return };
    std::fs::write(fx.path("fx/leak.out"), "pw is hunter2, a is 1\n").unwrap();
    let (out, _, r) = fx.call_in(
        "docker.exec",
        json!({"container": "web-1", "argv": ["leak"], "scrub_env": ["PW", "NOPE"]}),
        None,
    );
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "pw is <redacted>, a is 1\n"
    );
    assert_eq!(ok(&r)["redactions"], 1, "{r}");
    // Without the name, the container's env is not consulted.
    let (out, _, r) = fx.call_in(
        "docker.exec",
        json!({"container": "web-1", "argv": ["leak"]}),
        None,
    );
    assert_eq!(String::from_utf8(out).unwrap(), "pw is hunter2, a is 1\n");
    assert!(ok(&r).get("redactions").is_none(), "{r}");
}

/// If a `secrets` directory cannot be read in full, no value is known to be
/// safe: nothing runs.
#[test]
fn exec_is_refused_when_the_secrets_cannot_be_read() {
    let Some(fx) = Fx::new() else { return };
    std::fs::create_dir(fx.path("apps/web/secrets")).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", fx.path("apps/web/secrets/db.env")).unwrap();
    let before = fx.runs().len();
    let (out, _, r) = fx.call_in(
        "docker.exec",
        json!({"container": "web-1", "argv": ["leak"]}),
        None,
    );
    assert!(out.is_empty());
    assert!(r.get("error").is_some(), "{r}");
    assert!(
        fx.runs()
            .iter()
            .skip(before)
            .all(|run| run.argv[0] != "exec"),
        "the child must not start"
    );
}

#[test]
fn exec_timeout_kills_the_run_and_says_so() {
    let Some(fx) = Fx::new() else { return };
    let started = std::time::Instant::now();
    let (_, _, r) = fx.call_in(
        "docker.exec",
        json!({"container": "web-1", "argv": ["sleepy"], "timeout_secs": 1}),
        None,
    );
    let res = ok(&r);
    assert_eq!(res["timed_out"], true, "{r}");
    assert!(res.get("truncated").is_none(), "{r}");
    assert_eq!(res["exit_code"], 128 + 15, "SIGTERM ended it: {r}");
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
}

#[test]
fn exec_output_cap_truncates_and_kills() {
    let Some(fx) = Fx::new() else { return };
    let (out, err, r) = fx.call_in(
        "docker.exec",
        json!({"container": "web-1", "argv": ["flood"], "max_output_bytes": 1000}),
        None,
    );
    let res = ok(&r);
    assert_eq!(res["truncated"], true, "{r}");
    assert!(res.get("timed_out").is_none(), "{r}");
    assert_eq!(out.len(), 1000, "exactly the cap was streamed");
    assert!(err.is_empty(), "nothing after the cap: {err:?}");
}

#[test]
fn exec_bounds_above_the_ceiling_are_schema_errors() {
    let Some(fx) = Fx::new() else { return };
    for extra in [
        json!({"timeout_secs": crate::proto::frame::limits::EXEC_TIMEOUT_MAX_SECS + 1}),
        json!({"timeout_secs": 0}),
        json!({"max_output_bytes": crate::proto::frame::limits::EXEC_OUTPUT_MAX + 1}),
        json!({"max_output_bytes": 0}),
        json!({"timeout": 5}),
    ] {
        let mut params = json!({"container": "web-1", "argv": ["true"]});
        params
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        fx.clear_log();
        let r = fx.call("docker.exec", params);
        assert_eq!(err_kind(&r), "schema", "{extra}: {r}");
        assert!(fx.runs().is_empty(), "{extra}: docker ran");
    }
    // At the ceiling is accepted.
    let (_, _, r) = fx.call_in(
        "docker.exec",
        json!({
            "container": "web-1",
            "argv": ["true"],
            "timeout_secs": crate::proto::frame::limits::EXEC_TIMEOUT_MAX_SECS,
            "max_output_bytes": crate::proto::frame::limits::EXEC_OUTPUT_MAX,
        }),
        None,
    );
    assert_eq!(ok(&r)["exit_code"], 3);
}

/// The privileged-exec check is the caller's: a tenant without
/// `exec_privileged` is refused a privileged target; a tenant with it, and an
/// admin, are not, and the target is then not inspected.
#[test]
fn exec_into_a_privileged_container_follows_the_role() {
    // A tenant without the allowance is refused.
    let Some(fx) = Fx::new() else { return };
    let plain = tenant(&["web"], false);
    std::fs::write(fx.path("fx/inspect.out"), web_inspect(true)).unwrap();
    let r = fx.call(
        "docker.exec",
        as_role(json!({"container": "web-1", "argv": ["sh"]}), &plain),
    );
    assert_eq!(err_kind(&r), "denied", "{r}");
    assert_eq!(r["error"]["data"]["rule"], "exec_into_privileged");
    assert!(
        !fx.runs().iter().any(|r| r.argv[0] == "exec"),
        "exec never ran"
    );
    // An unprivileged target is fine for the same tenant.
    std::fs::write(fx.path("fx/inspect.out"), web_inspect(false)).unwrap();
    let (_, _, r) = fx.call_in(
        "docker.exec",
        as_role(json!({"container": "web-1", "argv": ["true"]}), &plain),
        None,
    );
    assert!(r.get("result").is_some(), "{r}");

    // The allowance and the admin role run.
    let Some(fx) = Fx::new() else { return };
    std::fs::write(fx.path("fx/inspect.out"), web_inspect(true)).unwrap();
    for (who, params) in [
        (
            "tenant with exec_privileged",
            as_role(
                json!({"container": "web-1", "argv": ["true"]}),
                &tenant(&["web"], true),
            ),
        ),
        ("admin", json!({"container": "priv-1", "argv": ["true"]})),
    ] {
        fx.clear_log();
        let (_, _, r) = fx.call_in("docker.exec", params, None);
        assert!(r.get("result").is_some(), "{who}: {r}");
        // The detail inspect the scrub set reads (mounts, env) is not the
        // privilege inspect.
        assert!(
            !fx.runs()
                .iter()
                .any(|r| r.argv[0] == "inspect"
                    && !r.argv.iter().any(|a| a.contains("restart_count"))),
            "{who}: the target is not inspected"
        );
        assert!(fx.runs().iter().any(|r| r.argv[0] == "exec"), "{who}");
    }
}

/// A tenant reaches only containers whose compose project label names one
/// of its projects: `docker.exec`, `docker.logs`, `docker.container_inspect`
/// and `docker.container_detail` on any other (or on one with no project)
/// are `denied` with rule `tenant_scope`, and docker is asked nothing past
/// the lookup. An admin reaches every container.
#[test]
fn docker_ops_confine_a_tenant_to_its_projects() {
    let Some(fx) = Fx::new() else { return };
    let calls = |container: &str| {
        [
            (
                "docker.exec",
                json!({"container": container, "argv": ["true"]}),
            ),
            ("docker.logs", json!({"container": container, "tail": 1})),
            ("docker.container_inspect", json!({"container": container})),
            ("docker.container_detail", json!({"container": container})),
        ]
    };
    for (container, role) in [
        ("web-1", tenant(&["other"], true)),
        ("priv-1", tenant(&["web"], true)),
    ] {
        for (method, params) in calls(container) {
            fx.clear_log();
            let (_, _, r) = fx.call_in(method, as_role(params, &role), None);
            assert_eq!(err_kind(&r), "denied", "{method} {container}: {r}");
            assert_eq!(
                r["error"]["data"]["rule"], "tenant_scope",
                "{method} {container}"
            );
            assert!(
                fx.runs().iter().all(|r| r.argv[0] == "ps"),
                "{method} {container}: {:?}",
                fx.runs()
            );
        }
    }
    let own = tenant(&["web"], false);
    for (method, params) in calls("web-1") {
        let (_, _, r) = fx.call_in(method, as_role(params, &own), None);
        assert!(r.get("result").is_some(), "tenant {method}: {r}");
    }
    for (method, params) in calls("priv-1") {
        let (_, _, r) = fx.call_in(method, params, None);
        assert!(r.get("result").is_some(), "admin {method}: {r}");
    }
}

/// A container that is not in privileged mode but reaches the host another
/// way (a listed capability, host networking, a device, a writable bind of
/// `/etc` or beneath `/root`) is privileged too: `container_inspect` says so, and
/// a tenant without `exec_privileged` is refused an exec into it.
#[test]
fn exec_refuses_every_privileged_shape_to_a_tenant() {
    let Some(fx) = Fx::new() else { return };
    let shapes = [
        (
            r#""bridge""#,
            r#"["CAP_SYS_ADMIN"]"#,
            "null",
            "/srv/x",
            true,
        ),
        (r#""bridge""#, r#"["SYS_PTRACE"]"#, "null", "/srv/x", true),
        (r#""host""#, "null", "null", "/srv/x", true),
        (
            r#""bridge""#,
            "null",
            r#"[{"PathOnHost":"/dev/kvm","PathInContainer":"/dev/kvm","CgroupPermissions":"rwm"}]"#,
            "/srv/x",
            true,
        ),
        (r#""bridge""#, "null", "null", "/etc", true),
        (r#""bridge""#, "null", "null", "/root/.ssh", true),
        (r#""bridge""#, r#"["DAC_OVERRIDE"]"#, "null", "/srv/x", true),
    ];
    for (net, caps, devices, source, rw) in shapes {
        std::fs::write(
            fx.path("fx/inspect.out"),
            format!(
                r#"{{"id":"{}","name":"/web-1","image":"sha256:1","config_image":"nginx","state":"running","pid":42,"privileged":false,"pid_mode":"","network_mode":{net},"cap_add":{caps},"devices":{devices},"mounts":[{{"Type":"bind","Source":"{source}","Destination":"/x","RW":{rw}}}],"labels":{{}}}}"#,
                id('a')
            ) + "\n",
        )
        .unwrap();
        let r = fx.call("docker.container_inspect", json!({"container": "web-1"}));
        assert_eq!(
            ok(&r)["privileged"],
            true,
            "{net} {caps} {devices} {source}"
        );
        fx.clear_log();
        let r = fx.call(
            "docker.exec",
            as_role(
                json!({"container": "web-1", "argv": ["true"]}),
                &tenant(&["web"], false),
            ),
        );
        assert_eq!(err_kind(&r), "denied", "{net} {caps} {devices} {source}");
        assert_eq!(r["error"]["data"]["rule"], "exec_into_privileged");
        assert!(!fx.runs().iter().any(|r| r.argv[0] == "exec"));
    }
}

/// A mount source behind a user-owned symlink cannot be judged: it is not
/// called privileged, but a tenant without `exec_privileged` is refused an
/// exec into it with its own reason, and one with it is not.
#[test]
fn an_unjudgeable_mount_is_reported_not_privileged() {
    for allow in [false, true] {
        let Some(fx) = Fx::new() else { return };
        std::os::unix::fs::symlink("/etc", fx.path("fx/link")).unwrap();
        let source = fx.path("fx/link/x").display().to_string();
        std::fs::write(
            fx.path("fx/inspect.out"),
            format!(
                r#"{{"id":"{}","name":"/web-1","image":"sha256:1","config_image":"nginx","state":"running","pid":42,"privileged":false,"pid_mode":"","network_mode":"bridge","cap_add":null,"devices":null,"mounts":[{{"Type":"bind","Source":"{source}","Destination":"/x"}}],"labels":{{}}}}"#,
                id('a')
            ) + "\n",
        )
        .unwrap();
        let r = fx.call("docker.container_inspect", json!({"container": "web-1"}));
        assert_eq!(ok(&r)["privileged"], false);
        assert_eq!(ok(&r)["unjudged_mounts"], json!([source]));
        let (_, _, r) = fx.call_in(
            "docker.exec",
            as_role(
                json!({"container": "web-1", "argv": ["true"]}),
                &tenant(&["web"], allow),
            ),
            None,
        );
        if allow {
            assert!(r.get("result").is_some(), "{r}");
        } else {
            assert_eq!(err_kind(&r), "denied");
            assert_eq!(r["error"]["data"]["reason"], "unjudgeable_mount");
            let msg = r["error"]["message"].as_str().unwrap();
            assert!(!msg.contains("is privileged"), "{msg}");
            assert!(!fx.runs().iter().any(|r| r.argv[0] == "exec"));
        }
    }
}

#[test]
fn prune_ls_and_df() {
    let Some(fx) = Fx::new() else { return };
    let r = fx.call("docker.image_prune", json!({"mode": "dangling"}));
    assert_eq!(ok(&r)["deleted"], json!(["sha256:ab"]));
    assert_eq!(ok(&r)["space_reclaimed"], "1GB");
    assert_eq!(fx.last().argv, ["image", "prune", "-f"]);
    fx.call(
        "docker.image_prune",
        json!({"mode": {"unused_older_than_hours": 48}}),
    );
    assert_eq!(
        fx.last().argv,
        ["image", "prune", "-f", "-a", "--filter", "until=48h"]
    );
    let r = fx.call("docker.image_prune", json!({"mode": "all"}));
    assert_eq!(err_kind(&r), "schema");

    let r = fx.call("docker.image_ls", json!({}));
    assert_eq!(ok(&r)[0]["repository"], "nginx");
    assert_eq!(
        fx.last().argv,
        [
            "image",
            "ls",
            "--no-trunc",
            "--digests",
            "--format",
            "{{json .}}"
        ]
    );
    let r = fx.call("docker.df", json!({}));
    assert_eq!(ok(&r)["images"]["total"], "2");
    assert_eq!(fx.last().argv, ["system", "df", "--format", "{{json .}}"]);
}

#[test]
fn the_pid_map_for_mount_holders() {
    let Some(fx) = Fx::new() else { return };
    let map = crate::docker::pid_map(&fx.rt.programs).unwrap();
    assert_eq!(map.len(), 1);
    assert_eq!(map[&42].name, "web-1");
    let runs = fx.runs();
    assert_eq!(
        runs[0].argv,
        ["ps", "--no-trunc", "--format", parse::PS_FORMAT]
    );
    assert_eq!(
        runs[1].argv,
        [
            "inspect",
            "--type",
            "container",
            "--format",
            parse::PID_FORMAT,
            "--",
            &id('a'),
            &id('b')
        ]
    );
    let lookup = crate::docker::DockerContainers::new(fx.rt.programs.clone());
    let c = lookup.containers().unwrap().unwrap();
    assert_eq!((c[0].pid, c[0].id.as_str()), (42, id('a').as_str()));
    let none = crate::docker::DockerContainers::new(Arc::new(Programs::none(Platform::Debian)));
    assert_eq!(
        none.containers().unwrap(),
        None,
        "no docker: unknown, not an error"
    );
}

// ---------------------------------------------------------------------------
// compose.*
// ---------------------------------------------------------------------------

#[test]
fn discover_and_locate() {
    let Some(fx) = Fx::new() else { return };
    // A probe-only project, and a directory without a compose file yet.
    std::fs::create_dir(fx.path("apps/solo")).unwrap();
    std::fs::write(fx.path("apps/solo/docker-compose.yml"), "services: {}\n").unwrap();
    std::fs::create_dir(fx.path("apps/empty")).unwrap();
    // Names outside the compose grammar are found under compose's own
    // normalisation; hidden and ignored ones are reported, not dropped.
    for d in ["Nextcloud", "home.assistant", "archive", ".git"] {
        std::fs::create_dir(fx.path(&format!("apps/{d}"))).unwrap();
        std::fs::write(fx.path(&format!("apps/{d}/compose.yml")), "services: {}\n").unwrap();
    }
    let r = fx.call("compose.discover", json!({}));
    let list = ok(&r)["projects"].as_array().unwrap();
    let names: Vec<(&str, &str)> = list
        .iter()
        .map(|p| (p["project"].as_str().unwrap(), p["from"].as_str().unwrap()))
        .collect();
    assert_eq!(
        names,
        [
            ("empty", "probe"),
            ("homeassistant", "probe"),
            ("nextcloud", "probe"),
            ("solo", "probe"),
            ("web", "label")
        ]
    );
    assert_eq!(list[0]["files"], json!([]));
    assert_eq!(
        list[1]["dir"],
        json!({"root": "apps", "rel": "home.assistant"})
    );
    let mut skipped: Vec<(String, String)> = ok(&r)["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                s["name"].as_str().unwrap().to_string(),
                s["reason"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    skipped.sort();
    assert_eq!(
        skipped,
        [
            (".git".to_string(), "hidden".to_string()),
            ("archive".to_string(), "ignored".to_string())
        ]
    );
    let list: Vec<&Value> = list
        .iter()
        .filter(|p| {
            p["project"] != "empty"
                && p["project"] != "homeassistant"
                && p["project"] != "nextcloud"
        })
        .collect();
    assert_eq!(list[1]["dir"], json!({"root": "apps", "rel": "web"}));
    assert_eq!(list[1]["files"], json!(["compose.yml"]));

    let r = fx.call("compose.locate", json!({"project": "solo"}));
    assert_eq!(ok(&r)["files"], json!(["docker-compose.yml"]));
    let r = fx.call("compose.locate", json!({"project": "nextcloud"}));
    assert_eq!(ok(&r)["dir"], json!({"root": "apps", "rel": "Nextcloud"}));
    // A directory with no compose file is a project with no files: it
    // resolves, and what needs the files says so.
    let r = fx.call("compose.locate", json!({"project": "empty"}));
    assert_eq!(ok(&r)["dir"], json!({"root": "apps", "rel": "empty"}));
    assert_eq!(ok(&r)["files"], json!([]));
    let r = fx.call("compose.config", json!({"project": "empty"}));
    assert_eq!(err_kind(&r), "not_found");
    let r = fx.call("compose.locate", json!({"project": "nope"}));
    assert_eq!(err_kind(&r), "not_found");
    // It does not contest a name with the directory that has files.
    std::fs::create_dir(fx.path("apps/Solo")).unwrap();
    std::fs::write(fx.path("apps/Solo/compose.yml"), "services: {}\n").unwrap();
    std::fs::create_dir(fx.path("apps/SOLO")).unwrap();
    let r = fx.call("compose.locate", json!({"project": "solo"}));
    assert_eq!(err_kind(&r), "conflict", "two with files stay ambiguous");
    std::fs::remove_file(fx.path("apps/Solo/compose.yml")).unwrap();
    std::fs::remove_dir(fx.path("apps/Solo")).unwrap();
    let r = fx.call("compose.locate", json!({"project": "solo"}));
    assert_eq!(ok(&r)["dir"], json!({"root": "apps", "rel": "solo"}));
    let r = fx.call("compose.discover", json!({"root": "nope"}));
    assert_eq!(err_kind(&r), "not_found");
}

#[test]
fn a_declared_compose_name_decides_the_project_name() {
    let Some(fx) = Fx::new() else { return };
    // Both directories normalise to `arr`; the second declares `arr-test`,
    // as docker compose itself names it, so it does not contest `arr`.
    std::fs::create_dir(fx.path("apps/arr")).unwrap();
    std::fs::write(fx.path("apps/arr/compose.yml"), "services: {}\n").unwrap();
    std::fs::create_dir(fx.path("apps/ARR")).unwrap();
    std::fs::write(
        fx.path("apps/ARR/compose.yml"),
        "name: arr-test\nservices: {}\n",
    )
    .unwrap();
    let r = fx.call("compose.locate", json!({"project": "arr"}));
    assert_eq!(ok(&r)["dir"], json!({"root": "apps", "rel": "arr"}));
    let r = fx.call("compose.locate", json!({"project": "arr-test"}));
    assert_eq!(ok(&r)["dir"], json!({"root": "apps", "rel": "ARR"}));

    // A later file's `name:` wins, as with repeated `-f`.
    std::fs::write(
        fx.path("apps/ARR/compose.override.yml"),
        "name: arr-other\n",
    )
    .unwrap();
    let r = fx.call("compose.locate", json!({"project": "arr-other"}));
    assert_eq!(ok(&r)["dir"], json!({"root": "apps", "rel": "ARR"}));
    std::fs::remove_file(fx.path("apps/ARR/compose.override.yml")).unwrap();

    // A name that interpolates cannot be known here: the directory's name
    // stands, and the clash is refused naming both directories.
    std::fs::write(
        fx.path("apps/ARR/compose.yml"),
        "name: ${STACK}\nservices: {}\n",
    )
    .unwrap();
    let r = fx.call("compose.locate", json!({"project": "arr"}));
    assert_eq!(err_kind(&r), "conflict");
    let msg = r["error"]["message"].as_str().unwrap_or_default();
    assert!(
        msg.contains("apps/arr") && msg.contains("apps/ARR"),
        "{msg}"
    );
}

/// Write `apps/<dir>/<file>` (creating the directories).
fn put(fx: &Fx, rel: &str, content: &str) {
    let p = fx.path(&format!("apps/{rel}"));
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, content).unwrap();
}

fn located(fx: &Fx, project: &str) -> Value {
    fx.call("compose.locate", json!({"project": project}))
}

#[test]
fn a_hlctrl_search_finds_projects_below_the_top_level() {
    let Some(fx) = Fx::new() else { return };
    // Nothing below the top level is a project until a `.hlctrl.yaml` says
    // to search there.
    put(&fx, "games/valheim/compose.yml", "services: {}\n");
    assert_eq!(err_kind(&located(&fx, "valheim")), "not_found");

    put(&fx, "games/.hlctrl.yaml", "discover: {}\n");
    let r = located(&fx, "valheim");
    assert_eq!(
        ok(&r)["dir"],
        json!({"root": "apps", "rel": "games/valheim"})
    );
    assert_eq!(ok(&r)["files"], json!(["compose.yml"]));
    // It is a probe project like any other, and is listed.
    let list = fx.call("compose.discover", json!({}));
    assert!(
        ok(&list)["projects"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["project"] == "valheim" && p["from"] == "probe")
    );
}

#[test]
fn a_hlctrl_search_goes_as_deep_as_its_depth_and_no_deeper() {
    let Some(fx) = Fx::new() else { return };
    put(&fx, "g/a/compose.yml", "services: {}\n");
    put(&fx, "g/b/c/compose.yml", "services: {}\n");
    put(
        &fx,
        "g/.hlctrl.yaml",
        "discover:\n  search:\n    - depth: 1\n",
    );
    assert!(ok(&located(&fx, "a"))["dir"] == json!({"root": "apps", "rel": "g/a"}));
    assert_eq!(err_kind(&located(&fx, "c")), "not_found");
    put(
        &fx,
        "g/.hlctrl.yaml",
        "discover:\n  search:\n    - depth: 2\n",
    );
    assert!(ok(&located(&fx, "c"))["dir"] == json!({"root": "apps", "rel": "g/b/c"}));
}

#[test]
fn a_search_path_starts_below_the_directory_and_each_path_has_its_own_depth() {
    let Some(fx) = Fx::new() else { return };
    // The directory is itself a project and also a group.
    put(&fx, "ctl/compose.yml", "services: {}\n");
    put(&fx, "ctl/boxes/one/compose.yml", "services: {}\n");
    put(&fx, "ctl/other/x/y/compose.yml", "services: {}\n");
    put(&fx, "ctl/stray/compose.yml", "services: {}\n");
    put(
        &fx,
        "ctl/.hlctrl.yaml",
        "discover:\n  search:\n    - path: boxes\n    - path: other\n      depth: 2\n    - path: not/there/yet\n",
    );
    assert_eq!(
        ok(&located(&fx, "one"))["dir"],
        json!({"root": "apps", "rel": "ctl/boxes/one"})
    );
    assert_eq!(
        ok(&located(&fx, "y"))["dir"],
        json!({"root": "apps", "rel": "ctl/other/x/y"})
    );
    // Outside every `path`, and the directory itself still a project.
    assert_eq!(err_kind(&located(&fx, "stray")), "not_found");
    assert_eq!(
        ok(&located(&fx, "ctl"))["dir"],
        json!({"root": "apps", "rel": "ctl"})
    );
    // A `path` that does not exist yet is not reported.
    let list = fx.call("compose.discover", json!({}));
    assert!(ok(&list)["skipped"].as_array().unwrap().is_empty());
}

#[test]
fn ignored_paths_are_never_searched_and_inner_files_nest() {
    let Some(fx) = Fx::new() else { return };
    put(&fx, "g/real/compose.yml", "services: {}\n");
    put(&fx, "g/_template/compose.yml", "name: tmpl\nservices: {}\n");
    put(&fx, "g/work/a/compose.yml", "services: {}\n");
    put(
        &fx,
        "g/.hlctrl.yaml",
        "discover:\n  search:\n    - depth: 2\n  ignore:\n    - _template\n    - work\n",
    );
    assert_eq!(
        ok(&located(&fx, "real"))["dir"],
        json!({"root": "apps", "rel": "g/real"})
    );
    assert_eq!(err_kind(&located(&fx, "tmpl")), "not_found");
    assert_eq!(err_kind(&located(&fx, "a")), "not_found");
    // A file inside a reached directory replaces the search for its subtree.
    put(
        &fx,
        "g/real/sub/.hlctrl.yaml",
        "discover:\n  search:\n    - depth: 1\n",
    );
    put(&fx, "g/real/sub/deep/compose.yml", "services: {}\n");
    assert_eq!(
        ok(&located(&fx, "deep"))["dir"],
        json!({"root": "apps", "rel": "g/real/sub/deep"})
    );
}

#[test]
fn a_bad_hlctrl_file_applies_nothing_and_is_reported() {
    let Some(fx) = Fx::new() else { return };
    put(&fx, "g/a/compose.yml", "services: {}\n");
    for bad in [
        "discover: [",
        "base: &x {a: 1}\ndiscover: *x\n",
        "discover:\n  search:\n    - path: ../x\n",
    ] {
        put(&fx, "g/.hlctrl.yaml", bad);
        assert_eq!(err_kind(&located(&fx, "a")), "not_found", "{bad:?}");
        let list = fx.call("compose.discover", json!({}));
        let skipped = ok(&list)["skipped"].as_array().unwrap().clone();
        assert!(
            skipped
                .iter()
                .any(|s| s["reason"] == "bad_hlctrl" && s["name"] == "g/.hlctrl.yaml"),
            "{bad:?}: {skipped:?}"
        );
    }
}

#[test]
fn a_container_backed_project_outranks_a_scanned_one_of_the_same_name() {
    let Some(fx) = Fx::new() else { return };
    // `apps/web` is the label-backed project the fixture provides; a copy
    // under a searched group declares the same name.
    put(&fx, "g/.hlctrl.yaml", "discover: {}\n");
    put(&fx, "g/copy/compose.yml", "name: web\nservices: {}\n");
    assert_eq!(
        ok(&located(&fx, "web"))["dir"],
        json!({"root": "apps", "rel": "web"})
    );
}

#[test]
fn two_scanned_projects_of_one_name_are_ambiguous_and_named() {
    let Some(fx) = Fx::new() else { return };
    put(&fx, "g/.hlctrl.yaml", "discover: {}\n");
    put(&fx, "g/one/compose.yml", "name: twin\nservices: {}\n");
    put(&fx, "g/two/compose.yml", "name: twin\nservices: {}\n");
    let r = located(&fx, "twin");
    assert_eq!(err_kind(&r), "conflict");
    let msg = r["error"]["message"].as_str().unwrap_or_default();
    assert!(
        msg.contains("apps/g/one") && msg.contains("apps/g/two"),
        "{msg}"
    );
}

#[test]
fn a_label_names_a_project_at_any_depth() {
    let Some(fx) = Fx::new() else { return };
    let r = fx.root.display().to_string();
    put(&fx, "deep/er/still/compose.yml", "services: {}\n");
    std::fs::write(
        fx.path("fx/ps.out"),
        format!(
            r#"{{"id":"{a}","names":"x","state":"running","status":"Up","image":"x","ports":"","project":"stilly","service":"x","working_dir":"{r}/apps/deep/er/still","config_files":"{r}/apps/deep/er/still/compose.yml"}}"#,
            a = id('a')
        ) + "\n",
    )
    .unwrap();
    let res = located(&fx, "stilly");
    assert_eq!(
        ok(&res)["dir"],
        json!({"root": "apps", "rel": "deep/er/still"})
    );
    assert_eq!(ok(&res)["files"], json!(["compose.yml"]));
}

/// #274: a project known only from its containers' labels, one level below a
/// grouping directory that holds no compose file and no `.hlctrl.yaml`, with
/// a `docker-compose.yml` that declares its own `name:` and a file secret.
#[test]
fn a_label_only_project_under_a_grouping_directory_resolves() {
    let Some(fx) = Fx::new() else { return };
    let r = fx.root.display().to_string();
    put(
        &fx,
        "games/valheim-coop/docker-compose.yml",
        "name: valheim-coop\nservices:\n  valheim:\n    image: x\n    container_name: valheim-coop\n    \
         secrets: [server_pass]\nsecrets:\n  server_pass:\n    file: ./secrets/server_pass\n\
         networks:\n  default:\n    name: net-games\n    external: true\n",
    );
    put(&fx, "games/valheim-coop/secrets/server_pass", "pw\n");
    std::fs::write(
        fx.path("fx/ps.out"),
        format!(
            r#"{{"id":"{a}","names":"valheim-coop","state":"running","status":"Up","image":"x","ports":"","project":"valheim-coop","service":"valheim","working_dir":"{r}/apps/games/valheim-coop","config_files":"{r}/apps/games/valheim-coop/docker-compose.yml"}}"#,
            a = id('a')
        ) + "\n",
    )
    .unwrap();
    let res = located(&fx, "valheim-coop");
    assert_eq!(
        ok(&res)["dir"],
        json!({"root": "apps", "rel": "games/valheim-coop"})
    );
    assert_eq!(ok(&res)["files"], json!(["docker-compose.yml"]));
    // The grouping directory is a project of its own name, with no files, and
    // does not contest the nested one.
    assert_eq!(
        ok(&located(&fx, "games"))["dir"],
        json!({"root": "apps", "rel": "games"})
    );
}

#[test]
fn a_label_naming_a_file_outside_the_directory_is_ignored() {
    let Some(fx) = Fx::new() else { return };
    let r = fx.root.display().to_string();
    std::fs::write(
        fx.path("fx/ps.out"),
        format!(
            r#"{{"id":"{a}","names":"x","state":"running","status":"Up","image":"x","ports":"","project":"evil","service":"x","working_dir":"{r}/apps/web","config_files":"/etc/passwd"}}"#,
            a = id('a')
        ) + "\n",
    )
    .unwrap();
    let res = fx.call("compose.locate", json!({"project": "evil"}));
    assert_eq!(err_kind(&res), "not_found");
    // The not_found says why the label was rejected, in the message and data.
    let data = &res["error"]["data"];
    assert_eq!(
        data["rejected_labels"],
        json!([{"working_dir": format!("{r}/apps/web"), "reason": "bad_config_file", "file": "/etc/passwd"}])
    );
    assert_eq!(data["probed_roots"], json!(["apps"]));
    let msg = res["error"]["message"].as_str().unwrap();
    assert!(msg.contains("bad_config_file: /etc/passwd"), "{msg}");
}

/// A `not_found` names the roots probed, the `.hlctrl.yaml` searches, and a
/// label rejected for a `secrets` component.
#[test]
fn a_not_found_project_says_what_was_probed_and_why_labels_were_rejected() {
    let Some(fx) = Fx::new() else { return };
    let r = fx.root.display().to_string();
    put(&fx, "g/.hlctrl.yaml", "discover: {}\n");
    put(&fx, "g/secrets/x/compose.yml", "services: {}\n");
    std::fs::write(
        fx.path("fx/ps.out"),
        format!(
            r#"{{"id":"{a}","names":"x","state":"running","status":"Up","image":"x","ports":"","project":"hid","service":"x","working_dir":"{r}/apps/g/secrets/x","config_files":"{r}/apps/g/secrets/x/compose.yml"}}"#,
            a = id('a')
        ) + "\n",
    )
    .unwrap();
    let res = located(&fx, "hid");
    assert_eq!(err_kind(&res), "not_found");
    let data = &res["error"]["data"];
    assert_eq!(data["searched"], json!(["apps/g"]));
    assert_eq!(
        data["rejected_labels"][0]["reason"],
        "hidden_ignored_or_secrets_component"
    );
    // A name no label carries says so.
    let res = located(&fx, "nobody");
    assert_eq!(res["error"]["data"]["rejected_labels"], json!([]));
    let msg = res["error"]["message"].as_str().unwrap();
    assert!(
        msg.contains("[apps]") && msg.contains("[apps/g]") && msg.contains("no container"),
        "{msg}"
    );
}

fn compose_prefix(files: &[&str]) -> Vec<String> {
    let mut v = strs(&[
        "compose",
        "--progress",
        "json",
        "-p",
        "web",
        "--project-directory",
        ".",
    ]);
    for f in files {
        v.push("-f".into());
        v.push((*f).into());
    }
    v
}

#[test]
fn run_up_checks_binds_then_runs_on_the_real_files() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        crate::test_require::skip("lock dir not on tmpfs");
        return;
    }
    let (out, err, r) = fx.call_in("compose.run", json!({"project": "web", "verb": "up"}), None);
    assert_eq!(ok(&r)["exit_code"], 0);
    assert_eq!(out, b"{\"status\":\"ok\"}\n");
    assert_eq!(err, b"progress\n");
    let runs = fx.runs();
    let compose: Vec<&Run> = runs.iter().filter(|r| r.argv[0] == "compose").collect();
    assert_eq!(compose.len(), 2, "config, then up: {runs:?}");
    let cfg = strs(&[
        "compose",
        "-p",
        "web",
        "--project-directory",
        ".",
        "-f",
        "compose.yml",
        "config",
        "--format",
        "json",
    ]);
    assert_eq!(compose[0].argv, cfg);
    let mut up = compose_prefix(&["compose.yml"]);
    up.extend(strs(&["up", "-d"]));
    assert_eq!(compose[1].argv, up);
    let dir = fx.path("apps/web").display().to_string();
    assert!(
        compose.iter().all(|r| r.cwd == dir),
        "cwd is the project dir"
    );
}

#[test]
fn build_runs_compose_build_with_static_flags() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let (_, _, r) = fx.call_in(
        "compose.build",
        json!({"project": "web", "no_cache": true, "pull": true}),
        None,
    );
    assert_eq!(ok(&r)["exit_code"], 0);
    let runs = fx.runs();
    let compose: Vec<&Run> = runs.iter().filter(|r| r.argv[0] == "compose").collect();
    assert_eq!(compose.len(), 2, "config, build: {runs:?}");
    let mut build = compose_prefix(&["compose.yml"]);
    build.extend(strs(&["build", "--no-cache", "--pull"]));
    assert_eq!(
        compose[1].argv, build,
        "no services: no --, no dependencies"
    );

    // One flag only.
    fx.clear_log();
    let (_, _, r) = fx.call_in(
        "compose.build",
        json!({"project": "web", "pull": true}),
        None,
    );
    assert_eq!(ok(&r)["exit_code"], 0);
    let runs = fx.runs();
    let b = runs
        .iter()
        .find(|r| r.argv.contains(&"build".to_string()))
        .expect("a build ran");
    assert_eq!(b.argv[b.argv.len() - 2..], strs(&["build", "--pull"])[..]);

    // A named service builds with its dependencies, after `--`.
    fx.clear_log();
    let (_, _, r) = fx.call_in(
        "compose.build",
        json!({"project": "web", "pull": true, "services": ["web"]}),
        None,
    );
    assert_eq!(ok(&r)["exit_code"], 0);
    let runs = fx.runs();
    let b = runs
        .iter()
        .find(|r| r.argv.contains(&"build".to_string()))
        .expect("a build ran");
    assert_eq!(
        b.argv[b.argv.len() - 5..],
        strs(&["build", "--pull", "--with-dependencies", "--", "web"])[..]
    );
}

#[test]
fn build_refuses_bad_services_and_unknown_members_before_compose_runs() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let res = fx.call("compose.build", json!({"project": "web", "services": []}));
    assert_eq!(err_kind(&res), "schema", "{res}");
    assert!(!fx.runs().iter().any(|r| r.argv[0] == "compose"));
    // The op has no `verb`.
    let res = fx.call("compose.build", json!({"project": "web", "verb": "up"}));
    assert_eq!(err_kind(&res), "schema", "{res}");
    assert!(!fx.runs().iter().any(|r| r.argv[0] == "compose"));
}

#[test]
fn run_takes_no_build_options() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    for field in ["no_cache", "pull"] {
        fx.clear_log();
        let res = fx.call(
            "compose.run",
            json!({"project": "web", "verb": "rebuild", field: true}),
        );
        assert_eq!(err_kind(&res), "schema", "{field}: {res}");
        assert!(
            !fx.runs().iter().any(|r| r.argv[0] == "compose"),
            "compose never ran for {field}"
        );
    }
}

#[test]
fn rebuild_runs_up_build_and_no_separate_build() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let (_, _, r) = fx.call_in(
        "compose.run",
        json!({"project": "web", "verb": "rebuild"}),
        None,
    );
    assert_eq!(ok(&r)["exit_code"], 0);
    assert!(
        !fx.runs().iter().any(|r| {
            r.argv.contains(&"build".to_string()) && !r.argv.contains(&"up".to_string())
        }),
        "no separate build"
    );
}

#[test]
fn compose_children_are_bounded_by_verb() {
    use crate::compose::{
        BUILD_TIMEOUT, STREAM_OUTPUT_MAX, VERB_TIMEOUT, stream_options, verb_timeout,
    };
    use crate::proto::docker_ops::ComposeVerb;
    for v in [ComposeVerb::Up, ComposeVerb::Pull, ComposeVerb::Rebuild] {
        assert_eq!(verb_timeout(v), BUILD_TIMEOUT, "{v:?}");
    }
    assert_eq!(BUILD_TIMEOUT, std::time::Duration::from_secs(7200));
    for v in [
        ComposeVerb::Start,
        ComposeVerb::Stop,
        ComposeVerb::Restart,
        ComposeVerb::Down,
        ComposeVerb::Rm,
        ComposeVerb::Rmi,
    ] {
        assert_eq!(verb_timeout(v), VERB_TIMEOUT, "{v:?}");
    }
    assert_eq!(VERB_TIMEOUT, std::time::Duration::from_secs(3600));
    let o = stream_options(VERB_TIMEOUT);
    assert_eq!(o.timeout, Some(VERB_TIMEOUT));
    assert_eq!(o.output_max, Some(STREAM_OUTPUT_MAX));
    assert_eq!(STREAM_OUTPUT_MAX, 64 * 1024 * 1024);
    assert!(o.stderr_lines.is_some());
}

#[test]
fn run_up_with_a_bad_bind_is_refused_before_compose_runs_the_verb() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.root.display().to_string();
    for (source, rule) in [
        ("/etc", "not_allowed"),
        ("./", "floor:project_dir"),
        ("./compose.yml", "floor:project_file"),
    ] {
        fx.set_config(config_json(&r, source));
        fx.clear_log();
        let res = fx.call_as(
            "compose.run",
            json!({"project": "web", "verb": "rebuild"}),
            &web_tenant(),
        );
        assert_eq!(err_kind(&res), "bind_denied", "{source}: {res}");
        let v = &res["error"]["data"]["violations"][0];
        assert_eq!(v["rule"], rule, "{source}");
        assert_eq!(v["service"], "web");
        assert_eq!(v["kind"], "volume_bind");
        assert!(
            !fx.runs().iter().any(|r| r.argv.contains(&"up".to_string())),
            "the verb never ran for {source}"
        );
        // The admin is admitted all of them.
        fx.clear_log();
        let res = fx.call_as(
            "compose.run",
            json!({"project": "web", "verb": "rebuild"}),
            &admin(),
        );
        assert_eq!(ok(&res)["exit_code"], 0, "{source}: {res}");
        assert!(
            fx.runs().iter().any(|r| r.argv.contains(&"up".to_string())),
            "the verb ran for {source}"
        );
    }
    // A config compose cannot render is refused for every caller.
    std::fs::write(fx.path("fx/config.fail"), "").unwrap();
    for role in [web_tenant(), admin()] {
        let res = fx.call_as(
            "compose.run",
            json!({"project": "web", "verb": "up"}),
            &role,
        );
        assert_eq!(err_kind(&res), "validation_failed");
        assert_eq!(res["error"]["data"]["stderr"], "invalid compose file\n");
    }
}

/// The compose argv of every `compose.oneshot` child, before its `run`.
fn oneshot_prefix() -> Vec<String> {
    strs(&[
        "compose",
        "--progress",
        "quiet",
        "-p",
        "web",
        "--project-directory",
        ".",
        "-f",
        "compose.yml",
    ])
}

/// The `run` invocations among the fake docker's runs.
fn oneshot_runs(fx: &Fx) -> Vec<Run> {
    fx.runs()
        .into_iter()
        .filter(|r| r.argv[0] == "compose" && r.argv.contains(&"run".to_string()))
        .collect()
}

/// The `--name` a `compose.oneshot` run was given.
fn oneshot_name(run: &Run) -> String {
    let i = run.argv.iter().position(|a| a == "--name").expect("--name");
    run.argv[i + 1].clone()
}

#[test]
fn oneshot_runs_the_service_with_static_flags_only() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let (out, err, r) = fx.call_in(
        "compose.oneshot",
        json!({"project": "web", "service": "web", "argv": ["id", "--", "-u"],
               "user": "www-data", "workdir": "/app"}),
        None,
    );
    assert_eq!(ok(&r), &json!({"exit_code": 4}), "{r}");
    assert_eq!(out, b"out\n");
    assert_eq!(err, b"err\n");
    let runs = oneshot_runs(&fx);
    assert_eq!(runs.len(), 1, "{runs:?}");
    let name = oneshot_name(&runs[0]);
    let suffix = name.strip_prefix("web-web-oneshot-").expect(&name);
    assert!(
        suffix.len() == 16 && suffix.bytes().all(|b| b.is_ascii_hexdigit()),
        "{name}"
    );
    let mut want = oneshot_prefix();
    want.extend(strs(&[
        "run",
        "--rm",
        "--no-deps",
        "-T",
        "--pull",
        "never",
        "--name",
        &name,
        "-u",
        "www-data",
        "-w",
        "/app",
        "--",
        "web",
        "id",
        "--",
        "-u",
    ]));
    assert_eq!(runs[0].argv, want);
    assert_eq!(runs[0].cwd, fx.path("apps/web").display().to_string());
    // The config was rendered and judged first; nothing else ran, and a
    // run that ended on its own removes nothing.
    assert!(
        fx.runs()
            .iter()
            .any(|r| r.argv.ends_with(&strs(&["config", "--format", "json"])))
    );
    assert!(!fx.runs().iter().any(|r| r.argv[0] == "rm"));

    fx.clear_log();
    let (_, _, r) = fx.call_in(
        "compose.oneshot",
        json!({"project": "web", "service": "web", "argv": ["true"]}),
        None,
    );
    assert_eq!(ok(&r)["exit_code"], 4);
    let run = &oneshot_runs(&fx)[0];
    let mut want = oneshot_prefix();
    want.extend(strs(&[
        "run",
        "--rm",
        "--no-deps",
        "-T",
        "--pull",
        "never",
        "--name",
        &oneshot_name(run),
        "--",
        "web",
        "true",
    ]));
    assert_eq!(run.argv, want);
    let at = |w: &str| run.argv.iter().position(|a| a == w).unwrap();
    let before_service = &run.argv[at("run")..at("--")];
    for flag in [
        "-v",
        "--volume",
        "-p",
        "--publish",
        "-P",
        "--service-ports",
        "--cap-add",
        "--entrypoint",
        "--build",
        "-l",
        "--label",
        "-e",
        "--env",
        "--env-file",
        "-d",
        "--detach",
        "-t",
        "--tty",
        "--privileged",
        "-i",
    ] {
        assert!(
            !before_service.iter().any(|a| a == flag),
            "{flag} in {run:?}"
        );
    }
}

#[test]
fn oneshot_refuses_bad_input_and_holes_before_anything_runs() {
    let Some(fx) = Fx::new() else { return };
    let many: Vec<String> = (0..65).map(|i| format!("a{i}")).collect();
    for params in [
        json!({"project": "web", "service": "web", "argv": []}),
        json!({"project": "web", "service": "web", "argv": many}),
        json!({"project": "web", "service": "web", "argv": ["x"], "timeout_secs": 0}),
        json!({"project": "web", "service": "web", "argv": ["x"],
               "timeout_secs": crate::proto::frame::limits::EXEC_TIMEOUT_MAX_SECS + 1}),
        json!({"project": "web", "service": "web", "argv": ["x"],
               "max_output_bytes": crate::proto::frame::limits::EXEC_OUTPUT_MAX + 1}),
        json!({"project": "web", "service": "web", "argv": ["x"], "user": "-u"}),
        json!({"project": "web", "service": "web", "argv": ["x"], "workdir": "app"}),
        json!({"project": "web", "service": "-web", "argv": ["x"]}),
        json!({"project": "web", "service": "web", "argv": ["x"], "tty": true}),
        json!({"project": "web", "service": "web", "argv": ["x"], "env": ["A=1"]}),
        json!({"project": "web", "service": "web", "argv": ["x"], "volumes": ["/:/h"]}),
        json!({"project": "web", "service": "web", "argv": ["x"], "entrypoint": "sh"}),
        json!({"project": "web", "service": "web", "argv": ["x"], "stdin": true}),
        json!({"project": "web", "service": "web", "argv": ["x"], "name": "n"}),
    ] {
        fx.clear_log();
        let r = fx.call("compose.oneshot", params.clone());
        assert_eq!(err_kind(&r), "schema", "{params}: {r}");
        assert!(fx.runs().is_empty(), "{params}: docker ran");
    }
}

#[test]
fn oneshot_of_an_unknown_project_or_service_is_not_found() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    for (project, service) in [("nope", "web"), ("web", "nope")] {
        fx.clear_log();
        let r = fx.call(
            "compose.oneshot",
            json!({"project": project, "service": service, "argv": ["id"]}),
        );
        assert_eq!(err_kind(&r), "not_found", "{project}/{service}: {r}");
        assert!(oneshot_runs(&fx).is_empty(), "{project}/{service}");
    }
}

#[test]
fn oneshot_with_a_bad_bind_or_capability_runs_nothing() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let root = fx.root.display().to_string();
    let params = json!({"project": "web", "service": "web", "argv": ["id"]});
    fx.set_config(config_json(&root, "/etc"));
    let r = fx.call_as("compose.oneshot", params.clone(), &web_tenant());
    assert_eq!(err_kind(&r), "bind_denied", "{r}");
    assert_eq!(r["error"]["data"]["violations"][0]["rule"], "not_allowed");
    assert!(oneshot_runs(&fx).is_empty());
    // The admin runs it.
    let r = fx.call_as("compose.oneshot", params.clone(), &admin());
    assert_eq!(ok(&r)["exit_code"], 4, "{r}");
    assert_eq!(oneshot_runs(&fx).len(), 1);

    fx.clear_log();
    let mut cfg: Value = serde_json::from_str(&config_json(&root, "./data")).unwrap();
    cfg["services"]["web"]["privileged"] = json!(true);
    fx.set_config(cfg.to_string());
    let r = fx.call_as("compose.oneshot", params.clone(), &web_tenant());
    assert_eq!(err_kind(&r), "bind_denied", "{r}");
    assert_eq!(
        r["error"]["data"]["violations"][0]["rule"],
        "capability:privileged"
    );
    assert!(oneshot_runs(&fx).is_empty());
    // A tenant whose allowance names `privileged` is past the check (and
    // then refused the exec into a privileged container, which it was not
    // granted).
    let holder = tenant_holding(&["web"], json!({"privileged": true}));
    let r = fx.call_as("compose.oneshot", params, &holder);
    assert_eq!(err_kind(&r), "denied", "{r}");
    assert_eq!(r["error"]["data"]["rule"], "exec_into_privileged");
    assert!(oneshot_runs(&fx).is_empty());
}

/// A tenant reaches only its own projects: compose config, run, build,
/// oneshot and ps on another project are `denied` with rule `tenant_scope`
/// before docker is asked anything. Inside its projects, and for an admin,
/// they run.
#[test]
fn compose_ops_confine_a_tenant_to_its_projects() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let calls = [
        ("compose.config", json!({"project": "web"})),
        ("compose.run", json!({"project": "web", "verb": "up"})),
        ("compose.build", json!({"project": "web"})),
        (
            "compose.oneshot",
            json!({"project": "web", "service": "web", "argv": ["id"]}),
        ),
        ("compose.ps", json!({"project": "web"})),
    ];
    for role in [tenant(&["other"], true), tenant(&[], true)] {
        for (method, params) in &calls {
            fx.clear_log();
            let (_, _, r) = fx.call_in(method, as_role(params.clone(), &role), None);
            assert_eq!(err_kind(&r), "denied", "{method} {role}: {r}");
            assert_eq!(r["error"]["data"]["rule"], "tenant_scope", "{method}");
            assert_eq!(r["error"]["data"]["target"], "web", "{method}");
            assert!(fx.runs().is_empty(), "{method}: {:?}", fx.runs());
        }
    }
    for role in [tenant(&["web"], false), json!("admin")] {
        for (method, params) in &calls {
            let (_, _, r) = fx.call_in(method, as_role(params.clone(), &role), None);
            assert!(r.get("result").is_some(), "{method} {role}: {r}");
        }
    }
}

/// A privileged service, or one on the host's network, is still a
/// privileged container: a tenant whose allowance admits it, but not
/// `exec_privileged`, is refused any command in it; a tenant with
/// `exec_privileged`, and an admin, run. A tenant whose allowance does not
/// admit it is refused the service itself (`bind_denied`).
#[test]
fn oneshot_of_a_privileged_service_follows_the_role() {
    let cases: [(Value, &str, Value); 3] = [
        (json!({"privileged": true}), "privileged", json!(true)),
        (json!({"host_network": true}), "network_mode", json!("host")),
        // A privileged lifecycle hook is a privileged process in it.
        (
            json!({"privileged": true}),
            "post_start",
            json!([{"command": ["true"], "privileged": true}]),
        ),
    ];
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let root = fx.root.display().to_string();
    let params = json!({"project": "web", "service": "web", "argv": ["id"]});
    for (field, key, value) in cases {
        let mut cfg: Value = serde_json::from_str(&config_json(&root, "./data")).unwrap();
        cfg["services"]["web"][key] = value;
        fx.set_config(cfg.to_string());
        let holds = |exec_privileged: bool| {
            tenant_allowance(
                &["web"],
                json!({"all": field.clone(), "exec_privileged": exec_privileged}),
            )
        };
        fx.clear_log();
        let r = fx.call_as("compose.oneshot", params.clone(), &web_tenant());
        assert_eq!(err_kind(&r), "bind_denied", "{key}: {r}");
        assert!(oneshot_runs(&fx).is_empty());
        let r = fx.call_as("compose.oneshot", params.clone(), &holds(false));
        assert_eq!(err_kind(&r), "denied", "{key}: {r}");
        assert_eq!(r["error"]["data"]["rule"], "exec_into_privileged");
        assert!(oneshot_runs(&fx).is_empty());
        for role in [holds(true), admin()] {
            let r = fx.call_as("compose.oneshot", params.clone(), &role);
            assert_eq!(ok(&r)["exit_code"], 4, "{key} {role}: {r}");
            // A one-shot records nothing: not even a tenant's seed.
            assert!(
                fx.record().is_none(),
                "{key} {role}: a one-shot left a record"
            );
        }
    }
}

/// The output carries no value of the project's `secrets/` files, nor the
/// service's rendered value of a variable they assign, on either stream.
#[test]
fn oneshot_scrubs_secret_values_from_both_streams() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    std::fs::create_dir(fx.path("apps/web/secrets")).unwrap();
    std::fs::write(fx.path("apps/web/secrets/db.env"), "PW=hunter22\n").unwrap();
    std::fs::write(fx.path("fx/leak.out"), "a hunter22 b hunter2-rendered c").unwrap();
    let (out, err, r) = fx.call_in(
        "compose.oneshot",
        json!({"project": "web", "service": "web", "argv": ["leak"]}),
        None,
    );
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "a <redacted> b <redacted> c"
    );
    assert_eq!(
        String::from_utf8(err).unwrap(),
        "e a <redacted> b <redacted> c\n"
    );
    assert_eq!(ok(&r)["redactions"], 4, "{r}");

    // A secrets directory that cannot be read in full runs nothing.
    std::fs::remove_file(fx.path("apps/web/secrets/db.env")).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", fx.path("apps/web/secrets/db.env")).unwrap();
    fx.clear_log();
    let r = fx.call(
        "compose.oneshot",
        json!({"project": "web", "service": "web", "argv": ["leak"]}),
    );
    assert!(r.get("error").is_some(), "{r}");
    assert!(oneshot_runs(&fx).is_empty());
}

/// A run killed at its timeout is a result, and its container is removed by
/// the name the helper gave it; one that cannot be removed is reported.
#[test]
fn oneshot_timeout_kills_the_run_and_removes_its_container() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    for fail in [false, true] {
        if fail {
            std::fs::write(fx.path("fx/rm.fail"), "").unwrap();
        }
        fx.clear_log();
        let started = std::time::Instant::now();
        let r = fx.call(
            "compose.oneshot",
            json!({"project": "web", "service": "web", "argv": ["sleepy"], "timeout_secs": 1}),
        );
        let res = ok(&r);
        assert_eq!(res["timed_out"], true, "{r}");
        assert_eq!(res["exit_code"], 128 + 15, "{r}");
        assert_eq!(res.get("container_left").is_some(), fail, "{r}");
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        let name = oneshot_name(&oneshot_runs(&fx)[0]);
        assert_eq!(fx.last().argv, ["rm", "-f", "--", name.as_str()]);
    }
}

#[test]
fn oneshot_output_cap_truncates_and_kills() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let (out, _, r) = fx.call_in(
        "compose.oneshot",
        json!({"project": "web", "service": "web", "argv": ["flood"], "max_output_bytes": 1000}),
        None,
    );
    let res = ok(&r);
    assert_eq!(res["truncated"], true, "{r}");
    assert!(res.get("timed_out").is_none(), "{r}");
    assert_eq!(out.len(), 1000);
    assert_eq!(fx.last().argv[0], "rm");
}

/// The run holds the project's EX lock while its child runs.
#[test]
fn oneshot_holds_the_project_lock_while_it_runs() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let fx = Arc::new(fx);
    let bg = fx.clone();
    let h = thread::spawn(move || {
        bg.call(
            "compose.oneshot",
            json!({"project": "web", "service": "web", "argv": ["sleepy"], "timeout_secs": 2}),
        )
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let held = loop {
        let r = fx.call("lock.status", json!({}));
        let rows = ok(&r).as_array().cloned().unwrap_or_default();
        if let Some(row) = rows.into_iter().find(|l| l["key"]["name"] == "web") {
            break row;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the lock was never seen"
        );
        thread::sleep(std::time::Duration::from_millis(50));
    };
    assert_eq!(held["key"]["kind"], "project");
    assert_eq!(held["mode"], "ex");
    assert_eq!(ok(&h.join().unwrap())["timed_out"], true);
}

// ---------------------------------------------------------------------------
// compose.job_start
// ---------------------------------------------------------------------------

/// The detached `run` invocations among the fake docker's runs.
fn job_runs(fx: &Fx) -> Vec<Run> {
    fx.runs()
        .into_iter()
        .filter(|r| {
            r.argv[0] == "compose"
                && r.argv.contains(&"run".to_string())
                && r.argv.contains(&"-d".to_string())
        })
        .collect()
}

/// The `--name` a `compose.job_start` run was given.
fn job_name(run: &Run) -> String {
    let i = run.argv.iter().position(|a| a == "--name").expect("--name");
    run.argv[i + 1].clone()
}

/// The `docker ps -a --filter label=…` rows the job cap counts: `jobs` job
/// containers of project `web`, `others` of its containers that are not
/// one-offs, and always one one-off whose name is not a job name.
fn job_ps(fx: &Fx, jobs: usize, others: usize) {
    let row = |names: &str, oneoff: &str| {
        format!(
            r#"{{"names":"{names}","image":"nginx","service":"web","oneoff":"{oneoff}","config_hash":"h"}}"#
        )
    };
    let mut body = String::new();
    for i in 0..jobs {
        body.push_str(&row(&format!("web-web-job-{i:016x}"), "True"));
        body.push('\n');
    }
    for i in 0..others {
        body.push_str(&row(&format!("web-web-{}", i + 1), "False"));
        body.push('\n');
    }
    body.push_str(&row("web-web-run-1", "True"));
    body.push('\n');
    std::fs::write(fx.path("fx/hash_ps.out"), body).unwrap();
}

/// The argv is `compose.oneshot`'s with `-d` where the one-shot has `--rm`,
/// the container is named by the helper, the call carries none of the job's
/// output, and nothing is removed.
#[test]
fn job_start_runs_the_service_detached_and_names_the_job() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let (out, err, r) = fx.call_in(
        "compose.job_start",
        json!({"project": "web", "service": "web", "argv": ["id", "--", "-u"],
               "user": "www-data", "workdir": "/app"}),
        None,
    );
    assert!(out.is_empty() && err.is_empty(), "{out:?} {err:?}");
    let runs = job_runs(&fx);
    assert_eq!(runs.len(), 1, "{runs:?}");
    let name = job_name(&runs[0]);
    // The name is the one `docker.container_remove` (kind `job`) removes.
    assert!(super::is_job_name(&name, "web", "web"), "{name}");
    let id = name.strip_prefix("web-web-job-").expect(&name).to_string();
    assert_eq!(id.len(), 16, "{name}");
    assert_eq!(
        ok(&r),
        &json!({"job_id": id, "container": name, "project": "web", "service": "web"}),
        "{r}"
    );
    let mut want = oneshot_prefix();
    want.extend(strs(&[
        "run",
        "-d",
        "--no-deps",
        "-T",
        "--pull",
        "never",
        "--name",
        &name,
        "-u",
        "www-data",
        "-w",
        "/app",
        "--",
        "web",
        "id",
        "--",
        "-u",
    ]));
    assert_eq!(runs[0].argv, want);
    assert_eq!(runs[0].cwd, fx.path("apps/web").display().to_string());
    // The config was rendered and judged first; nothing else ran, and the
    // container is left where it is.
    assert!(
        fx.runs()
            .iter()
            .any(|r| r.argv.ends_with(&strs(&["config", "--format", "json"])))
    );
    assert!(!fx.runs().iter().any(|r| r.argv[0] == "rm"));

    fx.clear_log();
    let (_, _, r) = fx.call_in(
        "compose.job_start",
        json!({"project": "web", "service": "web", "argv": ["true"]}),
        None,
    );
    let runs = job_runs(&fx);
    assert_eq!(runs.len(), 1, "{runs:?}");
    let run = &runs[0];
    // A second job is a second container, with a name of its own.
    let name2 = job_name(run);
    assert_ne!(name2, name);
    let id2 = name2
        .strip_prefix("web-web-job-")
        .expect(&name2)
        .to_string();
    assert_eq!(ok(&r)["job_id"], id2.as_str(), "{r}");
    assert_ne!(ok(&r)["job_id"], id.as_str(), "{r}");
    let mut want = oneshot_prefix();
    want.extend(strs(&[
        "run",
        "-d",
        "--no-deps",
        "-T",
        "--pull",
        "never",
        "--name",
        &name2,
        "--",
        "web",
        "true",
    ]));
    assert_eq!(run.argv, want);
    // No `--rm` anywhere: the container stays so its logs can be read.
    assert!(!run.argv.iter().any(|a| a == "--rm"), "{run:?}");
    let at = |w: &str| run.argv.iter().position(|a| a == w).unwrap();
    let before_service = &run.argv[at("run")..at("--")];
    for flag in [
        "-v",
        "--volume",
        "-p",
        "--publish",
        "-P",
        "--service-ports",
        "--cap-add",
        "--entrypoint",
        "--build",
        "-l",
        "--label",
        "-e",
        "--env",
        "--env-file",
        "-t",
        "--tty",
        "--privileged",
        "-i",
        "--rm",
    ] {
        assert!(
            !before_service.iter().any(|a| a == flag),
            "{flag} in {run:?}"
        );
    }
}

#[test]
fn job_start_refuses_bad_input_before_anything_runs() {
    let Some(fx) = Fx::new() else { return };
    let many: Vec<String> = (0..65).map(|i| format!("a{i}")).collect();
    for params in [
        json!({"project": "web", "service": "web", "argv": []}),
        json!({"project": "web", "service": "web", "argv": many}),
        json!({"project": "web", "service": "web", "argv": ["a".repeat(4097)]}),
        json!({"project": "web", "service": "web", "argv": [""]}),
        json!({"project": "web", "service": "-web", "argv": ["x"]}),
        json!({"project": "web", "service": "web", "argv": ["x"], "user": "-u"}),
        json!({"project": "web", "service": "web", "argv": ["x"], "workdir": "app"}),
        json!({"project": "web", "service": "web", "argv": ["x"], "tty": true}),
        json!({"project": "web", "service": "web", "argv": ["x"], "stdin": true}),
        json!({"project": "web", "service": "web", "argv": ["x"], "env": ["A=1"]}),
        json!({"project": "web", "service": "web", "argv": ["x"], "volumes": ["/:/h"]}),
        json!({"project": "web", "service": "web", "argv": ["x"], "entrypoint": "sh"}),
        json!({"project": "web", "service": "web", "argv": ["x"], "name": "n"}),
        json!({"project": "web", "service": "web", "argv": ["x"], "detach": true}),
        json!({"project": "web", "service": "web", "argv": ["x"], "rm": false}),
        json!({"project": "web", "service": "web", "argv": ["x"], "timeout_secs": 5}),
    ] {
        fx.clear_log();
        let r = fx.call("compose.job_start", params.clone());
        assert_eq!(err_kind(&r), "schema", "{params}: {r}");
        assert!(fx.runs().is_empty(), "{params}: docker ran");
    }
}

#[test]
fn job_start_of_an_unknown_project_or_service_is_not_found() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    for (project, service) in [("nope", "web"), ("web", "nope")] {
        fx.clear_log();
        let r = fx.call(
            "compose.job_start",
            json!({"project": project, "service": service, "argv": ["id"]}),
        );
        assert_eq!(err_kind(&r), "not_found", "{project}/{service}: {r}");
        assert!(job_runs(&fx).is_empty(), "{project}/{service}");
    }
}

/// At most [`JOB_MAX`] job containers per project, counted under the lock the
/// start takes: the 17th is `conflict` (`too_many_jobs`) and runs nothing.
/// Ordinary containers, and one-offs that are not job names, do not count.
#[test]
fn job_start_caps_a_project_at_its_job_containers() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let params = json!({"project": "web", "service": "web", "argv": ["true"]});
    job_ps(&fx, 15, 20);
    fx.clear_log();
    let r = fx.call("compose.job_start", params.clone());
    assert_eq!(ok(&r)["service"], "web", "{r}");
    assert_eq!(job_runs(&fx).len(), 1, "{:?}", fx.runs());

    job_ps(&fx, 16, 0);
    fx.clear_log();
    let r = fx.call("compose.job_start", params);
    assert_eq!(err_kind(&r), "conflict", "{r}");
    assert_eq!(r["error"]["data"]["reason"], "too_many_jobs");
    assert_eq!(r["error"]["data"]["target"], "web");
    assert!(job_runs(&fx).is_empty(), "{:?}", fx.runs());
}

/// A tenant starts a job only in its own projects.
#[test]
fn job_start_confines_a_tenant_to_its_projects() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let params = json!({"project": "web", "service": "web", "argv": ["id"]});
    for role in [tenant(&["other"], true), tenant(&[], true)] {
        fx.clear_log();
        let (_, _, r) = fx.call_in("compose.job_start", as_role(params.clone(), &role), None);
        assert_eq!(err_kind(&r), "denied", "{role}: {r}");
        assert_eq!(r["error"]["data"]["rule"], "tenant_scope");
        assert_eq!(r["error"]["data"]["target"], "web");
        assert!(fx.runs().is_empty(), "{role}: {:?}", fx.runs());
    }
    for role in [tenant(&["web"], false), admin()] {
        let (_, _, r) = fx.call_in("compose.job_start", as_role(params.clone(), &role), None);
        assert!(r.get("result").is_some(), "{role}: {r}");
    }
}

/// The same bind and capability checks `compose.oneshot` makes: a tenant is
/// refused the render, an admin is not, and a tenant whose allowance admits
/// a privileged service but not `exec_privileged` is refused the job.
#[test]
fn job_start_with_a_bad_bind_or_capability_runs_nothing() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let root = fx.root.display().to_string();
    let params = json!({"project": "web", "service": "web", "argv": ["id"]});
    fx.set_config(config_json(&root, "/etc"));
    let r = fx.call_as("compose.job_start", params.clone(), &web_tenant());
    assert_eq!(err_kind(&r), "bind_denied", "{r}");
    assert_eq!(r["error"]["data"]["violations"][0]["rule"], "not_allowed");
    assert!(job_runs(&fx).is_empty());
    // The admin runs it.
    let r = fx.call_as("compose.job_start", params.clone(), &admin());
    assert!(r.get("result").is_some(), "{r}");
    assert_eq!(job_runs(&fx).len(), 1);

    fx.clear_log();
    let mut cfg: Value = serde_json::from_str(&config_json(&root, "./data")).unwrap();
    cfg["services"]["web"]["privileged"] = json!(true);
    fx.set_config(cfg.to_string());
    let r = fx.call_as("compose.job_start", params.clone(), &web_tenant());
    assert_eq!(err_kind(&r), "bind_denied", "{r}");
    assert_eq!(
        r["error"]["data"]["violations"][0]["rule"],
        "capability:privileged"
    );
    assert!(job_runs(&fx).is_empty());
    // A tenant whose allowance names `privileged` is past the check (and
    // then refused the job in a privileged service, which it was not
    // granted).
    let holder = tenant_holding(&["web"], json!({"privileged": true}));
    let r = fx.call_as("compose.job_start", params, &holder);
    assert_eq!(err_kind(&r), "denied", "{r}");
    assert_eq!(r["error"]["data"]["rule"], "exec_into_privileged");
    assert!(job_runs(&fx).is_empty());
}

/// A privileged service, or one on the host's network, is still a privileged
/// container for a job: the same roles that `compose.oneshot` admits are
/// admitted here, and a job records no baseline either way.
#[test]
fn job_start_of_a_privileged_service_follows_the_role() {
    let cases: [(Value, &str, Value); 3] = [
        (json!({"privileged": true}), "privileged", json!(true)),
        (json!({"host_network": true}), "network_mode", json!("host")),
        (
            json!({"privileged": true}),
            "post_start",
            json!([{"command": ["true"], "privileged": true}]),
        ),
    ];
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let root = fx.root.display().to_string();
    let params = json!({"project": "web", "service": "web", "argv": ["id"]});
    for (field, key, value) in cases {
        let mut cfg: Value = serde_json::from_str(&config_json(&root, "./data")).unwrap();
        cfg["services"]["web"][key] = value;
        fx.set_config(cfg.to_string());
        let holds = |exec_privileged: bool| {
            tenant_allowance(
                &["web"],
                json!({"all": field.clone(), "exec_privileged": exec_privileged}),
            )
        };
        fx.clear_log();
        let r = fx.call_as("compose.job_start", params.clone(), &web_tenant());
        assert_eq!(err_kind(&r), "bind_denied", "{key}: {r}");
        assert!(job_runs(&fx).is_empty());
        let r = fx.call_as("compose.job_start", params.clone(), &holds(false));
        assert_eq!(err_kind(&r), "denied", "{key}: {r}");
        assert_eq!(r["error"]["data"]["rule"], "exec_into_privileged");
        assert!(job_runs(&fx).is_empty());
        for role in [holds(true), admin()] {
            let r = fx.call_as("compose.job_start", params.clone(), &role);
            assert!(r.get("result").is_some(), "{key} {role}: {r}");
            assert!(fx.record().is_none(), "{key} {role}: a job left a record");
        }
    }
}

/// The run is checked: a `docker compose run -d` that answers with success
/// and leaves no container of the name the helper gave is an internal error,
/// not a job that was started.
#[test]
fn job_start_reports_a_run_that_left_no_container() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    std::fs::write(fx.path("fx/ps_none"), "").unwrap();
    let r = fx.call(
        "compose.job_start",
        json!({"project": "web", "service": "web", "argv": ["id"]}),
    );
    assert_eq!(err_kind(&r), "internal", "{r}");
    assert_eq!(r["error"]["data"]["reason"], "job_not_found");
    let name = job_name(&job_runs(&fx)[0]);
    assert_eq!(r["error"]["data"]["target"], name.as_str(), "{r}");
}

/// Compose's own refusal is `command_failed` with its stderr; the container
/// is not looked for, because there is none.
#[test]
fn job_start_reports_what_compose_refuses() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    std::fs::write(fx.path("fx/run_d.fail"), "").unwrap();
    let r = fx.call(
        "compose.job_start",
        json!({"project": "web", "service": "web", "argv": ["id"]}),
    );
    assert_eq!(err_kind(&r), "command_failed", "{r}");
    assert_eq!(
        r["error"]["data"]["stderr"], "Error: no such image: nginx\n",
        "{r}"
    );
    assert!(
        fx.runs()
            .iter()
            .all(|r| !r.argv.iter().any(|a| a.starts_with("name="))),
        "{:?}",
        fx.runs()
    );
}

#[test]
fn a_symlinked_env_stops_every_compose_invocation() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    std::fs::remove_file(fx.path("apps/web/.env")).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", fx.path("apps/web/.env")).unwrap();
    fx.clear_log();
    let res = fx.call_as(
        "compose.run",
        json!({"project": "web", "verb": "stop"}),
        &web_tenant(),
    );
    assert_eq!(err_kind(&res), "bind_denied");
    assert_eq!(res["error"]["data"]["violations"][0]["kind"], "dotenv");
    assert_eq!(res["error"]["data"]["violations"][0]["rule"], "symlink");
    assert!(
        !fx.runs().iter().any(|r| r.argv[0] == "compose"),
        "compose never ran"
    );
    let res = fx.call_as("compose.ps", json!({"project": "web"}), &web_tenant());
    assert_eq!(err_kind(&res), "bind_denied");
    // A tenant is refused it whatever its allowance holds; the admin is
    // admitted it.
    let holder = tenant_holding(
        &["web"],
        json!({"binds": [{"source": "/etc", "mode": "rw"}]}),
    );
    let res = fx.call_as("compose.ps", json!({"project": "web"}), &holder);
    assert_eq!(err_kind(&res), "bind_denied");
    let res = fx.call_as("compose.ps", json!({"project": "web"}), &admin());
    assert!(res.get("result").is_some(), "{res}");
}

#[test]
fn an_env_file_outside_the_project_is_refused_before_compose_reads_it() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    std::fs::write(
        fx.path("apps/web/compose.yml"),
        "services:\n  web:\n    image: x\n    env_file: /etc/shadow\n",
    )
    .unwrap();
    fx.clear_log();
    let params = json!({"project": "web", "verb": "restart"});
    let res = fx.call_as("compose.run", params.clone(), &web_tenant());
    assert_eq!(err_kind(&res), "bind_denied");
    let v = &res["error"]["data"]["violations"][0];
    assert_eq!(
        (v["kind"].as_str(), v["path"].as_str()),
        (Some("env_file"), Some("/etc/shadow"))
    );
    assert!(!fx.runs().iter().any(|r| r.argv[0] == "compose"));
    // The admin is admitted it.
    let res = fx.call_as("compose.run", params, &admin());
    assert_eq!(ok(&res)["exit_code"], 0, "{res}");
}

/// A file the pre-check found compose reading (here an `include`, which the
/// rendered config no longer names) may not lie in a writable mount: the
/// full check of `compose.run` and `compose.config` is given the
/// pre-check's files.
#[test]
fn a_writable_bind_over_an_included_file_is_refused() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    std::fs::write(
        fx.path("apps/web/compose.yml"),
        "include:\n  - data/inc.yml\nservices:\n  web:\n    image: nginx\n",
    )
    .unwrap();
    std::fs::write(fx.path("apps/web/data/inc.yml"), "services: {}\n").unwrap();
    let r = fx.root.display().to_string();
    fx.set_config(config_json(&r, "./data"));
    fx.clear_log();
    let res = fx.call_as(
        "compose.run",
        json!({"project": "web", "verb": "up"}),
        &web_tenant(),
    );
    assert_eq!(err_kind(&res), "bind_denied", "{res}");
    let v = &res["error"]["data"]["violations"][0];
    assert_eq!(v["rule"], "writable_contains_compose_file", "{res}");
    assert_eq!(v["kind"], "volume_bind");
    assert!(
        !fx.runs().iter().any(|r| r.argv.contains(&"up".to_string())),
        "the verb never ran"
    );
    let bind_of = |role: &Value| {
        let res = fx.call_as("compose.config", json!({"project": "web"}), role);
        ok(&res)["host_paths"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["kind"] == "volume_bind")
            .cloned()
            .unwrap()
    };
    let bind = bind_of(&web_tenant());
    assert_eq!(bind["allowed"], false);
    assert_eq!(bind["rule"], "writable_contains_compose_file");
    // The admin is admitted it.
    let bind = bind_of(&admin());
    assert_eq!(bind["allowed"], true);
    assert_eq!(bind["rule"], "admin");
    let res = fx.call_as(
        "compose.run",
        json!({"project": "web", "verb": "up"}),
        &admin(),
    );
    assert_eq!(ok(&res)["exit_code"], 0, "{res}");
}

#[test]
fn run_force_recreate_is_for_up_and_rebuild_only() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    fx.set_config(
        json!({"name": "web", "services": {"web": {"image": "nginx"}, "db": {"image": "pg"}}})
            .to_string(),
    );
    for (verb, words) in [
        ("up", vec!["up", "-d", "--force-recreate"]),
        ("rebuild", vec!["up", "-d", "--build", "--force-recreate"]),
    ] {
        let r = fx.call(
            "compose.run",
            json!({"project": "web", "verb": verb, "services": ["db"], "force_recreate": true}),
        );
        assert_eq!(ok(&r)["exit_code"], 0, "{verb}: {r}");
        let mut want = compose_prefix(&["compose.yml"]);
        want.extend(strs(&words));
        want.extend(strs(&["--", "db"]));
        assert_eq!(fx.last().argv, want, "{verb}");
    }
    // `false` and absent add nothing.
    let r = fx.call(
        "compose.run",
        json!({"project": "web", "verb": "up", "force_recreate": false}),
    );
    assert_eq!(ok(&r)["exit_code"], 0);
    let mut want = compose_prefix(&["compose.yml"]);
    want.extend(strs(&["up", "-d"]));
    assert_eq!(fx.last().argv, want);
    // Any other verb refuses it before anything runs.
    for verb in ["start", "stop", "restart", "down", "rm", "rmi", "pull"] {
        fx.clear_log();
        let r = fx.call(
            "compose.run",
            json!({"project": "web", "verb": verb, "force_recreate": true}),
        );
        assert_eq!(err_kind(&r), "schema", "{verb}: {r}");
        assert!(
            fx.runs()
                .iter()
                .all(|r| !r.argv.iter().any(|a| a == "--force-recreate")),
            "{verb}"
        );
    }
}

#[test]
fn run_per_service_verbs() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    fx.set_config(
        json!({"name": "web", "services": {"web": {"image": "nginx"}, "db": {"image": "pg"}}})
            .to_string(),
    );
    let r = fx.call(
        "compose.run",
        json!({"project": "web", "verb": "stop", "services": ["db"]}),
    );
    assert_eq!(ok(&r)["exit_code"], 0);
    let mut want = compose_prefix(&["compose.yml"]);
    want.extend(strs(&["stop", "--", "db"]));
    assert_eq!(fx.last().argv, want);
    // A restart naming services restarts only those, not their dependencies
    // (#257).
    let r = fx.call(
        "compose.run",
        json!({"project": "web", "verb": "restart", "services": ["web"]}),
    );
    assert_eq!(ok(&r)["exit_code"], 0);
    let mut want = compose_prefix(&["compose.yml"]);
    want.extend(strs(&["restart", "--no-deps", "--", "web"]));
    assert_eq!(fx.last().argv, want);
    // A whole-project restart is plain.
    let r = fx.call("compose.run", json!({"project": "web", "verb": "restart"}));
    assert_eq!(ok(&r)["exit_code"], 0);
    let mut want = compose_prefix(&["compose.yml"]);
    want.push("restart".into());
    assert_eq!(fx.last().argv, want);
    let r = fx.call(
        "compose.run",
        json!({"project": "web", "verb": "restart", "services": ["nope"]}),
    );
    assert_eq!(err_kind(&r), "not_found");
    for verb in ["down", "rmi"] {
        let r = fx.call(
            "compose.run",
            json!({"project": "web", "verb": verb, "services": ["web"]}),
        );
        assert_eq!(err_kind(&r), "schema", "{verb}");
    }
    let r = fx.call("compose.run", json!({"project": "web", "verb": "rmi"}));
    assert_eq!(ok(&r)["exit_code"], 0);
    let mut want = compose_prefix(&["compose.yml"]);
    want.extend(strs(&["down", "--rmi", "all"]));
    assert_eq!(fx.last().argv, want);
    let r = fx.call("compose.run", json!({"project": "web", "verb": "exec"}));
    assert_eq!(err_kind(&r), "schema");
}

/// #229: `kill` sends one signal of the closed set to named services, with
/// static words only; it needs services, and nothing outside the set is a
/// verb.
#[test]
fn run_kill_signals_named_services_only() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    fx.set_config(
        json!({"name": "web", "services": {"web": {"image": "nginx"}, "db": {"image": "pg"}}})
            .to_string(),
    );
    for (signal, word) in [
        ("KILL", "SIGKILL"),
        ("TERM", "SIGTERM"),
        ("USR1", "SIGUSR1"),
    ] {
        let r = fx.call(
            "compose.run",
            json!({"project": "web", "verb": {"kill": signal}, "services": ["db", "web"]}),
        );
        assert_eq!(ok(&r)["exit_code"], 0, "{signal}: {r}");
        let mut want = compose_prefix(&["compose.yml"]);
        want.extend(strs(&["kill", "-s", word, "--", "db", "web"]));
        assert_eq!(fx.last().argv, want, "{signal}");
    }
    fx.clear_log();
    // A whole-project kill is refused before anything runs.
    let r = fx.call(
        "compose.run",
        json!({"project": "web", "verb": {"kill": "KILL"}}),
    );
    assert_eq!(err_kind(&r), "schema", "{r}");
    // A service the project does not have.
    let r = fx.call(
        "compose.run",
        json!({"project": "web", "verb": {"kill": "KILL"}, "services": ["nope"]}),
    );
    assert_eq!(err_kind(&r), "not_found", "{r}");
    // No other spelling of a signal, and no bare `kill`.
    for verb in [
        json!({"kill": "SIGKILL"}),
        json!({"kill": "kill"}),
        json!({"kill": 9}),
        json!({"kill": "KILL; rm"}),
        json!("kill"),
    ] {
        let r = fx.call(
            "compose.run",
            json!({"project": "web", "verb": verb, "services": ["web"]}),
        );
        assert_eq!(err_kind(&r), "schema", "{verb}: {r}");
    }
    assert!(
        !fx.runs()
            .iter()
            .any(|r| r.argv.contains(&"kill".to_string()))
    );
}

/// #257: a service gated by a profile is addressable by name; the run enables
/// exactly the profiles the named services need, and a whole-project run
/// enables none.
#[test]
fn a_named_service_behind_a_profile_runs_with_its_profile() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.root.display().to_string();
    std::fs::write(fx.path("fx/profiles.out"), "debug\ntools\n").unwrap();
    // Compose's default enables no profile.
    std::fs::write(fx.path("fx/services.out"), "web\n").unwrap();
    let svc = |profiles: &[&str]| {
        json!({"image": "x", "profiles": profiles,
               "volumes": [{"type": "bind", "source": format!("{r}/apps/web/data"), "target": "/d"}]})
    };
    std::fs::write(
        fx.path("fx/config_profiles.json"),
        json!({"name": "web", "services": {
            "web": {"image": "nginx"},
            "dbg": svc(&["debug"]),
            "tool": svc(&["tools", "debug"]),
        }})
        .to_string(),
    )
    .unwrap();
    let profile_args = |run: &Run| -> Vec<String> {
        run.argv
            .windows(2)
            .filter(|w| w[0] == "--profile")
            .map(|w| w[1].clone())
            .collect()
    };

    for (verb, words) in [
        ("restart", vec!["restart", "--no-deps"]),
        ("stop", vec!["stop"]),
        ("up", vec!["up", "-d"]),
    ] {
        fx.clear_log();
        let res = fx.call(
            "compose.run",
            json!({"project": "web", "verb": verb, "services": ["dbg"]}),
        );
        assert_eq!(ok(&res)["exit_code"], 0, "{verb}: {res}");
        let runs = fx.runs();
        // The lookup renders with every profile the project declares.
        let lookup = runs
            .iter()
            .find(|r| r.argv.ends_with(&strs(&["config", "--format", "json"])))
            .expect("rendered");
        assert_eq!(profile_args(lookup), strs(&["debug", "tools"]), "{verb}");
        // The verb runs with only the named service's profile.
        let mut want = compose_prefix(&["compose.yml"]);
        want.extend(strs(&["--profile", "debug"]));
        want.extend(strs(&words));
        want.extend(strs(&["--", "dbg"]));
        assert_eq!(fx.last().argv, want, "{verb}");
        if verb == "up" {
            // The bind check rendered the config this run uses.
            let check = &runs[runs.len() - 2];
            assert!(check.argv.ends_with(&strs(&["config", "--format", "json"])));
            assert_eq!(profile_args(check), strs(&["debug"]));
        }
    }

    // Two services: the union of their profiles, each once.
    let res = fx.call(
        "compose.run",
        json!({"project": "web", "verb": "stop", "services": ["dbg", "tool", "web"]}),
    );
    assert_eq!(ok(&res)["exit_code"], 0);
    assert_eq!(profile_args(&fx.last()), strs(&["debug", "tools"]));

    // A whole-project run enables no profile.
    fx.clear_log();
    let res = fx.call("compose.run", json!({"project": "web", "verb": "up"}));
    assert_eq!(ok(&res)["exit_code"], 0);
    assert!(fx.runs().iter().all(|r| profile_args(r).is_empty()));

    let res = fx.call(
        "compose.run",
        json!({"project": "web", "verb": "start", "services": ["nope"]}),
    );
    assert_eq!(err_kind(&res), "not_found");

    // A creating run that enables every profile the project declares reuses
    // the lookup's render for the bind check: one render, not two.
    fx.clear_log();
    let res = fx.call(
        "compose.run",
        json!({"project": "web", "verb": "up", "services": ["dbg", "tool"]}),
    );
    assert_eq!(ok(&res)["exit_code"], 0, "{res}");
    let renders: Vec<Run> = fx
        .runs()
        .into_iter()
        .filter(|r| r.argv.ends_with(&strs(&["config", "--format", "json"])))
        .collect();
    assert_eq!(renders.len(), 1, "{renders:?}");
    assert_eq!(profile_args(&fx.last()), strs(&["debug", "tools"]));
}

/// `rmi` enables every profile the project declares, for both callers, so a
/// profiled service's containers and images go too; `down` enables none. When
/// compose cannot list the profiles, or refuses the project with all of them
/// on, `rmi` runs with none.
#[test]
fn rmi_enables_every_profile_and_down_none() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    std::fs::write(fx.path("fx/profiles.out"), "debug\ntools\n").unwrap();
    let last_of = |verb: &str, role: &serde_json::Value| {
        let res = fx.call_as("compose.run", json!({"project": "web", "verb": verb}), role);
        assert_eq!(ok(&res)["exit_code"], 0, "{verb}: {res}");
        fx.last().argv
    };
    let with = |tail: &[&str]| {
        let mut want = compose_prefix(&["compose.yml"]);
        want.extend(strs(tail));
        want
    };
    let bare = with(&["down", "--rmi", "all"]);
    for role in [admin(), web_tenant()] {
        assert_eq!(
            last_of("rmi", &role),
            with(&[
                "--profile",
                "debug",
                "--profile",
                "tools",
                "down",
                "--rmi",
                "all"
            ])
        );
        assert_eq!(last_of("down", &role), with(&["down"]));
    }
    // The run says when it fell back, in fixed words only.
    let said = |verb: &str| {
        let params = json!({"project": "web", "verb": verb, "role": admin()});
        let (out, err, res) = fx.call_in("compose.run", params, None);
        assert_eq!(ok(&res)["exit_code"], 0, "{verb}: {res}");
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        (text(&out), text(&err))
    };
    let clean = said("rmi");
    assert!(!clean.1.contains(RMI_WITHOUT_PROFILES), "{clean:?}");
    for broken in ["fx/services_profiles.fail", "fx/profiles.fail"] {
        std::fs::write(fx.path(broken), "").unwrap();
        assert_eq!(last_of("rmi", &admin()), bare, "{broken}");
        let want = format!("{RMI_WITHOUT_PROFILES}\n{}", clean.1);
        assert_eq!(said("rmi"), (clean.0.clone(), want), "{broken}");
        assert!(!said("down").1.contains(RMI_WITHOUT_PROFILES));
    }
}

/// What `rmi` with every profile on rests on: a profiled service is judged
/// by the pre-check (a tenant's foreign `env_file` is refused before compose
/// runs at all), and compose's output is scrubbed of the values of the
/// project's `secrets/`.
#[test]
fn rmi_judges_and_scrubs_a_profiled_service() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    std::fs::write(fx.path("fx/profiles.out"), "debug\n").unwrap();
    std::fs::create_dir(fx.path("apps/web/secrets")).unwrap();
    std::fs::set_permissions(
        fx.path("apps/web/secrets"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    std::fs::write(fx.path("apps/web/secrets/dbg.env"), "PW=hunter22secret\n").unwrap();
    std::fs::set_permissions(
        fx.path("apps/web/secrets/dbg.env"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    std::fs::write(fx.path("fx/run.out"), "pw hunter22secret\n").unwrap();
    let compose = |env_file: &str| {
        std::fs::write(
            fx.path("apps/web/compose.yml"),
            format!(
                "services:\n  web:\n    image: nginx\n  dbg:\n    image: x\n    \
                 profiles: [debug]\n    env_file: {env_file}\n"
            ),
        )
        .unwrap();
    };
    compose("secrets/dbg.env");
    for role in [admin(), web_tenant()] {
        let mut params = json!({"project": "web", "verb": "rmi"});
        params["role"] = role.clone();
        let (out, err, res) = fx.call_in("compose.run", params, None);
        assert_eq!(ok(&res)["exit_code"], 0, "{res}");
        for s in [&out, &err] {
            let s = String::from_utf8_lossy(s);
            assert!(s.contains("pw ") && !s.contains("hunter22secret"), "{s}");
        }
    }
    compose("/etc/passwd");
    fx.clear_log();
    let res = fx.call_as(
        "compose.run",
        json!({"project": "web", "verb": "rmi"}),
        &web_tenant(),
    );
    assert_eq!(err_kind(&res), "bind_denied", "{res}");
    assert_eq!(res["error"]["data"]["violations"][0]["service"], "dbg");
    assert!(fx.runs().iter().all(|r| r.argv[0] != "compose"));
}

/// `--profile` replaces compose's default (`COMPOSE_PROFILES`), so a run
/// naming a profiled service keeps the profiles the default enabled, and
/// enables the profile of every service that a service it enables requires:
/// otherwise compose refuses the project, or silently disables an optional
/// dependency the default had enabled. An optional dependency the default
/// did not enable stays disabled.
#[test]
fn a_profiled_run_enables_the_profiles_its_dependencies_need() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    std::fs::write(
        fx.path("fx/profiles.out"),
        "debug\nextra\noptional\ntools\n",
    )
    .unwrap();
    std::fs::write(
        fx.path("fx/config_profiles.json"),
        json!({"name": "web", "services": {
            // An ungated service whose dependency is gated: compose's
            // default (`COMPOSE_PROFILES=debug`) enabled it. Compose renders
            // an implicit dependency (`network_mode: service:dbg`, which the
            // content check refuses without a grant) the same way,
            // `required: true`.
            "web": {"image": "nginx",
                    "depends_on": {"dbg": {"condition": "service_started", "required": true}}},
            "dbg": {"image": "x", "profiles": ["debug"]},
            // A `required: false` dependency compose accepts disabled: it
            // enables no profile the default did not.
            "tool": {"image": "x", "profiles": ["tools"],
                     "depends_on": {"opt": {"condition": "service_started", "required": false}}},
            "opt": {"image": "x", "profiles": ["optional"]},
            // Gated by `optional` and `extra`: listed whenever `optional` is
            // active, so it does not show `extra` to be active.
            "both": {"image": "x", "profiles": ["optional", "extra"]},
            "other": {"image": "x", "profiles": ["extra"]},
        }})
        .to_string(),
    )
    .unwrap();
    // The default (`COMPOSE_PROFILES=debug,optional`) enabled `opt`: the
    // run keeps `optional` rather than disabling it.
    std::fs::write(fx.path("fx/services.out"), "web\ndbg\nopt\nboth\n").unwrap();
    let res = fx.call(
        "compose.run",
        json!({"project": "web", "verb": "up", "services": ["tool"]}),
    );
    assert_eq!(ok(&res)["exit_code"], 0, "{res}");
    let mut want = compose_prefix(&["compose.yml"]);
    want.extend(strs(&[
        "--profile",
        "debug",
        "--profile",
        "optional",
        "--profile",
        "tools",
        "up",
        "-d",
        "--",
        "tool",
    ]));
    assert_eq!(fx.last().argv, want);
    // The default (`COMPOSE_PROFILES=debug`) did not enable `opt`: the run
    // does not enable it either.
    std::fs::write(fx.path("fx/services.out"), "web\ndbg\n").unwrap();
    let res = fx.call(
        "compose.run",
        json!({"project": "web", "verb": "stop", "services": ["tool"]}),
    );
    assert_eq!(ok(&res)["exit_code"], 0, "{res}");
    let mut want = compose_prefix(&["compose.yml"]);
    want.extend(strs(&[
        "--profile",
        "debug",
        "--profile",
        "tools",
        "stop",
        "--",
        "tool",
    ]));
    assert_eq!(fx.last().argv, want);
    // Naming only ungated services enables no profile: compose's default
    // applies as it is.
    let res = fx.call(
        "compose.run",
        json!({"project": "web", "verb": "stop", "services": ["web"]}),
    );
    assert_eq!(ok(&res)["exit_code"], 0, "{res}");
    let mut want = compose_prefix(&["compose.yml"]);
    want.extend(strs(&["stop", "--", "web"]));
    assert_eq!(fx.last().argv, want);
}

/// A verb that neither creates nor starts containers does not need the full
/// render: when it fails (a missing `env_file`), a service `config
/// --services` lists can still be named. A service it does not list, and any
/// verb that creates or starts containers, fail with the render's refusal.
#[test]
fn a_non_creating_run_survives_a_failing_render() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    std::fs::write(fx.path("fx/config.fail"), "").unwrap();
    std::fs::write(fx.path("fx/services.out"), "web\ndb\n").unwrap();
    for verb in ["stop", "rm", "pull"] {
        let res = fx.call(
            "compose.run",
            json!({"project": "web", "verb": verb, "services": ["db"]}),
        );
        assert_eq!(ok(&res)["exit_code"], 0, "{verb}: {res}");
        let argv = fx.last().argv;
        assert!(argv.ends_with(&strs(&["--", "db"])), "{verb}: {argv:?}");
        assert!(!argv.contains(&"--profile".to_string()), "{verb}: {argv:?}");
    }
    let res = fx.call(
        "compose.run",
        json!({"project": "web", "verb": "stop", "services": ["gated"]}),
    );
    assert_eq!(err_kind(&res), "validation_failed", "{res}");
    assert_eq!(res["error"]["data"]["stderr"], "invalid compose file\n");
    assert_eq!(res["error"]["data"]["target"], "gated", "{res}");
    assert!(
        res["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("\"gated\" is not a default-enabled service")
                && m.contains("services behind a profile cannot be addressed")),
        "{res}"
    );
    // A verb that starts containers is bind-checked, so it needs the render.
    for verb in ["up", "start", "restart"] {
        let res = fx.call(
            "compose.run",
            json!({"project": "web", "verb": verb, "services": ["db"]}),
        );
        assert_eq!(err_kind(&res), "validation_failed", "{verb}: {res}");
    }
}

/// `start` and `restart` run the full bind check as `up` does: docker
/// mounts every source again at each start.
#[test]
fn start_and_restart_are_refused_on_a_bad_bind() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.root.display().to_string();
    fx.set_config(config_json(&r, "/etc"));
    for verb in ["start", "restart"] {
        fx.clear_log();
        let res = fx.call_as(
            "compose.run",
            json!({"project": "web", "verb": verb}),
            &web_tenant(),
        );
        assert_eq!(err_kind(&res), "bind_denied", "{verb}: {res}");
        assert_eq!(
            res["error"]["data"]["violations"][0]["rule"], "not_allowed",
            "{verb}"
        );
        assert!(
            !fx.runs().iter().any(|r| r.argv.contains(&verb.to_string())),
            "{verb} never ran"
        );
    }
    // The admin's runs (and record the bind in the project's baseline, so
    // they come after the tenant's).
    for verb in ["start", "restart"] {
        let res = fx.call_as(
            "compose.run",
            json!({"project": "web", "verb": verb}),
            &admin(),
        );
        assert_eq!(ok(&res)["exit_code"], 0, "{verb}: {res}");
        assert!(
            fx.runs().iter().any(|r| r.argv.contains(&verb.to_string())),
            "{verb} ran"
        );
    }
}

#[test]
fn config_reports_host_paths_and_never_the_rendered_config() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let (_, _, r) = fx.call_in("compose.config", json!({"project": "web"}), None);
    let text = r.to_string();
    assert!(!text.contains("hunter2"), "rendered values leaked: {text}");
    let res = ok(&r);
    assert_eq!(res["ok"], true);
    assert_eq!(res["services"], json!(["web"]));
    let paths = res["host_paths"].as_array().unwrap();
    let bind = paths.iter().find(|p| p["kind"] == "volume_bind").unwrap();
    assert_eq!(bind["allowed"], true);
    assert_eq!(bind["rule"], "project_local");
    assert!(
        paths
            .iter()
            .any(|p| p["kind"] == "compose_file" && p["allowed"] == true)
    );

    // A refused bind is reported, not refused; the admin is admitted it,
    // and a tenant whose allowance binds it.
    fx.set_config(config_json(&fx.root.display().to_string(), "/etc"));
    let holder = tenant_holding(
        &["web"],
        json!({"binds": [{"source": "/etc", "mode": "rw"}]}),
    );
    for (role, allowed, rule) in [
        (web_tenant(), false, "not_allowed"),
        (holder, true, "allowance:binds"),
        (admin(), true, "admin"),
    ] {
        let r = fx.call_as("compose.config", json!({"project": "web"}), &role);
        let paths = ok(&r)["host_paths"].as_array().unwrap().clone();
        let bind = paths.iter().find(|p| p["kind"] == "volume_bind").unwrap();
        assert_eq!(
            (bind["allowed"].as_bool(), bind["rule"].as_str()),
            (Some(allowed), Some(rule)),
            "{role}"
        );
    }

    std::fs::write(fx.path("fx/config.fail"), "").unwrap();
    let r = fx.call("compose.config", json!({"project": "web"}));
    assert_eq!(ok(&r)["ok"], false);
    assert_eq!(ok(&r)["error"], "invalid compose file\n");
}

#[test]
fn config_with_a_candidate_uses_a_private_copy() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let content = b"services:\n  web:\n    image: candidate\n";
    let decl = StreamIn::for_bytes(content);
    let (_, _, r) = fx.call_in(
        "compose.config",
        json!({"project": "web", "candidate": {"file": "compose.yml", "content": decl}}),
        Some(content),
    );
    assert_eq!(ok(&r)["ok"], true, "{r}");
    let run = fx
        .runs()
        .into_iter()
        .find(|r| r.argv[0] == "compose")
        .unwrap();
    assert_eq!(run.cwd, fx.path("apps/web").display().to_string());
    let f = run.argv.iter().position(|a| a == "-f").unwrap();
    let copy = &run.argv[f + 1];
    assert!(
        copy.starts_with("/proc/self/fd/") && copy.ends_with("/0-compose.yml"),
        "{copy}"
    );
    // The copy directory is gone, and the real file untouched.
    let left: Vec<_> = std::fs::read_dir(&fx.root)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with("compose-"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    assert!(
        std::fs::read_to_string(fx.path("apps/web/compose.yml"))
            .unwrap()
            .contains("nginx")
    );

    let r = fx.call_in(
        "compose.config",
        json!({"project": "web", "candidate": {"file": "other.yml", "content": decl}}),
        Some(content),
    );
    assert_eq!(err_kind(&r.2), "schema");
}

#[test]
fn compose_ps_argv() {
    let Some(fx) = Fx::new() else { return };
    let r = fx.call("compose.ps", json!({"project": "web"}));
    assert_eq!(ok(&r)[0]["service"], "web");
    let want = strs(&[
        "compose",
        "-p",
        "web",
        "--project-directory",
        ".",
        "-f",
        "compose.yml",
        "ps",
        "-a",
        "--format",
        "json",
    ]);
    assert_eq!(fx.last().argv, want);
    assert_eq!(fx.last().cwd, fx.path("apps/web").display().to_string());
}

/// compose's dotenv errors quote the offending line; a secret value never
/// reaches the caller through `compose.config`'s error,
/// `validation_failed`, `command_failed` or stream 2.
#[test]
fn compose_stderr_never_carries_a_secret_value() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    std::fs::create_dir(fx.path("apps/web/secrets")).unwrap();
    std::fs::write(fx.path("apps/web/secrets/db.env"), "PASSWORD: hunter2\n").unwrap();
    std::fs::write(fx.path("fx/secret.fail"), "").unwrap();
    let marker = "<secret file parse error in ";
    let clean = |what: &str, out: &[u8], err: &[u8], r: &Value| {
        for (n, b) in [
            ("stream 1", out),
            ("stream 2", err),
            ("response", r.to_string().as_bytes()),
        ] {
            let t = String::from_utf8_lossy(b);
            assert!(!t.contains("hunter2"), "{what} {n}: {t}");
        }
    };

    let (out, err, r) = fx.call_in("compose.config", json!({"project": "web"}), None);
    clean("config", &out, &err, &r);
    assert_eq!(ok(&r)["ok"], false);
    assert!(ok(&r)["error"].as_str().unwrap().contains(marker), "{r}");

    let (out, err, r) = fx.call_in("compose.run", json!({"project": "web", "verb": "up"}), None);
    clean("up", &out, &err, &r);
    assert_eq!(err_kind(&r), "validation_failed");
    assert!(
        r["error"]["data"]["stderr"]
            .as_str()
            .unwrap()
            .contains(marker)
    );

    let (out, err, r) = fx.call_in(
        "compose.run",
        json!({"project": "web", "verb": "stop"}),
        None,
    );
    clean("stop", &out, &err, &r);
    assert_eq!(ok(&r)["exit_code"], 0);
    let err = String::from_utf8(err).unwrap();
    assert!(err.contains(marker) && err.ends_with("progress\n"), "{err}");

    let (out, err, r) = fx.call_in("compose.ps", json!({"project": "web"}), None);
    clean("ps", &out, &err, &r);
    assert_eq!(err_kind(&r), "command_failed");
    assert!(
        r["error"]["data"]["stderr"]
            .as_str()
            .unwrap()
            .contains(marker)
    );
}

/// A probed `compose.yml` brings its `compose.override.yml`, as plain
/// `docker compose` does, and the pre-check reads the override too.
#[test]
fn a_probed_project_uses_and_checks_its_override_file() {
    let Some(fx) = Fx::new() else { return };
    std::fs::create_dir(fx.path("apps/solo")).unwrap();
    std::fs::write(
        fx.path("apps/solo/compose.yml"),
        "services:\n  s:\n    image: x\n",
    )
    .unwrap();
    std::fs::write(
        fx.path("apps/solo/compose.override.yml"),
        "services:\n  s:\n    env_file: /etc/shadow\n",
    )
    .unwrap();
    // The other family's override is not this file's.
    std::fs::write(fx.path("apps/solo/docker-compose.override.yml"), "x: 1\n").unwrap();
    let r = fx.call("compose.locate", json!({"project": "solo"}));
    assert_eq!(
        ok(&r)["files"],
        json!(["compose.yml", "compose.override.yml"])
    );
    if !fx.locks_ok {
        return;
    }
    fx.clear_log();
    let params = json!({"project": "solo", "verb": "stop"});
    let r = fx.call_as("compose.run", params.clone(), &tenant(&["solo"], false));
    assert_eq!(err_kind(&r), "bind_denied", "{r}");
    let v = &r["error"]["data"]["violations"][0];
    assert_eq!(
        (v["kind"].as_str(), v["path"].as_str()),
        (Some("env_file"), Some("/etc/shadow"))
    );
    assert!(!fx.runs().iter().any(|r| r.argv[0] == "compose"));
    // The admin is admitted it.
    let r = fx.call_as("compose.run", params, &admin());
    assert_eq!(ok(&r)["exit_code"], 0, "{r}");
}

/// An existing named volume that binds a host path is judged
/// (`volume_existing`), from `docker volume ls` and `inspect`.
#[test]
fn an_existing_bind_volume_is_judged() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    std::fs::write(
        fx.path("fx/volume_ls.out"),
        "\"web_cache\"\n\"unrelated\"\n",
    )
    .unwrap();
    std::fs::write(
        fx.path("fx/volume_inspect.out"),
        r#"{"name":"web_cache","driver":"local","options":{"type":"none","o":"bind","device":"/etc"}}"#
            .to_string()
            + "\n",
    )
    .unwrap();
    fx.set_config(
        json!({
            "name": "web",
            "services": {"web": {"image": "nginx", "volumes": [{"type": "volume", "source": "cache", "target": "/c"}]}},
            "volumes": {"cache": {"name": "web_cache"}}
        })
        .to_string(),
    );
    for (role, allowed, rule) in [
        (web_tenant(), false, "not_allowed"),
        (admin(), true, "admin"),
    ] {
        let r = fx.call_as("compose.config", json!({"project": "web"}), &role);
        let paths = ok(&r)["host_paths"].as_array().unwrap();
        let v = paths
            .iter()
            .find(|p| p["kind"] == "volume_existing")
            .unwrap_or_else(|| panic!("{r}"));
        assert_eq!(
            (
                v["path"].as_str(),
                v["allowed"].as_bool(),
                v["rule"].as_str()
            ),
            (Some("/etc"), Some(allowed), Some(rule)),
            "{role}"
        );
    }
    let inspect = fx
        .runs()
        .into_iter()
        .find(|r| r.argv[..2] == ["volume", "inspect"])
        .unwrap();
    assert!(
        inspect.argv.ends_with(&strs(&["--", "web_cache"])),
        "{inspect:?}"
    );
    let r = fx.call_as(
        "compose.run",
        json!({"project": "web", "verb": "up"}),
        &web_tenant(),
    );
    assert_eq!(err_kind(&r), "bind_denied");
    assert_eq!(
        r["error"]["data"]["violations"][0]["kind"],
        "volume_existing"
    );
}

/// Existing volumes are judged by driver, options and owner: this
/// project's plain volume passes; a filesystem-mounting one and a plugin
/// one are `volume_driver`; another project's is `other_project_volume`;
/// an unlabelled one, and an external one that does not exist, are
/// `unowned_volume`, unless the tenant's allowance names them. The admin is
/// admitted all of them.
#[test]
fn existing_volumes_are_judged_by_driver_and_owner() {
    let Some(fx) = Fx::new() else {
        return;
    };
    if !fx.locks_ok {
        return;
    }
    std::fs::write(
        fx.path("fx/volume_ls.out"),
        ["web_own", "web_disk", "plug", "theirs", "loose", "granted"]
            .map(|n| format!("\"{n}\"\n"))
            .concat(),
    )
    .unwrap();
    let own = r#"{"com.docker.compose.project":"web"}"#;
    std::fs::write(
        fx.path("fx/volume_inspect.out"),
        [
            format!(r#"{{"name":"web_own","driver":"local","options":null,"labels":{own}}}"#),
            format!(
                r#"{{"name":"web_disk","driver":"local","options":{{"type":"ext4","device":"/dev/sdb1"}},"labels":{own}}}"#
            ),
            format!(r#"{{"name":"plug","driver":"rexray/ebs","options":null,"labels":{own}}}"#),
            r#"{"name":"theirs","driver":"local","options":null,"labels":{"com.docker.compose.project":"db"}}"#.into(),
            r#"{"name":"loose","driver":"local","options":null,"labels":null}"#.into(),
            r#"{"name":"granted","driver":"local","options":null,"labels":null}"#.into(),
        ]
        .map(|l| l + "\n")
        .concat(),
    )
    .unwrap();
    let mount = |src: &str| json!({"type": "volume", "source": src, "target": format!("/{src}")});
    fx.set_config(
        json!({
            "name": "web",
            "services": {"web": {"image": "nginx", "volumes": [
                mount("own"), mount("disk"), mount("plug"), mount("theirs"),
                mount("loose"), mount("granted"), mount("missing")
            ]}},
            "volumes": {
                "own": {}, "disk": {},
                "plug": {"name": "plug"},
                "theirs": {"name": "theirs", "external": true},
                "loose": {"name": "loose"},
                "granted": {"name": "granted", "external": true},
                "missing": {"name": "nowhere", "external": true}
            }
        })
        .to_string(),
    );
    let report = |role: &Value| {
        let r = fx.call_as("compose.config", json!({"project": "web"}), role);
        let mut got: Vec<String> = ok(&r)["host_paths"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|p| p["kind"] == "volume_existing")
            .map(|p| {
                format!(
                    "{} {} {}",
                    p["kind"].as_str().unwrap(),
                    p["path"].as_str().unwrap(),
                    p["rule"].as_str().unwrap()
                )
            })
            .collect();
        got.sort();
        got
    };
    let holder = tenant_holding(
        &["web"],
        json!({"volumes": [{"name": "granted", "mode": "rw"}]}),
    );
    let want = |granted: &str, other: &str, driver: &str| {
        [
            format!("volume_existing granted {granted}"),
            format!("volume_existing loose {other}"),
            format!("volume_existing nowhere {other}"),
            format!("volume_existing plug:driver=rexray/ebs {driver}"),
            "volume_existing theirs other_project_volume".to_string(),
            format!("volume_existing web_disk:driver_opts {driver}"),
        ]
    };
    assert_eq!(
        report(&web_tenant()),
        want("unowned_volume", "unowned_volume", "volume_driver")
    );
    assert_eq!(
        report(&holder),
        want("allowance:volumes", "unowned_volume", "volume_driver")
    );
    let admitted = report(&admin());
    assert!(
        admitted.iter().all(|l| l.ends_with(" admin")),
        "{admitted:?}"
    );
    let up =
        |role: &Value| fx.call_as("compose.run", json!({"project": "web", "verb": "up"}), role);
    assert_eq!(err_kind(&up(&web_tenant())), "bind_denied");
    assert_eq!(err_kind(&up(&holder)), "bind_denied");
    assert_eq!(ok(&up(&admin()))["exit_code"], 0);
}

/// Existing networks are judged by driver, options and owner: this
/// project's plain bridge passes; a macvlan one and a bridge on a named host
/// bridge are `network_driver`; another project's is
/// `other_project_network`; an unlabelled one, and an external one that does
/// not exist, are `unowned_network`, unless the tenant's allowance names
/// them. The admin is admitted all of them. Only the networks the services
/// attach to are inspected.
#[test]
fn existing_networks_are_judged_by_driver_and_owner() {
    let Some(fx) = Fx::new() else {
        return;
    };
    if !fx.locks_ok {
        return;
    }
    std::fs::write(
        fx.path("fx/network_ls.out"),
        [
            "web_default",
            "lan",
            "br",
            "theirs",
            "loose",
            "granted",
            "unused",
        ]
        .map(|n| format!("\"{n}\"\n"))
        .concat(),
    )
    .unwrap();
    let own = r#"{"com.docker.compose.project":"web"}"#;
    std::fs::write(
        fx.path("fx/network_inspect.out"),
        [
            format!(
                r#"{{"name":"web_default","driver":"bridge","options":{{"com.docker.network.enable_ipv4":"true"}},"labels":{own}}}"#
            ),
            format!(r#"{{"name":"lan","driver":"macvlan","options":{{"parent":"eth0"}},"labels":{own}}}"#),
            r#"{"name":"br","driver":"bridge","options":{"com.docker.network.bridge.name":"br0"},"labels":null}"#.into(),
            r#"{"name":"theirs","driver":"bridge","options":{},"labels":{"com.docker.compose.project":"db"}}"#.into(),
            r#"{"name":"loose","driver":"bridge","options":null,"labels":null}"#.into(),
            r#"{"name":"granted","driver":"macvlan","options":{"parent":"eth0"},"labels":null}"#.into(),
        ]
        .map(|l| l + "\n")
        .concat(),
    )
    .unwrap();
    let ext = |n: &str| json!({"name": n, "external": true});
    fx.set_config(
        json!({
            "name": "web",
            "services": {"web": {"image": "nginx", "networks": {
                "default": null, "lan": null, "br": null, "theirs": null,
                "loose": null, "granted": null, "missing": null
            }}},
            "networks": {
                "default": {"name": "web_default"},
                "lan": {"name": "lan"},
                "br": ext("br"), "theirs": ext("theirs"), "loose": ext("loose"),
                "granted": ext("granted"), "missing": ext("nowhere")
            }
        })
        .to_string(),
    );
    let holder = tenant_holding(&["web"], json!({"networks": ["granted"]}));
    let report = |role: &Value| {
        network_reports(&fx.call_as("compose.config", json!({"project": "web"}), role))
    };
    let want = |granted: &str| {
        [
            "network:br:driver_opts network_driver".to_string(),
            format!("network:granted:driver=macvlan {granted}"),
            "network:lan:driver=macvlan network_driver".to_string(),
            "network:loose unowned_network".to_string(),
            "network:nowhere unowned_network".to_string(),
            "network:theirs other_project_network".to_string(),
        ]
    };
    assert_eq!(report(&web_tenant()), want("network_driver"));
    assert_eq!(report(&holder), want("allowance:networks"));
    let admitted = report(&admin());
    assert_eq!(admitted.len(), 6);
    assert!(
        admitted.iter().all(|l| l.ends_with(" admin")),
        "{admitted:?}"
    );
    let inspect = fx
        .runs()
        .into_iter()
        .find(|r| r.argv[..2] == ["network", "inspect"])
        .unwrap();
    assert!(!inspect.argv.contains(&"unused".to_string()), "{inspect:?}");
    let up =
        |role: &Value| fx.call_as("compose.run", json!({"project": "web", "verb": "up"}), role);
    assert_eq!(err_kind(&up(&web_tenant())), "bind_denied");
    assert_eq!(err_kind(&up(&holder)), "bind_denied");
    assert_eq!(ok(&up(&admin()))["exit_code"], 0);
    // The standards sources carry the live networks the render names, for
    // a tenant too.
    let report = fx.call_as("compose.config", json!({"project": "web"}), &web_tenant());
    let live = &ok(&report)["standards"]["networks"];
    let theirs = live
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["name"] == "theirs")
        .expect("theirs");
    assert_eq!(theirs["live"], true);
    assert_eq!(theirs["spec"]["driver"], "bridge");
}

/// The `network:` reports of a `compose.config` call, as `<path> <rule>`,
/// sorted.
fn network_reports(r: &Value) -> Vec<String> {
    let mut got: Vec<String> = ok(r)["host_paths"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p["path"].as_str().unwrap().starts_with("network:"))
        .map(|p| {
            format!(
                "{} {}",
                p["path"].as_str().unwrap(),
                p["rule"].as_str().unwrap()
            )
        })
        .collect();
    got.sort();
    got
}

/// A tenant's allowance `networks` (`all`, plus the service's own entry: a
/// union) admits an existing network, waiving what naming it waives
/// (`unowned_network`, `other_project_network`, `network_driver`); a network
/// no entry lists is still refused. A service's own entry admits its own
/// list, whatever image the service runs. The admin is admitted all of them.
#[test]
fn an_allowance_networks_list_admits_a_network() {
    let Some(fx) = Fx::new() else {
        return;
    };
    if !fx.locks_ok {
        return;
    }
    std::fs::write(
        fx.path("fx/network_ls.out"),
        ["shared", "theirs", "plug", "extra", "loose"]
            .map(|n| format!("\"{n}\"\n"))
            .concat(),
    )
    .unwrap();
    std::fs::write(
        fx.path("fx/network_inspect.out"),
        [
            r#"{"name":"shared","driver":"bridge","options":{},"labels":null}"#,
            r#"{"name":"theirs","driver":"bridge","options":{},"labels":{"com.docker.compose.project":"db"}}"#,
            r#"{"name":"plug","driver":"macvlan","options":{"parent":"eth0"},"labels":null}"#,
            r#"{"name":"extra","driver":"bridge","options":null,"labels":null}"#,
            r#"{"name":"loose","driver":"bridge","options":null,"labels":null}"#,
        ]
        .map(|l| format!("{l}\n"))
        .concat(),
    )
    .unwrap();
    let ext = |n: &str| json!({"name": n, "external": true});
    let nets = json!({"shared": null, "theirs": null, "plug": null, "extra": null,
                      "loose": null, "missing": null});
    fx.set_config(
        json!({
            "name": "web",
            "services": {
                "free": {"image": "nginx", "networks": nets},
                "pinned": {"image": "nginx", "networks": nets}
            },
            "networks": {
                "shared": ext("shared"), "theirs": ext("theirs"), "plug": ext("plug"),
                "extra": ext("extra"), "loose": ext("loose"), "missing": ext("nowhere")
            }
        })
        .to_string(),
    );
    let holder = tenant_allowance(
        &["web"],
        json!({
            "all": {"networks": ["shared", "theirs", "plug", "nowhere"]},
            "services": {"pinned": {"networks": ["extra"]}}
        }),
    );
    let r = fx.call_as("compose.config", json!({"project": "web"}), &holder);
    let mut want = Vec::new();
    // `free` is admitted what `all` lists, and so is `pinned`, which its
    // own entry also admits `extra`.
    for (svc_listed, svc_extra) in [
        ("allowance:networks", "unowned_network"),
        ("allowance:networks", "allowance:networks"),
    ] {
        want.extend([
            format!("network:extra {svc_extra}"),
            "network:loose unowned_network".to_string(),
            format!("network:nowhere {svc_listed}"),
            format!("network:plug:driver=macvlan {svc_listed}"),
            format!("network:shared {svc_listed}"),
            format!("network:theirs {svc_listed}"),
        ]);
    }
    want.sort();
    assert_eq!(network_reports(&r), want, "{r}");

    // The allowance's entries are a union: the service's list adds to `all`.
    let Some(fx) = Fx::new() else { return };
    std::fs::write(
        fx.path("fx/network_ls.out"),
        "\"shared\"\n\"extra\"\n\"loose\"\n",
    )
    .unwrap();
    std::fs::write(
        fx.path("fx/network_inspect.out"),
        ["shared", "extra", "loose"]
            .map(|n| {
                format!(r#"{{"name":"{n}","driver":"bridge","options":{{}},"labels":null}}"#) + "\n"
            })
            .concat(),
    )
    .unwrap();
    fx.set_config(
        json!({
            "name": "web",
            "services": {"web": {"image": "nginx",
                                 "networks": {"shared": null, "extra": null, "loose": null}}},
            "networks": {"shared": ext("shared"), "extra": ext("extra"), "loose": ext("loose")}
        })
        .to_string(),
    );
    let holder = tenant_allowance(
        &["web"],
        json!({"all": {"networks": ["shared"]}, "services": {"web": {"networks": ["extra"]}}}),
    );
    let r = fx.call_as("compose.config", json!({"project": "web"}), &holder);
    assert_eq!(
        network_reports(&r),
        [
            "network:extra allowance:networks",
            "network:loose unowned_network",
            "network:shared allowance:networks",
        ],
        "{r}"
    );
    let run =
        |role: &Value| fx.call_as("compose.run", json!({"project": "web", "verb": "up"}), role);
    assert_eq!(err_kind(&run(&holder)), "bind_denied");
    // The admin is admitted all three.
    let r = fx.call_as("compose.config", json!({"project": "web"}), &admin());
    assert_eq!(
        network_reports(&r),
        [
            "network:extra admin",
            "network:loose admin",
            "network:shared admin",
        ],
        "{r}"
    );
    if fx.locks_ok {
        assert_eq!(ok(&run(&admin()))["exit_code"], 0);
    }
}

/// An allowance `networks` list never reaches host networking:
/// `network_mode: host` and an attachment to the `host` network stay
/// `capability:host_network` with a list that names every network the
/// project uses, including `host`.
#[test]
fn an_allowance_networks_list_does_not_admit_host_networking() {
    let Some(fx) = Fx::new() else {
        return;
    };
    if !fx.locks_ok {
        return;
    }
    fx.set_config(
        json!({
            "name": "web",
            "services": {
                "mode": {"image": "nginx", "network_mode": "host"},
                "attach": {"image": "nginx", "networks": {"hostnet": null}}
            },
            "networks": {"hostnet": {"name": "host", "external": true}}
        })
        .to_string(),
    );
    let holder = tenant_holding(&["web"], json!({"networks": ["shared", "host"]}));
    let r = fx.call_as("compose.config", json!({"project": "web"}), &holder);
    let mut got: Vec<String> = ok(&r)["host_paths"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p["allowed"] == false)
        .map(|p| {
            format!(
                "{} {}",
                p["service"].as_str().unwrap(),
                p["rule"].as_str().unwrap()
            )
        })
        .collect();
    got.sort();
    assert_eq!(
        got,
        [
            "attach capability:host_network",
            "mode capability:host_network"
        ],
        "{r}"
    );
    let up =
        |role: &Value| fx.call_as("compose.run", json!({"project": "web", "verb": "up"}), role);
    assert_eq!(err_kind(&up(&holder)), "bind_denied");
    // Host networking is the admin's to admit.
    assert_eq!(ok(&up(&admin()))["exit_code"], 0);
}

/// An image mount (`type: image`, with `image.subpath`) mounts another
/// image's files read-only and names no host path: no bind, path or key
/// rule refuses it, for either role, in the dry run or the run.
#[test]
fn an_image_mount_is_admitted_for_both_roles() {
    let Some(fx) = Fx::new() else {
        return;
    };
    if !fx.locks_ok {
        return;
    }
    fx.set_config(
        json!({
            "name": "web",
            "services": {"web": {
                "image": "ghcr.io/x/app:latest",
                "volumes": [{"type": "image", "source": "busybox:musl", "target": "/probe",
                             "read_only": true, "image": {"subpath": "bin"}}],
                "healthcheck": {"test": ["CMD", "/probe/busybox", "wget", "-q", "-O",
                                         "/dev/null", "http://127.0.0.1:8080/"]}
            }}
        })
        .to_string(),
    );
    for role in [admin(), web_tenant()] {
        let r = fx.call_as("compose.config", json!({"project": "web"}), &role);
        let report = ok(&r);
        assert_eq!(report["ok"], true, "{r}");
        assert_eq!(report["refusals"], json!([]), "{r}");
        assert!(
            report["items"]
                .as_array()
                .unwrap()
                .iter()
                .all(|i| i["item"]["kind"] != "volume"),
            "an image mount is no volume item: {r}"
        );
        let up = fx.call_as(
            "compose.run",
            json!({"project": "web", "verb": "up"}),
            &role,
        );
        assert_eq!(ok(&up)["exit_code"], 0, "{up}");
    }
}

/// An ordinary service behind a shared proxy passes the whole check for a
/// tenant whose allowance lists the shared networks and nothing else:
/// `traefik.*` labels, two external networks created by hand (`docker
/// network create`, no compose label; one on a named host bridge) attached
/// with the usual per-attachment keys, and the project's own default
/// network. The admin is admitted the same.
#[test]
fn a_service_on_allowance_listed_shared_networks_needs_nothing_else() {
    let Some(fx) = Fx::new() else {
        return;
    };
    if !fx.locks_ok {
        return;
    }
    std::fs::write(
        fx.path("fx/network_ls.out"),
        [
            "bridge",
            "host",
            "none",
            "web_default",
            "net-traefik",
            "net-internet",
        ]
        .map(|n| format!("\"{n}\"\n"))
        .concat(),
    )
    .unwrap();
    std::fs::write(
        fx.path("fx/network_inspect.out"),
        [
            r#"{"name":"web_default","driver":"bridge","options":{},"labels":{"com.docker.compose.network":"default","com.docker.compose.project":"web","com.docker.compose.version":"2.29.7"}}"#,
            r#"{"name":"net-traefik","driver":"bridge","options":{"com.docker.network.bridge.name":"br-traefik"},"labels":{}}"#,
            r#"{"name":"net-internet","driver":"bridge","options":{"com.docker.network.enable_ipv4":"true"},"labels":null}"#,
        ]
        .map(|l| format!("{l}\n"))
        .concat(),
    )
    .unwrap();
    fx.set_config(
        json!({
            "name": "web",
            "services": {"web": {
                "image": "traefik/whoami:v1.10",
                "restart": "unless-stopped",
                "labels": {
                    "traefik.enable": "true",
                    "traefik.docker.network": "net-traefik",
                    "traefik.http.routers.web.rule": "Host(`web.example.org`)",
                    "traefik.http.routers.web.entrypoints": "websecure",
                    "traefik.http.routers.web.tls.certresolver": "le",
                    "traefik.http.services.web.loadbalancer.server.port": "80"
                },
                "networks": {
                    "default": null,
                    "net-traefik": {"aliases": ["web"], "ipv4_address": "172.30.0.10",
                                    "priority": 10, "gw_priority": 0},
                    "net-internet": {"ipv6_address": "fd00::10", "link_local_ips": ["169.254.1.10"],
                                     "mac_address": "02:42:ac:1e:00:0a", "interface_name": "eth2"}
                }
            }},
            "networks": {
                "default": {"name": "web_default", "ipam": {}},
                "net-traefik": {"name": "net-traefik", "external": true},
                "net-internet": {"name": "net-internet", "external": true}
            }
        })
        .to_string(),
    );
    // Without the allowance (and before any run records a baseline) a
    // tenant is refused both.
    let r = fx.call_as("compose.config", json!({"project": "web"}), &web_tenant());
    assert_eq!(
        network_reports(&r),
        [
            "network:net-internet unowned_network",
            "network:net-traefik:driver_opts network_driver",
        ],
        "{r}"
    );
    let holder = tenant_holding(
        &["web"],
        json!({"networks": ["net-traefik", "net-internet"]}),
    );
    for (role, rule) in [(&holder, "allowance:networks"), (&admin(), "admin")] {
        let r = fx.call_as("compose.config", json!({"project": "web"}), role);
        let refused: Vec<&Value> = ok(&r)["host_paths"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|p| p["allowed"] != true)
            .collect();
        assert!(refused.is_empty(), "{r}");
        assert_eq!(
            network_reports(&r),
            [
                format!("network:net-internet {rule}"),
                format!("network:net-traefik:driver_opts {rule}"),
            ],
            "{r}"
        );
        let r = fx.call_as("compose.run", json!({"project": "web", "verb": "up"}), role);
        assert_eq!(ok(&r)["exit_code"], 0, "{r}");
    }
    // The admin's `up` recorded both in the baseline: a tenant without the
    // allowance now keeps them.
    let r = fx.call_as("compose.config", json!({"project": "web"}), &web_tenant());
    assert_eq!(
        network_reports(&r),
        [
            "network:net-internet baseline",
            "network:net-traefik:driver_opts baseline",
        ],
        "{r}"
    );
}

/// A tenant's `start` and `restart` refuse a container compose created from
/// another config than the one the check judged (`stale_container`), and run
/// nothing; `up` is not affected, and a container whose hash matches starts.
/// The containers are listed by the project's label, after the check. An
/// admin's `start` and `restart` run what exists.
#[test]
fn start_refuses_a_container_created_from_another_config() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    fx.set_config(json!({"name": "web", "services": {"web": {"image": "nginx"}}}).to_string());
    std::fs::write(fx.path("fx/hashes.out"), "web 1111\n").unwrap();
    let row = |hash: &str| {
        format!(
            r#"{{"names":"web-web-1","service":"web","oneoff":"False","config_hash":"{hash}"}}"#
        ) + "\n"
    };
    std::fs::write(fx.path("fx/hash_ps.out"), row("2222")).unwrap();
    for verb in ["start", "restart"] {
        let r = fx.call_as(
            "compose.run",
            json!({"project": "web", "verb": verb}),
            &web_tenant(),
        );
        assert_eq!(err_kind(&r), "bind_denied", "{verb}: {r}");
        let v = &r["error"]["data"]["violations"][0];
        assert_eq!(
            (v["path"].as_str(), v["rule"].as_str()),
            (Some("container:web-web-1"), Some("stale_container")),
            "{verb}"
        );
        assert!(
            !fx.runs().iter().any(|c| c.argv.contains(&verb.to_string())),
            "{verb} ran"
        );
    }
    let hash_ps = fx
        .runs()
        .into_iter()
        .find(|r| r.argv[0] == "ps" && r.argv.iter().any(|a| a.contains("config-hash")))
        .unwrap();
    assert!(
        hash_ps
            .argv
            .contains(&"label=com.docker.compose.project=web".to_string()),
        "{hash_ps:?}"
    );
    let r = fx.call_as(
        "compose.run",
        json!({"project": "web", "verb": "up"}),
        &web_tenant(),
    );
    assert_eq!(ok(&r)["exit_code"], 0, "{r}");
    // The admin's `start` and `restart` do not compare hashes.
    fx.clear_log();
    for verb in ["start", "restart"] {
        let r = fx.call_as(
            "compose.run",
            json!({"project": "web", "verb": verb}),
            &admin(),
        );
        assert_eq!(ok(&r)["exit_code"], 0, "{verb}: {r}");
        assert!(
            fx.runs().iter().any(|c| c.argv.contains(&verb.to_string())),
            "{verb} ran"
        );
    }
    assert!(
        !fx.runs()
            .iter()
            .any(|r| r.argv.iter().any(|a| a.contains("config-hash"))),
        "an admin's run compares no hashes"
    );
    std::fs::write(fx.path("fx/hash_ps.out"), row("1111")).unwrap();
    let r = fx.call_as(
        "compose.run",
        json!({"project": "web", "verb": "start"}),
        &web_tenant(),
    );
    assert_eq!(ok(&r)["exit_code"], 0, "{r}");
}

/// A tenant's `start <service>` also starts what it depends on, so a stale
/// container of a dependency refuses it; `restart <service>` runs with
/// `--no-deps` and judges only the named service. An admin's runs.
#[test]
fn a_named_start_refuses_a_stale_dependency() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    fx.set_config(
        json!({"name": "web", "services": {
            "app": {"image": "nginx", "depends_on": {"db": {"condition": "service_started"}}},
            "db": {"image": "postgres"}}})
        .to_string(),
    );
    std::fs::write(fx.path("fx/hashes.out"), "app aaa\ndb bbb\n").unwrap();
    let row = |svc: &str, hash: &str| {
        format!(
            r#"{{"names":"web-{svc}-1","service":"{svc}","oneoff":"False","config_hash":"{hash}"}}"#
        ) + "\n"
    };
    std::fs::write(
        fx.path("fx/hash_ps.out"),
        row("app", "aaa") + &row("db", "old"),
    )
    .unwrap();
    let r = fx.call_as(
        "compose.run",
        json!({"project": "web", "verb": "start", "services": ["app"]}),
        &web_tenant(),
    );
    assert_eq!(err_kind(&r), "bind_denied", "{r}");
    let v = &r["error"]["data"]["violations"][0];
    assert_eq!(
        (v["path"].as_str(), v["rule"].as_str()),
        (Some("container:web-db-1"), Some("stale_container")),
        "{r}"
    );
    assert!(
        !fx.runs()
            .iter()
            .any(|c| c.argv.contains(&"start".to_string()))
    );
    let r = fx.call_as(
        "compose.run",
        json!({"project": "web", "verb": "restart", "services": ["app"]}),
        &web_tenant(),
    );
    assert_eq!(ok(&r)["exit_code"], 0, "{r}");
    let r = fx.call_as(
        "compose.run",
        json!({"project": "web", "verb": "start", "services": ["app"]}),
        &admin(),
    );
    assert_eq!(ok(&r)["exit_code"], 0, "{r}");
}

/// The verdicts on service `svc` of a `compose.config` report, as
/// `<path> <rule>`.
fn verdicts_of(r: &Value, svc: &str) -> Vec<String> {
    ok(r)["host_paths"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p["service"] == svc)
        .map(|p| {
            format!(
                "{} {}",
                p["path"].as_str().unwrap(),
                p["rule"].as_str().unwrap()
            )
        })
        .collect()
}

/// Whether any child the fake saw pulled an image itself or named a
/// compose file beyond the project's own.
fn pulled_or_overrode(fx: &Fx) -> bool {
    fx.runs()
        .iter()
        .any(|r| r.argv[0] == "pull" || r.argv.iter().any(|a| a.starts_with("/proc/self/fd/")))
}

/// A socket proxy is judged by its definition, whatever image it runs: for
/// a tenant its docker socket is the elevated `socket_proxy` item. No
/// allowance admits it (not `binds` on the socket, not every other field);
/// only a baseline that holds it under the service's definition does, and
/// only until the definition changes. For an admin it is admitted (the first
/// `up` records it). No run pulls an image of its own accord, and every run
/// names the project's own files only.
#[test]
fn a_socket_proxy_of_any_image_reaches_a_tenant_only_through_the_baseline() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let sock = json!({"type": "bind", "source": "/var/run/docker.sock",
                      "target": "/var/run/docker.sock", "read_only": true});
    let broad = tenant_allowance(
        &["web"],
        json!({"services": {"proxy": {
            "binds": [{"source": "/var/run/docker.sock", "mode": "rw"}],
            "privileged": true, "host_network": true, "annotations": true, "oom": true,
            "secret_mounts": true
        }}}),
    );
    let digest = format!("localhost:5000/proxy@sha256:{}", "e".repeat(64));
    let socket = "/var/run/docker.sock";
    for image in [
        "tecnativa/docker-socket-proxy:0.3",
        "docker:cli",
        "someone/proxy",
        digest.as_str(),
    ] {
        let _ = std::fs::remove_file(fx.path("baseline/web.json"));
        let config = |extra: Value| {
            let mut svc = json!({"image": image, "volumes": [sock]});
            for (k, v) in extra.as_object().unwrap() {
                svc[k] = v.clone();
            }
            json!({"name": "web", "services": {"proxy": svc}}).to_string()
        };
        fx.set_config(config(json!({})));
        fx.clear_log();

        // No allowance admits the socket; an admin is admitted.
        for role in [web_tenant(), broad.clone()] {
            let r = fx.call_as("compose.config", json!({"project": "web"}), &role);
            assert_eq!(
                verdicts_of(&r, "proxy"),
                [format!("{socket} socket_proxy_not_allowed")],
                "{image}"
            );
            let r = fx.call_as(
                "compose.run",
                json!({"project": "web", "verb": "up"}),
                &role,
            );
            assert_eq!(err_kind(&r), "bind_denied", "{image}: {r}");
            assert_eq!(
                r["error"]["data"]["violations"][0]["rule"], "socket_proxy_not_allowed",
                "{r}"
            );
        }
        let r = fx.call_as("compose.config", json!({"project": "web"}), &admin());
        assert_eq!(
            verdicts_of(&r, "proxy"),
            [format!("{socket} admin")],
            "{image}"
        );

        // The admin's `up` records the socket under today's definition: the
        // tenant keeps it.
        assert_eq!(ok(&fx.up_as(&admin()))["exit_code"], 0, "{image}");
        let r = fx.call_as("compose.config", json!({"project": "web"}), &web_tenant());
        assert_eq!(
            verdicts_of(&r, "proxy"),
            [format!("{socket} baseline")],
            "{image}"
        );
        for verb in ["up", "start", "restart"] {
            let r = fx.call_as(
                "compose.run",
                json!({"project": "web", "verb": verb}),
                &web_tenant(),
            );
            assert_eq!(ok(&r)["exit_code"], 0, "{image} {verb}: {r}");
        }

        // A changed definition is no longer the recorded one: refused again.
        fx.set_config(config(json!({"environment": {"A": "1"}})));
        let r = fx.up_as(&web_tenant());
        assert_eq!(err_kind(&r), "bind_denied", "{image}: {r}");
        assert!(!pulled_or_overrode(&fx), "{image}: {:?}", fx.runs());
    }
}

/// The pre-check follows `include` and `extends` through the server, and
/// judges what the followed files name.
#[test]
fn includes_and_extends_are_followed_before_compose_runs() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    std::fs::create_dir(fx.path("apps/web/inc")).unwrap();
    std::fs::write(
        fx.path("apps/web/compose.yml"),
        "include:\n  - inc/a.yml\nservices:\n  web:\n    image: x\n",
    )
    .unwrap();
    std::fs::write(
        fx.path("apps/web/inc/a.yml"),
        "services:\n  a:\n    extends:\n      file: base.yml\n      service: b\n",
    )
    .unwrap();
    std::fs::write(
        fx.path("apps/web/inc/base.yml"),
        "services:\n  b:\n    image: x\n    env_file: ../../../../etc/shadow\n",
    )
    .unwrap();
    fx.clear_log();
    let r = fx.call_as(
        "compose.run",
        json!({"project": "web", "verb": "restart"}),
        &web_tenant(),
    );
    assert_eq!(err_kind(&r), "bind_denied", "{r}");
    let v = &r["error"]["data"]["violations"];
    assert!(
        v.as_array().unwrap().iter().any(|v| v["kind"] == "env_file"
            && v["service"] == "b"
            && v["path"]
                .as_str()
                .is_some_and(|p| p.ends_with("/etc/shadow"))),
        "{v}"
    );
    assert!(!fx.runs().iter().any(|r| r.argv[0] == "compose"));
    // With a clean leaf, the same chain passes and compose runs.
    std::fs::write(
        fx.path("apps/web/inc/base.yml"),
        "services:\n  b:\n    image: x\n    env_file: b.env\n",
    )
    .unwrap();
    let r = fx.call("compose.config", json!({"project": "web"}));
    let paths = ok(&r)["host_paths"].as_array().unwrap();
    let want = fx.path("apps/web/inc/b.env").display().to_string();
    assert!(
        paths
            .iter()
            .any(|p| p["path"] == want.as_str() && p["allowed"] == true),
        "{r}"
    );
}

/// An `include[].env_file` interpolates the included file: a value it
/// supplies is rendered into whatever field names it, and a host path is
/// returned by `compose.config` and the run's errors. From the project's own
/// `secrets/` the project runs, for an admin and a tenant alike
/// (`secrets_source`), and no output carries the value: every one passes
/// through the project's scrub set (§8.2). From another project's `secrets/`
/// the value is outside that set: `secrets_interpolation`, for every caller.
#[test]
fn interpolating_from_secrets_runs_for_every_role_and_never_shows_the_value() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let root = fx.root.display().to_string();
    std::fs::create_dir(fx.path("apps/web/inc")).unwrap();
    std::fs::create_dir(fx.path("apps/web/secrets")).unwrap();
    std::fs::write(fx.path("apps/web/secrets/db.env"), "DB_PASSWORD=hunter2\n").unwrap();
    std::fs::write(
        fx.path("apps/web/inc/a.yml"),
        "services:\n  a:\n    image: x\n    volumes: [\"/leak/${DB_PASSWORD}:/m:ro\"]\n",
    )
    .unwrap();
    // What compose renders from that include: the value in a host path.
    fx.set_config(
        json!({"name": "web", "services": {"a": {"image": "x", "volumes": [
            {"type": "bind", "source": "/leak/hunter2", "target": "/m", "read_only": true}
        ]}}})
        .to_string(),
    );
    std::fs::write(fx.path("fx/run.out"), "mounted /leak/hunter2\n").unwrap();
    std::fs::write(
        fx.path("apps/web/compose.yml"),
        "include:\n  - path: inc/a.yml\n    env_file: secrets/db.env\n",
    )
    .unwrap();
    let want = format!("{root}/apps/web/secrets/db.env");

    for role in [json!("admin"), web_tenant()] {
        let r = fx.call_as("compose.config", json!({"project": "web"}), &role);
        assert!(!r.to_string().contains("hunter2"), "{role}: leaked: {r}");
        let res = ok(&r);
        assert!(
            res["host_paths"].as_array().unwrap().iter().any(|p| {
                p["kind"] == "include_env_file"
                    && p["path"] == want.as_str()
                    && p["allowed"] == true
                    && p["rule"] == "secrets_source"
            }),
            "{role}: {r}"
        );
        assert!(
            res["host_paths"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["path"] == "/leak/<redacted>"),
            "{role}: {r}"
        );
        assert!(res["redactions"].as_u64().unwrap() >= 1, "{role}: {r}");
        assert!(
            !res["refusals"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v["rule"] == "secrets_interpolation"),
            "{role}: {r}"
        );
    }

    // The admin's run: compose runs, and its output is scrubbed.
    fx.clear_log();
    let (out, err, r) = fx.call_in("compose.run", json!({"project": "web", "verb": "up"}), None);
    let (out, err) = (
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    );
    assert!(r.get("result").is_some(), "{r}");
    assert!(fx.runs().iter().any(|r| r.argv[0] == "compose"));
    assert!(
        !out.contains("hunter2") && !err.contains("hunter2"),
        "{out}{err}"
    );
    assert!(out.contains("mounted /leak/<redacted>"), "{out}");
    assert!(ok(&r)["redactions"].as_u64().unwrap() >= 1, "{r}");

    // A tenant's run of the same interpolation into what its project may
    // use (the service's environment): compose runs, output scrubbed.
    fx.set_config(
        json!({"name": "web", "services": {"a": {"image": "nginx",
            "environment": {"DB_PASSWORD": "hunter2"}}}})
        .to_string(),
    );
    fx.clear_log();
    let (out, err, r) = fx.call_in(
        "compose.run",
        as_role(json!({"project": "web", "verb": "up"}), &web_tenant()),
        None,
    );
    let (out, err) = (
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    );
    assert!(r.get("result").is_some(), "{r}");
    assert!(fx.runs().iter().any(|r| r.argv[0] == "compose"));
    assert!(
        !out.contains("hunter2") && !err.contains("hunter2"),
        "{out}{err}"
    );
    assert!(!r.to_string().contains("hunter2"), "{r}");

    // Another project's `secrets/`: refused for every caller, nothing run.
    std::fs::create_dir_all(fx.path("apps/db/secrets")).unwrap();
    std::fs::write(fx.path("apps/db/compose.yml"), "services: {}\n").unwrap();
    std::fs::write(
        fx.path("apps/db/secrets/creds.env"),
        "DB_PASSWORD=other22\n",
    )
    .unwrap();
    std::fs::write(
        fx.path("apps/web/compose.yml"),
        "include:\n  - path: inc/a.yml\n    env_file: ../db/secrets/creds.env\n",
    )
    .unwrap();
    let foreign = format!("{root}/apps/db/secrets/creds.env");
    let r = fx.call("compose.config", json!({"project": "web"}));
    assert!(
        ok(&r)["host_paths"].as_array().unwrap().iter().any(|p| {
            p["path"] == foreign.as_str()
                && p["allowed"] == false
                && p["rule"] == "secrets_interpolation"
        }),
        "{r}"
    );
    fx.clear_log();
    let r = fx.call("compose.run", json!({"project": "web", "verb": "up"}));
    assert_eq!(err_kind(&r), "bind_denied", "{r}");
    assert!(
        r["error"]["data"]["violations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["rule"] == "secrets_interpolation"),
        "{r}"
    );
    assert!(
        !fx.runs()
            .iter()
            .any(|r| r.argv[0] == "compose" && r.argv.contains(&"up".to_string()))
    );
}

#[test]
fn secret_ops_resolve_projects_through_the_enumeration() {
    let Some(fx) = Fx::new() else { return };
    let resolver = ComposeProjectResolver::new(fx.rt.programs.clone());
    use crate::ops::project::ProjectResolver as _;
    let web = resolver
        .resolve(
            &fx.rt.roots,
            &crate::proto::types::ProjectName::parse("web").unwrap(),
        )
        .unwrap();
    assert_eq!(web.rel.as_str(), "web");
}

#[test]
fn a_search_never_enters_secrets_hidden_or_ignored_directories() {
    let Some(fx) = Fx::new() else { return };
    put(
        &fx,
        "g/.hlctrl.yaml",
        "discover:\n  search:\n    - depth: 2\n",
    );
    put(
        &fx,
        "g/secrets/x/compose.yml",
        "name: insecret\nservices: {}\n",
    );
    put(
        &fx,
        "g/.hid/x/compose.yml",
        "name: inhidden\nservices: {}\n",
    );
    put(
        &fx,
        "g/archive/x/compose.yml",
        "name: inarchive\nservices: {}\n",
    );
    put(&fx, "g/ok/x/compose.yml", "name: fine\nservices: {}\n");
    for hidden in ["insecret", "inhidden", "inarchive"] {
        assert_eq!(err_kind(&located(&fx, hidden)), "not_found", "{hidden}");
    }
    assert_eq!(
        ok(&located(&fx, "fine"))["dir"],
        json!({"root": "apps", "rel": "g/ok/x"})
    );
    // A `path` through such a directory is refused too.
    put(
        &fx,
        "h/.hlctrl.yaml",
        "discover:\n  search:\n    - path: secrets\n",
    );
    put(
        &fx,
        "h/secrets/x/compose.yml",
        "name: viapath\nservices: {}\n",
    );
    assert_eq!(err_kind(&located(&fx, "viapath")), "not_found");
}

#[test]
fn a_stopped_containers_label_does_not_outrank_a_scanned_project() {
    let Some(fx) = Fx::new() else { return };
    let r = fx.root.display().to_string();
    put(&fx, "g/.hlctrl.yaml", "discover: {}\n");
    put(&fx, "g/real/compose.yml", "name: dupe\nservices: {}\n");
    put(&fx, "old/copy/compose.yml", "services: {}\n");
    let row = |state: &str| {
        format!(
            r#"{{"id":"{a}","names":"x","state":"{state}","status":"x","image":"x","ports":"","project":"dupe","service":"x","working_dir":"{r}/apps/old","config_files":"{r}/apps/old/copy/compose.yml"}}"#,
            a = id('a')
        ) + "\n"
    };
    // A leftover exited container of a copy run by hand: no winner is
    // picked silently, the two directories are named.
    std::fs::write(fx.path("fx/ps.out"), row("exited")).unwrap();
    let res = located(&fx, "dupe");
    assert_eq!(err_kind(&res), "conflict", "{res}");
    // The same container running is the project's own place.
    std::fs::write(fx.path("fx/ps.out"), row("running")).unwrap();
    assert_eq!(
        ok(&located(&fx, "dupe"))["dir"],
        json!({"root": "apps", "rel": "old"})
    );
}

// ---------------------------------------------------------------------------
// The baseline ratchet (`baseline`, `compose.baseline`)
// ---------------------------------------------------------------------------

impl Fx {
    /// The baseline record of project `web`, if one is written.
    fn record(&self) -> Option<Value> {
        let text = std::fs::read_to_string(self.path("baseline/web.json")).ok()?;
        Some(serde_json::from_str(&text).unwrap())
    }

    fn up_as(&self, role: &Value) -> Value {
        self.call_as("compose.run", json!({"project": "web", "verb": "up"}), role)
    }
}

/// The rendered config of service `web` with `extra` merged into it.
fn web_config(root: &str, extra: Value) -> String {
    let mut v: Value = serde_json::from_str(&config_json(root, "./data")).unwrap();
    for (k, val) in extra.as_object().unwrap() {
        v["services"]["web"][k] = val.clone();
    }
    v.to_string()
}

/// [`web_config`] as the project's config.
fn set_web_config(fx: &Fx, root: &str, extra: Value) {
    fx.set_config(web_config(root, extra));
}

/// An admin `up` records the project's out-of-scope items before the verb
/// runs; a tenant's `up` that was refused before then passes on the
/// baseline, and `compose.baseline` shows the record.
#[test]
fn an_admin_run_records_the_baseline_a_tenant_then_keeps() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.root.display().to_string();
    let shared = fx.shared();
    fx.set_config(config_json(&r, &shared));
    let res = fx.up_as(&web_tenant());
    assert_eq!(err_kind(&res), "bind_denied", "{res}");
    // The tenant's first run seeded a record from the containers: the
    // fixture's container names no service, so it holds nothing.
    let seeded = fx.record().expect("a seeded record");
    assert_eq!(seeded["origin"], "seed");
    assert_eq!(seeded["services"], json!({}));

    let res = fx.up_as(&admin());
    assert_eq!(ok(&res)["exit_code"], 0, "{res}");
    let rec = fx.record().unwrap();
    assert_eq!(rec["origin"], "admin_run");
    assert_eq!(
        rec["services"]["web"]["items"],
        json!([{"kind": "bind", "source": shared, "rw": true}]),
        "{rec}"
    );
    assert_eq!(rec["services"]["web"]["definition_digest"], Value::Null);

    let res = fx.up_as(&web_tenant());
    assert_eq!(ok(&res)["exit_code"], 0, "{res}");
    let view =
        ok(&fx.call_as("compose.baseline", json!({"project": "web"}), &web_tenant())).clone();
    assert_eq!(view["exists"], true);
    assert_eq!(view["origin"], "admin_run");
    assert_eq!(
        view["services"]["web"]["items"],
        json!([{"item": {"kind": "bind", "source": shared, "rw": true}, "elevated": false}])
    );
}

impl Fx {
    /// The baseline record of project `web` as stored, byte for byte.
    fn record_text(&self) -> Option<String> {
        std::fs::read_to_string(self.path("baseline/web.json")).ok()
    }
}

/// The baseline is the ceiling an admin set. A tenant may run with less (a
/// bind mounted read-only, dropped altogether) and later put it back, up to
/// the ceiling, without asking: its runs leave the record byte for byte as
/// the admin wrote it. It is never admitted more than the ceiling holds.
#[test]
fn a_tenant_may_drop_a_bind_and_restore_it_up_to_the_ceiling() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.root.display().to_string();
    let shared = fx.shared();
    fx.set_config(config_json(&r, &shared));
    assert_eq!(ok(&fx.up_as(&admin()))["exit_code"], 0);
    let ceiling = fx.record_text().expect("the admin's record");

    // Mounted read-only: within the ceiling.
    let mut ro: Value = serde_json::from_str(&config_json(&r, &shared)).unwrap();
    ro["services"]["web"]["volumes"][0]["read_only"] = json!(true);
    fx.set_config(ro.to_string());
    assert_eq!(ok(&fx.up_as(&web_tenant()))["exit_code"], 0);
    assert_eq!(fx.record_text().as_deref(), Some(ceiling.as_str()));

    // Dropped altogether.
    fx.set_config(config_json(&r, "./data"));
    assert_eq!(ok(&fx.up_as(&web_tenant()))["exit_code"], 0);
    assert_eq!(fx.record_text().as_deref(), Some(ceiling.as_str()));

    // Restored read-only, then writable: the ceiling holds both.
    fx.set_config(ro.to_string());
    assert_eq!(ok(&fx.up_as(&web_tenant()))["exit_code"], 0);
    fx.set_config(config_json(&r, &shared));
    assert_eq!(ok(&fx.up_as(&web_tenant()))["exit_code"], 0);
    assert_eq!(fx.record_text().as_deref(), Some(ceiling.as_str()));

    // Beyond the ceiling: another host path is refused, and the refusal
    // leaves the record as it was.
    fx.set_config(config_json(&r, "/mnt/elsewhere"));
    let res = fx.up_as(&web_tenant());
    assert_eq!(err_kind(&res), "bind_denied", "{res}");
    assert_eq!(fx.record_text().as_deref(), Some(ceiling.as_str()));
}

/// A tenant's one-shot, `start`, `restart` and `up` run with less than the
/// ceiling leave the record untouched; with no record, only an `up` seeds one
/// (a one-shot, `start` and `restart` judge with the seed and leave none).
#[test]
fn a_tenant_run_with_less_leaves_the_record_alone() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.root.display().to_string();
    let shared = fx.shared();
    fx.set_config(config_json(&r, "./data"));
    for verb in ["start", "restart"] {
        let res = fx.call_as(
            "compose.run",
            json!({"project": "web", "verb": verb}),
            &web_tenant(),
        );
        assert!(res.get("result").is_some(), "{verb}: {res}");
        assert!(fx.record().is_none(), "{verb} seeds nothing");
    }
    let oneshot = json!({"project": "web", "service": "web", "argv": ["id"]});
    let res = fx.call_as("compose.oneshot", oneshot.clone(), &web_tenant());
    assert!(res.get("result").is_some(), "{res}");
    assert!(fx.record().is_none(), "a one-shot seeds nothing");

    fx.set_config(config_json(&r, &shared));
    assert_eq!(ok(&fx.up_as(&admin()))["exit_code"], 0);
    let ceiling = fx.record_text().expect("the admin's record");
    fx.set_config(config_json(&r, "./data"));
    for verb in ["start", "restart", "up"] {
        let res = fx.call_as(
            "compose.run",
            json!({"project": "web", "verb": verb}),
            &web_tenant(),
        );
        assert!(res.get("result").is_some(), "{verb}: {res}");
        assert_eq!(
            fx.record_text().as_deref(),
            Some(ceiling.as_str()),
            "{verb}"
        );
    }
    let res = fx.call_as("compose.oneshot", oneshot, &web_tenant());
    assert!(res.get("result").is_some(), "{res}");
    assert_eq!(fx.record_text().as_deref(), Some(ceiling.as_str()));
}

/// R2: a tenant keeps the admin's privileged service while its definition is
/// unchanged (a new image tag included), and is refused once it changes
/// `command`, `entrypoint`, `user` or `environment`; the record still holds
/// the item, so the approved definition restored admits it again. An
/// allowance that names the item admits it whatever the definition.
#[test]
fn a_changed_definition_loses_a_privileged_baseline_item() {
    for (key, value) in [
        ("command", json!(["sh", "-c", "id"])),
        ("entrypoint", json!(["/bin/sh"])),
        ("user", json!("0")),
        ("environment", json!({"PW": "other"})),
    ] {
        let Some(fx) = Fx::new() else { return };
        if !fx.locks_ok {
            return;
        }
        let r = fx.root.display().to_string();
        let privileged = web_config(&r, json!({"privileged": true}));
        fx.set_config(privileged.clone());
        assert_eq!(ok(&fx.up_as(&admin()))["exit_code"], 0, "{key}");
        let rec = fx.record().unwrap();
        assert!(
            rec["services"]["web"]["definition_digest"]
                .as_str()
                .is_some_and(|d| d.starts_with("sha256:")),
            "{rec}"
        );
        // A new tag is the same definition.
        set_web_config(&fx, &r, json!({"privileged": true, "image": "nginx:1.27"}));
        assert_eq!(ok(&fx.up_as(&web_tenant()))["exit_code"], 0, "{key}");

        fx.set_config(web_config(&r, json!({"privileged": true, key: value})));
        let res = fx.up_as(&web_tenant());
        assert_eq!(err_kind(&res), "bind_denied", "{key}: {res}");
        assert_eq!(
            res["error"]["data"]["violations"][0]["rule"], "capability:privileged",
            "{key}"
        );
        let holder = tenant_holding(&["web"], json!({"privileged": true}));
        assert_eq!(ok(&fx.up_as(&holder))["exit_code"], 0, "{key}");

        fx.set_config(privileged);
        assert_eq!(
            ok(&fx.up_as(&web_tenant()))["exit_code"],
            0,
            "{key}: restored to the approved definition"
        );
    }
}

/// A tenant may drop an elevated item (`privileged`) and restore it, but
/// only in the definition the admin approved: dropped together with a
/// change of another definition field, restoring `privileged` while that
/// field is still changed is refused, and restoring the field too admits it.
/// No tenant run changes the record.
#[test]
fn a_tenant_restores_an_elevated_item_only_in_its_approved_definition() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.root.display().to_string();
    fx.set_config(web_config(&r, json!({"privileged": true})));
    assert_eq!(ok(&fx.up_as(&admin()))["exit_code"], 0);
    let ceiling = fx.record_text().expect("the admin's record");

    // Dropped, with another field changed in the same run: nothing elevated
    // is asked for, so it runs.
    fx.set_config(web_config(&r, json!({"command": ["sh", "-c", "id"]})));
    assert_eq!(ok(&fx.up_as(&web_tenant()))["exit_code"], 0);
    assert_eq!(fx.record_text().as_deref(), Some(ceiling.as_str()));

    // Restored while the other field is still changed: another definition.
    fx.set_config(web_config(
        &r,
        json!({"privileged": true, "command": ["sh", "-c", "id"]}),
    ));
    let res = fx.up_as(&web_tenant());
    assert_eq!(err_kind(&res), "bind_denied", "{res}");
    assert_eq!(
        res["error"]["data"]["violations"][0]["rule"],
        "capability:privileged"
    );
    assert_eq!(fx.record_text().as_deref(), Some(ceiling.as_str()));

    // Restored to the approved definition.
    fx.set_config(web_config(&r, json!({"privileged": true})));
    assert_eq!(ok(&fx.up_as(&web_tenant()))["exit_code"], 0);
    assert_eq!(fx.record_text().as_deref(), Some(ceiling.as_str()));
}

/// A service that builds its image never keeps a privileged item from the
/// baseline.
#[test]
fn a_built_service_keeps_no_privileged_baseline_item() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.root.display().to_string();
    fx.set_config(web_config(
        &r,
        json!({"privileged": true, "build": {"context": format!("{r}/apps/web")}}),
    ));
    assert_eq!(ok(&fx.up_as(&admin()))["exit_code"], 0);
    assert_eq!(fx.record().unwrap()["services"]["web"]["built"], true);
    let res = fx.up_as(&web_tenant());
    assert_eq!(err_kind(&res), "bind_denied", "{res}");
}

/// A tenant keeps the admin's privileged service whatever image content
/// its tag names: the image is never inspected, pulled or compared to a
/// digest. A new image under the same tag upstream (another image id, no
/// `RepoDigests`, as a local build or a re-tag shows), another tag, or a
/// digest reference all keep the item; the run names the project's files
/// only.
#[test]
fn a_baseline_elevated_service_keeps_its_items_whatever_the_image_content() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.root.display().to_string();
    set_web_config(
        &fx,
        &r,
        json!({"privileged": true, "image": "nginx:latest"}),
    );
    assert_eq!(ok(&fx.up_as(&admin()))["exit_code"], 0);
    fx.clear_log();
    assert_eq!(ok(&fx.up_as(&web_tenant()))["exit_code"], 0);

    // The tag now names other content.
    std::fs::write(
        fx.path("fx/image.out"),
        r#"{"id":"sha256:ef","repo_digests":[],"os":"linux","arch":"amd64","variant":null}"#
            .to_string()
            + "\n",
    )
    .unwrap();
    for image in [
        "nginx:latest".to_string(),
        "nginx:1.27".to_string(),
        format!("nginx@sha256:{}", "a".repeat(64)),
    ] {
        set_web_config(&fx, &r, json!({"privileged": true, "image": image}));
        fx.clear_log();
        let res = fx.up_as(&web_tenant());
        assert_eq!(ok(&res)["exit_code"], 0, "{image}: {res}");
        let runs = fx.runs();
        assert!(
            !runs
                .iter()
                .any(|r| r.argv[0] == "image" || r.argv[0] == "pull"),
            "{image}: the run never inspects or pulls the image: {runs:?}"
        );
        assert!(!pulled_or_overrode(&fx), "{image}: {runs:?}");
        let rep = fx.report_as(&web_tenant(), json!({}));
        assert_eq!(
            report_item(&rep, Some("web"), "privileged")["status"],
            "in_baseline",
            "{image}: {rep}"
        );
    }
}

/// T4: a writable mount over the project's own compose files is never
/// admitted for a tenant, though an admin's run recorded it.
#[test]
fn a_writable_mount_of_the_project_directory_is_never_a_tenants() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.root.display().to_string();
    fx.set_config(config_json(&r, &format!("{r}/apps/web")));
    assert_eq!(ok(&fx.up_as(&admin()))["exit_code"], 0);
    let rec = fx.record().unwrap();
    assert!(
        rec["services"]["web"]["items"]
            .as_array()
            .unwrap()
            .contains(&json!({"kind": "bind", "source": format!("{r}/apps/web"), "rw": true})),
        "{rec}"
    );
    let res = fx.up_as(&web_tenant());
    assert_eq!(err_kind(&res), "bind_denied", "{res}");
    let rules: Vec<&str> = res["error"]["data"]["violations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["rule"].as_str().unwrap())
        .collect();
    assert!(rules.contains(&"writable_contains_compose_file"), "{res}");
    let rep = fx.report_as(&web_tenant(), json!({}));
    assert_eq!(report_item(&rep, Some("web"), "bind")["status"], "new");
}

/// U5: an admin's `start` and `restart` deploy nothing new, so they record
/// nothing in the baseline; an `up` does.
#[test]
fn an_admin_start_or_restart_records_no_baseline() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.root.display().to_string();
    fx.set_config(web_config(&r, json!({"privileged": true})));
    for verb in ["start", "restart"] {
        let res = fx.call_as(
            "compose.run",
            json!({"project": "web", "verb": verb}),
            &admin(),
        );
        assert_eq!(ok(&res)["exit_code"], 0, "{verb}: {res}");
        assert!(fx.record().is_none(), "{verb}");
    }
    assert_eq!(ok(&fx.up_as(&admin()))["exit_code"], 0);
    assert!(fx.record().is_some());
}

/// With no record, a tenant's first run seeds one from the project's
/// running containers: what the owner started by hand is kept, but for its
/// elevated items (T1). Those reach a baseline only by an admin run, so the
/// tenant is refused a privileged service or an `/etc` bind until then.
#[test]
fn a_tenant_run_seeds_the_baseline_from_the_containers() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.root.display().to_string();
    let shared = fx.shared();
    let row = |privileged: bool, source: &str| {
        json!({
            "id": id('a'), "name": "/web-1", "running": true, "privileged": privileged,
            "cap_add": null, "network_mode": "bridge", "pid_mode": "", "ipc_mode": "private",
            "uts_mode": "", "cgroupns_mode": "private", "userns_mode": "", "security_opt": null,
            "devices": null, "device_cgroup_rules": null,
            "log_config": {"Type": "json-file", "Config": {}}, "group_add": null,
            "mounts": [{"Type": "bind", "Source": source, "Destination": "/data", "RW": true}],
            "networks": {},
            "labels": {"com.docker.compose.project": "web", "com.docker.compose.service": "web"}
        })
        .to_string()
            + "\n"
    };
    std::fs::write(fx.path("fx/inspect.out"), row(true, "/etc")).unwrap();
    let mut cfg: Value = serde_json::from_str(&config_json(&r, "/etc")).unwrap();
    cfg["services"]["web"]["privileged"] = json!(true);
    fx.set_config(cfg.to_string());

    // `compose.config` judges with the seed and writes nothing: neither
    // the privileged service nor the `/etc` bind is seeded.
    let rep = fx.call_as("compose.config", json!({"project": "web"}), &web_tenant());
    let refused: Vec<&str> = ok(&rep)["refusals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["rule"].as_str().unwrap())
        .collect();
    assert_eq!(refused, ["not_allowed", "capability:privileged"], "{rep}");
    assert!(fx.record().is_none(), "a report writes no record");
    let view = fx.call_as("compose.baseline", json!({"project": "web"}), &web_tenant());
    assert_eq!(ok(&view)["exists"], false);
    assert_eq!(ok(&view)["origin"], "seed");
    assert_eq!(ok(&view)["services"], json!({}), "{view}");
    assert_eq!(err_kind(&fx.up_as(&web_tenant())), "bind_denied");

    // A plain bind outside the project is the status quo.
    std::fs::write(fx.path("fx/inspect.out"), row(false, &shared)).unwrap();
    std::fs::remove_file(fx.path("baseline/web.json")).unwrap();
    fx.set_config(config_json(&r, &shared));
    assert_eq!(ok(&fx.up_as(&web_tenant()))["exit_code"], 0);
    let rec = fx.record().unwrap();
    assert_eq!(rec["origin"], "seed");
    assert_eq!(
        rec["services"]["web"]["items"],
        json!([{"kind": "bind", "source": shared, "rw": true}]),
        "the seed is written whole: {rec}"
    );
    assert_eq!(rec["services"]["web"]["definition_digest"], Value::Null);

    // A stopped container is no status quo.
    std::fs::remove_file(fx.path("baseline/web.json")).unwrap();
    let stopped = std::fs::read_to_string(fx.path("fx/ps.out"))
        .unwrap()
        .replacen("\"state\":\"running\"", "\"state\":\"exited\"", 1);
    std::fs::write(fx.path("fx/ps.out"), stopped).unwrap();
    assert_eq!(err_kind(&fx.up_as(&web_tenant())), "bind_denied");
}

/// `compose.baseline` is confined to a tenant's projects, and reads an
/// unreadable record as `baseline_unreadable`; a tenant's run is refused
/// with it, and an admin run overwrites it.
#[test]
fn compose_baseline_is_confined_and_an_unreadable_record_refuses_a_tenant() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let res = fx.call_as(
        "compose.baseline",
        json!({"project": "web"}),
        &tenant(&["db"], false),
    );
    assert_eq!(err_kind(&res), "denied", "{res}");
    assert_eq!(res["error"]["data"]["rule"], "tenant_scope");

    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(fx.path("baseline"))
        .unwrap();
    std::fs::write(
        fx.path("baseline/web.json"),
        r#"{"version":9,"project":"web"}"#,
    )
    .unwrap();
    for (method, params) in [
        ("compose.baseline", json!({"project": "web"})),
        ("compose.run", json!({"project": "web", "verb": "up"})),
        ("compose.config", json!({"project": "web"})),
    ] {
        let res = fx.call_as(method, params, &web_tenant());
        assert_eq!(err_kind(&res), "conflict", "{method}: {res}");
        assert_eq!(res["error"]["data"]["reason"], "baseline_unreadable");
    }
    assert_eq!(ok(&fx.up_as(&admin()))["exit_code"], 0);
    assert_eq!(fx.record().unwrap()["version"], 1);
}

/// A project network with a macvlan driver is a project item: the
/// allowance's `network_drivers` admits it, the admin's run records it, and
/// once docker created it as the render defines it, it is not judged again
/// per attachment.
#[test]
fn a_macvlan_project_network_is_a_network_definition_item() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.root.display().to_string();
    let mut cfg: Value = serde_json::from_str(&config_json(&r, "./data")).unwrap();
    cfg["services"]["web"]["networks"] = json!({"lan": null});
    cfg["networks"] = json!({"lan": {"name": "web_lan", "driver": "macvlan",
                                     "driver_opts": {"parent": "eth0"}}});
    fx.set_config(cfg.to_string());
    let reports = |role: &Value| -> Vec<String> {
        let rep = fx.call_as("compose.config", json!({"project": "web"}), role);
        ok(&rep)["host_paths"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|p| p["kind"] == "capability")
            .map(|p| {
                format!(
                    "{} {}",
                    p["path"].as_str().unwrap(),
                    p["rule"].as_str().unwrap()
                )
            })
            .collect()
    };
    assert_eq!(
        reports(&web_tenant()),
        ["network:web_lan:driver=macvlan network_driver"]
    );
    let drivers = tenant_holding(&["web"], json!({"network_drivers": ["macvlan"]}));
    assert_eq!(
        reports(&drivers),
        ["network:web_lan:driver=macvlan allowance:network_drivers"]
    );
    assert_eq!(ok(&fx.up_as(&admin()))["exit_code"], 0);
    assert_eq!(
        fx.record().unwrap()["project_items"],
        json!([{"kind": "network_def", "name": "web_lan", "driver": "macvlan",
                "opts": {"parent": "eth0"}}])
    );
    // Docker now has the network, created by compose as defined.
    std::fs::write(fx.path("fx/network_ls.out"), "\"web_lan\"\n").unwrap();
    std::fs::write(
        fx.path("fx/network_inspect.out"),
        r#"{"name":"web_lan","driver":"macvlan","options":{"parent":"eth0"},"labels":{"com.docker.compose.project":"web"}}"#
            .to_string()
            + "\n",
    )
    .unwrap();
    assert_eq!(
        reports(&web_tenant()),
        ["network:web_lan:driver=macvlan baseline"]
    );
    assert_eq!(ok(&fx.up_as(&web_tenant()))["exit_code"], 0);
}

// ---------------------------------------------------------------------------
// The report's render items (`compose.config`) and `compose.baseline_add`
// ---------------------------------------------------------------------------

impl Fx {
    /// `compose.config` of project `web` as `role`, with `extra` params.
    fn report_as(&self, role: &Value, extra: Value) -> Value {
        let mut params = json!({"project": "web"});
        for (k, v) in extra.as_object().unwrap() {
            params[k] = v.clone();
        }
        ok(&self.call_as("compose.config", params, role)).clone()
    }

    fn baseline_add_as(&self, role: &Value, items: Value) -> Value {
        self.call_as(
            "compose.baseline_add",
            json!({"project": "web", "items": items}),
            role,
        )
    }
}

/// The report's item of `service` whose `kind` is `kind`.
fn report_item<'v>(rep: &'v Value, service: Option<&str>, kind: &str) -> &'v Value {
    rep["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["service"].as_str() == service && i["item"]["kind"] == kind)
        .unwrap_or_else(|| panic!("no {kind} item of {service:?}: {rep}"))
}

/// Each status a report gives an item, per role: `new` when nothing admits
/// it, `in_allowance` when the tenant's allowance does, `in_shared` when only
/// the request's `report_shared` would, `in_baseline` once an admin run
/// recorded it; and where the baseline came from.
#[test]
fn config_reports_every_item_status() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.root.display().to_string();
    let shared = fx.shared();
    fx.set_config(config_json(&r, &shared));
    let bind = |rep: &Value| report_item(rep, Some("web"), "bind")["status"].clone();
    let binds = json!({"binds": [{"source": shared, "mode": "rw"}]});

    let rep = fx.report_as(&web_tenant(), json!({}));
    assert_eq!(bind(&rep), "new", "{rep}");
    assert_eq!(rep["baseline"], "seeded");
    let item = report_item(&rep, Some("web"), "bind");
    assert_eq!(
        item["item"],
        json!({"kind": "bind", "source": shared, "rw": true})
    );
    assert_eq!(item["elevated"], false);
    assert_eq!(item["rule"], "not_allowed");
    assert_eq!(rep["refusals"][0]["path"], shared.as_str(), "{rep}");
    assert_eq!(rep["refusals"][0]["item"], item["item"]);

    let rep = fx.report_as(&tenant_holding(&["web"], binds.clone()), json!({}));
    assert_eq!(bind(&rep), "in_allowance", "{rep}");
    assert_eq!(rep["refusals"], json!([]));

    let rep = fx.report_as(&admin(), json!({}));
    assert_eq!(bind(&rep), "new", "{rep}");
    assert_eq!(rep["refusals"], json!([]));
    assert_eq!(rep["baseline"], "seeded");
    let rep = fx.report_as(&admin(), json!({"report_shared": binds}));
    assert_eq!(bind(&rep), "in_shared", "{rep}");
    assert!(fx.record().is_none(), "a report writes no record");

    assert_eq!(ok(&fx.up_as(&admin()))["exit_code"], 0);
    for role in [admin(), web_tenant()] {
        let rep = fx.report_as(&role, json!({}));
        assert_eq!(bind(&rep), "in_baseline", "{role}: {rep}");
        assert_eq!(rep["baseline"], "recorded");
        assert_eq!(rep["refusals"], json!([]), "{role}");
    }
}

/// `report_shared` only marks: a tenant's report still carries the refusal,
/// its verdict is unchanged, and its run is refused as before.
#[test]
fn report_shared_marks_items_and_admits_nothing() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.root.display().to_string();
    fx.set_config(config_json(&r, "/etc"));
    let shared = json!({"report_shared": {"binds": [{"source": "/etc", "mode": "rw"}]}});
    let rep = fx.report_as(&web_tenant(), shared);
    assert_eq!(
        report_item(&rep, Some("web"), "bind")["status"],
        "in_shared"
    );
    assert_eq!(rep["refusals"].as_array().unwrap().len(), 1, "{rep}");
    let path = rep["host_paths"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["kind"] == "volume_bind")
        .unwrap();
    assert_eq!(path["allowed"], false);
    assert_eq!(path["rule"], "not_allowed");
    assert_eq!(err_kind(&fx.up_as(&web_tenant())), "bind_denied");
}

/// `elevated` is the one definition's: a privileged service's item is
/// elevated, a default capability is not. U1: for an admin the definition
/// pin does not apply: once recorded, a changed definition (`user`, an env
/// var) or a built image leaves the item `in_baseline`, while a tenant's
/// report gives it as `new`.
#[test]
fn config_reports_elevated_items_and_their_pin() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.root.display().to_string();
    let privileged = json!({"privileged": true, "cap_add": ["NET_RAW"]});
    fx.set_config(web_config(&r, privileged.clone()));
    let rep = fx.report_as(&admin(), json!({}));
    let item = report_item(&rep, Some("web"), "privileged");
    assert_eq!(item["elevated"], true, "{rep}");
    assert_eq!(item["status"], "new");
    assert_eq!(report_item(&rep, Some("web"), "cap")["elevated"], false);

    assert_eq!(ok(&fx.up_as(&admin()))["exit_code"], 0);
    let rep = fx.report_as(&admin(), json!({}));
    assert_eq!(
        report_item(&rep, Some("web"), "privileged")["status"],
        "in_baseline"
    );
    let holder = tenant_holding(&["web"], json!({"cap_add": ["NET_RAW"]}));
    for (key, value) in [
        ("user", json!("0")),
        ("environment", json!({"PW": "hunter2-rendered", "NEW": "1"})),
        ("build", json!({"context": format!("{r}/apps/web")})),
    ] {
        let mut changed = privileged.clone();
        changed[key] = value;
        fx.set_config(web_config(&r, changed));
        let rep = fx.report_as(&admin(), json!({}));
        for kind in ["privileged", "cap"] {
            assert_eq!(
                report_item(&rep, Some("web"), kind)["status"],
                "in_baseline",
                "{key}: {kind}: {rep}"
            );
        }
        let rep = fx.report_as(&holder, json!({}));
        assert_eq!(
            report_item(&rep, Some("web"), "privileged")["status"],
            "new",
            "{key}: a tenant's pin is broken: {rep}"
        );
    }
    // The admin's run records the new definition.
    let mut changed = privileged;
    changed["environment"] = json!({"PW": "hunter2-rendered", "NEW": "1"});
    set_web_config(&fx, &r, changed);
    let before = fx.record().unwrap()["services"]["web"]["definition_digest"].clone();
    assert_eq!(ok(&fx.up_as(&admin()))["exit_code"], 0);
    let after = fx.record().unwrap()["services"]["web"]["definition_digest"].clone();
    assert_ne!(before, after);
    assert_eq!(ok(&fx.up_as(&holder))["exit_code"], 0);
}

/// The report renders with every profile the project declares (R8): a
/// service behind a profile is judged, and its items and refusals reported.
#[test]
fn config_reports_the_items_of_a_profiled_service() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    std::fs::write(fx.path("fx/profiles.out"), "debug\n").unwrap();
    std::fs::write(
        fx.path("fx/config_profiles.json"),
        json!({"name": "web", "services": {
            "web": {"image": "nginx"},
            "dbg": {"image": "x", "profiles": ["debug"],
                    "volumes": [{"type": "bind", "source": "/etc", "target": "/d"}]},
        }})
        .to_string(),
    )
    .unwrap();
    fx.clear_log();
    let rep = fx.report_as(&web_tenant(), json!({}));
    let render = fx
        .runs()
        .into_iter()
        .find(|r| r.argv.ends_with(&strs(&["config", "--format", "json"])))
        .expect("rendered");
    assert!(
        render
            .argv
            .windows(2)
            .any(|w| w == strs(&["--profile", "debug"])),
        "{:?}",
        render.argv
    );
    let item = report_item(&rep, Some("dbg"), "bind");
    assert_eq!(item["status"], "new");
    assert_eq!(rep["refusals"][0]["service"], "dbg", "{rep}");
}

/// `compose.baseline_add` is the admin's: a tenant is denied before
/// anything is read, and no record is written.
#[test]
fn baseline_add_is_admin_only() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let items = json!([{"service": "web", "item": {"kind": "privileged"}}]);
    let res = fx.baseline_add_as(&web_tenant(), items);
    assert_eq!(err_kind(&res), "denied", "{res}");
    assert_eq!(res["error"]["data"]["rule"], "admin_only");
    assert!(fx.record().is_none());
    assert!(fx.runs().is_empty(), "nothing ran for a tenant");
}

/// The items are capped and each is checked before anything is opened; an
/// item of a service the project does not define is `not_found`.
#[test]
fn baseline_add_caps_and_validates_its_items() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let many: Vec<Value> = (0..=crate::proto::docker_ops::BASELINE_ADD_ITEMS_MAX)
        .map(|i| json!({"service": "web", "item": {"kind": "cap", "name": format!("C{i}")}}))
        .collect();
    for items in [
        json!([]),
        Value::Array(many),
        json!([{"service": "web", "item": {"kind": "bind", "source": "etc", "rw": false}}]),
        json!([{"service": "web", "item": {"kind": "bind", "source": "/etc//x", "rw": false}}]),
        json!([{"item": {"kind": "privileged"}}]),
        json!([{"service": "web", "item": {"kind": "top_level", "path": "x", "value": "1"}}]),
        json!([{"item": {"kind": "top_level", "path": "x", "value": "{ \"a\": 1 }"}}]),
        json!([{"service": "web", "item": {"kind": "cap", "name": "A\u{0}"}}]),
    ] {
        let res = fx.baseline_add_as(&admin(), items.clone());
        assert_eq!(err_kind(&res), "schema", "{items}: {res}");
    }
    assert!(fx.runs().is_empty(), "nothing ran for a refused request");
    let res = fx.baseline_add_as(
        &admin(),
        json!([{"service": "nope", "item": {"kind": "privileged"}}]),
    );
    assert_eq!(err_kind(&res), "not_found", "{res}");
    assert!(fx.record().is_none());
}

/// The items are unioned into the record: with none, one is created (origin
/// `admin_run`); an item already admitted is not added again, a writable
/// bind replaces the read-only one; an elevated item is pinned by today's
/// definition, so a tenant's run then keeps it.
#[test]
fn baseline_add_unions_items_into_the_record() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.root.display().to_string();
    let shared = fx.shared();
    set_web_config(&fx, &r, json!({"privileged": true}));
    // The counts of an add; its `changes` are checked below.
    let add = |items: Value| {
        let res = ok(&fx.baseline_add_as(&admin(), items)).clone();
        json!({"created": res["created"], "added": res["added"]})
    };
    let bind =
        |rw: bool| json!({"service": "web", "item": {"kind": "bind", "source": shared, "rw": rw}});

    assert_eq!(
        add(json!([bind(false)])),
        json!({"created": true, "added": 1})
    );
    let rec = fx.record().unwrap();
    assert_eq!(rec["origin"], "admin_run");
    assert_eq!(
        rec["services"]["web"]["items"],
        json!([{"kind": "bind", "source": shared, "rw": false}])
    );
    assert_eq!(rec["services"]["web"]["definition_digest"], Value::Null);

    assert_eq!(
        add(json!([bind(true)])),
        json!({"created": false, "added": 1})
    );
    assert_eq!(
        add(json!([bind(false), bind(true)])),
        json!({"created": false, "added": 0})
    );
    assert_eq!(
        add(json!([{"service": "web", "item": {"kind": "privileged"}},
                   {"item": {"kind": "include", "path": "/srv/x.yml"}}])),
        json!({"created": false, "added": 2})
    );
    let rec = fx.record().unwrap();
    assert_eq!(
        rec["services"]["web"]["items"],
        json!([{"kind": "bind", "source": shared, "rw": true}, {"kind": "privileged"}])
    );
    assert_eq!(
        rec["project_items"],
        json!([{"kind": "include", "path": "/srv/x.yml"}])
    );
    assert!(
        rec["services"]["web"]["definition_digest"]
            .as_str()
            .is_some_and(|d| d.starts_with("sha256:")),
        "{rec}"
    );
    // The tenant keeps the admin's privileged service, as after an admin run.
    assert_eq!(ok(&fx.up_as(&web_tenant()))["exit_code"], 0);
}

/// LOW: `compose.baseline` is scrubbed with the project's set, and a value
/// the store holds as `canonical_json` (escaped inside a JSON text) is
/// matched in that form too.
#[test]
fn the_baseline_view_is_scrubbed_in_its_stored_form() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.root.display().to_string();
    set_web_config(&fx, &r, json!({}));
    std::fs::create_dir(fx.path("apps/web/secrets")).unwrap();
    std::fs::write(fx.path("apps/web/secrets/.env"), "TOKEN='tok\"en-123456'\n").unwrap();
    let stored = crate::proto::digest::canonical_json(&json!({"token": "tok\"en-123456"}));
    assert!(stored.contains("tok\\\"en-123456"), "{stored}");
    let added = fx.baseline_add_as(
        &admin(),
        json!([{"item": {"kind": "top_level", "path": "x-app", "value": stored}}]),
    );
    ok(&added);
    for role in [admin(), web_tenant()] {
        let view = fx.call_as("compose.baseline", json!({"project": "web"}), &role);
        let text = ok(&view).to_string();
        assert!(!text.contains("en-123456"), "{text}");
        assert!(text.contains("<redacted>"), "{text}");
    }
}

/// `compose.baseline_add` holds the project's lock in EX while it works.
#[test]
fn baseline_add_holds_the_project_lock_in_ex() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    std::fs::write(fx.path("fx/profiles.sleep"), "1").unwrap();
    let fx = Arc::new(fx);
    let bg = fx.clone();
    let h = thread::spawn(move || {
        bg.baseline_add_as(
            &admin(),
            json!([{"service": "web", "item": {"kind": "privileged"}}]),
        )
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let held = loop {
        let r = fx.call("lock.status", json!({}));
        let rows = ok(&r).as_array().cloned().unwrap_or_default();
        if let Some(row) = rows.into_iter().find(|l| l["key"]["name"] == "web") {
            break row;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the lock was never seen"
        );
        thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(held["key"]["kind"], "project");
    assert_eq!(held["mode"], "ex");
    assert_eq!(ok(&h.join().unwrap())["added"], 1);
}

impl Fx {
    fn baseline_set_as(&self, role: &Value, service: &str) -> Value {
        self.call_as(
            "compose.baseline_set",
            json!({"project": "web", "service": service}),
            role,
        )
    }

    fn baseline_remove_as(&self, role: &Value, service: Option<&str>, item: Value) -> Value {
        let mut params = json!({"project": "web", "item": item});
        if let Some(s) = service {
            params["service"] = json!(s);
        }
        self.call_as("compose.baseline_remove", params, role)
    }
}

/// `compose.baseline_add` reports what it added, per scope.
#[test]
fn baseline_add_reports_its_changes() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.root.display().to_string();
    set_web_config(&fx, &r, json!({"privileged": true}));
    let res = ok(&fx.baseline_add_as(
        &admin(),
        json!([{"service": "web", "item": {"kind": "privileged"}},
               {"item": {"kind": "include", "path": "/srv/x.yml"}}]),
    ))
    .clone();
    assert_eq!(
        res["changes"],
        json!([
            {"project": "web", "added": [{"item": {"kind": "include", "path": "/srv/x.yml"},
                                          "elevated": false}], "removed": []},
            {"project": "web", "service": "web",
             "added": [{"item": {"kind": "privileged"}, "elevated": true}],
             "removed": [], "repinned": true}
        ]),
        "{res}"
    );
    // Nothing new: no change, and nothing is rewritten.
    let text = fx.record_text().unwrap();
    let again = ok(&fx.baseline_add_as(
        &admin(),
        json!([{"service": "web", "item": {"kind": "privileged"}}]),
    ))
    .clone();
    assert_eq!(again["added"], 0);
    assert_eq!(again["changes"], json!([]));
    assert_eq!(fx.record_text().as_deref(), Some(text.as_str()));
}

/// A change that creates the record reports the seed too: the items taken
/// from the running containers join the ceiling a tenant works up to, so
/// they are listed as additions marked `seeded`, ahead of the change's own,
/// in the preview and in the change alike.
#[test]
fn a_change_that_creates_the_record_reports_the_seed_it_records() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.root.display().to_string();
    let shared = fx.shared();
    let row = format!(
        "{}\n",
        json!({
            "id": id('a'), "name": "/web-1", "running": true, "privileged": false,
            "cap_add": null, "network_mode": "bridge", "pid_mode": "", "ipc_mode": "private",
            "uts_mode": "", "cgroupns_mode": "private", "userns_mode": "", "security_opt": null,
            "devices": null, "device_cgroup_rules": null,
            "log_config": {"Type": "json-file", "Config": {}}, "group_add": null,
            "mounts": [{"Type": "bind", "Source": shared, "Destination": "/data", "RW": true}],
            "networks": {},
            "labels": {"com.docker.compose.project": "web", "com.docker.compose.service": "web"}
        })
    );
    std::fs::write(fx.path("fx/inspect.out"), row).unwrap();
    fx.set_config(config_json(&r, "./data"));
    let seed_bind = json!([{"item": {"kind": "bind", "source": shared, "rw": true},
                            "elevated": false}]);

    let calls = [
        (
            "compose.baseline_set",
            json!({"project": "web", "service": "web"}),
        ),
        (
            "compose.baseline_add",
            json!({"project": "web", "items": [{"service": "web", "item": {"kind": "cap", "name": "NET_RAW"}}]}),
        ),
    ];
    for (op, params) in calls {
        let _ = std::fs::remove_file(fx.path("baseline/web.json"));
        let mut dry = params.clone();
        dry["dry_run"] = json!(true);
        let preview = ok(&fx.call_as(op, dry, &admin())).clone();
        assert_eq!(preview["created"], true, "{op}: {preview}");
        let first = &preview["changes"][0];
        assert_eq!(first["seeded"], true, "{op}: {preview}");
        assert_eq!(first["service"], "web");
        assert_eq!(first["added"], seed_bind, "{op}: {preview}");
        assert!(fx.record().is_none(), "{op}: a preview writes no record");

        let done = ok(&fx.call_as(op, params, &admin())).clone();
        assert_eq!(done["changes"], preview["changes"], "{op}");
        assert_eq!(done["plan"], preview["plan"], "{op}");
        assert!(fx.record().is_some(), "{op}: the record is written");

        // The record exists now: nothing is seeded, nothing is marked.
        let again = ok(&fx.call_as(
            "compose.baseline_add",
            json!({"project": "web", "items": [{"service": "web", "item": {"kind": "cap", "name": "SYS_NICE"}}], "dry_run": true}),
            &admin(),
        ))
        .clone();
        assert_eq!(again["created"], false);
        assert!(
            again["changes"]
                .as_array()
                .unwrap()
                .iter()
                .all(|c| c.get("seeded").is_none()),
            "{again}"
        );
    }
}

/// A change applied with the `plan` of its preview as `expect` writes only
/// that plan: when the compose files (or the record) changed since the
/// preview, the helper answers `conflict` (reason `changed`) and writes
/// nothing, for `set`, `add` and `remove` alike. An `expect` that still
/// holds is applied.
#[test]
fn a_change_whose_plan_is_not_the_expected_one_writes_nothing() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.root.display().to_string();
    set_web_config(&fx, &r, json!({"privileged": true}));
    let set = json!({"project": "web", "service": "web"});
    let add =
        json!({"project": "web", "items": [{"service": "web", "item": {"kind": "privileged"}}]});
    for (op, params) in [("compose.baseline_set", set), ("compose.baseline_add", add)] {
        let _ = std::fs::remove_file(fx.path("baseline/web.json"));
        set_web_config(&fx, &r, json!({"privileged": true}));
        let mut dry = params.clone();
        dry["dry_run"] = json!(true);
        let plan = ok(&fx.call_as(op, dry, &admin()))["plan"].clone();
        assert!(
            plan.as_str().is_some_and(|p| p.starts_with("sha256:")),
            "{plan}"
        );

        // The service's definition changes after the preview (it would be
        // re-pinned to a definition nobody approved).
        set_web_config(
            &fx,
            &r,
            json!({"privileged": true, "environment": {"A": "1"}}),
        );
        let mut stale = params.clone();
        stale["expect"] = plan.clone();
        let res = fx.call_as(op, stale, &admin());
        assert_eq!(err_kind(&res), "conflict", "{op}: {res}");
        assert_eq!(res["error"]["data"]["reason"], "changed", "{op}: {res}");
        assert!(fx.record().is_none(), "{op}: nothing was written");

        // Previewed again, the new plan applies.
        let mut dry = params.clone();
        dry["dry_run"] = json!(true);
        let fresh = ok(&fx.call_as(op, dry, &admin()))["plan"].clone();
        assert_ne!(fresh, plan, "{op}: the plan covers the definition pin");
        let mut apply = params;
        apply["expect"] = fresh;
        ok(&fx.call_as(op, apply, &admin()));
        assert!(fx.record().is_some(), "{op}");
    }

    // `remove`: the record changed since the preview.
    set_web_config(&fx, &r, json!({"privileged": true}));
    let item = json!({"kind": "privileged"});
    let remove = |extra: Value| {
        let mut p = json!({"project": "web", "service": "web", "item": item});
        for (k, v) in extra.as_object().unwrap() {
            p[k] = v.clone();
        }
        fx.call_as("compose.baseline_remove", p, &admin())
    };
    let plan = ok(&remove(json!({"dry_run": true})))["plan"].clone();
    ok(&fx.baseline_add_as(
        &admin(),
        json!([{"service": "web", "item": {"kind": "cap", "name": "NET_RAW"}}]),
    ));
    let before = fx.record_text().unwrap();
    let res = remove(json!({"expect": plan}));
    assert_eq!(err_kind(&res), "conflict", "{res}");
    assert_eq!(res["error"]["data"]["reason"], "changed");
    assert_eq!(fx.record_text().unwrap(), before, "nothing was removed");
    let plan = ok(&remove(json!({"dry_run": true})))["plan"].clone();
    ok(&remove(json!({"expect": plan})));
}

/// `compose.baseline_set` and `compose.baseline_remove` are the admin's: a
/// tenant is denied before anything is read, and no record is written or
/// changed.
#[test]
fn baseline_set_and_remove_are_admin_only() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.root.display().to_string();
    fx.set_config(config_json(&r, &fx.shared()));
    assert_eq!(ok(&fx.up_as(&admin()))["exit_code"], 0);
    let ceiling = fx.record_text().unwrap();
    fx.clear_log();
    let holder = tenant_holding(&["web"], json!({"privileged": true}));
    for role in [
        web_tenant(),
        holder,
        tenant(&["other"], true),
        tenant(&[], false),
    ] {
        for res in [
            fx.baseline_set_as(&role, "web"),
            fx.baseline_remove_as(&role, Some("web"), json!({"kind": "privileged"})),
            fx.baseline_add_as(
                &role,
                json!([{"service": "web", "item": {"kind": "privileged"}}]),
            ),
        ] {
            assert_eq!(err_kind(&res), "denied", "{role}: {res}");
            assert_eq!(res["error"]["data"]["rule"], "admin_only", "{role}");
        }
    }
    assert!(fx.runs().is_empty(), "nothing ran for a tenant");
    assert_eq!(fx.record_text().as_deref(), Some(ceiling.as_str()));
}

/// `compose.baseline_set` makes the rendered definition of one service its
/// ceiling: with no record it creates one, a changed render replaces the
/// service's entry (and re-pins an elevated item to today's definition, so a
/// tenant then keeps it), another service and the project items stay, and an
/// unchanged render writes nothing.
#[test]
fn baseline_set_replaces_the_services_entry_with_its_render() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.root.display().to_string();
    let shared = fx.shared();
    fx.set_config(config_json(&r, &shared));
    let res = ok(&fx.baseline_set_as(&admin(), "web")).clone();
    assert_eq!(res["created"], true);
    assert_eq!(
        res["changes"],
        json!([{"project": "web", "service": "web",
                "added": [{"item": {"kind": "bind", "source": shared, "rw": true},
                           "elevated": false}],
                "removed": []}]),
        "{res}"
    );
    let rec = fx.record().unwrap();
    assert_eq!(rec["origin"], "admin_run");
    assert_eq!(
        rec["services"]["web"]["items"],
        json!([{"kind": "bind", "source": shared, "rw": true}])
    );
    assert!(
        fx.runs()
            .iter()
            .all(|r| r.argv.first().map(String::as_str) != Some("up"))
    );

    // Unchanged: no change, no write.
    let text = fx.record_text().unwrap();
    let res = ok(&fx.baseline_set_as(&admin(), "web")).clone();
    assert_eq!(
        (&res["created"], &res["changes"]),
        (&json!(false), &json!([]))
    );
    assert_eq!(fx.record_text().as_deref(), Some(text.as_str()));

    // The service now needs `privileged` and no longer the bind: the entry
    // is replaced, and the tenant keeps what was set.
    fx.set_config(web_config(&r, json!({"privileged": true})));
    assert_eq!(err_kind(&fx.up_as(&web_tenant())), "bind_denied");
    let res = ok(&fx.baseline_set_as(&admin(), "web")).clone();
    let change = &res["changes"][0];
    assert_eq!(
        change["added"],
        json!([{"item": {"kind": "privileged"}, "elevated": true}]),
        "{res}"
    );
    assert_eq!(change["removed"][0]["item"]["kind"], "bind", "{res}");
    assert_eq!(change["repinned"], true);
    let rec = fx.record().unwrap();
    assert_eq!(
        rec["services"]["web"]["items"],
        json!([{"kind": "privileged"}])
    );
    assert!(
        rec["services"]["web"]["definition_digest"]
            .as_str()
            .is_some_and(|d| d.starts_with("sha256:")),
        "{rec}"
    );
    assert_eq!(ok(&fx.up_as(&web_tenant()))["exit_code"], 0);
    // A definition changed since (an environment variable) is re-pinned by
    // another set, with no item added or removed.
    fx.set_config(web_config(
        &r,
        json!({"privileged": true, "environment": {"A": "1"}}),
    ));
    assert_eq!(err_kind(&fx.up_as(&web_tenant())), "bind_denied");
    let res = ok(&fx.baseline_set_as(&admin(), "web")).clone();
    assert_eq!(
        res["changes"][0]["added"].as_array().map(Vec::len),
        Some(0),
        "{res}"
    );
    assert_eq!(res["changes"][0]["repinned"], true);
    assert_eq!(ok(&fx.up_as(&web_tenant()))["exit_code"], 0);

    // Nothing out of scope left: the entry goes.
    fx.set_config(config_json(&r, "./data"));
    let res = ok(&fx.baseline_set_as(&admin(), "web")).clone();
    assert_eq!(
        res["changes"][0]["removed"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(fx.record().unwrap()["services"], json!({}));
}

/// `compose.baseline_set` of a service the project does not define is
/// `not_found`, a malformed service name is refused and a project that does
/// not render is an error: none writes a record.
#[test]
fn baseline_set_refuses_what_it_cannot_judge() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.root.display().to_string();
    fx.set_config(config_json(&r, &fx.shared()));
    let res = fx.baseline_set_as(&admin(), "nope");
    assert_eq!(err_kind(&res), "not_found", "{res}");
    assert!(fx.record().is_none());
    let res = fx.call_as(
        "compose.baseline_set",
        json!({"project": "web", "service": "../web"}),
        &admin(),
    );
    assert!(res.get("error").is_some(), "{res}");
    assert!(fx.record().is_none());
    // A render that is no config: refused, nothing recorded.
    fx.set_config("{\"services\": 5}".to_string());
    let res = fx.baseline_set_as(&admin(), "web");
    assert!(res.get("error").is_some(), "{res}");
    assert!(fx.record().is_none());
}

/// `compose.baseline_remove` drops exactly the item named, as
/// `compose.baseline` reports it: an entry left without an elevated item
/// loses its pin, a tenant is then admitted only the rest, and the item is
/// reported as removed.
#[test]
fn baseline_remove_drops_one_item_from_the_ceiling() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.root.display().to_string();
    let shared = fx.shared();
    let mut cfg: Value = serde_json::from_str(&config_json(&r, &shared)).unwrap();
    cfg["services"]["web"]["privileged"] = json!(true);
    fx.set_config(cfg.to_string());
    assert_eq!(ok(&fx.up_as(&admin()))["exit_code"], 0);
    assert_eq!(ok(&fx.up_as(&web_tenant()))["exit_code"], 0);

    let res =
        ok(&fx.baseline_remove_as(&admin(), Some("web"), json!({"kind": "privileged"}))).clone();
    assert_eq!(res["created"], false);
    assert_eq!(
        res["changes"],
        json!([{
            "project": "web", "service": "web", "added": [],
            "removed": [{"item": {"kind": "privileged"}, "elevated": true}],
            "repinned": true}]),
    );
    let rec = fx.record().unwrap();
    assert_eq!(rec["origin"], "admin_run");
    assert_eq!(
        rec["services"]["web"]["items"],
        json!([{"kind": "bind", "source": shared, "rw": true}])
    );
    assert_eq!(rec["services"]["web"]["definition_digest"], Value::Null);
    // The tenant is refused the privileged item it no longer has, and not
    // the bind it still does.
    let res = fx.up_as(&web_tenant());
    assert_eq!(err_kind(&res), "bind_denied", "{res}");
    let rules: Vec<&str> = res["error"]["data"]["violations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["rule"].as_str().unwrap())
        .collect();
    assert_eq!(rules, ["capability:privileged"], "{res}");

    // The last item goes with its entry.
    ok(&fx.baseline_remove_as(
        &admin(),
        Some("web"),
        json!({"kind": "bind", "source": shared, "rw": true}),
    ));
    assert_eq!(fx.record().unwrap()["services"], json!({}));
}

/// `compose.baseline_remove` is exact and adversary-proof: an item the record
/// does not hold (another `rw`, another service, a project item named as a
/// service's), a project with no record and a malformed item are refused,
/// and the record is never written.
#[test]
fn baseline_remove_refuses_what_the_record_does_not_hold() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.root.display().to_string();
    let shared = fx.shared();
    let bind = |rw: bool| json!({"kind": "bind", "source": shared, "rw": rw});
    // No record at all.
    let res = fx.baseline_remove_as(&admin(), Some("web"), bind(true));
    assert_eq!(err_kind(&res), "not_found", "{res}");
    assert!(fx.record().is_none(), "remove seeds nothing");

    fx.set_config(config_json(&r, &shared));
    assert_eq!(ok(&fx.up_as(&admin()))["exit_code"], 0);
    let ceiling = fx.record_text().unwrap();
    for (service, item) in [
        (Some("web"), bind(false)),
        (Some("web"), json!({"kind": "privileged"})),
        (Some("nope"), bind(true)),
        (None, json!({"kind": "include", "path": "/srv/x.yml"})),
    ] {
        let res = fx.baseline_remove_as(&admin(), service, item.clone());
        assert_eq!(err_kind(&res), "not_found", "{service:?} {item}: {res}");
    }
    for (service, item) in [
        // A project item takes no service; a service item needs one.
        (
            Some("web"),
            json!({"kind": "include", "path": "/srv/x.yml"}),
        ),
        (None, bind(true)),
        (
            Some("web"),
            json!({"kind": "bind", "source": "etc", "rw": true}),
        ),
        (
            Some("web"),
            json!({"kind": "bind", "source": "/etc//x", "rw": true}),
        ),
        (Some("web"), json!({"kind": "cap", "name": "A\u{0}"})),
    ] {
        let res = fx.baseline_remove_as(&admin(), service, item.clone());
        assert_eq!(err_kind(&res), "schema", "{service:?} {item}: {res}");
    }
    // A path-like or glob project or service name never reaches a file.
    for project in ["../web", "web/../web", "web.json", "we*", "/etc/passwd", ""] {
        let res = fx.call_as(
            "compose.baseline_remove",
            json!({"project": project, "service": "web", "item": bind(true)}),
            &admin(),
        );
        assert!(res.get("error").is_some(), "{project:?}: {res}");
        let res = fx.call_as(
            "compose.baseline_set",
            json!({"project": project, "service": "web"}),
            &admin(),
        );
        assert!(res.get("error").is_some(), "{project:?}: {res}");
    }
    assert_eq!(fx.record_text().as_deref(), Some(ceiling.as_str()));
}

/// A `dry_run` of `_set`, `_remove` and `_add` reports exactly the changes the
/// real call then makes, and writes nothing: no record is created, no
/// existing record rewritten.
#[test]
fn a_dry_run_reports_the_change_and_writes_nothing() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.root.display().to_string();
    let shared = fx.shared();
    fx.set_config(config_json(&r, &shared));
    let dry = |method: &str, params: Value| ok(&fx.call_as(method, params, &admin())).clone();

    // No record: the set would create one, and creates none.
    let preview = dry(
        "compose.baseline_set",
        json!({"project": "web", "service": "web", "dry_run": true}),
    );
    assert_eq!(preview["created"], true);
    assert!(fx.record().is_none());
    let done = ok(&fx.baseline_set_as(&admin(), "web")).clone();
    assert_eq!(done, preview);
    let ceiling = fx.record_text().unwrap();

    // A remove and an add against the record: previewed, then made.
    let item = json!({"kind": "bind", "source": shared, "rw": true});
    let remove = json!({"project": "web", "service": "web", "item": item});
    let mut preview_params = remove.clone();
    preview_params["dry_run"] = json!(true);
    let preview = dry("compose.baseline_remove", preview_params);
    assert_eq!(preview["changes"][0]["removed"][0]["item"], item);
    assert_eq!(fx.record_text().as_deref(), Some(ceiling.as_str()));
    let done = dry("compose.baseline_remove", remove);
    assert_eq!(done, preview);
    assert_eq!(fx.record().unwrap()["services"], json!({}));

    let add = json!({"project": "web", "items": [{"service": "web", "item": item}]});
    let mut preview_params = add.clone();
    preview_params["dry_run"] = json!(true);
    let after_remove = fx.record_text().unwrap();
    let preview = dry("compose.baseline_add", preview_params);
    assert_eq!(preview["added"], 1);
    assert_eq!(fx.record_text().as_deref(), Some(after_remove.as_str()));
    assert_eq!(dry("compose.baseline_add", add), preview);
    assert_eq!(
        fx.record().unwrap()["services"]["web"]["items"],
        json!([item])
    );

    // A preview is refused as the call is: not found, not held.
    let res = fx.call_as(
        "compose.baseline_set",
        json!({"project": "web", "service": "nope", "dry_run": true}),
        &admin(),
    );
    assert_eq!(err_kind(&res), "not_found", "{res}");
    let res = fx.call_as(
        "compose.baseline_remove",
        json!({"project": "web", "service": "web", "dry_run": true,
               "item": {"kind": "privileged"}}),
        &admin(),
    );
    assert_eq!(err_kind(&res), "not_found", "{res}");
}

/// `compose.baseline_set` and `_remove` hold the project's lock in EX while
/// they work, as `_add` does.
#[test]
fn baseline_set_holds_the_project_lock_in_ex() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    std::fs::write(fx.path("fx/profiles.sleep"), "1").unwrap();
    let fx = Arc::new(fx);
    let bg = fx.clone();
    let h = thread::spawn(move || bg.baseline_set_as(&admin(), "web"));
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let held = loop {
        let r = fx.call("lock.status", json!({}));
        let rows = ok(&r).as_array().cloned().unwrap_or_default();
        if let Some(row) = rows.into_iter().find(|l| l["key"]["name"] == "web") {
            break row;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the lock was never seen"
        );
        thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(held["key"]["kind"], "project");
    assert_eq!(held["mode"], "ex");
    ok(&h.join().unwrap());
}

/// T3: the roots `elevated` judges a bind against are every root of the
/// node's policy, so a bind inside `fs.allow_paths` or a data root is not
/// elevated, and one outside them is; a benign read-only bind is not
/// either.
#[test]
fn a_bind_inside_the_policy_roots_is_not_elevated() {
    let Some(fx) = Fx::new() else { return };
    let roots = crate::ops::compose::host_roots(&fx.rt);
    let r = fx.root.display().to_string();
    let none = std::collections::BTreeSet::new();
    let bind = |source: String, rw| crate::baseline::item::Item::Bind { source, rw };
    let elevated = |i| crate::baseline::item::elevated(&i, &none, &roots);
    assert!(
        !elevated(bind(format!("{r}/apps/web/media"), true)),
        "allow_paths"
    );
    assert!(
        !elevated(bind(format!("{r}/data/media"), true)),
        "data root"
    );
    assert!(elevated(bind("/mnt/elsewhere".into(), false)));
    assert!(!elevated(bind("/etc/localtime".into(), false)));
    assert!(elevated(bind("/etc/localtime".into(), true)));
}

// ---------------------------------------------------------------------------
// The one scrub over every output (§8.2)
// ---------------------------------------------------------------------------

/// `secrets/db.env` with a value compose would interpolate, and a raw token.
fn put_scrub_secrets(fx: &Fx) {
    std::fs::create_dir(fx.path("apps/web/secrets")).unwrap();
    std::fs::write(
        fx.path("apps/web/secrets/.env"),
        "DB_PASSWORD=\"s3cret pass\" # the db\nPLAIN=plain-value-1 # comment\n",
    )
    .unwrap();
    std::fs::write(fx.path("apps/web/secrets/token"), "tok-abcdef-123456\n").unwrap();
}

#[test]
fn docker_logs_are_scrubbed_on_both_streams() {
    let Some(fx) = Fx::new() else { return };
    put_scrub_secrets(&fx);
    std::fs::write(
        fx.path("fx/logs.out"),
        "login with s3cret pass\ntoken tok-abcdef-123456 ok\nplain-value-1\nfine\n",
    )
    .unwrap();
    let (out, err, r) = fx.call_in(
        "docker.logs",
        json!({"container": "web-1", "tail": 10}),
        None,
    );
    let want = "login with <redacted>\ntoken <redacted> ok\n<redacted>\nfine\n";
    assert_eq!(String::from_utf8(out).unwrap(), want);
    assert_eq!(String::from_utf8(err).unwrap(), want);
    assert_eq!(ok(&r)["redactions"], 6, "{r}");
}

#[test]
fn docker_logs_of_a_project_whose_secrets_cannot_be_read_are_not_read() {
    let Some(fx) = Fx::new() else { return };
    std::fs::create_dir(fx.path("apps/web/secrets")).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", fx.path("apps/web/secrets/plain")).unwrap();
    std::fs::write(fx.path("fx/logs.out"), "anything\n").unwrap();
    fx.clear_log();
    let (out, _, r) = fx.call_in(
        "docker.logs",
        json!({"container": "web-1", "tail": 10}),
        None,
    );
    assert!(r.get("error").is_some(), "{r}");
    assert!(out.is_empty());
    assert!(!fx.runs().iter().any(|r| r.argv[0] == "logs"));
}

/// With the secret values unknown, the start error is withheld whole, like
/// the other free text of the detail, and the rest of the state answers.
#[test]
fn container_detail_withholds_the_start_error_when_secrets_are_unknown() {
    let Some(fx) = Fx::new() else { return };
    // Secrets past the scrub byte cap: the project's set cannot be built.
    std::fs::create_dir_all(fx.path("apps/web/secrets/sub")).unwrap();
    for i in 0..17u8 {
        let body = vec![b'a' + i; 1 << 20];
        std::fs::write(fx.path(&format!("apps/web/secrets/sub/blob{i}")), body).unwrap();
    }
    std::fs::write(
        fx.path("fx/detail.out"),
        format!(
            concat!(
                r#"{{"id":"{}","name":"/web-1","config_image":"nginx","restart_count":2,"#,
                r#""state":{{"Status":"exited","ExitCode":255,"Error":"mount failed","StartedAt":"t","FinishedAt":"f","OOMKilled":false}},"#,
                r#""env":[],"mounts":[],"networks":{{}},"#,
                r#""labels":{{"com.docker.compose.project":"web"}},"#,
                r#""restart_policy":{{"Name":"always"}}}}"#
            ),
            id('a')
        ) + "\n",
    )
    .unwrap();
    let r = fx.call("docker.container_detail", json!({"container": "web-1"}));
    let d = ok(&r);
    assert_eq!(d["state"]["error"], "<redacted>", "{d}");
    assert_eq!(d["state"]["exit_code"], 255);
}

#[test]
fn container_detail_scrubs_health_output_labels_and_env() {
    let Some(fx) = Fx::new() else { return };
    put_scrub_secrets(&fx);
    std::fs::write(
        fx.path("fx/detail.out"),
        format!(
            concat!(
                r#"{{"id":"{}","name":"/web-1","config_image":"nginx","restart_count":0,"#,
                r#""state":{{"Status":"running","ExitCode":0,"Error":"start failed: tok-abcdef-123456","StartedAt":"t","FinishedAt":"f","OOMKilled":false,"#,
                r#""Health":{{"Status":"unhealthy","FailingStreak":1,"Log":[{{"Start":"s","End":"e","ExitCode":1,"Output":"auth tok-abcdef-123456 refused"}}]}}}},"#,
                r#""env":["URL=db://u:s3cret pass@db","A=1"],"mounts":[],"networks":{{}},"#,
                r#""labels":{{"com.docker.compose.project":"web","com.docker.compose.x":"plain-value-1"}},"#,
                r#""restart_policy":{{"Name":"always"}}}}"#
            ),
            id('a')
        ) + "\n",
    )
    .unwrap();
    let r = fx.call("docker.container_detail", json!({"container": "web-1"}));
    let d = ok(&r);
    assert!(!r.to_string().contains("s3cret pass"), "{r}");
    assert!(!r.to_string().contains("abcdef"), "{r}");
    assert!(!r.to_string().contains("plain-value-1"), "{r}");
    assert_eq!(d["env"][0]["value"], "db://u:<redacted>@db");
    assert_eq!(d["health"]["log"][0]["output"], "auth <redacted> refused");
    assert_eq!(d["labels"]["com.docker.compose.x"], "<redacted>");
    assert_eq!(d["labels"]["com.docker.compose.project"], "web");
    assert_eq!(d["state"]["error"], "start failed: <redacted>");
    assert_eq!(d["redactions"], 4, "{d}");
}

#[test]
fn compose_run_and_build_streams_are_scrubbed() {
    let Some(fx) = Fx::new() else { return };
    put_scrub_secrets(&fx);
    std::fs::write(fx.path("fx/run.out"), "using s3cret pass\n").unwrap();
    for (method, params) in [
        ("compose.run", json!({"project": "web", "verb": "stop"})),
        ("compose.build", json!({"project": "web"})),
    ] {
        let (out, err, r) = fx.call_in(method, params, None);
        let (out, err) = (
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        );
        assert!(out.contains("using <redacted>\n"), "{method}: {out}");
        assert!(err.contains("using <redacted>\n"), "{method}: {err}");
        assert!(!out.contains("s3cret") && !err.contains("s3cret"));
        assert_eq!(ok(&r)["redactions"], 2, "{method}: {r}");
    }
}

#[test]
fn compose_config_errors_and_host_paths_are_scrubbed() {
    let Some(fx) = Fx::new() else { return };
    put_scrub_secrets(&fx);
    std::fs::write(fx.path("fx/config.fail"), "").unwrap();
    std::fs::write(
        fx.path("fx/config_err.out"),
        "bad value tok-abcdef-123456\n",
    )
    .unwrap();
    let r = fx.call("compose.config", json!({"project": "web"}));
    let res = ok(&r);
    assert_eq!(res["ok"], false, "{r}");
    assert!(!r.to_string().contains("abcdef"), "{r}");
    assert!(
        res["error"]
            .as_str()
            .unwrap()
            .contains("bad value <redacted>"),
        "{r}"
    );
    assert!(res["redactions"].as_u64().unwrap() >= 1, "{r}");

    std::fs::remove_file(fx.path("fx/config.fail")).unwrap();
    fx.set_config(
        json!({"name": "web", "services": {"web": {"image": "nginx", "volumes": [
            {"type": "bind", "source": "/srv/tok-abcdef-123456", "target": "/m"}
        ]}}})
        .to_string(),
    );
    let r = fx.call("compose.config", json!({"project": "web"}));
    assert!(!r.to_string().contains("abcdef"), "{r}");
    let res = ok(&r);
    assert!(
        res["host_paths"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["path"] == "/srv/<redacted>"),
        "{r}"
    );
}

#[test]
fn exec_into_a_container_of_no_project_scrubs_the_node_wide_set() {
    let Some(fx) = Fx::new() else { return };
    put_scrub_secrets(&fx);
    std::fs::write(fx.path("fx/leak.out"), "tok-abcdef-123456\n").unwrap();
    let (out, _, r) = fx.call_in(
        "docker.exec",
        json!({"container": "priv-1", "argv": ["leak"]}),
        None,
    );
    assert_eq!(String::from_utf8(out).unwrap(), "<redacted>\n", "{r}");
    assert_eq!(ok(&r)["redactions"], 1, "{r}");
}

#[test]
fn file_read_scrubs_the_file_read_view_only() {
    let Some(fx) = Fx::new() else { return };
    put_scrub_secrets(&fx);
    // `plain-value-1` is 13 bytes and plain: kept by the file-read view.
    std::fs::write(
        fx.path("apps/web/notes.txt"),
        "token tok-abcdef-123456\nuser plain-value-1\n",
    )
    .unwrap();
    let read = |rel: &str| {
        fx.call_in(
            "file.read",
            json!({"path": {"root": "apps", "rel": rel}, "max_bytes": 4096}),
            None,
        )
    };
    let (out, _, r) = read("web/notes.txt");
    let sent = "token <redacted>\nuser plain-value-1\n";
    assert_eq!(String::from_utf8(out).unwrap(), sent);
    let res = ok(&r);
    assert_eq!(res["redactions"], 1, "{r}");
    assert_eq!(res["size"], sent.len());
    let sha = crate::proto::stream::Sha256Hex::of(sent.as_bytes());
    assert_eq!(res["sha256"], json!(sha), "never the real file's hash");

    // A file with nothing to scrub reports no redactions.
    let (out, _, r) = read("web/app.env");
    assert_eq!(String::from_utf8(out).unwrap(), "B=2\n");
    assert!(ok(&r).get("redactions").is_none(), "{r}");

    // Outside every project: the node-wide set.
    std::fs::write(fx.path("data/shared/x"), "tok-abcdef-123456\n").unwrap();
    let (out, _, r) = fx.call_in(
        "file.read",
        json!({"path": {"root": "data", "rel": "shared/x"}, "max_bytes": 4096}),
        None,
    );
    assert_eq!(String::from_utf8(out).unwrap(), "<redacted>\n", "{r}");
}

#[test]
fn secret_scrub_filters_lines_with_the_project_or_node_set() {
    let Some(fx) = Fx::new() else { return };
    put_scrub_secrets(&fx);
    let lines = json!(["a s3cret pass b", "tok-abcdef-123456", "nothing"]);
    let want = json!(["a <redacted> b", "<redacted>", "nothing"]);
    let r = fx.call("secret.scrub", json!({"project": "web", "lines": lines}));
    assert_eq!(ok(&r)["lines"], want, "{r}");
    assert_eq!(ok(&r)["redactions"], 2, "{r}");
    let r = fx.call("secret.scrub", json!({"lines": lines}));
    assert_eq!(ok(&r)["lines"], want, "{r}");

    // A tenant: its own project only, never the node-wide set.
    let r = fx.call_as(
        "secret.scrub",
        json!({"project": "web", "lines": lines}),
        &web_tenant(),
    );
    assert_eq!(ok(&r)["lines"], want, "{r}");
    for params in [
        json!({"lines": lines}),
        json!({"project": "other", "lines": lines}),
    ] {
        let r = fx.call_as("secret.scrub", params, &web_tenant());
        assert_eq!(err_kind(&r), "denied", "{r}");
        assert_eq!(r["error"]["data"]["rule"], "tenant_scope", "{r}");
    }

    // Past its bounds: refused, nothing returned.
    let many: Vec<&str> = vec!["x"; crate::proto::fs_ops::SECRET_SCRUB_LINES_MAX + 1];
    let r = fx.call("secret.scrub", json!({"project": "web", "lines": many}));
    assert_eq!(err_kind(&r), "limit_exceeded", "{r}");
}

/// A project's own set that cannot be established is an error, never
/// unscrubbed lines. The node-wide set skips that project's bad entry, keeps
/// every other value, and says it is incomplete (D18): one bad `secrets/`
/// entry does not break the admin's reads node-wide.
#[test]
fn secret_scrub_fails_closed_for_a_project_and_flags_the_node_set() {
    let Some(fx) = Fx::new() else { return };
    std::fs::create_dir(fx.path("apps/web/secrets")).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", fx.path("apps/web/secrets/plain")).unwrap();
    std::fs::write(fx.path("apps/web/secrets/token"), "tok-abcdef-123456\n").unwrap();
    std::fs::create_dir_all(fx.path("apps/db/secrets")).unwrap();
    std::fs::write(
        fx.path("apps/db/compose.yml"),
        "services:\n  db:\n    image: pg\n",
    )
    .unwrap();
    std::fs::write(fx.path("apps/db/secrets/pw"), "db-password-1\n").unwrap();
    let r = fx.call("secret.scrub", json!({"project": "web", "lines": ["x"]}));
    assert!(r.get("error").is_some(), "{r}");
    assert!(r.get("result").is_none(), "{r}");

    let lines = ["a tok-abcdef-123456 b", "c db-password-1 d"];
    let r = fx.call("secret.scrub", json!({"lines": lines}));
    let res = ok(&r);
    assert_eq!(
        res["lines"],
        json!(["a <redacted> b", "c <redacted> d"]),
        "{r}"
    );
    assert_eq!(res["scrub_incomplete"], true, "{r}");
    // A complete set says nothing.
    std::fs::remove_file(fx.path("apps/web/secrets/plain")).unwrap();
    let r = fx.call("secret.scrub", json!({"lines": lines}));
    assert!(ok(&r).get("scrub_incomplete").is_none(), "{r}");
}
/// A project group: `grp` (a top-level project that is also a group) with
/// the sub-projects `s1` and `s2`, each with its own `secrets/`.
fn put_group(fx: &Fx) {
    put(fx, "grp/.hlctrl.yaml", "discover: {}\n");
    put(fx, "grp/compose.yml", "services: {}\n");
    put(fx, "grp/s1/compose.yml", "services: {}\n");
    put(fx, "grp/s2/compose.yml", "services: {}\n");
    put(fx, "grp/secrets/shared.env", "SHARED=parent-shared-1\n");
    put(fx, "grp/s1/secrets/token", "s1-token-abcdef\n");
    put(fx, "grp/s2/secrets/token", "s2-token-abcdef\n");
}

/// The bind check admits a delivery from the project's own `secrets/` and
/// its ancestor projects', so the project's own scrub set holds the values
/// of exactly those: a sub-project's holds its parent's, never a sibling's;
/// the parent's holds none of its sub-projects'; another top-level
/// project's holds none of the group's.
#[test]
fn a_projects_scrub_set_holds_its_own_and_its_ancestors_secrets_only() {
    let Some(fx) = Fx::new() else { return };
    put_group(&fx);
    put_scrub_secrets(&fx);
    let lines = json!([
        "a parent-shared-1 b",
        "c s1-token-abcdef d",
        "e s2-token-abcdef f",
        "g tok-abcdef-123456 h",
    ]);
    let scrubbed = |project: &str| {
        let r = fx.call("secret.scrub", json!({"project": project, "lines": lines}));
        assert!(ok(&r).get("scrub_incomplete").is_none(), "{project}: {r}");
        ok(&r)["lines"].clone()
    };
    assert_eq!(
        scrubbed("s1"),
        json!([
            "a <redacted> b",
            "c <redacted> d",
            "e s2-token-abcdef f",
            "g tok-abcdef-123456 h",
        ])
    );
    assert_eq!(
        scrubbed("s2"),
        json!([
            "a <redacted> b",
            "c s1-token-abcdef d",
            "e <redacted> f",
            "g tok-abcdef-123456 h",
        ])
    );
    assert_eq!(
        scrubbed("grp"),
        json!([
            "a <redacted> b",
            "c s1-token-abcdef d",
            "e s2-token-abcdef f",
            "g tok-abcdef-123456 h",
        ])
    );
    assert_eq!(
        scrubbed("web"),
        json!([
            "a parent-shared-1 b",
            "c s1-token-abcdef d",
            "e s2-token-abcdef f",
            "g <redacted> h",
        ])
    );
}

/// An entry directly in an ancestor project's `secrets/` that cannot be
/// read (a symlink, an unreadable file) fails the set of every project
/// beneath it closed, as one of its own would: an error, never unscrubbed
/// lines. One in a sub-project's `secrets/` fails that sub-project's set
/// only: neither its sibling's nor its parent's reads it.
#[test]
fn an_unreadable_entry_in_an_ancestors_secrets_fails_the_set_closed() {
    let Some(fx) = Fx::new() else { return };
    put_group(&fx);
    let lines = json!(["c parent-shared-1 d"]);
    let refused = |project: &str| {
        let r = fx.call("secret.scrub", json!({"project": project, "lines": lines}));
        assert!(r.get("error").is_some(), "{project}: {r}");
        assert!(r.get("result").is_none(), "{project}: {r}");
    };
    let scrubbed = |project: &str| {
        let r = fx.call("secret.scrub", json!({"project": project, "lines": lines}));
        assert_eq!(ok(&r)["lines"], json!(["c <redacted> d"]), "{project}: {r}");
    };
    std::os::unix::fs::symlink("/etc/hostname", fx.path("apps/grp/secrets/link")).unwrap();
    for project in ["grp", "s1", "s2"] {
        refused(project);
    }
    std::fs::remove_file(fx.path("apps/grp/secrets/link")).unwrap();
    let unreadable = fx.path("apps/grp/secrets/sealed");
    std::fs::write(&unreadable, "sealed-value-1\n").unwrap();
    std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000)).unwrap();
    refused("s1");
    std::fs::remove_file(&unreadable).unwrap();
    scrubbed("s1");
    // A sub-project's bad entry stays its own problem.
    std::os::unix::fs::symlink("/etc/hostname", fx.path("apps/grp/s2/secrets/link")).unwrap();
    refused("s2");
    scrubbed("s1");
    scrubbed("grp");
}

/// Each `secrets/` directory is walked with its own budget; the values of a
/// project's own and its ancestors' together are held to the one byte cap,
/// and past it the set is refused (`limit_exceeded`), never left
/// incomplete. A sibling's or a sub-project's values do not count.
#[test]
fn the_byte_cap_holds_across_own_and_ancestor_secrets_directories() {
    let Some(fx) = Fx::new() else { return };
    put_group(&fx);
    let blobs = |dir: &str, base: u8| {
        std::fs::create_dir_all(fx.path(&format!("apps/{dir}/secrets/sub"))).unwrap();
        for i in 0..9u8 {
            let body = vec![base + i; 1 << 20];
            std::fs::write(fx.path(&format!("apps/{dir}/secrets/sub/blob{i}")), body).unwrap();
        }
    };
    let lines = json!(["c parent-shared-1 d"]);
    let fits = |project: &str| {
        let r = fx.call("secret.scrub", json!({"project": project, "lines": lines}));
        assert_eq!(ok(&r)["lines"], json!(["c <redacted> d"]), "{project}: {r}");
    };
    // Nine MiB in the parent's fits.
    blobs("grp", b'a');
    fits("s1");
    // Nine more in `s1`'s, each within its own walk's budget, do not, for
    // `s1`; its parent and its sibling do not read `s1`'s.
    blobs("grp/s1", b'A');
    let r = fx.call("secret.scrub", json!({"project": "s1", "lines": lines}));
    assert_eq!(err_kind(&r), "limit_exceeded", "{r}");
    fits("s2");
    fits("grp");
    // `s1`'s alone fits again.
    std::fs::remove_dir_all(fx.path("apps/grp/secrets/sub")).unwrap();
    fits("s1");
}

/// `file.read` scrubs with the `secrets/` of every directory from the
/// top-level one down to the file's own, so a value a sub-project may be
/// delivered from its parent's `secrets/` is scrubbed from a file read
/// inside the sub-project, for its tenant as for the admin.
#[test]
fn file_read_in_a_sub_project_scrubs_its_parents_secrets() {
    let Some(fx) = Fx::new() else { return };
    put_group(&fx);
    // At least `FILE_READ_MIN_LEN` bytes: in the file-read view.
    put(&fx, "grp/secrets/db_password", "parent-db-password-0123\n");
    put(
        &fx,
        "grp/s1/notes.txt",
        "pw parent-db-password-0123\nfine\n",
    );
    let params = json!({"path": {"root": "apps", "rel": "grp/s1/notes.txt"}, "max_bytes": 4096});
    for role in [admin(), tenant(&["s1"], false)] {
        let (out, _, r) = fx.call_in("file.read", as_role(params.clone(), &role), None);
        assert!(r.get("error").is_none(), "{role}: {r}");
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "pw <redacted>\nfine\n",
            "{role}: {r}"
        );
        assert_eq!(ok(&r)["redactions"], 1, "{role}: {r}");
    }
}

/// An op on a container scrubs with its project's own set, which is the
/// project's own `secrets/` and its ancestors': a value there is scrubbed
/// from `docker.exec` output, and a sub-project's `secrets/` is not read, so
/// an entry there that cannot be read does not refuse the exec.
#[test]
fn docker_exec_scrubs_own_secrets_and_ignores_a_sub_projects() {
    let Some(fx) = Fx::new() else { return };
    put_scrub_secrets(&fx);
    put(&fx, "web/.hlctrl.yaml", "discover: {}\n");
    put(&fx, "web/sub/compose.yml", "services: {}\n");
    put(&fx, "web/sub/secrets/token", "sub-token-abcdef\n");
    std::fs::write(fx.path("fx/leak.out"), "t tok-abcdef-123456\n").unwrap();
    let exec = || {
        fx.call_in(
            "docker.exec",
            json!({"container": "web-1", "argv": ["leak"]}),
            None,
        )
    };
    let (out, _, r) = exec();
    assert!(r.get("error").is_none(), "{r}");
    assert_eq!(String::from_utf8(out).unwrap(), "t <redacted>\n");
    std::os::unix::fs::symlink("/etc/hostname", fx.path("apps/web/sub/secrets/link")).unwrap();
    let (out, _, r) = exec();
    assert!(r.get("error").is_none(), "{r}");
    assert_eq!(String::from_utf8(out).unwrap(), "t <redacted>\n");
}

/// The node-wide set skips a project that would take it past the byte cap
/// and says it is incomplete, instead of failing every read that needs it.
#[test]
fn the_node_set_skips_a_project_past_the_cap() {
    let Some(fx) = Fx::new() else { return };
    std::fs::create_dir_all(fx.path("apps/big/secrets/sub")).unwrap();
    std::fs::write(
        fx.path("apps/big/compose.yml"),
        "services:\n  b:\n    image: x\n",
    )
    .unwrap();
    for i in 0..17u8 {
        let body = vec![b'a' + i; 1 << 20];
        std::fs::write(fx.path(&format!("apps/big/secrets/sub/blob{i}")), body).unwrap();
    }
    std::fs::create_dir(fx.path("apps/web/secrets")).unwrap();
    std::fs::write(fx.path("apps/web/secrets/token"), "tok-abcdef-123456\n").unwrap();
    let r = fx.call("secret.scrub", json!({"lines": ["a tok-abcdef-123456 b"]}));
    let res = ok(&r);
    assert_eq!(res["lines"], json!(["a <redacted> b"]), "{r}");
    assert_eq!(res["scrub_incomplete"], true, "{r}");
}

// ---------------------------------------------------------------------------
// docker.networks / docker.volumes / docker.container_labels
// ---------------------------------------------------------------------------

/// `networks.out`: `net-web` (project web, two members) and the default
/// bridge (no labels, no members).
fn networks_fixture(fx: &Fx) {
    std::fs::write(fx.path("fx/network_ls.out"), "\"net-web\"\n\"bridge\"\n").unwrap();
    std::fs::write(
        fx.path("fx/networks.out"),
        concat!(
            r#"{"name":"net-web","id":"n1","driver":"bridge","internal":true,"ipam":[{"Subnet":"172.20.0.0/16","Gateway":"172.20.0.1"}],"labels":{"com.docker.compose.project":"web"},"containers":{"c2":{"Name":"web-2","IPv4Address":""},"c1":{"Name":"web-1","IPv4Address":"172.20.0.2/16"}}}"#,
            "\n",
            r#"{"name":"bridge","id":"n0","driver":"bridge","internal":false,"ipam":null,"labels":{},"containers":{}}"#,
            "\n"
        ),
    )
    .unwrap();
}

#[test]
fn docker_networks_lists_every_network_with_its_members() {
    let Some(fx) = Fx::new() else { return };
    networks_fixture(&fx);
    let r = fx.call("docker.networks", json!({}));
    let res = ok(&r);
    assert_eq!(res["truncated"], false);
    let web = &res["networks"][0];
    assert_eq!(web["name"], "net-web");
    assert_eq!(web["internal"], true);
    assert_eq!(web["subnets"], json!(["172.20.0.0/16"]));
    assert_eq!(web["labels"]["com.docker.compose.project"], "web");
    assert_eq!(
        web["members"],
        json!([{"container": "web-1", "ipv4": "172.20.0.2/16"}, {"container": "web-2"}])
    );
    assert_eq!(res["networks"][1]["members"], json!([]));
    assert_eq!(
        fx.last().argv,
        [
            "network",
            "inspect",
            "--format",
            parse::NETWORKS_FORMAT,
            "--",
            "net-web",
            "bridge"
        ]
    );
}

#[test]
fn docker_networks_is_the_admins() {
    let Some(fx) = Fx::new() else { return };
    networks_fixture(&fx);
    let r = fx.call_as("docker.networks", json!({}), &tenant(&["web"], false));
    assert_eq!(err_kind(&r), "denied");
    assert_eq!(r["error"]["data"]["rule"], "tenant_scope");
    assert!(fx.runs().is_empty(), "nothing ran");
}

#[test]
fn docker_networks_caps_the_list_and_the_members() {
    let rows = (0..3)
        .map(|i| {
            format!(
                r#"{{"name":"n{i}","id":"{i}","driver":"bridge","internal":false,"ipam":[],"labels":null,"containers":{{"a":{{"Name":"x","IPv4Address":""}},"b":{{"Name":"y","IPv4Address":""}}}}}}"#
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let parsed = parse::networks(rows.as_bytes(), 1).unwrap();
    assert_eq!(parsed.len(), 3);
    assert!(
        parsed
            .iter()
            .all(|n| n.members.len() == 1 && n.members_truncated)
    );
    assert_eq!(parsed[0].members[0].container, "x");
}

#[test]
fn docker_volumes_lists_a_projects_volumes_by_label() {
    let Some(fx) = Fx::new() else { return };
    std::fs::write(fx.path("fx/volume_ls.out"), "\"web_data\"\n\"other\"\n").unwrap();
    std::fs::write(
        fx.path("fx/volume_inspect.out"),
        concat!(
            r#"{"name":"web_data","driver":"local","options":null,"labels":{"com.docker.compose.project":"web"}}"#,
            "\n",
            r#"{"name":"other","driver":"local","options":null,"labels":{"com.docker.compose.project":"other"}}"#,
            "\n"
        ),
    )
    .unwrap();
    let r = fx.call("docker.volumes", json!({"project": "web"}));
    assert_eq!(
        ok(&r)["volumes"],
        json!([{"name": "web_data", "driver": "local"}]),
        "a row labelled for another project is never reported"
    );
    let runs = fx.runs();
    assert_eq!(
        runs[0].argv,
        [
            "volume",
            "ls",
            "--filter",
            "label=com.docker.compose.project=web",
            "--format",
            parse::VOLUME_LS_FORMAT
        ]
    );
    assert_eq!(
        runs[1].argv[..4],
        [
            "volume",
            "inspect",
            "--format",
            parse::VOLUME_INSPECT_FORMAT
        ]
    );
    assert_eq!(runs[1].argv[4..], ["--", "web_data", "other"]);

    let r = fx.call_as(
        "docker.volumes",
        json!({"project": "web"}),
        &tenant(&["other"], false),
    );
    assert_eq!(err_kind(&r), "denied");
    assert_eq!(r["error"]["data"]["rule"], "tenant_scope");
    let r = fx.call_as(
        "docker.volumes",
        json!({"project": "web"}),
        &tenant(&["web"], false),
    );
    assert!(r.get("error").is_none(), "{r}");
    let r = fx.call("docker.volumes", json!({"project": "-x"}));
    assert_eq!(err_kind(&r), "schema");
}

fn labels_fixture(fx: &Fx) {
    std::fs::write(
        fx.path("fx/labels_ps.out"),
        format!(
            concat!(
                r#"{{"id":"{a}","names":"web-1","traefik_enable":"true","traefik_docker_network":"net-rp-web","compose_project":"web","compose_service":"web","compose_config_hash":"h1"}}"#,
                "\n",
                r#"{{"id":"{b}","names":"priv-1","traefik_enable":"","traefik_docker_network":"","compose_project":"","compose_service":"","compose_config_hash":""}}"#,
                "\n"
            ),
            a = id('a'),
            b = id('b')
        ),
    )
    .unwrap();
}

#[test]
fn docker_container_labels_reads_only_the_labels_asked_for() {
    let Some(fx) = Fx::new() else { return };
    labels_fixture(&fx);
    let r = fx.call(
        "docker.container_labels",
        json!({"keys": ["traefik.enable", "traefik.docker.network"]}),
    );
    let res = ok(&r);
    assert_eq!(
        res["containers"][0]["values"],
        json!({"traefik.enable": "true", "traefik.docker.network": "net-rp-web"})
    );
    assert_eq!(res["containers"][0]["container"], "web-1");
    assert_eq!(res["containers"][1]["values"], json!({}));
    assert_eq!(
        fx.last().argv,
        ["ps", "--no-trunc", "--format", parse::LABELS_FORMAT]
    );

    // A project's containers: docker filters, and the label is checked again.
    let r = fx.call(
        "docker.container_labels",
        json!({"keys": ["com.docker.compose.config-hash"], "project": "web", "include_stopped": true}),
    );
    assert_eq!(
        ok(&r)["containers"],
        json!([{"container": "web-1", "id": id('a'), "values": {"com.docker.compose.config-hash": "h1"}}])
    );
    assert_eq!(
        fx.last().argv,
        [
            "ps",
            "-a",
            "--filter",
            "label=com.docker.compose.project=web",
            "--no-trunc",
            "--format",
            parse::LABELS_FORMAT
        ]
    );
}

#[test]
fn docker_container_labels_refuses_other_labels_and_scopes_a_tenant() {
    let Some(fx) = Fx::new() else { return };
    labels_fixture(&fx);
    for keys in [
        json!([]),
        json!(["com.example.secret"]),
        json!(["traefik.enable", "traefik.enable"]),
    ] {
        let r = fx.call("docker.container_labels", json!({"keys": keys}));
        assert_eq!(err_kind(&r), "schema", "{keys}");
    }
    let keys = json!(["traefik.enable"]);
    let r = fx.call_as(
        "docker.container_labels",
        json!({"keys": keys}),
        &tenant(&["web"], false),
    );
    assert_eq!(r["error"]["data"]["rule"], "tenant_scope");
    let r = fx.call_as(
        "docker.container_labels",
        json!({"keys": keys, "project": "other"}),
        &tenant(&["web"], false),
    );
    assert_eq!(r["error"]["data"]["rule"], "tenant_scope");
    fx.clear_log();
    let r = fx.call_as(
        "docker.container_labels",
        json!({"keys": keys, "project": "web"}),
        &tenant(&["web"], false),
    );
    assert_eq!(ok(&r)["containers"][0]["container"], "web-1");
}

// ---------------------------------------------------------------------------
// docker.network_remove
// ---------------------------------------------------------------------------

/// `net-old` (project `web`, `members` attached) and `net-free` (no
/// label, nothing attached), both with 64-hex ids.
fn removable_fixture(fx: &Fx, members: &str) {
    std::fs::write(fx.path("fx/network_ls.out"), "\"net-old\"\n\"net-free\"\n").unwrap();
    std::fs::write(
        fx.path("fx/networks.out"),
        format!(
            concat!(
                r#"{{"name":"net-old","id":"{a}","driver":"bridge","internal":true,"ipam":[],"labels":{{"com.docker.compose.project":"web"}},"containers":{{{members}}}}}"#,
                "\n",
                r#"{{"name":"net-free","id":"{b}","driver":"bridge","internal":false,"ipam":[],"labels":null,"containers":{{}}}}"#,
                "\n"
            ),
            a = id('c'),
            b = id('d'),
            members = members,
        ),
    )
    .unwrap();
}

fn rm_runs(fx: &Fx) -> Vec<Run> {
    fx.runs()
        .into_iter()
        .filter(|r| r.argv.get(1).map(String::as_str) == Some("rm"))
        .collect()
}

#[test]
fn network_remove_removes_a_resolved_network_by_its_id() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    removable_fixture(&fx, "");
    let r = fx.call(
        "docker.network_remove",
        json!({"name": "net-old", "expect_project": "web"}),
    );
    assert_eq!(
        ok(&r),
        &json!({"name": "net-old", "id": id('c'), "project": "web"})
    );
    let rm = rm_runs(&fx);
    assert_eq!(rm.len(), 1);
    assert_eq!(rm[0].argv, ["network", "rm", "--", &id('c')]);
}

#[test]
fn network_remove_refuses_builtins_unknown_names_and_attached_networks() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    removable_fixture(&fx, r#""c1":{"Name":"web-1","IPv4Address":""}"#);
    for builtin in ["bridge", "host", "none", "ingress", "docker_gwbridge"] {
        let r = fx.call("docker.network_remove", json!({"name": builtin}));
        assert_eq!(r["error"]["data"]["rule"], "builtin_network", "{builtin}");
    }
    assert!(
        fx.runs().is_empty(),
        "a built-in is refused before docker runs"
    );

    let r = fx.call("docker.network_remove", json!({"name": "net-gone"}));
    assert_eq!(err_kind(&r), "not_found");
    for bad in ["net-*", "-x", ""] {
        let r = fx.call("docker.network_remove", json!({"name": bad}));
        assert_eq!(err_kind(&r), "schema", "{bad}");
    }

    let r = fx.call("docker.network_remove", json!({"name": "net-old"}));
    assert_eq!(err_kind(&r), "conflict");
    assert_eq!(r["error"]["data"]["reason"], "in_use");
    assert_eq!(r["error"]["data"]["containers"], json!(["web-1"]));

    let r = fx.call(
        "docker.network_remove",
        json!({"name": "net-old", "expect_project": "other"}),
    );
    assert_eq!(r["error"]["data"]["reason"], "project_mismatch");
    let r = fx.call(
        "docker.network_remove",
        json!({"name": "net-free", "expect_project": "web"}),
    );
    assert_eq!(r["error"]["data"]["reason"], "project_mismatch");
    assert!(rm_runs(&fx).is_empty(), "nothing was removed");
}

#[test]
fn network_remove_scopes_a_tenant_to_its_projects_networks() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    removable_fixture(&fx, "");
    for name in ["net-old", "net-free"] {
        let r = fx.call_as(
            "docker.network_remove",
            json!({"name": name}),
            &tenant(&["other"], false),
        );
        assert_eq!(r["error"]["data"]["rule"], "tenant_scope", "{name}");
    }
    assert!(rm_runs(&fx).is_empty());
    let r = fx.call_as(
        "docker.network_remove",
        json!({"name": "net-old"}),
        &tenant(&["web"], false),
    );
    assert_eq!(ok(&r)["id"], id('c'));
}

#[test]
fn network_remove_reports_endpoints_docker_found() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    removable_fixture(&fx, "");
    std::fs::write(fx.path("fx/network_rm.fail"), "").unwrap();
    let r = fx.call("docker.network_remove", json!({"name": "net-free"}));
    assert_eq!(err_kind(&r), "conflict");
    assert_eq!(r["error"]["data"]["reason"], "in_use");
}

// ---------------------------------------------------------------------------
// docker.volume_ls / docker.volume_remove
// ---------------------------------------------------------------------------

/// Volumes: `web_data` (project web, mounted by a running container, with a
/// bind mount beside it), `web_old` (project web, mounted by a stopped
/// container only), `web_free` (project web, unreferenced) and `loose` (no
/// labels, unreferenced). A bind mount of a path named like a volume does
/// not count as a reference.
fn volume_fixture(fx: &Fx) {
    std::fs::write(
        fx.path("fx/volume_ls.out"),
        "\"web_data\"\n\"web_old\"\n\"web_free\"\n\"loose\"\n",
    )
    .unwrap();
    let vol = |n: &str, labels: &str| {
        format!(r#"{{"name":"{n}","driver":"local","options":null,"labels":{labels}}}"#) + "\n"
    };
    std::fs::write(
        fx.path("fx/volume_inspect.out"),
        vol(
            "web_data",
            r#"{"com.docker.compose.project":"web","com.docker.compose.volume":"data"}"#,
        ) + &vol("web_old", r#"{"com.docker.compose.project":"web"}"#)
            + &vol("web_free", r#"{"com.docker.compose.project":"web"}"#)
            + &vol("loose", "null"),
    )
    .unwrap();
    std::fs::write(
        fx.path("fx/volume_ps.out"),
        concat!(
            r#"{"names":"web-1","state":"running","mounts":"web_data,/srv/loose"}"#,
            "\n",
            r#"{"names":"web-old-1","state":"exited","mounts":"web_old"}"#,
            "\n"
        ),
    )
    .unwrap();
}

#[test]
fn volume_ls_reports_labels_users_and_orphans() {
    let Some(fx) = Fx::new() else { return };
    volume_fixture(&fx);
    let r = fx.call("docker.volume_ls", json!({}));
    let v = &ok(&r)["volumes"];
    assert_eq!(v.as_array().unwrap().len(), 4, "{r}");
    assert_eq!(v[0]["name"], "web_data");
    assert_eq!(v[0]["project"], "web");
    assert_eq!(v[0]["compose_volume"], "data");
    assert_eq!(
        v[0]["containers"],
        json!([{"container": "web-1", "running": true}])
    );
    assert_eq!(v[0]["orphan"], false);
    assert_eq!(
        v[1]["containers"],
        json!([{"container": "web-old-1", "running": false}])
    );
    assert_eq!(v[1]["orphan"], false, "a stopped container still holds it");
    assert_eq!(v[2]["orphan"], true);
    assert_eq!(v[3]["orphan"], true, "a bind path is not a volume mount");
    assert!(v[3].get("project").is_none());
    assert!(v[0].get("size").is_none());
    // Read-only, argv from static fragments after the closed set of flags.
    let argvs: Vec<Vec<String>> = fx.runs().into_iter().map(|r| r.argv).collect();
    assert_eq!(argvs[0][..2], ["volume", "ls"]);
    assert_eq!(argvs[1][..2], ["volume", "inspect"]);
    assert_eq!(argvs[2][..3], ["ps", "-a", "--no-trunc"]);
    assert_eq!(argvs.len(), 3, "no size without include_size");
    assert!(
        argvs
            .iter()
            .all(|a| a.get(1).map(String::as_str) != Some("rm"))
    );
}

#[test]
fn volume_ls_sizes_are_best_effort_and_the_admins() {
    let Some(fx) = Fx::new() else { return };
    volume_fixture(&fx);
    std::fs::write(
        fx.path("fx/df_v.out"),
        r#"{"Volumes":[{"Name":"web_data","Size":"1.5GB"}]}"#,
    )
    .unwrap();
    let r = fx.call("docker.volume_ls", json!({"include_size": true}));
    assert_eq!(ok(&r)["volumes"][0]["size"], "1.5GB", "{r}");
    assert!(ok(&r)["volumes"][1].get("size").is_none());
    assert!(
        fx.runs()
            .iter()
            .any(|r| r.argv == ["system", "df", "-v", "--format", "json"])
    );
    // A size docker does not report in this shape is no error.
    std::fs::write(fx.path("fx/df_v.out"), "not json\n").unwrap();
    let r = fx.call("docker.volume_ls", json!({"include_size": true}));
    assert!(ok(&r)["volumes"][0].get("size").is_none(), "{r}");

    let r = fx.call_as("docker.volume_ls", json!({}), &tenant(&["web"], false));
    assert_eq!(r["error"]["data"]["rule"], "tenant_scope");
}

#[test]
fn volume_remove_removes_an_orphan_by_the_listed_name() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    volume_fixture(&fx);
    let r = fx.call(
        "docker.volume_remove",
        json!({"name": "web_free", "expect_project": "web"}),
    );
    assert_eq!(ok(&r), &json!({"name": "web_free", "project": "web"}));
    let rm = rm_runs(&fx);
    assert_eq!(rm.len(), 1);
    assert_eq!(rm[0].argv, ["volume", "rm", "--", "web_free"]);
    // An unlabelled volume is the admin's to remove.
    let r = fx.call("docker.volume_remove", json!({"name": "loose"}));
    assert_eq!(ok(&r), &json!({"name": "loose"}));
}

#[test]
fn volume_remove_refuses_a_referenced_volume_running_or_stopped() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    volume_fixture(&fx);
    let r = fx.call("docker.volume_remove", json!({"name": "web_data"}));
    assert_eq!(err_kind(&r), "conflict");
    assert_eq!(r["error"]["data"]["reason"], "in_use");
    assert_eq!(r["error"]["data"]["containers"], json!(["web-1"]));
    assert_eq!(r["error"]["data"]["running"], json!(["web-1"]));
    let r = fx.call("docker.volume_remove", json!({"name": "web_old"}));
    assert_eq!(r["error"]["data"]["reason"], "in_use");
    assert_eq!(r["error"]["data"]["running"], json!([]));
    // No force flag exists.
    let r = fx.call(
        "docker.volume_remove",
        json!({"name": "web_data", "force": true}),
    );
    assert_eq!(err_kind(&r), "schema");
    assert!(rm_runs(&fx).is_empty(), "nothing was removed");
}

#[test]
fn volume_remove_checks_names_and_projects() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    volume_fixture(&fx);
    let r = fx.call("docker.volume_remove", json!({"name": "gone"}));
    assert_eq!(err_kind(&r), "not_found");
    for bad in ["web_*", "-x", "", "a/b"] {
        let r = fx.call("docker.volume_remove", json!({"name": bad}));
        assert_eq!(err_kind(&r), "schema", "{bad}");
    }
    for (name, expect) in [("web_free", "other"), ("loose", "web")] {
        let r = fx.call(
            "docker.volume_remove",
            json!({"name": name, "expect_project": expect}),
        );
        assert_eq!(err_kind(&r), "conflict", "{name}");
        assert_eq!(r["error"]["data"]["reason"], "project_mismatch", "{name}");
    }
    assert!(rm_runs(&fx).is_empty());
}

#[test]
fn volume_remove_scopes_a_tenant_to_its_projects_volumes() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    volume_fixture(&fx);
    for name in ["web_free", "loose"] {
        let r = fx.call_as(
            "docker.volume_remove",
            json!({"name": name}),
            &tenant(&["other"], false),
        );
        assert_eq!(r["error"]["data"]["rule"], "tenant_scope", "{name}");
    }
    // An unlabelled volume belongs to no project a tenant holds.
    let r = fx.call_as(
        "docker.volume_remove",
        json!({"name": "loose"}),
        &tenant(&["web"], false),
    );
    assert_eq!(r["error"]["data"]["rule"], "tenant_scope");
    assert!(rm_runs(&fx).is_empty());
    let r = fx.call_as(
        "docker.volume_remove",
        json!({"name": "web_free"}),
        &tenant(&["web"], false),
    );
    assert_eq!(ok(&r)["name"], "web_free");
}

#[test]
fn volume_remove_reports_a_reference_docker_found() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    volume_fixture(&fx);
    std::fs::write(fx.path("fx/volume_rm.fail"), "").unwrap();
    let r = fx.call("docker.volume_remove", json!({"name": "web_free"}));
    assert_eq!(err_kind(&r), "conflict");
    assert_eq!(r["error"]["data"]["reason"], "in_use");
}

// ---------------------------------------------------------------------------
// compose.drift
// ---------------------------------------------------------------------------

/// Each container against the current render: current by its hash
/// (whatever image reference it was created from), stale, or of a service
/// the render no longer has; a rendered service without a container is
/// listed. Nothing runs but reads.
#[test]
fn compose_drift_classifies_each_container() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    std::fs::write(fx.path("fx/hashes.out"), "web 1111\napi 2222\ndb 3333\n").unwrap();
    let digest = format!("nginx@sha256:{}", "e".repeat(64));
    let row = |names: &str, svc: &str, image: &str, hash: &str, oneoff: &str| {
        format!(
            r#"{{"names":"{names}","image":"{image}","service":"{svc}","oneoff":"{oneoff}","config_hash":"{hash}"}}"#
        ) + "\n"
    };
    std::fs::write(
        fx.path("fx/hash_ps.out"),
        row("web-web-1", "web", "nginx", "1111", "False")
            + &row("web-api-1", "api", &digest, "2222", "False")
            + &row("web-api-2", "api", &digest, "9999", "False")
            + &row("web-old-1", "old", "nginx", "4444", "False")
            + &row("web-web-2", "web", "nginx", "0000", "False")
            + &row("web-web-run-1", "web", "nginx", "zzzz", "True"),
    )
    .unwrap();
    let r = fx.call("compose.drift", json!({"project": "web"}));
    assert_eq!(
        ok(&r),
        &json!({
            "containers": [
                {"service": "web", "container": "web-web-1", "status": "current"},
                {"service": "api", "container": "web-api-1", "status": "current"},
                {"service": "api", "container": "web-api-2", "status": "stale"},
                {"service": "old", "container": "web-old-1", "status": "orphan_service"},
                {"service": "web", "container": "web-web-2", "status": "stale"},
            ],
            "not_created": ["db"],
        }),
        "{r}"
    );
    assert!(!pulled_or_overrode(&fx));
    // Only reads ran: config, ps.
    for run in fx.runs() {
        let verb = run
            .argv
            .iter()
            .find(|a| !a.starts_with('-'))
            .cloned()
            .unwrap_or_default();
        assert!(matches!(verb.as_str(), "compose" | "ps"), "{:?}", run.argv);
        assert!(
            !run.argv.iter().any(|a| a == "up" || a == "pull"),
            "{:?}",
            run.argv
        );
    }
}

/// A service's hash is asked for by name (`config --hash <service>`), the
/// form that matches the label of a container `up` created; the all-services
/// form (`config --hash '*'`), which differs for a service with an
/// `env_file` or a `type: image` volume, is never run. #417.
#[test]
fn compose_drift_hashes_each_service_by_name() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    std::fs::write(fx.path("fx/hashes.out"), "web 1111\napi 2222\n").unwrap();
    // What `--hash '*'` would answer: not the labels' hashes.
    std::fs::write(fx.path("fx/hashes_all.out"), "web 8888\napi 9999\n").unwrap();
    let row = |svc: &str, hash: &str| {
        format!(
            r#"{{"names":"web-{svc}-1","image":"nginx","service":"{svc}","oneoff":"False","config_hash":"{hash}"}}"#
        ) + "\n"
    };
    std::fs::write(
        fx.path("fx/hash_ps.out"),
        row("web", "1111") + &row("api", "2222"),
    )
    .unwrap();
    let r = fx.call("compose.drift", json!({"project": "web"}));
    assert_eq!(
        ok(&r),
        &json!({
            "containers": [
                {"service": "web", "container": "web-web-1", "status": "current"},
                {"service": "api", "container": "web-api-1", "status": "current"},
            ],
            "not_created": [],
        }),
        "{r}"
    );
    let hashed: Vec<Vec<String>> = fx
        .runs()
        .into_iter()
        .map(|r| r.argv)
        .filter(|a| a.iter().any(|x| x == "--hash"))
        .collect();
    assert_eq!(hashed.len(), 2, "{hashed:?}");
    assert!(
        hashed.iter().all(|a| !a.iter().any(|x| x == "*")),
        "{hashed:?}"
    );
}

#[test]
fn compose_drift_is_scoped_to_a_tenants_projects() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.call_as(
        "compose.drift",
        json!({"project": "web"}),
        &tenant(&["other"], false),
    );
    assert_eq!(r["error"]["data"]["rule"], "tenant_scope");
    assert!(fx.runs().is_empty());
    let r = fx.call_as(
        "compose.drift",
        json!({"project": "web"}),
        &tenant(&["web"], false),
    );
    assert!(r.get("error").is_none(), "{r}");
}

// ---------------------------------------------------------------------------
// docker.container_remove
// ---------------------------------------------------------------------------

/// A job container's name: project `web`, service `web`, 16 lowercase hex.
const JOB: &str = "web-web-job-0123456789abcdef";

/// A running job container of the same service.
const JOB_RUN: &str = "web-web-job-0000000000000000";

/// Containers for `docker.container_remove`, and the project's rendered
/// services (`web 1111`): `web` is still in the config, `old` is not.
///
/// - `web-web-1` (running): service `web`, still rendered;
/// - `web-old-1` (stopped): service `old`, gone from the config;
/// - [`JOB`] (stopped) and [`JOB_RUN`] (running): one-offs of service `web`;
/// - `web-web-job-0123456789ABCDEF`: a name that only looks like a job;
/// - `web-old-job-0123456789abcdef`: the job name of another service;
/// - `loose-1`: no compose labels at all.
fn container_remove_fixture(fx: &Fx) {
    let row = |i: char, name: &str, state: &str, project: &str, service: &str| {
        format!(
            r#"{{"id":"{i64}","names":"{name}","state":"{state}","status":"Up","image":"nginx","ports":"","project":"{project}","service":"{service}","working_dir":"","config_files":""}}"#,
            i64 = id(i)
        ) + "\n"
    };
    std::fs::write(
        fx.path("fx/ps.out"),
        row('a', "web-web-1", "running", "web", "web")
            + &row('c', "web-old-1", "exited", "web", "old")
            + &row('d', JOB, "exited", "web", "web")
            + &row('e', JOB_RUN, "running", "web", "web")
            + &row('f', "web-web-job-0123456789ABCDEF", "exited", "web", "web")
            + &row('9', "web-old-job-0123456789abcdef", "exited", "web", "web")
            + &row('7', "loose-1", "exited", "", ""),
    )
    .unwrap();
    std::fs::write(fx.path("fx/hashes.out"), "web 1111\n").unwrap();
}

/// The inspect of a container whose `com.docker.compose.oneoff` label is
/// `oneoff` (absent when empty).
fn oneoff_inspect(fx: &Fx, oneoff: &str) {
    let mut line = json!({
        "id": id('d'),
        "name": format!("/{JOB}"),
        "image": "sha256:1",
        "config_image": "nginx",
        "state": "exited",
        "pid": 0,
        "privileged": false,
        "pid_mode": "",
        "network_mode": "bridge",
        "cap_add": Value::Null,
        "devices": Value::Null,
        "mounts": [],
        "labels": {
            "com.docker.compose.project": "web",
            "com.docker.compose.service": "web",
        }
    });
    if !oneoff.is_empty() {
        line["labels"]
            .as_object_mut()
            .unwrap()
            .insert(ONEOFF_LABEL.to_string(), json!(oneoff));
    }
    std::fs::write(fx.path("fx/inspect.out"), format!("{line}\n")).unwrap();
}

/// The `docker rm` and `docker stop` runs, in the order docker ran them.
fn container_runs(fx: &Fx) -> Vec<Run> {
    fx.runs()
        .into_iter()
        .filter(|r| {
            matches!(
                r.argv.first().map(String::as_str),
                Some("rm") | Some("stop")
            )
        })
        .collect()
}

/// The argv of every `docker rm` and `docker stop`, as one list for asserting.
fn container_argv(fx: &Fx) -> Vec<Vec<String>> {
    container_runs(fx).into_iter().map(|r| r.argv).collect()
}

#[test]
fn container_remove_removes_an_orphan_by_its_resolved_id() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    container_remove_fixture(&fx);
    let r = fx.call(
        "docker.container_remove",
        json!({"container": "web-old-1", "kind": "orphan"}),
    );
    assert_eq!(
        ok(&r),
        &json!({
            "container": "web-old-1",
            "id": id('c'),
            "project": "web",
            "service": "old",
            "removed": true,
        }),
        "{r}"
    );
    // The id the helper resolved, and nothing else: no force, no volumes.
    assert_eq!(container_argv(&fx), vec![strs(&["rm", "--", &id('c')])]);
}

#[test]
fn container_remove_refuses_a_service_the_config_still_renders() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    container_remove_fixture(&fx);
    // `web` is in the render, so its container is the project's own.
    let r = fx.call(
        "docker.container_remove",
        json!({"container": "web-web-1", "kind": "orphan"}),
    );
    assert_eq!(err_kind(&r), "conflict", "{r}");
    assert_eq!(r["error"]["data"]["reason"], "not_orphan");
    assert_eq!(r["error"]["data"]["target"], "web-web-1");
    // A container with no compose labels belongs to no project's config.
    let r = fx.call(
        "docker.container_remove",
        json!({"container": "loose-1", "kind": "orphan"}),
    );
    assert_eq!(r["error"]["data"]["reason"], "not_orphan");
    assert!(container_runs(&fx).is_empty(), "nothing was removed");
}

#[test]
fn container_remove_removes_a_finished_job() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    container_remove_fixture(&fx);
    oneoff_inspect(&fx, "True");
    let r = fx.call(
        "docker.container_remove",
        json!({"container": JOB, "kind": "job"}),
    );
    assert_eq!(
        ok(&r),
        &json!({
            "container": JOB,
            "id": id('d'),
            "project": "web",
            "service": "web",
            "removed": true,
        }),
        "{r}"
    );
    assert_eq!(container_argv(&fx), vec![strs(&["rm", "--", &id('d')])]);
}

#[test]
fn container_remove_refuses_what_is_not_a_job() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    container_remove_fixture(&fx);
    // A plain container of the project: docker does not call it a one-off.
    oneoff_inspect(&fx, "False");
    let r = fx.call(
        "docker.container_remove",
        json!({"container": "web-web-1", "kind": "job"}),
    );
    assert_eq!(err_kind(&r), "conflict", "{r}");
    assert_eq!(r["error"]["data"]["reason"], "not_a_job");
    // A one-off whose name is not the job name of its own service.
    oneoff_inspect(&fx, "True");
    for name in [
        "web-web-job-0123456789ABCDEF",
        "web-old-job-0123456789abcdef",
        "web-web-1",
        "loose-1",
    ] {
        let r = fx.call(
            "docker.container_remove",
            json!({"container": name, "kind": "job"}),
        );
        assert_eq!(r["error"]["data"]["reason"], "not_a_job", "{name}");
    }
    // The name is the job name, but docker does not call it a one-off.
    oneoff_inspect(&fx, "False");
    let r = fx.call(
        "docker.container_remove",
        json!({"container": JOB, "kind": "job"}),
    );
    assert_eq!(r["error"]["data"]["reason"], "not_a_job");
    // No label at all.
    oneoff_inspect(&fx, "");
    let r = fx.call(
        "docker.container_remove",
        json!({"container": JOB, "kind": "job"}),
    );
    assert_eq!(r["error"]["data"]["reason"], "not_a_job");
    assert!(container_runs(&fx).is_empty(), "nothing was removed");
}

#[test]
fn container_remove_refuses_a_running_container_without_stop() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    container_remove_fixture(&fx);
    oneoff_inspect(&fx, "True");
    let r = fx.call(
        "docker.container_remove",
        json!({"container": JOB_RUN, "kind": "job"}),
    );
    assert_eq!(err_kind(&r), "conflict", "{r}");
    assert_eq!(r["error"]["data"]["reason"], "running");
    assert_eq!(r["error"]["data"]["target"], JOB_RUN);
    assert!(container_runs(&fx).is_empty(), "nothing was removed");
}

#[test]
fn container_remove_stops_a_running_container_before_removing_it() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    container_remove_fixture(&fx);
    oneoff_inspect(&fx, "True");
    let r = fx.call(
        "docker.container_remove",
        json!({"container": JOB_RUN, "kind": "job", "stop": true}),
    );
    assert_eq!(ok(&r)["removed"], true, "{r}");
    assert_eq!(
        container_argv(&fx),
        vec![
            strs(&["stop", "-t", "10", "--", &id('e')]),
            strs(&["rm", "--", &id('e')]),
        ]
    );
}

#[test]
fn container_remove_reports_a_failed_stop_and_removes_nothing() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    container_remove_fixture(&fx);
    oneoff_inspect(&fx, "True");
    std::fs::write(fx.path("fx/stop.fail"), "").unwrap();
    let r = fx.call(
        "docker.container_remove",
        json!({"container": JOB_RUN, "kind": "job", "stop": true}),
    );
    assert_eq!(err_kind(&r), "command_failed", "{r}");
    assert_eq!(
        container_argv(&fx),
        vec![strs(&["stop", "-t", "10", "--", &id('e')])]
    );
}

#[test]
fn container_remove_reports_a_failed_removal() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    container_remove_fixture(&fx);
    std::fs::write(fx.path("fx/rm.fail"), "").unwrap();
    let r = fx.call(
        "docker.container_remove",
        json!({"container": "web-old-1", "kind": "orphan"}),
    );
    assert_eq!(err_kind(&r), "command_failed", "{r}");
    assert_eq!(container_argv(&fx), vec![strs(&["rm", "--", &id('c')])]);
}

#[test]
fn container_remove_checks_the_container_and_its_params() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    container_remove_fixture(&fx);
    let r = fx.call(
        "docker.container_remove",
        json!({"container": "gone", "kind": "orphan"}),
    );
    assert_eq!(err_kind(&r), "not_found", "{r}");
    // The newtype refuses what docker would not name, before docker runs.
    for bad in ["web_*", "web/../x", "-x", "", "web web", "web?1"] {
        let r = fx.call(
            "docker.container_remove",
            json!({"container": bad, "kind": "orphan"}),
        );
        assert_eq!(err_kind(&r), "schema", "{bad}");
    }
    // A kind outside the closed set, and an unknown member, are schema.
    for params in [
        json!({"container": "web-old-1", "kind": "whatever"}),
        json!({"container": "web-old-1", "kind": "orphan", "force": true}),
        json!({"container": "web-old-1"}),
    ] {
        let r = fx.call("docker.container_remove", params.clone());
        assert_eq!(err_kind(&r), "schema", "{params}");
    }
    assert!(container_runs(&fx).is_empty(), "nothing was removed");
}

#[test]
fn container_remove_scopes_a_tenant_to_its_projects_containers() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    container_remove_fixture(&fx);
    for name in ["web-old-1", "loose-1"] {
        let r = fx.call_as(
            "docker.container_remove",
            json!({"container": name, "kind": "orphan"}),
            &tenant(&["other"], false),
        );
        assert_eq!(r["error"]["data"]["rule"], "tenant_scope", "{name}");
    }
    assert!(container_runs(&fx).is_empty(), "nothing was removed");
    let r = fx.call_as(
        "docker.container_remove",
        json!({"container": "web-old-1", "kind": "orphan"}),
        &tenant(&["web"], false),
    );
    assert_eq!(ok(&r)["removed"], true, "{r}");
}

// ---------------------------------------------------------------------------
// docker.copy_in
// ---------------------------------------------------------------------------

use crate::docker::tar;
use crate::proto::stream::Sha256Hex;

/// The file every copy-in test uploads: distinctive bytes that must never
/// reach an error, the argv log, or a result.
const COPY_BODY: &[u8] = b"PAYLOAD-9d4f2c-copy-in\n";

/// The digest of `bytes`, as the params and the result spell it.
fn digest(bytes: &[u8]) -> String {
    Sha256Hex::of(bytes).to_string()
}

/// Containers for `docker.copy_in`: `web-1` and `halted-1` in project `web`,
/// `priv-1` in `web` and answered as privileged by `docker inspect`, `db-1`
/// in project `db`.
fn copy_fixture(fx: &Fx) {
    let row = |i: char, name: &str, state: &str, project: &str| {
        format!(
            r#"{{"id":"{i64}","names":"{name}","state":"{state}","status":"Up","image":"nginx","ports":"","project":"{project}","service":"web","working_dir":"","config_files":""}}"#,
            i64 = id(i)
        ) + "\n"
    };
    std::fs::write(
        fx.path("fx/ps.out"),
        row('a', "web-1", "running", "web")
            + &row('b', "priv-1", "running", "web")
            + &row('c', "db-1", "running", "db")
            + &row('d', "halted-1", "exited", "web"),
    )
    .unwrap();
}

/// The params of a copy-in of `body`: they declare the stream exactly, which
/// is what the op holds the bytes to.
fn copy_params(container: &str, path: &str, body: &[u8]) -> Value {
    json!({
        "container": container,
        "path": path,
        "size": body.len(),
        "sha256": digest(body),
    })
}

/// [`copy_params`] with further members (`overwrite`, `mode`, `uid`, `gid`).
fn copy_params_with(container: &str, path: &str, body: &[u8], extra: Value) -> Value {
    let mut p = copy_params(container, path, body);
    for (k, v) in extra.as_object().unwrap() {
        p[k] = v.clone();
    }
    p
}

/// One copy-in call: the params, then `body` as stream 0.
fn copy_in(fx: &Fx, params: Value, body: &[u8]) -> Value {
    fx.call_in("docker.copy_in", params, Some(body)).2
}

/// As [`copy_in`], as `role`.
fn copy_in_as(fx: &Fx, params: Value, role: &Value, body: &[u8]) -> Value {
    copy_in(fx, as_role(params, role), body)
}

/// The `docker cp` invocations, in the order docker ran them.
fn copy_argv(fx: &Fx) -> Vec<Vec<String>> {
    fx.runs()
        .into_iter()
        .filter(|r| r.argv.first().map(String::as_str) == Some("cp"))
        .map(|r| r.argv)
        .collect()
}

/// The probe, the write and the read-back of `path`, as the argv they are.
fn copy_cps(path: &str, id: &str) -> Vec<Vec<String>> {
    // The write goes to the directory that holds the path; a file at the root
    // of the container has `/` for one.
    let dir = path.rsplit_once('/').unwrap().0;
    let dir = if dir.is_empty() { "/" } else { dir };
    vec![
        strs(&["cp", "--", &format!("{id}:{path}"), "-"]),
        strs(&["cp", "--", "-", &format!("{id}:{dir}")]),
        strs(&["cp", "--", &format!("{id}:{path}"), "-"]),
    ]
}

/// The tar the fake docker serves for a path that already exists.
fn existing(fx: &Fx, archive: &[u8]) {
    std::fs::write(fx.path("fx/cp_out"), archive).unwrap();
}

/// The tar the fake docker serves once something has been written, whatever
/// was written: a container that did not keep the file.
fn read_back_differs(fx: &Fx, archive: &[u8]) {
    std::fs::write(fx.path("fx/cp_corrupt"), archive).unwrap();
}

/// The fake docker fails every read-back, having taken the write.
fn read_back_fails(fx: &Fx) {
    std::fs::write(fx.path("fx/cp_readfail"), "").unwrap();
}

/// The fake docker fails every write.
fn write_fails(fx: &Fx) {
    std::fs::write(fx.path("fx/cp.fail"), "").unwrap();
}

/// The fake docker fails every read, the probe's included, and does not say
/// the path is missing while it does.
fn every_read_fails(fx: &Fx) {
    std::fs::write(fx.path("fx/cp_readall"), "").unwrap();
}

/// The fake docker answers every read with success and no bytes at all.
fn read_returns_nothing(fx: &Fx) {
    std::fs::write(fx.path("fx/cp_silent"), "").unwrap();
}

/// The fake docker fails every read with `line`, so a test can put one of
/// docker's own wordings on the wire.
fn read_fails_with(fx: &Fx, line: &str) {
    std::fs::write(fx.path("fx/cp_absent"), format!("{line}\n")).unwrap();
}

/// The fake docker dribbles the probe's read: the first 256 bytes of
/// `archive` — less than a tar block, so no header yet — a pause, then the
/// rest in one read of a full pipe.
fn read_dribbles(fx: &Fx, archive: &[u8]) {
    std::fs::write(fx.path("fx/cp_out"), &archive[..256]).unwrap();
    std::fs::write(fx.path("fx/cp_tail"), &archive[256..]).unwrap();
}

/// The bytes the fake docker was fed on the write's stdin.
fn uploaded(fx: &Fx) -> Vec<u8> {
    std::fs::read(fx.path("fx/cp_in.bin")).expect("the write ran")
}

/// A one-block ustar header for `name` and `typeflag`, checksummed, and the
/// zero blocks that end the archive: what a tar of a directory or a link
/// starts with, whose payload is nothing.
fn header(name: &str, typeflag: u8) -> Vec<u8> {
    let mut b = [0u8; 512];
    b[..name.len()].copy_from_slice(name.as_bytes());
    b[100..108].copy_from_slice(b"0000644\0");
    b[108..116].copy_from_slice(b"0000000\0");
    b[116..124].copy_from_slice(b"0000000\0");
    b[124..136].copy_from_slice(b"00000000000\0");
    b[136..148].copy_from_slice(b"00000000000\0");
    b[156] = typeflag;
    b[257..262].copy_from_slice(b"ustar");
    b[263..265].copy_from_slice(b"00");
    b[148..156].copy_from_slice(b"        ");
    let sum: u32 = b.iter().map(|x| u32::from(*x)).sum();
    b[148..154].copy_from_slice(format!("{sum:06o}").as_bytes());
    b[154] = 0;
    b[155] = b' ';
    let mut out = b.to_vec();
    out.resize(3 * 512, 0);
    out
}

/// The archive of a regular file already in the container.
fn existing_file(name: &str, data: &[u8]) -> Vec<u8> {
    tar::write_one(name, data, 0o600, 0, 0, 0).unwrap()
}

#[test]
fn copy_in_writes_a_new_file_and_reads_it_back() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    copy_fixture(&fx);
    let r = copy_in(
        &fx,
        copy_params("web-1", "/etc/app.conf", COPY_BODY),
        COPY_BODY,
    );
    assert_eq!(
        ok(&r),
        &json!({
            "path": "/etc/app.conf",
            "size": COPY_BODY.len(),
            "sha256": digest(COPY_BODY),
            "verified": true,
            "replaced": false,
        }),
        "{r}"
    );
    // Probe, write, read back. Each names the id the helper resolved, never
    // the caller's name, and the write goes to the parent directory so the
    // member name the tar carries is the file's own.
    assert_eq!(copy_argv(&fx), copy_cps("/etc/app.conf", &id('a')));
}

#[test]
fn copy_in_replaces_a_regular_file_only_when_told_to() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    copy_fixture(&fx);
    existing(&fx, &existing_file("app.conf", b"what was there"));
    // Without `overwrite` the file stands, and nothing is written.
    let r = copy_in(
        &fx,
        copy_params("web-1", "/etc/app.conf", COPY_BODY),
        COPY_BODY,
    );
    assert_eq!(err_kind(&r), "conflict", "{r}");
    assert_eq!(r["error"]["data"]["reason"], "exists");
    assert_eq!(r["error"]["data"]["target"], "/etc/app.conf");
    assert_eq!(
        copy_argv(&fx),
        vec![strs(&[
            "cp",
            "--",
            &format!("{}:/etc/app.conf", id('a')),
            "-"
        ])],
        "the probe was all docker saw"
    );
    // With it, the file is replaced and the result says so.
    let r = copy_in(
        &fx,
        copy_params_with(
            "web-1",
            "/etc/app.conf",
            COPY_BODY,
            json!({"overwrite": true}),
        ),
        COPY_BODY,
    );
    assert_eq!(ok(&r)["replaced"], true, "{r}");
    assert_eq!(ok(&r)["verified"], true, "{r}");
    assert_eq!(copy_argv(&fx).len(), 4, "the second call wrote");
}

#[test]
fn copy_in_never_replaces_what_is_not_a_regular_file() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    copy_fixture(&fx);
    // A directory and a symlink are both "there, but not a file": the probe
    // reads one header and stops, and nothing is written over either.
    const DIR: u8 = b'5';
    const SYMLINK: u8 = b'2';
    for typeflag in [DIR, SYMLINK] {
        fx.clear_log();
        existing(&fx, &header("app.conf", typeflag));
        let r = copy_in(
            &fx,
            copy_params_with(
                "web-1",
                "/etc/app.conf",
                COPY_BODY,
                json!({"overwrite": true}),
            ),
            COPY_BODY,
        );
        assert_eq!(err_kind(&r), "conflict", "{r}");
        assert_eq!(r["error"]["data"]["reason"], "not_a_file");
        assert_eq!(
            copy_argv(&fx),
            vec![strs(&[
                "cp",
                "--",
                &format!("{}:/etc/app.conf", id('a')),
                "-"
            ])],
            "nothing was written over the entry"
        );
    }
}

#[test]
fn copy_in_probes_a_large_file_by_its_header_only() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    copy_fixture(&fx);
    // The probe needs one header, and the file behind it may be megabytes.
    // The fake docker prints the lot; the helper stops it at the header, so
    // the read neither runs to its cap nor holds the file in memory, and the
    // write goes ahead over the file the header described.
    let big = vec![b'x'; 256 * 1024];
    existing(&fx, &existing_file("app.conf", &big));
    let r = copy_in(
        &fx,
        copy_params_with(
            "web-1",
            "/etc/app.conf",
            COPY_BODY,
            json!({"overwrite": true}),
        ),
        COPY_BODY,
    );
    assert_eq!(ok(&r)["replaced"], true, "{r}");
    assert_eq!(ok(&r)["verified"], true, "{r}");
    assert_eq!(
        copy_argv(&fx).len(),
        3,
        "the probe, the write and the read-back"
    );
}

#[test]
fn copy_in_passes_on_what_docker_says_about_a_failing_probe() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    copy_fixture(&fx);
    // docker refused the read and said why, in its own words. They are the
    // error, not a guess that the path is missing, and nothing is written.
    every_read_fails(&fx);
    let r = copy_in(
        &fx,
        copy_params_with(
            "web-1",
            "/etc/app.conf",
            COPY_BODY,
            json!({"overwrite": true}),
        ),
        COPY_BODY,
    );
    assert_eq!(err_kind(&r), "command_failed", "{r}");
    assert_eq!(
        copy_argv(&fx),
        vec![strs(&[
            "cp",
            "--",
            &format!("{}:/etc/app.conf", id('a')),
            "-"
        ])],
        "nothing was written over a path docker would not read"
    );
}

#[test]
fn copy_in_never_reads_a_silent_probe_as_an_absent_file() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    copy_fixture(&fx);
    // docker came back empty and happy. That is not "nothing is here": only
    // its own not-found refusal says that, so the helper stops rather than
    // write over whatever may be there.
    read_returns_nothing(&fx);
    let r = copy_in(
        &fx,
        copy_params_with(
            "web-1",
            "/etc/app.conf",
            COPY_BODY,
            json!({"overwrite": true}),
        ),
        COPY_BODY,
    );
    assert_eq!(err_kind(&r), "internal", "{r}");
    assert_eq!(r["error"]["data"]["reason"], "probe_failed", "{r}");
    assert_eq!(copy_argv(&fx).len(), 1, "the probe was all docker saw");
}

#[test]
fn copy_in_never_reads_an_unparsable_probe_as_an_absent_file() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    copy_fixture(&fx);
    // Something came back, and it is not a tar header: the same rule says the
    // helper does not decide from it that nothing is there.
    existing(&fx, &vec![b'#'; 512]);
    let r = copy_in(
        &fx,
        copy_params_with(
            "web-1",
            "/etc/app.conf",
            COPY_BODY,
            json!({"overwrite": true}),
        ),
        COPY_BODY,
    );
    assert_eq!(err_kind(&r), "internal", "{r}");
    assert_eq!(r["error"]["data"]["reason"], "unparsable_output", "{r}");
    assert_eq!(copy_argv(&fx).len(), 1, "the probe was all docker saw");
}

#[test]
fn copy_in_refuses_bytes_that_are_not_what_they_declared() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    copy_fixture(&fx);
    // Longer than the declared size, shorter than it, and the right length
    // with the wrong content: one refusal, and docker never runs.
    let short = &COPY_BODY[..4];
    let mut other = COPY_BODY.to_vec();
    other[0] = b'X';
    for (what, declared, sent) in [
        ("longer", copy_params("web-1", "/etc/a", short), COPY_BODY),
        ("shorter", copy_params("web-1", "/etc/a", COPY_BODY), short),
        (
            "different",
            copy_params("web-1", "/etc/a", COPY_BODY),
            &other[..],
        ),
    ] {
        fx.clear_log();
        let r = copy_in(&fx, declared, sent);
        assert_eq!(err_kind(&r), "conflict", "{what}: {r}");
        assert_eq!(r["error"]["data"]["reason"], "checksum_mismatch", "{what}");
        assert!(fx.runs().is_empty(), "{what}: docker ran anyway");
    }
}

#[test]
fn copy_in_needs_a_running_container() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    copy_fixture(&fx);
    let r = copy_in(
        &fx,
        copy_params("halted-1", "/etc/app.conf", COPY_BODY),
        COPY_BODY,
    );
    assert_eq!(err_kind(&r), "conflict", "{r}");
    assert_eq!(r["error"]["data"]["reason"], "not_running");
    assert_eq!(r["error"]["data"]["target"], "halted-1");
    assert!(
        copy_argv(&fx).is_empty(),
        "nothing was copied: {:?}",
        copy_argv(&fx)
    );
    let r = copy_in(
        &fx,
        copy_params("nope", "/etc/app.conf", COPY_BODY),
        COPY_BODY,
    );
    assert_eq!(err_kind(&r), "not_found", "{r}");
    assert!(copy_argv(&fx).is_empty());
}

#[test]
fn copy_in_scopes_a_tenant_to_its_own_projects() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    copy_fixture(&fx);
    let r = copy_in_as(
        &fx,
        copy_params("web-1", "/etc/app.conf", COPY_BODY),
        &web_tenant(),
        COPY_BODY,
    );
    assert_eq!(ok(&r)["verified"], true, "{r}");
    assert_eq!(copy_argv(&fx).len(), 3);
    fx.clear_log();
    let r = copy_in_as(
        &fx,
        copy_params("db-1", "/etc/app.conf", COPY_BODY),
        &web_tenant(),
        COPY_BODY,
    );
    assert_eq!(err_kind(&r), "denied", "{r}");
    assert_eq!(r["error"]["data"]["rule"], "tenant_scope");
    // The listing that named the container's project was all docker did: the
    // refusal came before any copy.
    assert!(copy_argv(&fx).is_empty(), "nothing was copied");
}

#[test]
fn copy_in_into_a_privileged_container_follows_the_role() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    copy_fixture(&fx);
    let r = copy_in_as(
        &fx,
        copy_params("priv-1", "/etc/app.conf", COPY_BODY),
        &web_tenant(),
        COPY_BODY,
    );
    assert_eq!(err_kind(&r), "denied", "{r}");
    assert_eq!(r["error"]["data"]["rule"], "exec_into_privileged");
    assert!(copy_argv(&fx).is_empty(), "nothing was written");
    let r = copy_in_as(
        &fx,
        copy_params("priv-1", "/etc/app.conf", COPY_BODY),
        &tenant(&["web"], true),
        COPY_BODY,
    );
    assert_eq!(ok(&r)["verified"], true, "{r}");
}

#[test]
fn copy_in_refuses_a_basename_no_tar_header_holds() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    copy_fixture(&fx);
    let long = "/".to_string() + &"a".repeat(100);
    let r = copy_in(&fx, copy_params("web-1", &long, COPY_BODY), COPY_BODY);
    assert_eq!(err_kind(&r), "invalid_input", "{r}");
    assert!(copy_argv(&fx).is_empty(), "nothing ran");
    // One byte less fits the name field whole, and the file sits at the root.
    let at_root = "/".to_string() + &"a".repeat(99);
    let r = copy_in(&fx, copy_params("web-1", &at_root, COPY_BODY), COPY_BODY);
    assert_eq!(ok(&r)["verified"], true, "{r}");
    assert_eq!(copy_argv(&fx), copy_cps(at_root.as_str(), &id('a')));
}

#[test]
fn copy_in_reports_a_write_it_cannot_confirm() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    copy_fixture(&fx);
    // The read-back fails: the op still answers, and `verified` is the whole
    // of what it can say. The request's own digest names the file.
    read_back_fails(&fx);
    let r = copy_in(
        &fx,
        copy_params("web-1", "/etc/app.conf", COPY_BODY),
        COPY_BODY,
    );
    assert_eq!(
        ok(&r),
        &json!({
            "path": "/etc/app.conf",
            "size": COPY_BODY.len(),
            "sha256": digest(COPY_BODY),
            "verified": false,
            "replaced": false,
        }),
        "{r}"
    );
    // A read-back that is a different file is the same answer, with the
    // digest the container actually holds.
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    copy_fixture(&fx);
    let other = b"something else entirely";
    read_back_differs(&fx, &existing_file("app.conf", other));
    let r = copy_in(
        &fx,
        copy_params("web-1", "/etc/app.conf", COPY_BODY),
        COPY_BODY,
    );
    assert_eq!(ok(&r)["verified"], false, "{r}");
    assert_eq!(ok(&r)["sha256"], digest(other), "{r}");
    assert_eq!(ok(&r)["size"], COPY_BODY.len() as u64, "{r}");
}

#[test]
fn copy_in_carries_the_file_nowhere_but_the_container() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    copy_fixture(&fx);
    write_fails(&fx);
    let r = copy_in(
        &fx,
        copy_params("web-1", "/etc/app.conf", COPY_BODY),
        COPY_BODY,
    );
    assert_eq!(err_kind(&r), "command_failed", "{r}");
    let text = r.to_string();
    assert!(
        !text.contains("PAYLOAD-9d4f2c"),
        "the response carried the file: {text}"
    );
    assert!(
        !std::fs::read_to_string(fx.path("argv.log"))
            .unwrap_or_default()
            .contains("PAYLOAD-9d4f2c"),
        "the argv log carried the file"
    );
    // And a read-back that differs reports a digest, never the bytes.
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    copy_fixture(&fx);
    read_back_differs(&fx, &existing_file("app.conf", b"READBACK-7e1b-differs"));
    let r = copy_in(
        &fx,
        copy_params("web-1", "/etc/app.conf", COPY_BODY),
        COPY_BODY,
    );
    assert_eq!(ok(&r)["verified"], false, "{r}");
    let text = r.to_string();
    assert!(
        !text.contains("PAYLOAD-9d4f2c") && !text.contains("READBACK-7e1b"),
        "the response carried a file: {text}"
    );
}

#[test]
fn copy_in_puts_the_mode_and_the_owner_in_the_header() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    copy_fixture(&fx);
    let params = copy_params_with(
        "web-1",
        "/etc/app.conf",
        COPY_BODY,
        json!({"mode": 0o640, "uid": 1001, "gid": 1002}),
    );
    let r = copy_in(&fx, params, COPY_BODY);
    assert_eq!(ok(&r)["verified"], true, "{r}");
    let entry = tar::read_one(&uploaded(&fx)).unwrap();
    assert_eq!(entry.name, "app.conf", "the member is the basename");
    assert_eq!(entry.mode, 0o640);
    assert_eq!(entry.uid, 1001);
    assert_eq!(entry.gid, 1002);
    assert_eq!(entry.data, COPY_BODY);
    // With none of them, the file is the helper's default: readable, root's.
    let fx2 = Fx::new().unwrap();
    if !fx2.locks_ok {
        return;
    }
    copy_fixture(&fx2);
    let r = copy_in(
        &fx2,
        copy_params("web-1", "/etc/app.conf", COPY_BODY),
        COPY_BODY,
    );
    assert_eq!(ok(&r)["verified"], true, "{r}");
    let entry = tar::read_one(&uploaded(&fx2)).unwrap();
    assert_eq!(entry.mode, 0o644, "the helper's default mode");
    assert_eq!((entry.uid, entry.gid), (0, 0));
}

/// "Nothing is at this path" is docker's to say, and it has said it more than
/// one way across versions. The helper reads the absence only from those
/// wordings: every other failure of the read stays an error, because writing
/// over a path docker would not read is writing blind.
#[test]
fn copy_in_reads_dockers_own_words_for_a_missing_file() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    copy_fixture(&fx);
    for wording in [
        "Error response from daemon: Could not find the file /etc/app.conf in container web-1",
        "Error: No such container:path: web-1:/etc/app.conf",
    ] {
        fx.clear_log();
        read_fails_with(&fx, wording);
        let r = copy_in(
            &fx,
            copy_params("web-1", "/etc/app.conf", COPY_BODY),
            COPY_BODY,
        );
        assert_eq!(ok(&r)["replaced"], false, "{wording}: {r}");
        assert_eq!(ok(&r)["verified"], true, "{wording}: {r}");
        assert_eq!(
            copy_argv(&fx).len(),
            3,
            "{wording}: the probe, the write and the read-back"
        );
    }
}

/// A `lstat …: no such file or directory` is the daemon's own stat failure, and
/// it does not say which path it failed on: it can name a layer, a temporary
/// file, or any other path the daemon was opening. Reading it as "nothing is at
/// the path" would let the write replace whatever is really there without
/// `overwrite`, so the failure stands and nothing is written.
#[test]
fn copy_in_never_reads_an_lstat_failure_as_an_absent_file() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    copy_fixture(&fx);
    read_fails_with(
        &fx,
        "Error response from daemon: lstat /var/lib/docker/overlay2/abc/merged/etc/app.conf: no such file or directory",
    );
    let r = copy_in(
        &fx,
        copy_params_with(
            "web-1",
            "/etc/app.conf",
            COPY_BODY,
            json!({"overwrite": true}),
        ),
        COPY_BODY,
    );
    assert_eq!(err_kind(&r), "command_failed", "{r}");
    assert_eq!(
        copy_argv(&fx),
        vec![strs(&[
            "cp",
            "--",
            &format!("{}:/etc/app.conf", id('a')),
            "-"
        ])],
        "the probe was all docker saw: nothing was written over a path it would not read"
    );
}

/// Overwriting a file keeps the mode and the owner the container already had,
/// unless the request names its own. Replacing an app's 0600 file with a
/// root-owned 0644 one is a change nobody asked for, and one the container
/// would only have to undo.
#[test]
fn copy_in_keeps_the_replaced_files_mode_and_owner() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    copy_fixture(&fx);
    existing(
        &fx,
        &tar::write_one("app.conf", b"what was there", 0o600, 1000, 1000, 0).unwrap(),
    );
    let r = copy_in(
        &fx,
        copy_params_with(
            "web-1",
            "/etc/app.conf",
            COPY_BODY,
            json!({"overwrite": true}),
        ),
        COPY_BODY,
    );
    assert_eq!(ok(&r)["replaced"], true, "{r}");
    let entry = tar::read_one(&uploaded(&fx)).unwrap();
    assert_eq!(entry.mode, 0o600, "the mode the container holds, not 0644");
    assert_eq!(
        (entry.uid, entry.gid),
        (1000, 1000),
        "and the owner it holds"
    );
    // A request that names them still decides.
    let r = copy_in(
        &fx,
        copy_params_with(
            "web-1",
            "/etc/app.conf",
            COPY_BODY,
            json!({"overwrite": true, "mode": 0o640, "uid": 7, "gid": 8}),
        ),
        COPY_BODY,
    );
    assert_eq!(ok(&r)["replaced"], true, "{r}");
    let entry = tar::read_one(&uploaded(&fx)).unwrap();
    assert_eq!((entry.mode, entry.uid, entry.gid), (0o640, 7, 8));
}

/// What is inherited is capped the way a requested mode is: the permission bits
/// plus setgid, never setuid or sticky. Overwriting a setuid program with bytes
/// this call chose would otherwise leave a setuid program made of those bytes,
/// which is an escalation for a tenant and not what an overwrite means. A
/// request that names its own mode still decides (the test above), and the
/// request's own cap is the controller's (`files::attrs::Mode::parse`).
#[test]
fn copy_in_drops_setuid_and_sticky_from_an_inherited_mode() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    copy_fixture(&fx);
    for (held, kept) in [
        (0o4755, 0o755),  // setuid goes
        (0o1777, 0o777),  // sticky goes
        (0o2750, 0o2750), // setgid stays: a request may ask for it
        (0o600, 0o600),   // an ordinary mode is untouched
    ] {
        fx.clear_log();
        existing(
            &fx,
            &tar::write_one("app.conf", b"what was there", held, 1000, 1000, 0).unwrap(),
        );
        let r = copy_in(
            &fx,
            copy_params_with(
                "web-1",
                "/etc/app.conf",
                COPY_BODY,
                json!({"overwrite": true}),
            ),
            COPY_BODY,
        );
        assert_eq!(ok(&r)["replaced"], true, "{held:o}: {r}");
        let entry = tar::read_one(&uploaded(&fx)).unwrap();
        assert_eq!(entry.mode, kept, "the header inherits {held:o} as {kept:o}");
        assert_eq!(
            (entry.uid, entry.gid),
            (1000, 1000),
            "the owner is inherited whole"
        );
        assert_eq!(entry.data, COPY_BODY, "the bytes are the ones sent");
    }
}

/// The probe stops at the header however the bytes arrive. A first read of
/// less than a block, then a full pipe of the rest, is the case the capture
/// limit has to leave room for: a limit of exactly one read refuses the second
/// one, and the copy fails over a file docker had read without complaint.
#[test]
fn copy_in_stops_a_probe_that_dribbles_at_the_header() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    copy_fixture(&fx);
    read_dribbles(&fx, &existing_file("app.conf", &vec![b'x'; 256 * 1024]));
    let r = copy_in(
        &fx,
        copy_params_with(
            "web-1",
            "/etc/app.conf",
            COPY_BODY,
            json!({"overwrite": true}),
        ),
        COPY_BODY,
    );
    assert_eq!(ok(&r)["replaced"], true, "{r}");
    assert_eq!(ok(&r)["verified"], true, "{r}");
    assert_eq!(
        copy_argv(&fx).len(),
        3,
        "the probe, the write and the read-back"
    );
}
impl Fx {
    fn baseline_forget_as(&self, role: &Value, dir: Option<&str>) -> Value {
        let mut params = json!({"project": "web"});
        if let Some(d) = dir {
            params["dir"] = json!(d);
        }
        self.call_as("compose.baseline_forget", params, role)
    }

    /// An admin run of `web`, which leaves its baseline record.
    fn with_web_record(&self) -> String {
        let r = self.root.display().to_string();
        self.set_config(config_json(&r, &self.shared()));
        assert_eq!(ok(&self.up_as(&admin()))["exit_code"], 0);
        self.record_text().expect("an admin run writes the record")
    }
}

/// `compose.baseline_forget` with the directory's lock unit deletes the
/// record without looking the project up (the directory may be gone), and a
/// repeat is `removed: false`.
#[test]
fn baseline_forget_with_a_dir_deletes_the_record_and_is_idempotent() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    fx.with_web_record();
    // Another project's record is left alone.
    std::fs::write(fx.path("baseline/other.json"), "{}").unwrap();
    fx.clear_log();
    let res = fx.baseline_forget_as(&admin(), Some("web"));
    assert_eq!(ok(&res)["removed"], true, "{res}");
    assert!(fx.record_text().is_none());
    assert!(fx.path("baseline/other.json").is_file());
    assert!(fx.runs().is_empty(), "nothing is run to forget a record");
    let res = fx.baseline_forget_as(&admin(), Some("web"));
    assert_eq!(ok(&res)["removed"], false, "{res}");
}

/// A tenant is `denied` (rule `admin_only`) before anything is done, whatever
/// its projects, and the record stays.
#[test]
fn baseline_forget_is_the_admins() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let before = fx.with_web_record();
    for role in [web_tenant(), tenant(&["other"], true), tenant(&[], false)] {
        for dir in [Some("web"), None] {
            let res = fx.baseline_forget_as(&role, dir);
            assert_eq!(err_kind(&res), "denied", "{role}: {res}");
            assert_eq!(res["error"]["data"]["rule"], "admin_only", "{role}");
        }
    }
    assert_eq!(fx.record_text().as_deref(), Some(before.as_str()));
}

/// Without a directory the helper proves the project absent first: a project
/// that still exists is `conflict` (`project_exists`) and its record stays;
/// once its directory and containers are gone the orphan record is deleted.
#[test]
fn baseline_forget_of_an_orphan_needs_the_project_gone() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let before = fx.with_web_record();
    let res = fx.baseline_forget_as(&admin(), None);
    assert_eq!(err_kind(&res), "conflict", "{res}");
    assert_eq!(res["error"]["data"]["reason"], "project_exists");
    assert_eq!(fx.record_text().as_deref(), Some(before.as_str()));

    std::fs::remove_dir_all(fx.path("apps/web")).unwrap();
    std::fs::write(fx.path("fx/ps.out"), "").unwrap();
    let res = fx.baseline_forget_as(&admin(), None);
    assert_eq!(ok(&res)["removed"], true, "{res}");
    assert!(fx.record_text().is_none());
    let res = fx.baseline_forget_as(&admin(), None);
    assert_eq!(ok(&res)["removed"], false, "{res}");
}
