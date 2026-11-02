//! Mount-namespace holders: which processes and containers keep a dataset
//! busy from outside the host's view.
//!
//! The failure this exists for: a dataset bind-mounted into a container lives
//! in the container's private mount namespace, invisible to the host's
//! `findmnt`/`lsof`, and `zfs destroy` reports "dataset is busy" — after it
//! has already destroyed some snapshots.
//!
//! # What is read
//!
//! The node helper walks `/proc` (`proc.mount_holders`, §11.8 of
//! `docs/decisions/node-privileged-helper.md`) and reports, per process, its
//! mount namespace, its `comm`, the container whose namespace it is in (when
//! the helper can tell), and what ties it to the dataset: its `cwd`, `root` or
//! `exe` on one of the dataset's devices, or (`mount`) a namespace other than
//! the host's that mounts the dataset. This module folds those rows into one
//! [`MountHolder`] per namespace.
//!
//! # Classification
//!
//! - [`HolderClass::Container`] — the namespace is a running container's.
//! - [`HolderClass::OpenProc`] — not a container, and a process in it holds
//!   a reference.
//! - [`HolderClass::NsOnly`] — not a container and no reference.
//!
//! [`MountHolder::blocks_destroy`] is `independent_mount || open_reference`.
//! A reference always blocks. A mount in another namespace blocks when it is
//! independent of the host's — one the host's unmount does not remove, such
//! as Docker's default `rprivate` bind, which keeps the superblock alive.
//! Whether the namespace is a container's decides nothing: it is a label.
//!
//! The helper reports each such mount's propagation (mountinfo's optional
//! fields) with its mount point, root and its parent mount's `shared:N`,
//! mount point and root, and the peer group, mount point, root and parent's
//! group, mount point and root of each of the host's own mounts of the
//! dataset. A mount that is private (Docker's default
//! `rprivate` bind) or in a peer group none of the host's mounts is in keeps
//! the superblock alive after the host unmount, so `zfs destroy` fails busy:
//! the namespace's mount is independent when any of its mounts of the dataset
//! is neither a slave (`master:N`) nor a peer of a host mount.
//!
//! The kernel propagates an unmount by the PARENT mount's peer group, at the
//! corresponding mountpoint. A shared namespace mount is therefore assumed to
//! go with the host's unmount only when its mount point and root equal a host
//! mount's and its parent's `shared:N` group equals that host mount's
//! parent's group and its parent's mount point and root equal that host
//! mount's (the parent copy is a peer of the host parent, mounted from the
//! same subtree at the same place). Its own
//! group is not compared: `docker run -v /tank/app:/tank/app:rshared` yields
//! a mount in the host mount's own group at the same path and root, but its
//! parent is the container's rootfs, so the host's unmount does not remove it
//! and it is independent. A slave (`master:N`) is assumed to follow without
//! further comparison: that is a hint, not a guarantee (a slave bind of the
//! dataset itself survives the host's unmount), and the same holds for the
//! peer rule, which is an assumption about the kernel's peer-group walk. The
//! destroy flow therefore reads the holders again after its unmount step and
//! refuses to go on while any namespace still mounts the hierarchy. A `mount`
//! row that carries no propagation at all (a helper that does not report it)
//! counts as independent, and so does a shared mount missing its mount point,
//! root or parent (group, mount point or root), a host peer missing any of
//! those, or no reported
//! host peers: that fails closed.
//!
//! The kernel does not propagate an unmount into a locked mount (`MNT_LOCKED`),
//! such as mounts copied into a less-privileged user namespace (rootless podman,
//! unprivileged LXC). mountinfo does not show the lock, so the preflight cannot
//! see it; the post-unmount re-read catches such a survivor before anything is
//! destroyed.
//!
//! The kernel likewise does not unmount a propagated copy that has submounts of
//! its own (a container that mounted a tmpfs on a directory inside its copy, for
//! example). The scan sees only mounts of the dataset, so such a copy is
//! classified as following the host; the post-unmount re-read then stops the
//! destroy before `zfs destroy`, leaving the dataset unmounted.
//!
//! # Overlays
//!
//! The helper also reports every overlay mount whose `upperdir`, `workdir`
//! or a lower or data layer lies on the dataset ([`OverlayMount`]), in the
//! host's mount table or a namespace's. overlayfs keeps its own reference to
//! each of those directories, so the dataset stays busy after all its own
//! mounts are gone: an overlay always blocks a destroy. The helper places a
//! directory by path against where the tree is mounted and where its
//! `mountpoint` properties say it would be (so the check still holds after the
//! destroy's unmount step); a directory it cannot place (relative, with `..`,
//! not UTF-8) counts as on the dataset. It names the running containers that
//! have the overlay, or a directory of it, mounted — the usual way such an
//! overlay is used.
//!
//! # Limits
//!
//! Open file descriptors and memory maps are not inspected. A host process
//! holding an open file makes `zfs unmount` fail; the destroy flow unmounts as
//! its own step and aborts before `zfs destroy -r` on that failure, so a
//! missed holder of that kind costs an aborted run, never a lost snapshot.
//!
//! A mount namespace with **no process** in it is not seen: namespaces are
//! found through `/proc/<pid>`, and one kept alive only by an nsfs bind mount
//! (`unshare --mount=<file>`, snapd's `/run/snapd/ns/*.mnt`) has no pid to
//! find it by.

use std::collections::BTreeMap;

use serde::Serialize;

use hlctrl_priv::proto::zfs_ops::{self as wire, HolderRef, MountHoldersResult};

pub use hlctrl_priv::proto::zfs_ops::OverlayOption;

/// What kind of holder a namespace is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HolderClass {
    Container,
    OpenProc,
    NsOnly,
}

impl std::fmt::Display for HolderClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            HolderClass::Container => "container",
            HolderClass::OpenProc => "process",
            HolderClass::NsOnly => "mount-namespace",
        })
    }
}

/// The container a namespace belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContainerRef {
    pub name: String,
    pub id: String,
}

/// One mount namespace holding a mount of (or a reference into) the dataset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MountHolder {
    pub class: HolderClass,
    /// The first pid holding a reference when there is one, otherwise the
    /// namespace's lowest reported pid.
    pub pid: u32,
    /// That pid's `comm`, as the kernel reports it.
    pub comm: String,
    pub mnt_ns: u64,
    pub container: Option<ContainerRef>,
    /// The namespace is not the host's and mounts the dataset.
    pub namespace_mount: bool,
    /// The namespace has a mount of the dataset that does not look like a
    /// copy the host's unmount will remove: it has no `master:N` tag, or
    /// the helper reported no propagation for it (see the module docs).
    pub independent_mount: bool,
    /// A process in the namespace has its cwd, root or executable on the
    /// dataset.
    pub open_reference: bool,
    /// The propagation of each of the namespace's mounts of the dataset (and
    /// descendants), as the helper reported it. It is the first `mount` row's
    /// view of the namespace, while `independent_mount` is judged over all
    /// the namespace's rows.
    pub mounts: Vec<wire::MountPropagation>,
    /// The host's own peer-group mounts of the dataset the `mounts` were
    /// judged against; `None` when the helper did not report them.
    pub host_peers: Option<Vec<wire::HostPeer>>,
}

impl MountHolder {
    /// Does this holder block the destroy preflight (see the module docs)?
    /// Whether the namespace is a container's decides nothing.
    pub fn blocks_destroy(&self) -> bool {
        self.independent_mount || self.open_reference
    }
}

/// One directory of an overlay that lies on the dataset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OverlayDir {
    /// `upperdir`, `workdir`, `lowerdir` or `datadir`.
    pub option: OverlayOption,
    pub path: String,
}

/// An overlay mount with a directory on the dataset (see the module docs,
/// *Overlays*). It always blocks a destroy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OverlayMount {
    /// Where the overlay is mounted, in the namespace it was found in.
    pub mount_point: String,
    pub mnt_ns: u64,
    /// Found in the host's mount table (otherwise only in `mnt_ns`'s).
    pub host_namespace: bool,
    pub dirs: Vec<OverlayDir>,
    /// The running containers that have the overlay, or a directory of it,
    /// mounted; empty when none does or containers cannot be known.
    pub containers: Vec<ContainerRef>,
}

/// The scan result.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct HolderScan {
    pub holders: Vec<MountHolder>,
    /// Overlay mounts with a directory on the dataset.
    pub overlays: Vec<OverlayMount>,
    /// `false` when the node could not match namespaces to containers, so
    /// every namespace is classified as if it were not one.
    pub containers_known: bool,
    /// The helper's `/proc` walk stopped at its bound: the list may be
    /// incomplete.
    pub truncated: bool,
}

/// Does the host's unmount remove `m`? It is assumed to when the mount is a
/// slave (`master:N`), or a peer of one of the host's own mounts of the
/// dataset: at that mount's mount point and root, with its parent mount in the
/// same `shared:N` group as the host mount's parent and at the same mount
/// point and root. The kernel propagates an unmount through the parent's peer
/// group at the mountpoint dentry, so a mount in the host mount's own group
/// whose parent is elsewhere (a bind made inside the namespace from the peer
/// copy, or `-v /tank/app:/tank/app:rshared`), or whose parent copy is a bind
/// of another subtree, stays. A private mount, a shared mount of another place
/// or parent, one with any piece not reported, a host peer missing any piece,
/// and any shared mount when the host's peers are not known (`None`) are
/// independent.
fn follows_host(m: &wire::MountPropagation, host_peers: Option<&[wire::HostPeer]>) -> bool {
    if m.master.is_some() {
        return true;
    }
    let (Some(_), Some(mp), Some(root), Some(pg), Some(pmp), Some(proot), Some(peers)) = (
        m.shared,
        &m.mount_point,
        &m.root,
        m.parent_shared,
        &m.parent_mount_point,
        &m.parent_root,
        host_peers,
    ) else {
        return false;
    };
    peers.iter().any(|h| {
        &h.mount_point == mp
            && &h.root == root
            && h.parent_shared == Some(pg)
            && h.parent_mount_point.as_ref() == Some(pmp)
            && h.parent_root.as_ref() == Some(proot)
    })
}

impl HolderScan {
    /// Fold the helper's per-process rows into one holder per namespace, in
    /// namespace order.
    pub fn from_result(r: MountHoldersResult) -> Self {
        let mut by_ns: BTreeMap<u64, Vec<wire::MountHolder>> = BTreeMap::new();
        for h in r.holders {
            by_ns.entry(h.ns).or_default().push(h);
        }
        let holders = by_ns
            .into_iter()
            .filter_map(|(ns, mut procs)| {
                procs.sort_by_key(|p| p.pid);
                let is_open = |p: &wire::MountHolder| {
                    p.refs
                        .iter()
                        .any(|r| matches!(r, HolderRef::Cwd | HolderRef::Root | HolderRef::Exe))
                };
                let open = procs.iter().find(|p| is_open(p));
                let rep = open.or(procs.first())?;
                let container = procs.iter().find_map(|p| {
                    p.container.as_ref().map(|c| ContainerRef {
                        name: c.name.clone(),
                        id: c.id.clone(),
                    })
                });
                let class = match (&container, open) {
                    (Some(_), _) => HolderClass::Container,
                    (None, Some(_)) => HolderClass::OpenProc,
                    (None, None) => HolderClass::NsOnly,
                };
                let mount_rows: Vec<&wire::MountHolder> = procs
                    .iter()
                    .filter(|p| p.refs.contains(&HolderRef::Mount))
                    .collect();
                let namespace_mount = !mount_rows.is_empty();
                let mounts: Vec<wire::MountPropagation> = mount_rows
                    .first()
                    .map(|p| p.mounts.clone())
                    .unwrap_or_default();
                let independent_mount = mount_rows.iter().any(|p| {
                    p.mounts.is_empty()
                        || p.mounts
                            .iter()
                            .any(|m| !follows_host(m, r.host_peers.as_deref()))
                });
                Some(MountHolder {
                    class,
                    pid: rep.pid,
                    comm: rep.comm.clone(),
                    mnt_ns: ns,
                    container,
                    namespace_mount,
                    independent_mount,
                    open_reference: open.is_some(),
                    mounts,
                    host_peers: r.host_peers.clone(),
                })
            })
            .collect();
        let overlays = r
            .overlays
            .into_iter()
            .map(|o| OverlayMount {
                mount_point: o.mount_point,
                mnt_ns: o.ns,
                host_namespace: o.host,
                dirs: o
                    .dirs
                    .into_iter()
                    .map(|d| OverlayDir {
                        option: d.option,
                        path: d.path,
                    })
                    .collect(),
                containers: o
                    .containers
                    .into_iter()
                    .map(|c| ContainerRef {
                        name: c.name,
                        id: c.id,
                    })
                    .collect(),
            })
            .collect();
        Self {
            holders,
            overlays,
            containers_known: r.containers_known,
            truncated: r.truncated,
        }
    }
}

#[cfg(test)]
mod tests {
    use hlctrl_priv::proto::zfs_ops::{ContainerId, HolderClass as WireClass, MountPropagation};

    use super::*;

    fn proc(pid: u32, ns: u64, refs: &[HolderRef], container: Option<&str>) -> wire::MountHolder {
        wire::MountHolder {
            pid,
            comm: format!("p{pid}"),
            class: WireClass::NsOnly,
            ns,
            container: container.map(|n| ContainerId {
                id: format!("{n}-id"),
                name: n.to_string(),
            }),
            refs: refs.to_vec(),
            // A `mount` row carries one private mount unless a test says
            // otherwise.
            mounts: if refs.contains(&HolderRef::Mount) {
                vec![MountPropagation::default()]
            } else {
                Vec::new()
            },
        }
    }

    fn with_mounts(mut p: wire::MountHolder, tags: &[&[&str]]) -> wire::MountHolder {
        p.mounts = tags
            .iter()
            .map(|t| MountPropagation::from_tags(t.iter().copied()))
            .collect();
        p
    }

    /// A host mount in group `shared` whose parent is in group 50.
    fn peer(shared: u64, mount_point: &str, root: &str) -> wire::HostPeer {
        wire::HostPeer {
            shared,
            mount_point: mount_point.to_string(),
            root: root.to_string(),
            parent_shared: Some(50),
            parent_mount_point: Some("/tank".to_string()),
            parent_root: Some("/".to_string()),
        }
    }

    fn scan_host(holders: Vec<wire::MountHolder>, host: Option<Vec<wire::HostPeer>>) -> HolderScan {
        HolderScan::from_result(MountHoldersResult {
            holders,
            containers_known: true,
            truncated: false,
            overlays: Vec::new(),
            host_peers: host,
        })
    }

    /// A namespace whose mounts carry `tags`, each reported at `/tank/app`
    /// with root `/` and a parent in group 50 (the host peer's parent group).
    fn independent(tags: &[&[&str]], host: Option<Vec<wire::HostPeer>>) -> bool {
        independent_at(tags, "/tank/app", "/", Some(50), host)
    }

    /// A shared mount at the host peer's place and parent group, its parent
    /// copy at `parent_place` (mount point, root); `None` reports neither.
    fn independent_with_parent(
        tags: &[&[&str]],
        parent_place: Option<(&str, &str)>,
        host: Option<Vec<wire::HostPeer>>,
    ) -> bool {
        let mut p = with_mounts(proc(10, 2, &[HolderRef::Mount], None), tags);
        for m in &mut p.mounts {
            m.mount_point = Some("/tank/app".to_string());
            m.root = Some("/".to_string());
            m.parent_shared = Some(50);
            m.parent_mount_point = parent_place.map(|(mp, _)| mp.to_string());
            m.parent_root = parent_place.map(|(_, r)| r.to_string());
        }
        scan_host(vec![p], host).holders[0].independent_mount
    }

    /// The parent copy must sit at the host parent's mount point and root:
    /// the kernel walks the parent's peers at the same mountpoint dentry, so a
    /// parent that is a bind of another subtree (same absolute paths, other
    /// root) or a missing value never follows.
    #[test]
    fn the_parent_copy_must_match_the_host_parents_place() {
        let host = Some(vec![peer(180, "/tank/app", "/")]);
        let t: &[&[&str]] = &[&["shared:180"]];
        assert!(!independent_with_parent(
            t,
            Some(("/tank", "/")),
            host.clone()
        ));
        // Everything matches except the parent's root.
        assert!(independent_with_parent(
            t,
            Some(("/tank", "/sub")),
            host.clone()
        ));
        assert!(independent_with_parent(
            t,
            Some(("/other", "/")),
            host.clone()
        ));
        // Parent place not reported.
        assert!(independent_with_parent(t, None, host.clone()));
        // Host peer's parent place not reported.
        let mut bare = peer(180, "/tank/app", "/");
        bare.parent_mount_point = None;
        bare.parent_root = None;
        assert!(independent_with_parent(
            t,
            Some(("/tank", "/")),
            Some(vec![bare])
        ));
        // A slave is not compared.
        assert!(!independent_with_parent(&[&["master:1"]], None, host));
    }

    fn independent_at(
        tags: &[&[&str]],
        mount_point: &str,
        root: &str,
        parent_shared: Option<u64>,
        host: Option<Vec<wire::HostPeer>>,
    ) -> bool {
        let mut p = with_mounts(proc(10, 2, &[HolderRef::Mount], None), tags);
        for m in &mut p.mounts {
            m.mount_point = Some(mount_point.to_string());
            m.root = Some(root.to_string());
            m.parent_shared = parent_shared;
            m.parent_mount_point = Some("/tank".to_string());
            m.parent_root = Some("/".to_string());
        }
        scan_host(vec![p], host).holders[0].independent_mount
    }

    /// A shared mount at the host's mount point and root whose parent is a
    /// peer of the host mount's parent follows the host's unmount (the #309
    /// nix-daemon copy); a private one, a foreign parent group and one with no
    /// host information do not; a slave does.
    #[test]
    fn shared_peers_of_the_host_follow_it() {
        let host = Some(vec![peer(180, "/tank/app", "/")]);
        assert!(!independent(&[&["shared:180"]], host.clone()));
        // The mount's own group is not what the kernel compares.
        assert!(!independent(&[&["shared:181"]], host.clone()));
        assert!(independent(&[&[]], host.clone()));
        assert!(!independent(&[&["master:180"]], host.clone()));
        assert!(!independent(
            &[&["shared:180"], &["shared:7"]],
            host.clone()
        ));
        // Host peers absent (older helper): a shared mount fails closed,
        // a slave still follows.
        assert!(independent(&[&["shared:180"]], None));
        assert!(!independent(&[&["master:1"]], None));
        // The host has no shared mount: a shared namespace mount is no peer.
        assert!(independent(&[&["shared:180"]], Some(vec![])));
        // No propagation reported at all.
        assert!(independent(&[], host));
    }

    /// `docker run -v /tank/app:/tank/app:rshared`: the container's mount is in
    /// the host mount's own group at the same path and root, but its parent is
    /// the container rootfs, not a peer of the host's parent, so the host's
    /// unmount does not remove it.
    #[test]
    fn an_rshared_bind_into_a_container_rootfs_is_independent() {
        let host = Some(vec![peer(180, "/tank/app", "/")]);
        assert!(independent_at(
            &[&["shared:180"]],
            "/tank/app",
            "/",
            Some(999),
            host
        ));
    }

    /// A parent group the helper did not report (or a host parent that is not
    /// shared) cannot be matched.
    #[test]
    fn a_missing_parent_group_is_independent() {
        let host = Some(vec![peer(180, "/tank/app", "/")]);
        assert!(independent_at(
            &[&["shared:180"]],
            "/tank/app",
            "/",
            None,
            host
        ));
        let mut unshared_parent = peer(180, "/tank/app", "/");
        unshared_parent.parent_shared = None;
        assert!(independent_at(
            &[&["shared:180"]],
            "/tank/app",
            "/",
            Some(50),
            Some(vec![unshared_parent])
        ));
    }

    /// The same group at another mount point is a bind made inside the
    /// namespace from the peer copy: the host's unmount does not remove it.
    #[test]
    fn a_bind_of_the_peer_copy_inside_the_namespace_is_independent() {
        let host = Some(vec![peer(180, "/tank/app", "/")]);
        assert!(independent_at(
            &[&["shared:180"]],
            "/data",
            "/",
            Some(50),
            host.clone()
        ));
        // The peer copy itself, at the host's mount point.
        assert!(!independent_at(
            &[&["shared:180"]],
            "/tank/app",
            "/",
            Some(50),
            host
        ));
    }

    /// The same mount point but another root is a bind of a subdirectory, not
    /// the peer copy.
    #[test]
    fn the_same_mount_point_with_another_root_is_independent() {
        let host = Some(vec![peer(180, "/tank/app", "/")]);
        assert!(independent_at(
            &[&["shared:180"]],
            "/tank/app",
            "/sub",
            Some(50),
            host
        ));
    }

    /// A shared row without its mount point or root cannot be matched.
    #[test]
    fn a_shared_mount_without_a_reported_place_is_independent() {
        let host = Some(vec![peer(180, "/tank/app", "/")]);
        let p = with_mounts(proc(10, 2, &[HolderRef::Mount], None), &[&["shared:180"]]);
        assert!(scan_host(vec![p], host).holders[0].independent_mount);
    }

    #[test]
    fn the_holder_carries_what_it_was_judged_on() {
        let s = scan_host(
            vec![with_mounts(
                proc(10, 2, &[HolderRef::Mount], None),
                &[&["shared:180"]],
            )],
            Some(vec![peer(180, "/tank/app", "/")]),
        );
        assert_eq!(s.holders[0].mounts[0].shared, Some(180));
        assert_eq!(
            s.holders[0].host_peers,
            Some(vec![peer(180, "/tank/app", "/")])
        );
    }

    /// Namespaces fold and classify each on its own mounts.
    #[test]
    fn mixed_namespaces_classify_each_on_its_own() {
        let s = scan(vec![
            // A systemd private-namespace slave copy.
            with_mounts(proc(10, 2, &[HolderRef::Mount], None), &[&["master:1"]]),
            // Docker's rprivate bind.
            with_mounts(proc(20, 3, &[HolderRef::Mount], Some("db")), &[&[]]),
            // One slave and one shared-only mount.
            with_mounts(
                proc(30, 4, &[HolderRef::Mount], None),
                &[&["master:1"], &[]],
            ),
            // No propagation reported.
            with_mounts(proc(40, 5, &[HolderRef::Mount], None), &[]),
            // A slave copy, but a process in it holds a reference.
            with_mounts(
                proc(50, 6, &[HolderRef::Mount, HolderRef::Cwd], None),
                &[&["master:1", "shared:2"]],
            ),
        ]);
        let got: Vec<(bool, bool)> = s
            .holders
            .iter()
            .map(|h| (h.independent_mount, h.blocks_destroy()))
            .collect();
        assert_eq!(
            got,
            [
                (false, false),
                (true, true),
                (true, true),
                (true, true),
                (false, true)
            ]
        );
        assert!(s.holders.iter().all(|h| h.namespace_mount));
    }

    fn scan(holders: Vec<wire::MountHolder>) -> HolderScan {
        HolderScan::from_result(MountHoldersResult {
            holders,
            containers_known: true,
            truncated: false,
            overlays: Vec::new(),
            host_peers: Some(Vec::new()),
        })
    }

    #[test]
    fn processes_fold_into_one_holder_per_namespace() {
        let s = scan(vec![
            proc(30, 2, &[HolderRef::Mount], Some("web")),
            proc(20, 2, &[HolderRef::Mount, HolderRef::Cwd], Some("web")),
            proc(40, 3, &[HolderRef::Mount], None),
            proc(50, 1, &[HolderRef::Exe], None),
        ]);
        assert_eq!(s.holders.len(), 3);
        let host = &s.holders[0];
        assert_eq!(
            (host.mnt_ns, host.class, host.pid, host.comm.as_str()),
            (1, HolderClass::OpenProc, 50, "p50")
        );
        assert!(host.open_reference && !host.namespace_mount);
        let web = &s.holders[1];
        assert_eq!((web.class, web.pid), (HolderClass::Container, 20));
        assert_eq!(web.container.as_ref().unwrap().name, "web");
        assert!(web.namespace_mount && web.open_reference);
        let ns_only = &s.holders[2];
        assert_eq!((ns_only.class, ns_only.pid), (HolderClass::NsOnly, 40));
        assert!(ns_only.namespace_mount && !ns_only.open_reference);
    }

    #[test]
    fn a_reference_or_an_independent_mount_blocks() {
        let s = scan(vec![
            proc(10, 1, &[HolderRef::Root], None),
            proc(20, 2, &[HolderRef::Mount], Some("db")),
            proc(30, 3, &[HolderRef::Mount], None),
        ]);
        let blocks: Vec<bool> = s.holders.iter().map(MountHolder::blocks_destroy).collect();
        assert_eq!(blocks, vec![true, true, true]);
        assert!(s.holders[2].independent_mount);
    }

    /// The same mount, once attributed to a container and once not (the
    /// node could not match namespaces to containers), blocks identically.
    #[test]
    fn blocking_does_not_depend_on_whether_the_namespace_is_a_container() {
        let attributed = scan(vec![proc(20, 2, &[HolderRef::Mount], Some("db"))]);
        let unattributed = scan(vec![proc(20, 2, &[HolderRef::Mount], None)]);
        assert_eq!(
            attributed.holders[0].blocks_destroy(),
            unattributed.holders[0].blocks_destroy()
        );
        assert_eq!(unattributed.holders[0].class, HolderClass::NsOnly);
    }

    #[test]
    fn the_scan_flags_are_carried() {
        let s = HolderScan::from_result(MountHoldersResult {
            holders: vec![],
            containers_known: false,
            truncated: true,
            overlays: vec![],
            host_peers: None,
        });
        assert!(s.holders.is_empty() && !s.containers_known && s.truncated);
        assert!(s.overlays.is_empty());
    }

    #[test]
    fn overlays_are_carried_with_their_dirs_and_containers() {
        let s = HolderScan::from_result(MountHoldersResult {
            holders: vec![],
            containers_known: true,
            truncated: false,
            host_peers: None,
            overlays: vec![wire::OverlayHolder {
                mount_point: "/srv/merged".into(),
                ns: 7,
                host: false,
                dirs: vec![wire::OverlayDir {
                    option: OverlayOption::Lowerdir,
                    path: "/pool/app/l".into(),
                }],
                containers: vec![ContainerId {
                    id: "web-id".into(),
                    name: "web".into(),
                }],
            }],
        });
        assert_eq!(
            s.overlays,
            [OverlayMount {
                mount_point: "/srv/merged".into(),
                mnt_ns: 7,
                host_namespace: false,
                dirs: vec![OverlayDir {
                    option: OverlayOption::Lowerdir,
                    path: "/pool/app/l".into(),
                }],
                containers: vec![ContainerRef {
                    name: "web".into(),
                    id: "web-id".into(),
                }],
            }]
        );
    }
}
