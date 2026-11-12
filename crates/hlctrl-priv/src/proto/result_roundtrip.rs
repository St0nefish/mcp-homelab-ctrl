//! Every result that carries a [`Stat`] (whose `mtime_ns` is an `i128`), sent
//! the way the helper sends it and read back the way the client reads it.
//!
//! An `i128` cannot pass through serde's buffered content, which
//! `#[serde(flatten)]` and `#[serde(untagged)]` decode through: such a result
//! serializes on the helper and then fails to decode on the client
//! (`btrfs.snapshot` did, until its `Mutated` was written out). A new result
//! type that carries a `Stat` belongs in this table.

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;

use super::btrfs_ops::{BtrfsSnapshot, BtrfsSnapshotResult};
use super::fs_ops::{
    DirCreate, DirCreateResult, DirEntry, DirList, DirListResult, DirRemoveTree,
    DirRemoveTreeResult, FileAttrs, FileRead, FileReadResult, FileRemove, FileRename, FileWrite,
    FileWriteResult, PathStat, SecretCopy, SecretDelete, SecretGenerate, SecretInfo, SecretKeyLen,
    SecretKind, SecretList, SecretListResult, SecretPutResult, SecretSet, SecretSetResult,
};
use super::ops::{Op, result_value};
use super::stream::Sha256Hex;
use super::types::{Kind, Mutated, PathRef, RelPath, RootName, Stat};
use super::wire::{Response, ServerMessage, decode_server_message};
use super::zfs_ops::{ZfsCreate, ZfsCreateResult};

/// The result as the helper sends it (`result_value` into a response line),
/// decoded as the client decodes it (`decode_server_message`, then the op's
/// result type).
fn round_trip<O: Op>(result: &O::Result)
where
    O::Result: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let line = Response {
        id: Some(1),
        outcome: Ok(result_value(result).expect("the result serializes")),
    }
    .to_line();
    let ServerMessage::Response(r) = decode_server_message(&line).expect("a response line") else {
        panic!("not a response");
    };
    let value = r.outcome.expect("a result");
    let back: O::Result = serde_json::from_value(value.clone())
        .unwrap_or_else(|e| panic!("{} result does not decode ({e}): {value}", O::METHOD));
    assert_eq!(&back, result, "{}", O::METHOD);
}

fn stat(mtime_ns: i128) -> Stat {
    Stat {
        kind: Kind::File,
        size: 12,
        mtime_ns,
        uid: 1234,
        gid: 2345,
        owner: Some("app".into()),
        group: None,
        mode: 0o100640,
        nlink: 1,
        dev: 64769,
        ino: 131,
    }
}

/// A recent mtime and one before the epoch: both fit `i128`, and both must
/// survive the trip.
const MTIMES: [i128; 2] = [1_760_000_000_123_456_789, -1_000_000_001];

fn path(rel: &str) -> PathRef {
    PathRef {
        root: RootName::parse("apps").unwrap(),
        rel: RelPath::parse(rel).unwrap(),
    }
}

#[test]
fn btrfs_snapshot_result_round_trips() {
    for m in MTIMES {
        round_trip::<BtrfsSnapshot>(&BtrfsSnapshotResult {
            snapshot: path("vol/.snapshots/pre-x-20260101T000000"),
            before: None,
            after: Some(stat(m)),
        });
    }
}

/// The wire shape is the one a flattened `Mutated` had: `before` and
/// `after` beside `snapshot`.
#[test]
fn btrfs_snapshot_result_keeps_its_wire_shape() {
    let r = BtrfsSnapshotResult {
        snapshot: path("vol/.snapshots/pre-x-20260101T000000"),
        before: None,
        after: Some(stat(MTIMES[0])),
    };
    let v = result_value(&r).unwrap();
    // Sorted: key order depends on serde_json's `preserve_order` feature.
    let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["after", "before", "snapshot"]);
    assert_eq!(v["before"], json!(null));
    assert_eq!(r.mutated().after, r.after);
}

#[test]
fn mutated_results_round_trip() {
    for m in MTIMES {
        let mutated = Mutated {
            before: Some(stat(m)),
            after: Some(stat(m + 1)),
        };
        round_trip::<FileAttrs>(&mutated);
        round_trip::<FileRemove>(&Mutated {
            before: Some(stat(m)),
            after: None,
        });
        round_trip::<FileRename>(&mutated);
    }
}

#[test]
fn fs_results_with_stats_round_trip() {
    for m in MTIMES {
        round_trip::<PathStat>(&stat(m));
        round_trip::<FileWrite>(&FileWriteResult {
            created: true,
            sha256: Sha256Hex::of(b"content"),
            before: None,
            after: Some(stat(m)),
        });
        round_trip::<FileRead>(&FileReadResult {
            stat: stat(m),
            sha256: Sha256Hex::of(b"content"),
            size: 7,
            redactions: 2,
            scrub_incomplete: true,
        });
        round_trip::<DirCreate>(&DirCreateResult {
            created: vec![RelPath::parse("a/b").unwrap()],
            before: None,
            after: Some(Stat {
                kind: Kind::Dir,
                ..stat(m)
            }),
        });
        round_trip::<DirRemoveTree>(&DirRemoveTreeResult {
            entries: 3,
            bytes: 12,
            removed: true,
            before: Some(Stat {
                kind: Kind::Dir,
                ..stat(m)
            }),
        });
        round_trip::<SecretSet>(&SecretSetResult {
            created: false,
            size: 9,
            mtime_ns: m,
            before: Some(stat(m)),
            after: Some(stat(m + 1)),
        });
        let put = SecretPutResult {
            created: false,
            replaced: true,
            before: Some(stat(m)),
            after: Some(stat(m + 1)),
        };
        round_trip::<SecretGenerate>(&put);
        round_trip::<SecretCopy>(&put);
        round_trip::<SecretDelete>(&Mutated {
            before: Some(stat(m)),
            after: None,
        });
        round_trip::<SecretList>(&SecretListResult {
            entries: vec![SecretInfo {
                name: "app.env".into(),
                kind: SecretKind::Env,
                size: 9,
                mtime_ns: m,
                uid: 1,
                gid: 2,
                owner: Some("app".into()),
                group: None,
                mode: 0o100600,
                value_len: None,
                keys: Some(vec![SecretKeyLen {
                    key: "A".into(),
                    value_len: Some(3),
                }]),
                keys_error: None,
            }],
        });
        round_trip::<DirList>(&DirListResult {
            entries: vec![DirEntry {
                rel: "x".into(),
                kind: Kind::File,
                size: 1,
                mtime_ns: m,
                uid: None,
                gid: None,
                owner: None,
                group: None,
                mode: None,
                nlink: None,
                symlink_target: None,
            }],
            hidden: 0,
            truncated: false,
        });
    }
}

#[test]
fn zfs_create_result_round_trips() {
    for m in MTIMES {
        round_trip::<ZfsCreate>(&ZfsCreateResult {
            dataset: serde_json::from_value(json!("tank/apps/new")).unwrap(),
            mountpoint: Some("/tank/apps/new".into()),
            after: Some(stat(m)),
            warnings: Vec::new(),
        });
    }
}
