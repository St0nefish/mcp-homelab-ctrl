//! The nfsd client-table parsing cases, run against the parser that owns
//! them: the node helper's `hlctrl_priv::zfs::nfsd` parses each client's
//! `info`, and each row of its `states` as the row is read, and counts the
//! rows on the requested devices; the controller reduces the answer to counts
//! (`hlctrl_core::fs::nfsd`). The end-to-end cases go through both: the
//! helper's per-row parse and count, its wire answer, and
//! `NfsHeld::from_results`.
//!
//! The helper decides on a row's device only; the cases check what decides
//! attribution — that the row parses (or is refused) and which device it
//! names.

use std::collections::BTreeSet;

use hlctrl_core::fs::mountinfo::DevId;
use hlctrl_core::fs::nfsd::{NfsHeld, clients_params};
use hlctrl_priv::proto::zfs_ops::{NfsClientHeld, NfsdClientsResult};
use hlctrl_priv::zfs::mountinfo::DevId as HelperDev;
use hlctrl_priv::zfs::nfsd::{State, parse_info, parse_state_row, parse_superblock};

const DELEG: &str = "- 0x00000001aabbccdd00000002: { type: deleg, access: r, superblock: \"00:d9:80\", filename: \"/.env\" }";

fn hdev(major: u32, minor: u32) -> Option<HelperDev> {
    Some(HelperDev { major, minor })
}

/// Every state row of `text`, split the way the helper's reader splits (one
/// `\n`, optionally preceded by one `\r`, is the line ending — the rule of
/// `str::lines()`).
fn parse_rows(text: &str) -> Result<Vec<State>, String> {
    let mut out = Vec::new();
    for line in text.lines() {
        out.extend(parse_state_row(line.as_bytes()).map_err(|e| e.to_string())?);
    }
    Ok(out)
}

fn states(text: &str) -> Vec<State> {
    parse_rows(text).unwrap_or_else(|e| panic!("{text:?}: {e}"))
}

fn refused(text: &str) -> bool {
    parse_rows(text).is_err()
}

// ── Single rows ────────────────────────────────────────────────────────────

#[test]
fn parses_the_issue_delegation_row() {
    let s = states(DELEG);
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].kind.as_deref(), Some("deleg"));
    assert_eq!(s[0].dev, hdev(0, 0xd9));
}

#[test]
fn filenames_keep_spaces_commas_and_trailing_whitespace() {
    let row = "- 0x01: { type: open, access: rw, deny: --, superblock: \"00:2e:12\", filename: \"/my dir/a, b \", owner: \"x\\\"y\" }";
    let s = states(row);
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].kind.as_deref(), Some("open"));
    assert_eq!(s[0].dev, hdev(0, 0x2e));
}

#[test]
fn every_row_shape_the_kernel_prints_parses() {
    for (row, kind, dev) in [
        (
            "- 0x03: { type: lock, superblock: \"fd:04:393219\", filename: \"dir/f\", owner: \"lock id:\\000\\000\" }",
            "lock",
            hdev(0xfd, 4),
        ),
        (
            "- 0x04: { type: layout, superblock: \"fd:04:7\", filename: \"dir/f\" }",
            "layout",
            hdev(0xfd, 4),
        ),
        (
            "- 0x05: { type: deleg, access: w, superblock: \"00:d9:80\", filename: \"/x\", admin-revoked }",
            "deleg",
            hdev(0, 0xd9),
        ),
        (
            "- 0x06: { type: open, access: r, deny: --, superblock: \"00:d9:80\", filename: \"/x\", owner: \"o\", admin-revoked }",
            "open",
            hdev(0, 0xd9),
        ),
    ] {
        let s = states(row);
        assert_eq!(s.len(), 1, "{row:?}");
        assert_eq!(s[0].kind.as_deref(), Some(kind), "{row:?}");
        assert_eq!(s[0].dev, dev, "{row:?}");
    }
}

#[test]
fn a_filename_cannot_change_which_device_a_state_is_attributed_to() {
    // The kernel prints the name raw: `"` and a second `superblock: "` inside
    // it are data, and the first superblock wins.
    let quoted = "- 0x07: { type: deleg, access: r, superblock: \"00:d9:80\", filename: \"dir/He said \"hi\".txt\" }";
    assert_eq!(states(quoted)[0].dev, hdev(0, 0xd9));

    let spoofed = "- 0x08: { type: deleg, access: r, superblock: \"00:d9:80\", filename: \"a\", superblock: \"00:01:5\" }";
    assert_eq!(states(spoofed)[0].dev, hdev(0, 0xd9));

    // The free text cannot masquerade as the head: a row whose bare words are
    // not bare words is refused, not reinterpreted.
    let forged_head = "- 0x09: { type: \"deleg\", superblock: \"00:d9:80\", filename: \"a\" }";
    assert!(refused(forged_head));
}

#[test]
fn a_carriage_return_is_not_stripped_and_fails_loudly() {
    // `lines()` removes one `\r\n`; a second `\r` is data, and the row no
    // longer ends in ` }` — it must not parse as if it did.
    assert!(refused(&format!("{DELEG}\r\r\n")));
    assert_eq!(states(&format!("{DELEG}\r\n")).len(), 1);
}

#[test]
fn an_unrecognised_row_naming_a_superblock_is_an_error() {
    for row in [
        "0x01: { type: deleg, superblock: \"00:d9:80\" }",
        "- 0x01: type: deleg, superblock: \"00:d9:80\"",
        "- 0x01: { type: deleg, superblock: \"00:d9\" }",
        "- 0x01: { type: deleg, superblock: \"zz:d9:80\" }",
        "- 0x01: { type: deleg, superblock: \"00:d9:80\"",
        "- 0x01: { type: deleg, superblock: 00:d9:80 }",
        // A file name with a newline in it splits the row in two.
        "- 0x01: { type: deleg, access: r, superblock: \"00:d9:80\", filename: \"a",
    ] {
        assert!(refused(row), "{row:?}");
    }
}

/// An NFS client's `owner` is opaque text it chose: the word `superblock` in
/// it — even a whole `superblock: "…"` — is neither a device nor a reason to
/// fail the scan.
#[test]
fn superblock_inside_an_owner_is_report_text() {
    for row in [
        "- 0x01: { type: open, access: rw, deny: --, owner: \"my superblock owner\" }",
        "- 0x02: { type: lock, owner: \"x, superblock: \"00:01:5\" }",
        "- 0x03: { type: open, owner: \"superblock: 00:d9:80\", admin-revoked }",
    ] {
        assert!(states(row).is_empty(), "{row:?}");
    }
    // A real superblock before the owner still decides the device, and a
    // second one inside the owner does not override it.
    let row = "- 0x04: { type: open, access: r, deny: --, superblock: \"00:d9:80\", filename: \"/x\", owner: \"superblock: \"00:01:5\" }";
    assert_eq!(states(row)[0].dev, hdev(0, 0xd9));
    // A malformed superblock the kernel head prints is still refused, with or
    // without an owner after it.
    for row in [
        "- 0x05: { type: deleg, superblock: \"00:d9\", owner: \"o\" }",
        "- 0x06: { type: deleg, superblock: 00:d9:80, owner: \"superblock\" }",
    ] {
        assert!(refused(row), "{row:?}");
    }
}

#[test]
fn rows_without_a_superblock_are_ignored_or_kept_without_a_device() {
    let s = states("something else\n- 0x02: { type: layout }\n- 0x03: { type: open, closed }\n");
    assert_eq!(s.len(), 2);
    assert!(s.iter().all(|s| s.dev.is_none()));
}

#[test]
fn the_superblock_device_is_hex_where_mountinfos_is_decimal() {
    assert_eq!(parse_superblock("00:d9:80"), hdev(0, 217));
    assert_ne!(parse_superblock("00:da:80"), hdev(0, 217));
    assert_eq!(parse_superblock("103:1:5"), hdev(259, 1));
    assert_eq!(parse_superblock("0xd9"), None);
    // The helper reports it decimal, and the controller reads it back as the
    // same device mountinfo names.
    let wire = parse_superblock("00:d9:80").unwrap().to_string();
    assert_eq!(wire, "0:217");
    assert_eq!(
        DevId::parse_decimal(&wire).unwrap(),
        DevId {
            major: 0,
            minor: 217
        }
    );
}

#[test]
fn info_parses_quoted_fields() {
    let info = parse_info(
        b"clientid: 0x6d0c\naddress: \"192.168.1.10:833\"\nstatus: confirmed\nname: \"Linux NFSv4.2 bravo\"\nminor version: 2\n",
    )
    .unwrap();
    assert_eq!(info.clientid.as_deref(), Some("0x6d0c"));
    assert_eq!(info.address.as_deref(), Some("192.168.1.10:833"));
    assert_eq!(info.name.as_deref(), Some("Linux NFSv4.2 bravo"));
}

// ── Helper parse → wire → controller attribution ───────────────────────────

/// The helper's answer for `clients` (`(id, info, states)`) and the devices
/// the controller asked about (`ops::proc::read_client`): each client's rows
/// on the requested devices counted, the clients with none left out.
fn answer(devs: &[DevId], clients: &[(u64, &str, &str)]) -> NfsdClientsResult {
    // The request as the controller sends it, decoded the way the helper does.
    let wanted: BTreeSet<HelperDev> = clients_params(devs)
        .devs
        .iter()
        .map(|d| HelperDev {
            major: d.major(),
            minor: d.minor(),
        })
        .collect();
    NfsdClientsResult {
        available: true,
        clients: clients
            .iter()
            .map(|(id, info, text)| NfsClientHeld {
                id: *id,
                clientid: parse_info(info.as_bytes()).unwrap().clientid,
                held: states(text)
                    .iter()
                    .filter(|s| s.dev.is_some_and(|d| wanted.contains(&d)))
                    .count() as u64,
            })
            .filter(|c| c.held > 0)
            .collect(),
    }
}

fn held(devs: &[DevId], clients: &[(u64, &str, &str)]) -> NfsHeld {
    NfsHeld::from_results([&answer(devs, clients)])
}

fn dev(major: u32, minor: u32) -> DevId {
    DevId { major, minor }
}

#[test]
fn clients_are_counted_by_device() {
    let other = format!(
        "{DELEG}\n- 0x03: {{ type: open, access: rw, superblock: \"00:2e:7\", filename: \"/other\" }}\n"
    );
    let clients = [
        (
            5,
            "clientid: 0x1\nname: \"Linux NFSv4.2 bravo\"\n",
            other.as_str(),
        ),
        (
            9,
            "name: \"Linux NFSv4.2 courier\"\n",
            "- 0x04: { type: open, access: r, superblock: \"00:2e:9\", filename: \"/x\" }\n",
        ),
    ];
    let a = answer(&[dev(0, 0xd9)], &clients);
    assert_eq!(
        a.clients,
        vec![NfsClientHeld {
            id: 5,
            clientid: Some("0x1".into()),
            held: 1
        }],
        "client 9 holds only other-dataset state"
    );
    let h = held(&[dev(0, 0x2e)], &clients);
    assert_eq!((h.clients, h.states), (2, 2));
    assert!(!held(&[dev(0, 0x10)], &clients).any());
}

/// `info` and `states` captured from charlie (Ubuntu 24.04, kernel
/// 7.0.0-34-generic, client bravo over NFSv4.2), client 15.
const CHARLIE_INFO: &str = "clientid: 0xe013b96a71f21bdd\naddress: \"192.168.1.10:833\"\nname: \"Linux NFSv4.2 bravo\"\nminor version: 2\n";

const CHARLIE_STATES: &str = concat!(
    r#"- 0x00000001e013b96a71f21bdd908d0000: { type: deleg, access: r, admin-revoked }"#,
    "\n",
    r#"- 0x00000001e013b96a71f21bdd8e150400: { type: deleg, access: r, superblock: "00:2c:34", filename: "/" }"#,
    "\n",
    r#"- 0x00000001e013b96a71f21bdd912d0400: { type: deleg, access: r, superblock: "00:7a:3700", filename: "shadercache/8870" }"#,
    "\n",
    r#"- 0x00000001e013b96a71f21bdd9a380400: { type: deleg, access: ra, superblock: "00:7a:34775", filename: "/libraryfolder.vdf" }"#,
    "\n",
    r#"- 0x00000001e013b96a71f21bdd74390400: { type: deleg, access: ra }"#,
    "\n",
    r#"- 0x00000002e013b96a71f21bdd10380400: { type: open, access: r-, deny: --, superblock: "00:14b:1028", filename: "/.nfs000000000000040400000001", owner: "open id:\x00\x00\x00\xa4\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00Q\xff\x86=\xbfS" }"#,
    "\n",
    r#"- 0x00000004e013b96a71f21bdd493a0400: { type: open, access: r-, deny: --, superblock: "00:5c:149", filename: "data/triage.db", owner: "open id:\x00\x00\x00\x9f\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00S\xbdUC\x02\xab" }"#,
    "\n",
);

#[test]
fn the_charlie_dump_parses_with_every_row_shape_the_kernel_printed() {
    let s = states(CHARLIE_STATES);
    assert_eq!(s.len(), 7);
    // Rows without a superblock are kept, with no device: nothing can
    // attribute them to a dataset.
    assert_eq!(s[0].kind.as_deref(), Some("deleg"));
    assert!(s[0].dev.is_none());
    assert!(s[4].dev.is_none());
    assert_eq!(s[1].dev, hdev(0, 0x2c));
    assert_eq!(s[2].dev, hdev(0, 0x7a));
    // The superblock minor may be three hex digits.
    assert_eq!(s[5].dev, hdev(0, 0x14b));
    assert_eq!(s[5].kind.as_deref(), Some("open"));
    assert_eq!(s[6].dev, hdev(0, 0x5c));

    let info = parse_info(CHARLIE_INFO.as_bytes()).unwrap();
    assert_eq!(info.clientid.as_deref(), Some("0xe013b96a71f21bdd"));
    assert_eq!(info.name.as_deref(), Some("Linux NFSv4.2 bravo"));
    assert_eq!(info.address.as_deref(), Some("192.168.1.10:833"));
}

#[test]
fn the_charlie_rows_are_counted_on_the_requested_devices_only() {
    let clients = [(15, CHARLIE_INFO, CHARLIE_STATES)];

    let a = answer(&[dev(0, 0x7a)], &clients);
    assert_eq!(
        a.clients,
        vec![NfsClientHeld {
            id: 15,
            clientid: Some("0xe013b96a71f21bdd".into()),
            held: 2
        }]
    );

    // The three-digit minor is matched as 0x14b, not truncated to 0x14.
    assert_eq!(held(&[dev(0, 0x14b)], &clients).states, 1);
    assert!(!held(&[dev(0, 0x14)], &clients).any());

    // A device the client has no state on.
    assert!(!held(&[dev(0, 0xd9)], &clients).any());

    // Several devices at once.
    let h = held(&[dev(0, 0x2c), dev(0, 0x5c)], &clients);
    assert_eq!((h.clients, h.states), (1, 2));
}
