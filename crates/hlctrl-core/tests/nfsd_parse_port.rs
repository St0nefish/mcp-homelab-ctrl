//! The nfsd client-table parsing cases, run against the parser that now owns
//! them: the node helper's `hlctrl_priv::zfs::nfsd` reads each client's
//! `info` and `states`, and the controller attributes the states to devices
//! (`hlctrl_core::fs::nfsd`). The end-to-end cases go through both: the
//! helper's parse, its wire answer, `NfsScan::from_result` and `holds_on`.
//!
//! The helper reports a state's `kind` and device only; the cases that once
//! checked a row's `stateid`, `access` or `filename` check what decides
//! attribution — that the row parses (or is refused) and which device it
//! names.

use hlctrl_core::fs::mountinfo::DevId;
use hlctrl_core::fs::nfsd::{NfsClientId, NfsScan, holds_on};
use hlctrl_priv::proto::zfs_ops::{
    NfsClient as WireClient, NfsState as WireState, NfsdClientsResult,
};
use hlctrl_priv::zfs::mountinfo::DevId as HelperDev;
use hlctrl_priv::zfs::nfsd::{State, parse_info, parse_states, parse_superblock};

const DELEG: &str = "- 0x00000001aabbccdd00000002: { type: deleg, access: r, superblock: \"00:d9:80\", filename: \"/.env\" }";

fn hdev(major: u32, minor: u32) -> Option<HelperDev> {
    Some(HelperDev { major, minor })
}

fn states(text: &str) -> Vec<State> {
    parse_states(text.as_bytes()).unwrap_or_else(|e| panic!("{text:?}: {e}"))
}

fn refused(text: &str) -> bool {
    parse_states(text.as_bytes()).is_err()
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

/// One client directory as the helper turns it into its wire answer
/// (`ops::proc::read_client`).
fn client(id: u64, info: &str, states_text: &str) -> WireClient {
    let info = parse_info(info.as_bytes()).unwrap();
    WireClient {
        id,
        clientid: info.clientid,
        name: info.name,
        address: info.address,
        states: states(states_text)
            .into_iter()
            .map(|s| WireState {
                dev: s.dev.map(|d| d.to_string()),
                kind: s.kind,
            })
            .collect(),
    }
}

fn scan(clients: Vec<WireClient>) -> NfsScan {
    NfsScan::from_result(NfsdClientsResult {
        available: true,
        clients,
    })
    .unwrap()
}

fn dev(major: u32, minor: u32) -> DevId {
    DevId { major, minor }
}

#[test]
fn clients_are_attributed_holds_by_device() {
    let s = scan(vec![
        client(
            5,
            "clientid: 0x1\nname: \"Linux NFSv4.2 bravo\"\n",
            &format!(
                "{DELEG}\n- 0x03: {{ type: open, access: rw, superblock: \"00:2e:7\", filename: \"/other\" }}\n"
            ),
        ),
        client(
            9,
            "name: \"Linux NFSv4.2 courier\"\n",
            "- 0x04: { type: open, access: r, superblock: \"00:2e:9\", filename: \"/x\" }\n",
        ),
    ]);
    assert_eq!(s.clients.len(), 2);
    let holds = holds_on(&s.clients, &[dev(0, 0xd9)]);
    assert_eq!(holds.len(), 1, "client 9 holds only other-dataset state");
    assert_eq!(holds[0].client_id, NfsClientId::from(5));
    assert_eq!(holds[0].held.len(), 1);
    assert_eq!(holds[0].other.len(), 1);
    assert_eq!(holds[0].other[0].dev, Some(dev(0, 0x2e)));
    assert_eq!(holds[0].name.as_deref(), Some("Linux NFSv4.2 bravo"));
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
fn holds_on_picks_the_charlie_rows_of_the_given_device() {
    let s = scan(vec![client(15, CHARLIE_INFO, CHARLIE_STATES)]);
    let clients = &s.clients;

    let holds = holds_on(clients, &[dev(0, 0x7a)]);
    assert_eq!(holds.len(), 1);
    assert_eq!(holds[0].client_id, NfsClientId::from(15));
    assert_eq!(holds[0].held.len(), 2);
    assert!(holds[0].held.iter().all(|s| s.dev == Some(dev(0, 0x7a))));
    // Everything else the client holds, the rows with no device included, is
    // what an expiry would also drop.
    assert_eq!(holds[0].other.len(), 5);
    assert_eq!(holds[0].name.as_deref(), Some("Linux NFSv4.2 bravo"));

    // The three-digit minor is matched as 0x14b, not truncated to 0x14.
    let holds = holds_on(clients, &[dev(0, 0x14b)]);
    assert_eq!(holds[0].held.len(), 1);
    assert!(holds_on(clients, &[dev(0, 0x14)]).is_empty());

    // A device the client has no state on, and none at all.
    assert!(holds_on(clients, &[dev(0, 0xd9)]).is_empty());
    assert!(holds_on(clients, &[]).is_empty());

    // Several devices at once.
    let holds = holds_on(clients, &[dev(0, 0x2c), dev(0, 0x5c)]);
    assert_eq!(holds[0].held.len(), 2);
    assert_eq!(holds[0].other.len(), 5);
}
