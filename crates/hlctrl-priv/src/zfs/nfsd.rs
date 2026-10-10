//! nfsd's client table: `/proc/fs/nfsd/clients/<id>/{info,states}` and
//! `/proc/fs/nfsd/unlock_filesystem` (§11.8).
//!
//! # `info`
//!
//! `key: value` rows; the values this reports are `clientid`, `address` and
//! `name`, each with one pair of surrounding quotes removed. Unknown keys are
//! ignored.
//!
//! # `states`
//!
//! One row per state, printed by the kernel's `nfs4_show_{open,lock,deleg,
//! layout}`:
//!
//! ```text
//! - 0x00000001e013b96a71f21bdd8e150400: { type: deleg, access: r, superblock: "00:2c:34", filename: "/" }
//! - 0x00000001e013b96a71f21bdd908d0000: { type: deleg, access: r, admin-revoked }
//! - 0x…: { type: open, access: r-, deny: --, superblock: "00:5c:149", filename: "data/x.db", owner: "open id:\x00…" }
//! ```
//!
//! Everything up to and including `superblock` is kernel-generated bare
//! words. The free text (`filename`, `owner`) only follows it and may hold
//! anything, `"`, `, ` and `superblock: "` included, so the device is read
//! only from the kernel-generated head: the head ends at the first
//! `filename: "` or `owner: "`. A row whose head mentions `superblock` and
//! does not fit the grammar fails the parse — a skipped row would be state
//! the destroy never sees, and never releases. A client's `states` can be
//! tens of MiB (one row per delegation), so it is parsed a row at a time
//! ([`parse_state_row`]) as it is read, never whole. `superblock:` is **hex**
//! `major:minor:inode`; mountinfo's device is decimal, and both decode to a
//! [`DevId`].

use super::OutputError;
use super::mountinfo::DevId;

/// One state row, reduced to what the ops report and decide on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    pub kind: Option<String>,
    pub dev: Option<DevId>,
}

/// The `info` fields reported.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Info {
    pub clientid: Option<String>,
    pub address: Option<String>,
    pub name: Option<String>,
}

fn unquote(v: &str) -> &str {
    v.strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(v)
}

/// Parse an `info` file.
///
/// # Errors
///
/// [`OutputError`] when it is not UTF-8.
pub fn parse_info(bytes: &[u8]) -> Result<Info, OutputError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| OutputError::new("nfsd info", "not UTF-8".to_string()))?;
    let mut info = Info::default();
    for line in text.lines() {
        let Some((key, value)) = line.split_once(": ") else {
            continue;
        };
        let value = Some(unquote(value).to_string());
        match key {
            "clientid" => info.clientid = value,
            "address" => info.address = value,
            "name" => info.name = value,
            _ => {}
        }
    }
    Ok(info)
}

/// `superblock:`'s `"<maj hex>:<min hex>:<inode>"`.
pub fn parse_superblock(s: &str) -> Option<DevId> {
    let mut parts = s.split(':');
    let (Some(maj), Some(min), Some(ino), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    if ino.is_empty() {
        return None;
    }
    let hex = |s: &str| {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            None
        } else {
            u32::from_str_radix(s, 16).ok()
        }
    };
    Some(DevId {
        major: hex(maj)?,
        minor: hex(min)?,
    })
}

const SUPERBLOCK_KEY: &str = "superblock: \"";
const FREE_TEXT_KEYS: [&str; 2] = ["filename: \"", "owner: \""];

/// The kernel-generated part of a row body.
fn kernel_head(s: &str) -> &str {
    let end = FREE_TEXT_KEYS
        .iter()
        .filter_map(|k| s.find(k))
        .min()
        .unwrap_or(s.len());
    &s[..end]
}

fn is_word(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The `type` of a head of `word: word` pairs and bare flags; `Err(())` when
/// a token is neither.
fn head_type(head: &str) -> Result<Option<&str>, ()> {
    let mut kind = None;
    if head.is_empty() {
        return Ok(kind);
    }
    for token in head.split(", ") {
        match token.split_once(": ") {
            Some((k, v)) if is_word(k) && is_word(v) => {
                if k == "type" {
                    kind.get_or_insert(v);
                }
            }
            None if is_word(token) => {}
            _ => return Err(()),
        }
    }
    Ok(kind)
}

/// One row: `None` when it is not a state row this grammar reads.
fn parse_state_line(line: &str) -> Option<Result<State, String>> {
    let rest = line.strip_prefix("- ")?;
    let (stateid, body) = rest.split_once(": ")?;
    let hex = stateid.strip_prefix("0x")?;
    if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let inner = body.strip_prefix("{ ")?.strip_suffix(" }")?;
    match kernel_head(inner).find(SUPERBLOCK_KEY) {
        None => {
            let kind = head_type(inner).ok()?;
            Some(Ok(State {
                kind: kind.map(str::to_string),
                dev: None,
            }))
        }
        Some(at) => {
            let head = if at == 0 {
                ""
            } else {
                inner[..at].strip_suffix(", ")?
            };
            let kind = head_type(head).ok()?;
            let after = &inner[at + SUPERBLOCK_KEY.len()..];
            let sb = &after[..after.find('"')?];
            Some(
                parse_superblock(sb)
                    .map(|dev| State {
                        kind: kind.map(str::to_string),
                        dev: Some(dev),
                    })
                    .ok_or_else(|| format!("superblock {sb:?}")),
            )
        }
    }
}

/// Parse one row of a `states` file, as the splitter handed it (its line
/// ending already removed; every byte is data). `None` for an empty row and
/// for a row that is not a state row and names no superblock.
///
/// # Errors
///
/// [`OutputError`] for a row that is not UTF-8, a superblock that does not
/// decode, or a row whose kernel-generated head names a superblock but does
/// not fit the grammar.
pub fn parse_state_row(row: &[u8]) -> Result<Option<State>, OutputError> {
    const S: &str = "nfsd states";
    let line = std::str::from_utf8(row).map_err(|_| {
        OutputError::new(
            S,
            format!("row {:?} is not UTF-8", String::from_utf8_lossy(row)),
        )
    })?;
    if line.is_empty() {
        return Ok(None);
    }
    match parse_state_line(line) {
        Some(Ok(s)) => Ok(Some(s)),
        Some(Err(why)) => Err(OutputError::new(S, format!("row {line:?}: {why}"))),
        None if kernel_head(line).contains("superblock") => Err(OutputError::new(
            S,
            format!("row {line:?} names a superblock but is not in the known shape"),
        )),
        None => Ok(None),
    }
}

/// The bytes written to `unlock_filesystem` for `mount_point`: the path with
/// space, tab, newline and backslash octal-escaped (nfsd reads it with
/// `qword_get`), then `\n`.
pub fn unlock_line(mount_point: &str) -> Vec<u8> {
    let mut v = super::mountinfo::encode_octal(mount_point).into_bytes();
    v.push(b'\n');
    v
}

/// Whether this node's nfsd offers `unlock_filesystem` (`meta.hello`'s
/// `features.nfsd_unlock`, §4.6).
pub fn unlock_available() -> bool {
    super::procfs::ProcRoot::open(super::procfs::PROC)
        .ok()
        .and_then(|p| p.stat("fs/nfsd/unlock_filesystem").ok().flatten())
        .is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every state row of `bytes`, split the way `str::lines()` splits.
    fn parse_states(bytes: &[u8]) -> Result<Vec<State>, OutputError> {
        let text = std::str::from_utf8(bytes).unwrap();
        let mut out = Vec::new();
        for line in text.lines() {
            out.extend(parse_state_row(line.as_bytes())?);
        }
        Ok(out)
    }

    #[test]
    fn info_rows() {
        // `/proc/fs/nfsd/clients/<id>/info` on Ubuntu 24.04 (kernel 6.8).
        let info = parse_info(
            b"clientid: 0xe013b96a71f21bdd\naddress: \"10.0.0.5:847\"\nstatus: confirmed\n\
seconds from last renew: 12\nname: \"Linux NFSv4.2 bravo\"\nminor version: 2\n",
        )
        .unwrap();
        assert_eq!(info.clientid.as_deref(), Some("0xe013b96a71f21bdd"));
        assert_eq!(info.address.as_deref(), Some("10.0.0.5:847"));
        assert_eq!(info.name.as_deref(), Some("Linux NFSv4.2 bravo"));
    }

    #[test]
    fn state_rows() {
        let s = parse_states(
            b"- 0x00000001e013b96a71f21bdd8e150400: { type: deleg, access: r, superblock: \"00:2c:34\", filename: \"/\" }\n\
- 0x00000001e013b96a71f21bdd912d0400: { type: deleg, access: r, superblock: \"00:7a:3700\", filename: \"shadercache/8870\" }\n\
- 0x00000001e013b96a71f21bdd908d0000: { type: deleg, access: r, admin-revoked }\n\
- 0x00000001e013b96a71f21bdd74390400: { type: open, access: r-, deny: --, superblock: \"00:5c:14b\", filename: \"a, superblock: \\\"ff:ff:1\\\"\", owner: \"open id:\\x00\" }\n",
        )
        .unwrap();
        assert_eq!(s.len(), 4);
        assert_eq!(s[0].kind.as_deref(), Some("deleg"));
        assert_eq!(
            s[0].dev,
            Some(DevId {
                major: 0,
                minor: 0x2c
            })
        );
        assert_eq!(
            s[1].dev,
            Some(DevId {
                major: 0,
                minor: 0x7a
            })
        );
        assert_eq!(s[2].dev, None);
        // The first superblock (in the kernel head) wins over the one in the
        // file name.
        assert_eq!(
            s[3].dev,
            Some(DevId {
                major: 0,
                minor: 0x5c
            })
        );
        assert_eq!(s[3].kind.as_deref(), Some("open"));
    }

    #[test]
    fn a_malformed_superblock_row_fails_closed() {
        for bad in [
            &b"- 0x01: { type: deleg, superblock: \"zz:2c:34\" }\n"[..],
            b"- 0x01: { type: deleg, superblock: \"00:2c\" }\n",
            b"- 0x01: {type: deleg, superblock: \"00:2c:34\"}\n",
            b"garbage superblock\n",
        ] {
            assert!(
                parse_states(bad).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        // A row that names no superblock and is not a state row is skipped.
        assert!(parse_states(b"unrelated\n").unwrap().is_empty());
        assert!(parse_state_row(b"").unwrap().is_none());
        assert!(parse_state_row(b"- 0x01: { type: deleg, superblock: \"00:2c:34\" }\xff").is_err());
    }

    #[test]
    fn unlock_lines_escape_the_mount_point() {
        assert_eq!(unlock_line("/tank/my app"), b"/tank/my\\040app\n");
    }
}
