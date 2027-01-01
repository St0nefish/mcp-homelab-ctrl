//! A one-entry ustar archive: the writer that hands one file to `docker cp`,
//! and the reader that parses one back (§11.9, `docker.copy_in`).
//!
//! The format is POSIX.1-1988 (ustar) and only what one regular file needs:
//! a 512-byte header, the file's bytes padded to a block, and two zero blocks.
//! A name too long for the `name` field is split into `prefix` and `name` at a
//! `/`, which reaches 255 bytes; nothing longer is representable, and nothing
//! else is: no directory, no link, no sparse file, no extended header.
//!
//! [`read_one`] parses output a *container* controls, so it is written to be
//! total over hostile bytes: every field is bounds-checked, nothing is
//! repaired, and anything that is not exactly one regular file is a typed
//! [`TarError`] rather than a best guess.

/// One ustar block, and the size of every header.
pub const BLOCK: usize = 512;

/// Offsets within a header block, from the ustar layout.
const OFF_NAME: usize = 0;
const OFF_NAME_LEN: usize = 100;
const OFF_MODE: usize = 100;
const OFF_UID: usize = 108;
const OFF_GID: usize = 116;
const OFF_SIZE: usize = 124;
const OFF_MTIME: usize = 136;
const OFF_CHKSUM: usize = 148;
const OFF_TYPEFLAG: usize = 156;
const OFF_MAGIC: usize = 257;
const MAGIC: &[u8] = b"ustar\0";
/// Magic and version in one, as GNU and busybox `tar` write them. Such a
/// header has no name prefix.
const GNU_MAGIC: &[u8] = b"ustar  \0";
const OFF_VERSION: usize = 263;
const VERSION: &[u8] = b"00";
const OFF_PREFIX: usize = 345;
const OFF_PREFIX_LEN: usize = 155;

/// The longest name that fits the `name` field whole (the field is one byte
/// longer, for the NUL).
const NAME_MAX: usize = OFF_NAME_LEN - 1;
/// The longest `prefix` field value: the whole field, whose last byte is then
/// not a NUL. GNU tar writes one this long, and [`field_text`] reads it.
const PREFIX_MAX: usize = OFF_PREFIX_LEN;
/// The longest name the two fields together can carry: `prefix` + `/` + `name`
/// — 155 + 1 + 99.
pub const ENTRY_NAME_MAX: usize = PREFIX_MAX + 1 + NAME_MAX;

/// The 12 permission bits a mode may carry.
const MODE_MAX: u32 = 0o7777;

/// Why an archive was refused, or why one could not be built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TarError {
    /// A name was refused: it is not representable in the two ustar fields.
    #[error("invalid archive name: {0}")]
    Name(&'static str),
    /// The archive ends inside a block it had started.
    #[error("archive is {have} bytes; it needs at least {need}")]
    Truncated { have: usize, need: usize },
    /// The archive's first block is a zero block: it holds no entry.
    #[error("archive holds no entry")]
    Empty,
    /// The magic and version are not `ustar\0` and `00`.
    #[error("not a ustar archive (magic {0:?})")]
    BadMagic(String),
    /// The header's own checksum does not match its bytes.
    #[error("header checksum does not match")]
    BadChecksum,
    /// A numeric field is not octal digits followed by NUL or space padding:
    /// this includes a sign and a base-256 high bit, neither of which is
    /// repaired.
    #[error("{field} is not an octal number")]
    BadField { field: &'static str },
    /// A numeric field is too wide for the field that has to hold it.
    #[error("{field} {value:o} does not fit its {width}-byte ustar field")]
    FieldTooWide {
        field: &'static str,
        value: u64,
        width: usize,
    },
    /// The declared size runs past the bytes the archive holds.
    #[error("entry size {size} exceeds the {available} bytes after the header")]
    SizeBeyondArchive { size: u64, available: u64 },
    /// A non-zero block follows the entry: the archive is not one entry.
    #[error("archive holds more than one entry")]
    MultipleEntries,
    /// The entry is not a regular file.
    #[error("entry is not a regular file (typeflag {typeflag:#04x})")]
    NotRegularFile { typeflag: u8 },
    /// A pax or GNU extension header precedes the entry. Its payload is the
    /// only place the real name can be, and this reader does not decode it:
    /// the entry is refused rather than read under a name its own header did
    /// not carry.
    #[error("archive carries an extended header (typeflag {typeflag:#04x})")]
    ExtensionHeader { typeflag: u8 },
    /// The name is not UTF-8, so it cannot be returned as one.
    #[error("entry name is not valid UTF-8")]
    NameNotUtf8,
}

/// The one entry of an archive: its name as the archive spells it, the header
/// fields a caller asks about, and its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TarEntry {
    pub name: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub data: Vec<u8>,
}

/// An archive of exactly one regular-file entry: `path_in_tar`, `data`, and
/// the header's `mode`, `uid`, `gid` and `mtime`.
///
/// The name is a tar member name: relative, `/`-separated, at most
/// [`ENTRY_NAME_MAX`] bytes. It is validated, not repaired, so a caller that
/// passes a leading `/`, an empty component or a name no ustar header can
/// hold gets an error instead of an archive that says something else.
///
/// # Errors
///
/// [`TarError::Name`] for a name outside that contract, and
/// [`TarError::FieldTooWide`] for a mode over `0o7777` or an `mtime` the ustar
/// field cannot hold.
pub fn write_one(
    path_in_tar: &str,
    data: &[u8],
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: u64,
) -> Result<Vec<u8>, TarError> {
    let (prefix, name) = split_name(path_in_tar)?;
    if mode > MODE_MAX {
        return Err(TarError::FieldTooWide {
            field: "mode",
            value: u64::from(mode),
            width: 8,
        });
    }

    let mut block = [0u8; BLOCK];
    block[OFF_NAME..OFF_NAME + name.len()].copy_from_slice(name.as_bytes());
    block[OFF_PREFIX..OFF_PREFIX + prefix.len()].copy_from_slice(prefix.as_bytes());
    put_octal(&mut block, OFF_MODE, 8, u64::from(mode), "mode")?;
    put_octal(&mut block, OFF_UID, 8, u64::from(uid), "uid")?;
    put_octal(&mut block, OFF_GID, 8, u64::from(gid), "gid")?;
    put_octal(&mut block, OFF_SIZE, 12, data.len() as u64, "size")?;
    put_octal(&mut block, OFF_MTIME, 12, mtime, "mtime")?;
    block[OFF_TYPEFLAG] = b'0';
    block[OFF_MAGIC..OFF_MAGIC + MAGIC.len()].copy_from_slice(MAGIC);
    block[OFF_VERSION..OFF_VERSION + VERSION.len()].copy_from_slice(VERSION);
    set_checksum(&mut block);

    let mut out = Vec::with_capacity(2 * BLOCK + data.len() + padding(data.len()));
    out.extend_from_slice(&block);
    out.extend_from_slice(data);
    out.resize(out.len() + padding(data.len()), 0);
    // Two zero blocks end the archive.
    out.resize(out.len() + 2 * BLOCK, 0);
    Ok(out)
}

/// The bytes [`write_one`] produces for a payload of `data_len`: the header,
/// the payload padded out to a block, and the two zero blocks. A reader that
/// knows the size it wrote knows the size to expect back.
pub fn archive_len(data_len: usize) -> usize {
    BLOCK + data_len + padding(data_len) + 2 * BLOCK
}

/// The first header block of an archive, and nothing after it: enough to
/// know that an entry is there and what kind of thing it is, without reading
/// a byte of its payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TarHeader {
    pub name: String,
    /// The typeflag byte as the archive spells it. A regular file is `b'0'`,
    /// or `0` from a pre-ustar writer; anything else is a directory, a link
    /// or a device, and the caller decides what that means.
    pub typeflag: u8,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
}

/// The first header block of `bytes`, validated: its length, magic and
/// version, its own checksum, and every numeric field. The payload is not
/// read, so one block is enough and a declared size that runs past the buffer
/// is no refusal here — [`read_one`] applies that rule to a whole archive.
///
/// An extension header is refused, as in [`read_one`]: its payload is the
/// only place the real name can be. Every other typeflag is returned as the
/// header's own, because what a directory or a symlink means is the caller's
/// business, not the parser's.
///
/// # Errors
///
/// [`TarError::Truncated`] (less than one block), [`TarError::Empty`],
/// [`TarError::BadMagic`], [`TarError::BadChecksum`], [`TarError::BadField`],
/// [`TarError::FieldTooWide`], [`TarError::ExtensionHeader`],
/// [`TarError::Name`] or [`TarError::NameNotUtf8`].
pub fn read_header(bytes: &[u8]) -> Result<TarHeader, TarError> {
    if bytes.len() < BLOCK {
        return Err(TarError::Truncated {
            have: bytes.len(),
            need: BLOCK,
        });
    }
    let header = &bytes[..BLOCK];
    if header.iter().all(|b| *b == 0) {
        return Err(TarError::Empty);
    }
    let gnu = &header[OFF_MAGIC..OFF_MAGIC + GNU_MAGIC.len()] == GNU_MAGIC;
    if !gnu
        && (&header[OFF_MAGIC..OFF_MAGIC + MAGIC.len()] != MAGIC
            || &header[OFF_VERSION..OFF_VERSION + VERSION.len()] != VERSION)
    {
        return Err(TarError::BadMagic(
            String::from_utf8_lossy(&header[OFF_MAGIC..OFF_VERSION + VERSION.len()]).into_owned(),
        ));
    }
    check_checksum(header)?;
    let typeflag = header[OFF_TYPEFLAG];
    if matches!(typeflag, b'x' | b'g' | b'L' | b'K' | b'A') {
        return Err(TarError::ExtensionHeader { typeflag });
    }
    Ok(TarHeader {
        name: entry_name(header, gnu)?,
        typeflag,
        mode: narrow("mode", octal("mode", &header[OFF_MODE..OFF_MODE + 8])?)?,
        uid: narrow("uid", octal("uid", &header[OFF_UID..OFF_UID + 8])?)?,
        gid: narrow("gid", octal("gid", &header[OFF_GID..OFF_GID + 8])?)?,
        size: octal("size", &header[OFF_SIZE..OFF_SIZE + 12])?,
    })
}

/// Whether `typeflag` names a regular file: `0`, and a NUL typeflag from a
/// pre-ustar writer.
pub fn is_regular(typeflag: u8) -> bool {
    matches!(typeflag, b'0' | 0)
}

/// The single regular-file entry of `bytes`.
///
/// The archive must be one entry and nothing else: a header that names a
/// directory, a link or a device, a pax or GNU extension header, a second
/// entry, a size past the end of the buffer, a bad checksum or a non-octal
/// field are all refusals. Trailing zero blocks are tolerated, as the format
/// requires them.
///
/// # Errors
///
/// Any [`TarError`] above. Every byte of `bytes` is treated as hostile input:
/// no slice is taken before its bound is checked, and nothing is sanitised.
pub fn read_one(bytes: &[u8]) -> Result<TarEntry, TarError> {
    let header = read_header(bytes)?;
    if !is_regular(header.typeflag) {
        return Err(TarError::NotRegularFile {
            typeflag: header.typeflag,
        });
    }
    let available = (bytes.len() - BLOCK) as u64;
    if header.size > available {
        return Err(TarError::SizeBeyondArchive {
            size: header.size,
            available,
        });
    }
    let size = header.size as usize;
    let end = BLOCK + size;
    let padded = end + padding(size);
    if padded > bytes.len() {
        return Err(TarError::Truncated {
            have: bytes.len(),
            need: padded,
        });
    }
    let rest = &bytes[padded..];
    if rest.iter().any(|b| *b != 0) {
        return Err(TarError::MultipleEntries);
    }
    if !rest.is_empty() && !rest.len().is_multiple_of(BLOCK) {
        return Err(TarError::Truncated {
            have: bytes.len(),
            need: padded + rest.len() + padding(rest.len()),
        });
    }

    Ok(TarEntry {
        name: header.name,
        mode: header.mode,
        uid: header.uid,
        gid: header.gid,
        size: header.size,
        data: bytes[BLOCK..end].to_vec(),
    })
}

/// A header field that must fit a `u32` to be returned.
fn narrow(field: &'static str, value: u64) -> Result<u32, TarError> {
    u32::try_from(value).map_err(|_| TarError::FieldTooWide {
        field,
        value,
        width: 8,
    })
}

/// The name of the entry: `prefix` + `/` + `name` when the archive split it.
fn entry_name(header: &[u8], gnu: bool) -> Result<String, TarError> {
    let name = field_text(&header[OFF_NAME..OFF_NAME + OFF_NAME_LEN])?
        .ok_or(TarError::Name("must not be empty"))?;
    if gnu {
        return Ok(name.to_string());
    }
    let Some(prefix) = field_text(&header[OFF_PREFIX..OFF_PREFIX + OFF_PREFIX_LEN])? else {
        return Ok(name.to_string());
    };
    Ok(format!("{prefix}/{name}"))
}

/// A header field as text: up to the first NUL, or `None` when the field is
/// empty. `Err` when the bytes are not UTF-8.
fn field_text(field: &[u8]) -> Result<Option<&str>, TarError> {
    let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
    if end == 0 {
        return Ok(None);
    }
    std::str::from_utf8(&field[..end])
        .map(Some)
        .map_err(|_| TarError::NameNotUtf8)
}

/// `value` as octal digits, right-aligned in a `width`-byte field and
/// NUL-terminated, the ustar convention.
fn put_octal(
    block: &mut [u8],
    at: usize,
    width: usize,
    value: u64,
    field: &'static str,
) -> Result<(), TarError> {
    let digits = width - 1;
    let text = format!("{value:o}");
    if text.len() > digits {
        return Err(TarError::FieldTooWide {
            field,
            value,
            width,
        });
    }
    // Right-aligned, and the leading positions are ASCII `0`: the field is
    // octal digits up to its terminator, never NUL padding.
    block[at..at + digits].fill(b'0');
    let start = at + digits - text.len();
    block[start..start + text.len()].copy_from_slice(text.as_bytes());
    block[at + digits] = 0;
    Ok(())
}

/// An octal field: leading octal digits, then NUL or space padding. A sign, a
/// base-256 high bit or any other byte is a refusal, not something to skip.
fn octal(field: &'static str, raw: &[u8]) -> Result<u64, TarError> {
    let bad = || TarError::BadField { field };
    let digits = raw
        .iter()
        .position(|b| !matches!(b, b'0'..=b'7'))
        .unwrap_or(raw.len());
    if digits == 0 {
        return Err(bad());
    }
    if raw[digits..].iter().any(|b| *b != 0 && *b != b' ') {
        return Err(bad());
    }
    let mut value: u64 = 0;
    for b in &raw[..digits] {
        value = value
            .checked_mul(8)
            .and_then(|v| v.checked_add(u64::from(b - b'0')))
            .ok_or_else(bad)?;
    }
    Ok(value)
}

/// The header's checksum: the sum of its bytes with the checksum field read as
/// spaces, written as six octal digits, a NUL and a space.
fn set_checksum(block: &mut [u8]) {
    block[OFF_CHKSUM..OFF_CHKSUM + 8].copy_from_slice(b"        ");
    let sum: u32 = block.iter().map(|b| u32::from(*b)).sum();
    block[OFF_CHKSUM..OFF_CHKSUM + 6].copy_from_slice(format!("{sum:06o}").as_bytes());
    block[OFF_CHKSUM + 6] = 0;
    block[OFF_CHKSUM + 7] = b' ';
}

/// The header's own checksum, verified.
fn check_checksum(header: &[u8]) -> Result<(), TarError> {
    let claimed = octal("chksum", &header[OFF_CHKSUM..OFF_CHKSUM + 8])?;
    let mut copy = [0u8; BLOCK];
    copy.copy_from_slice(header);
    copy[OFF_CHKSUM..OFF_CHKSUM + 8].copy_from_slice(b"        ");
    let sum: u32 = copy.iter().map(|b| u32::from(*b)).sum();
    if u64::from(sum) == claimed {
        Ok(())
    } else {
        Err(TarError::BadChecksum)
    }
}

/// The bytes to pad a payload of `len` bytes out to a block boundary.
fn padding(len: usize) -> usize {
    (BLOCK - len % BLOCK) % BLOCK
}

/// The `prefix` and `name` fields a name goes in: whole when it fits the name
/// field, otherwise split at the last `/` that leaves both fields big enough.
fn split_name(name: &str) -> Result<(&str, &str), TarError> {
    let refuse = |rule| Err(TarError::Name(rule));
    if name.is_empty() {
        return refuse("must not be empty");
    }
    if name.as_bytes().contains(&0) {
        return refuse("must not contain NUL");
    }
    if name.len() > ENTRY_NAME_MAX {
        return refuse("at most 255 bytes");
    }
    if name.starts_with('/') {
        return refuse("must be relative (no leading `/`)");
    }
    if name.ends_with('/') {
        return refuse("must not end with `/`");
    }
    for component in name.split('/') {
        match component {
            "" => return refuse("must not contain an empty component (`//`)"),
            "." => return refuse("must not contain a `.` component"),
            ".." => return refuse("must not contain a `..` component"),
            _ => {}
        }
    }
    if name.len() <= NAME_MAX {
        return Ok(("", name));
    }
    // The split is at a `/`: the bytes before it are the prefix, the ones
    // after it the name. The last `/` that leaves room in both is the one
    // that keeps the prefix as long as the two fields allow.
    for (i, b) in name.bytes().enumerate().rev() {
        if b != b'/' || i == 0 || i > PREFIX_MAX || name.len() - i - 1 > NAME_MAX {
            continue;
        }
        return Ok((&name[..i], &name[i + 1..]));
    }
    refuse("too long to split into the ustar prefix and name fields")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Re-checksum a mutated header, so a test refuses on the field it changed
    /// and not on the checksum.
    fn fixed(mut bytes: Vec<u8>) -> Vec<u8> {
        set_checksum(&mut bytes[..BLOCK]);
        bytes
    }

    fn sample() -> Vec<u8> {
        write_one("etc/app.conf", b"hello", 0o644, 0, 0, 1_700_000_000).unwrap()
    }

    fn read(archive: &[u8]) -> TarEntry {
        read_one(archive).expect("the archive is one regular file")
    }

    #[test]
    fn round_trip() {
        let archive = sample();
        let entry = read(&archive);
        assert_eq!(entry.name, "etc/app.conf");
        assert_eq!(entry.data, b"hello");
        assert_eq!(entry.size, 5);
        assert_eq!(entry.mode, 0o644);
        assert_eq!((entry.uid, entry.gid), (0, 0));
        // header + one padded payload + two zero blocks.
        assert_eq!(archive.len(), 4 * BLOCK);
    }

    #[test]
    fn uid_gid_and_mode_survive_the_round_trip() {
        let archive = write_one("srv/run.sh", b"#!/bin/sh\n", 0o4755, 1001, 1002, 0).unwrap();
        let entry = read(&archive);
        assert_eq!(entry.mode, 0o4755);
        assert_eq!((entry.uid, entry.gid), (1001, 1002));
    }

    #[test]
    fn header_fields_are_where_ustar_puts_them() {
        let archive = sample();
        assert_eq!(&archive[OFF_MAGIC..OFF_MAGIC + 6], b"ustar\0");
        assert_eq!(&archive[OFF_VERSION..OFF_VERSION + 2], b"00");
        assert_eq!(archive[OFF_TYPEFLAG], b'0');
        assert_eq!(&archive[OFF_NAME..OFF_NAME + 12], b"etc/app.conf");
        assert_eq!(&archive[OFF_SIZE..OFF_SIZE + 12], b"00000000005\0");
        assert_eq!(&archive[OFF_MODE..OFF_MODE + 8], b"0000644\0");
    }

    #[test]
    fn names_at_the_name_field_boundary() {
        // 99 bytes fit the name field whole; 100 need the prefix split, and so
        // a `/` to split at.
        let whole = "a".repeat(NAME_MAX);
        assert_eq!(
            read(&write_one(&whole, b"x", 0o600, 0, 0, 0).unwrap()).name,
            whole
        );

        let split = format!("a/{}", "b".repeat(NAME_MAX - 1));
        assert_eq!(split.len(), 100);
        assert_eq!(
            read(&write_one(&split, b"x", 0o600, 0, 0, 0).unwrap()).name,
            split
        );
        let split = format!("a/{}", "b".repeat(NAME_MAX));
        assert_eq!(split.len(), 101);
        assert_eq!(
            read(&write_one(&split, b"x", 0o600, 0, 0, 0).unwrap()).name,
            split
        );
        // A single component past the name field is not representable.
        assert_eq!(
            write_one(&"a".repeat(100), b"x", 0o600, 0, 0, 0),
            Err(TarError::Name(
                "too long to split into the ustar prefix and name fields"
            ))
        );
    }

    #[test]
    fn names_at_the_prefix_split_maximum() {
        let longest = format!("{}/{}", "a".repeat(PREFIX_MAX), "b".repeat(NAME_MAX));
        assert_eq!(longest.len(), ENTRY_NAME_MAX);
        assert_eq!(ENTRY_NAME_MAX, 255);
        assert_eq!(
            read(&write_one(&longest, b"x", 0o600, 0, 0, 0).unwrap()).name,
            longest
        );

        let over = format!("{}/{}", "a".repeat(PREFIX_MAX), "b".repeat(NAME_MAX + 1));
        assert_eq!(over.len(), 256);
        assert!(write_one(&over, b"x", 0o600, 0, 0, 0).is_err());
        assert!(write_one(&"a".repeat(256), b"x", 0o600, 0, 0, 0).is_err());
    }

    #[test]
    fn names_are_refused_not_repaired() {
        for bad in [
            "",
            "/etc/hosts",
            "etc/",
            "etc//hosts",
            "./etc",
            "../etc",
            "etc/./hosts",
            "etc/../hosts",
            "a\0b",
        ] {
            assert!(write_one(bad, b"x", 0o600, 0, 0, 0).is_err(), "{bad:?}");
        }
        assert!(write_one("etc/hosts", b"x", 0o10000, 0, 0, 0).is_err());
        assert!(write_one("etc/hosts", b"x", 0o644, 0, 0, u64::MAX).is_err());
    }

    #[test]
    fn empty_and_padded_payloads() {
        for len in [0usize, 1, 511, 512, 513] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let archive = write_one("f", &data, 0o600, 0, 0, 0).unwrap();
            assert_eq!(
                archive.len(),
                BLOCK + len + padding(len) + 2 * BLOCK,
                "{len} bytes"
            );
            let entry = read(&archive);
            assert_eq!(entry.data, data);
            assert_eq!(entry.size, len as u64);
        }
    }

    #[test]
    fn a_truncated_archive_is_refused() {
        let archive = sample();
        assert!(matches!(
            read_one(&archive[..archive.len() - 1]),
            Err(TarError::Truncated { .. })
        ));
        for len in [0, 1, 511] {
            assert!(
                matches!(read_one(&archive[..len]), Err(TarError::Truncated { .. })),
                "{len} bytes"
            );
        }
        // A header declaring 5 bytes, of which only 3 arrive.
        assert!(matches!(
            read_one(&archive[..BLOCK + 3]),
            Err(TarError::SizeBeyondArchive { .. })
        ));
        // The payload is whole but its padding is cut off.
        assert!(matches!(
            read_one(&archive[..BLOCK + 5 + 1]),
            Err(TarError::Truncated { .. })
        ));
    }

    #[test]
    fn a_bad_checksum_is_refused() {
        let mut archive = sample();
        archive[OFF_NAME] = b'E';
        assert_eq!(read_one(&archive).unwrap_err(), TarError::BadChecksum);
        // The same edit, with the checksum recomputed, is accepted.
        assert_eq!(read(&fixed(archive)).name, "Etc/app.conf");
    }

    #[test]
    fn a_zero_header_is_no_entry() {
        assert_eq!(read_one(&[0u8; BLOCK]).unwrap_err(), TarError::Empty);
        assert_eq!(
            read_one(&[]).unwrap_err(),
            TarError::Truncated {
                have: 0,
                need: BLOCK
            }
        );
    }

    #[test]
    fn anything_but_a_regular_file_is_refused() {
        for (typeflag, what) in [
            (b'5', "directory"),
            (b'2', "symlink"),
            (b'1', "hardlink"),
            (b'3', "character device"),
            (b'6', "fifo"),
            (b'7', "contiguous file"),
        ] {
            let mut archive = sample();
            archive[OFF_TYPEFLAG] = typeflag;
            assert_eq!(
                read_one(&fixed(archive)).unwrap_err(),
                TarError::NotRegularFile { typeflag },
                "{what}"
            );
        }
    }

    #[test]
    fn extension_headers_are_refused_not_followed() {
        for typeflag in *b"xgLK" {
            let mut archive = sample();
            archive[OFF_TYPEFLAG] = typeflag;
            assert_eq!(
                read_one(&fixed(archive)).unwrap_err(),
                TarError::ExtensionHeader { typeflag }
            );
        }
    }

    #[test]
    fn a_second_entry_is_refused() {
        let mut archive = sample();
        let second = write_one("etc/other", b"y", 0o600, 0, 0, 0).unwrap();
        archive.splice(BLOCK + 512..BLOCK + 512, second[..BLOCK].iter().copied());
        assert_eq!(read_one(&archive).unwrap_err(), TarError::MultipleEntries);
        // One trailing zero block instead of two is still just padding.
        assert_eq!(read(&sample()[..3 * BLOCK]).name, "etc/app.conf");
    }

    #[test]
    fn a_hostile_size_field_is_refused() {
        // The widest the field holds, far past what the archive carries.
        let mut archive = sample();
        archive[OFF_SIZE..OFF_SIZE + 11].copy_from_slice(b"77777777777");
        assert_eq!(
            read_one(&fixed(archive)).unwrap_err(),
            TarError::SizeBeyondArchive {
                size: 0o77777777777,
                available: 3 * BLOCK as u64
            }
        );
        // A size whose octal value would overflow on the way to a slice.
        let mut archive = sample();
        archive[OFF_SIZE..OFF_SIZE + 11].copy_from_slice(b"77777777776");
        assert!(matches!(
            read_one(&fixed(archive)),
            Err(TarError::SizeBeyondArchive { .. })
        ));
    }

    #[test]
    fn non_octal_fields_are_refused() {
        for (at, width, what) in [
            (OFF_MODE, 8, "mode"),
            (OFF_UID, 8, "uid"),
            (OFF_GID, 8, "gid"),
            (OFF_SIZE, 12, "size"),
        ] {
            for filler in [b'-', 0x80, b'9'] {
                let mut archive = sample();
                archive[at..at + width].fill(filler);
                assert!(
                    matches!(read_one(&fixed(archive)), Err(TarError::BadField { .. })),
                    "{what} filled with {filler:#04x}"
                );
            }
            // An all-NUL field carries no digits at all.
            let mut archive = sample();
            archive[at..at + width].fill(0);
            assert!(
                matches!(
                    read_one(&fixed(archive)),
                    Err(TarError::BadField { field }) if field == what
                ),
                "{what}"
            );
        }
    }

    /// As GNU and busybox `tar` write it; what stands where ustar has the
    /// prefix is not part of the name.
    #[test]
    fn a_gnu_header_is_read() {
        let mut archive = sample();
        archive[OFF_MAGIC..OFF_MAGIC + GNU_MAGIC.len()].copy_from_slice(GNU_MAGIC);
        archive[OFF_PREFIX] = b'1';
        let want = read_one(&sample()).unwrap();
        assert_eq!(read_one(&fixed(archive)).unwrap(), want);
    }

    #[test]
    fn a_non_ustar_magic_is_refused() {
        let mut archive = sample();
        archive[OFF_MAGIC..OFF_MAGIC + 6].copy_from_slice(b"ustar ");
        assert!(matches!(
            read_one(&fixed(archive)),
            Err(TarError::BadMagic(_))
        ));
    }

    #[test]
    fn a_non_utf8_name_is_refused() {
        let mut archive = sample();
        archive[OFF_NAME] = 0xff;
        archive[OFF_NAME + 1] = 0xfe;
        assert_eq!(
            read_one(&fixed(archive)).unwrap_err(),
            TarError::NameNotUtf8
        );
    }

    #[test]
    fn an_empty_name_field_is_refused() {
        let mut archive = sample();
        archive[OFF_NAME] = 0;
        assert_eq!(
            read_one(&fixed(archive)).unwrap_err(),
            TarError::Name("must not be empty")
        );
    }

    /// Hostile bytes: every single-byte mutation of a valid archive, at every
    /// offset, and every truncation of it, must be an answer, never a panic.
    #[test]
    fn no_byte_of_a_hostile_archive_can_panic_the_reader() {
        let base = sample();
        for at in 0..base.len() {
            for byte in [0u8, 0x2f, 0x2e, b'x', b'7', 0xff] {
                let mut bytes = base.clone();
                bytes[at] = byte;
                let _ = read_one(&bytes);
            }
        }
        for len in 0..base.len() {
            let _ = read_one(&base[..len]);
        }
    }
}
