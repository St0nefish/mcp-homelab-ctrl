//! The `docker.*` (§11.9) and `compose.*` (§11.10) ops: their newtypes,
//! params and results.
//!
//! Every caller value is a validated newtype on decode. None of them reaches
//! docker verbatim where an enumeration exists: a [`ContainerRef`] is a
//! lookup key into `docker ps -a`, a `ProjectName` into the helper's own
//! project enumeration (§10.1); only the full container id the helper found
//! is ever sent.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::floor::FloorRule;

use super::frame::limits;
use super::method::Method;
use super::ops::{NoParams, Op};
use super::role::Role;
use super::stream::{Sha256Hex, StreamIn};
use super::types::{LockName, NameError, PathRef, ProjectName, RelPath, RootName, ServiceName};

fn name_error(what: &'static str, value: &str, rule: &'static str) -> NameError {
    NameError {
        what,
        value: value.chars().take(128).collect(),
        rule,
    }
}

/// Declare a `String`-backed newtype validated by `$validate` on decode.
macro_rules! docker_newtype {
    ($(#[$meta:meta])* $name:ident, $what:literal, $validate:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[cfg_attr(test, derive(schemars::JsonSchema))]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            /// Parse a caller-supplied value.
            ///
            /// # Errors
            ///
            /// [`NameError`] naming the rule the value broke.
            pub fn parse(s: &str) -> Result<Self, NameError> {
                let check: fn(&str) -> Result<(), &'static str> = $validate;
                check(s).map_err(|rule| name_error($what, s, rule))?;
                Ok(Self(s.to_string()))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = NameError;
            fn try_from(s: String) -> Result<Self, NameError> {
                Self::parse(&s)
            }
        }

        impl From<$name> for String {
            fn from(v: $name) -> String {
                v.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

fn container_name_rule(s: &str) -> Result<(), &'static str> {
    let mut chars = s.chars();
    if !chars.next().is_some_and(|c| c.is_ascii_alphanumeric()) {
        return Err("must start with [A-Za-z0-9]");
    }
    if s.len() > 128 {
        return Err("at most 128 bytes");
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')) {
        return Err("must match [A-Za-z0-9][A-Za-z0-9_.-]*");
    }
    Ok(())
}

docker_newtype!(
    /// A container as the caller names it (§10.1): a container name, or an
    /// id prefix of 12 to 64 lowercase hex characters. Both are
    /// `[A-Za-z0-9][A-Za-z0-9_.-]*`, at most 128 bytes. Resolved against
    /// `docker ps -a --no-trunc` — an exact name first, then a unique id
    /// prefix — and sent to docker only as the full 64-hex id found there.
    ContainerRef,
    "container",
    container_name_rule
);

impl ContainerRef {
    /// Whether the value can be an id prefix: 12..=64 lowercase hex.
    pub fn as_id_prefix(&self) -> Option<&str> {
        let s = self.0.as_str();
        ((12..=64).contains(&s.len()) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
            .then_some(s)
    }
}

docker_newtype!(
    /// A container name for `docker.ps`'s `name` filter, matched exactly in
    /// the helper: `[A-Za-z0-9][A-Za-z0-9_.-]*`, at most 128 bytes.
    ContainerName,
    "container name",
    container_name_rule
);

/// `PATH_MAX`, the longest path a container accepts.
pub const CONTAINER_PATH_MAX: usize = 4096;

fn container_path_rule(s: &str) -> Result<(), &'static str> {
    if s.is_empty() {
        return Err("must not be empty");
    }
    if s.len() > CONTAINER_PATH_MAX {
        return Err("at most 4096 bytes");
    }
    if s.chars().any(char::is_control) {
        return Err("must not contain NUL or control characters");
    }
    if !s.starts_with('/') {
        return Err("must be absolute (leading `/`)");
    }
    if s == "/" {
        return Err("must name a file, not `/` itself");
    }
    if s.ends_with('/') {
        return Err("must not end with `/`");
    }
    // `s` starts with `/`, so the components are what follows it.
    for component in s[1..].split('/') {
        match component {
            "" => return Err("must not contain an empty component (`//`)"),
            "." => return Err("must not contain a `.` component"),
            ".." => return Err("must not contain a `..` component"),
            _ => {}
        }
    }
    Ok(())
}

docker_newtype!(
    /// A path inside a container (`docker.copy_in`, §11.9): absolute,
    /// 1..=4096 bytes, no NUL or control character, no empty, `.` or `..`
    /// component, no trailing `/`, and not `/` itself. Like
    /// [`crate::proto::types::RelPath`] nothing is collapsed: a value that is
    /// not already in this form is refused, so there is exactly one spelling
    /// of every path and the helper never repairs a caller's value. A doubled
    /// `/` is refused rather than read as one, and so is a `..`, which is what
    /// keeps the spelling the container resolves and the spelling the request
    /// named the same path.
    ContainerPath,
    "container path",
    container_path_rule
);

docker_newtype!(
    /// An image reference (`docker.image_inspect`, §11.9): the reference
    /// grammar's characters `[A-Za-z0-9._/:@-]`, 1..=512 bytes, starting
    /// with `[A-Za-z0-9]` (so never `-`), with no `//`, `..` or `::`. An
    /// image id (`sha256:<hex>`) is a reference too. Passed after `--`.
    ImageRef,
    "image reference",
    |s| {
        if !s.chars().next().is_some_and(|c| c.is_ascii_alphanumeric()) {
            return Err("must start with [A-Za-z0-9]");
        }
        if s.len() > 512 {
            return Err("at most 512 bytes");
        }
        if !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | ':' | '@' | '-'))
        {
            return Err("must match [A-Za-z0-9._/:@-]");
        }
        if s.contains("//") || s.contains("..") || s.contains("::") {
            return Err("must not contain `//`, `..` or `::`");
        }
        Ok(())
    }
);

docker_newtype!(
    /// `docker logs --since` (§11.9), at most [`SINCE_MAX`] bytes: a Go
    /// duration, a unix timestamp, or a date/time (see [`since_rule`]).
    Since,
    "since",
    since_rule
);

/// The longest `since` value.
pub const SINCE_MAX: usize = 64;

/// `docker logs --since`: a strict subset of what docker's `GetTimestamp`
/// accepts, and nothing it rejects. Grammar checked against moby
/// `api/types/time/timestamp.go` (v27.5.1, `GetTimestamp` and
/// `parseTimestamp`):
///
/// - a Go duration (`time.ParseDuration`), unsigned: one or more
///   `<number><unit>`, number `\d+(\.\d*)?` or `\.\d+`, unit
///   `ns|us|µs|μs|ms|s|m|h` (`1h30m`, `1.5h`); at most `i64::MAX` ns. There
///   is no day unit: `7d` is not accepted, as docker refuses it;
/// - a unix timestamp `\d{1,18}(\.\d{1,9})?` (`parseTimestamp`; `0` too);
/// - a date `YYYY-MM-DD`, then optionally `THH`, `THH:MM`, `THH:MM:SS` or
///   `THH:MM:SS.\d{1,9}`, then optionally a zone `Z` or `±HH:MM`. Without a
///   zone it is local time (`2006-01-02T15:04:05`, `2006-01-02T15:04`,
///   `2006-01-02`); with one, RFC 3339 / RFC 3339 Nano and docker's
///   `2006-01-02Z07:00` forms. Fields are range-checked as Go's `time.Parse`
///   does (day within its month, hour < 24, second < 60, zone ≤ 23:59).
///   `T` and `Z` are upper case only.
///
/// Nothing may start with `-`, and only `[0-9.:TZ+-]`, the unit letters and
/// `µ`/`μ` occur.
fn since_rule(s: &str) -> Result<(), &'static str> {
    since_value(s).map(|_| ()).ok_or(SINCE_RULE)
}

const SINCE_RULE: &str = "must be a Go duration (1h30m, 1.5h; no days), a unix timestamp, \
                          or YYYY-MM-DD[THH[:MM[:SS[.frac]]]][Z|±HH:MM]";

/// What a valid `since` denotes: a span back from now, or an instant.
enum SinceValue {
    /// A Go duration, in nanoseconds.
    Ago(u128),
    /// A unix timestamp or a date, in nanoseconds since the epoch; a date
    /// without a zone is taken as UTC.
    At(i128),
}

/// The value of `s` under [`since_rule`]'s grammar, `None` outside it. The
/// three forms are disjoint: a duration ends in a unit letter, a timestamp is
/// digits and at most one `.`, a date has a `-` after its fourth digit.
fn since_value(s: &str) -> Option<SinceValue> {
    if s.is_empty() || s.len() > SINCE_MAX || s.starts_with('-') {
        return None;
    }
    go_duration_nanos(s)
        .map(SinceValue::Ago)
        .or_else(|| unix_timestamp_nanos(s).map(SinceValue::At))
        .or_else(|| docker_time_nanos(s).map(SinceValue::At))
}

impl Since {
    /// The instant this `since` names, in nanoseconds since the unix epoch,
    /// for a backend that takes absolute times (Loki's `query_range`).
    /// `now_unix_nanos` is the current time in the same unit.
    ///
    /// - A duration is that long before `now_unix_nanos` (the result may be
    ///   negative for a duration longer than the epoch's age).
    /// - A unix timestamp is exact to the nanosecond.
    /// - A date or date-time **without a zone is UTC** here, where docker
    ///   reads it as the node's local time; one with `Z` or `±HH:MM` is
    ///   that instant.
    ///
    /// # Errors
    ///
    /// None for a value built by [`Since::parse`]; the `Result` keeps the
    /// grammar's one definition in [`since_value`] rather than asserting it.
    pub fn to_unix_nanos(&self, now_unix_nanos: i128) -> Result<i128, NameError> {
        match since_value(&self.0) {
            Some(SinceValue::Ago(d)) => Ok(now_unix_nanos - d as i128),
            Some(SinceValue::At(t)) => Ok(t),
            None => Err(name_error("since", &self.0, SINCE_RULE)),
        }
    }

    /// The span this `since` names when it is a Go duration, in
    /// nanoseconds; `None` for a timestamp or a date.
    pub fn duration_nanos(&self) -> Option<u128> {
        match since_value(&self.0) {
            Some(SinceValue::Ago(d)) => Some(d),
            _ => None,
        }
    }
}

/// `\d+(\.\d*)?|\.\d+`: the integer digits and the fraction digits.
fn duration_number(s: &str) -> Option<(&str, &str, &str)> {
    let int_len = s.bytes().take_while(u8::is_ascii_digit).count();
    let (int, rest) = s.split_at(int_len);
    let (frac, rest) = match rest.strip_prefix('.') {
        Some(r) => {
            let n = r.bytes().take_while(u8::is_ascii_digit).count();
            r.split_at(n)
        }
        None => ("", rest),
    };
    if int.is_empty() && frac.is_empty() {
        return None;
    }
    Some((int, frac, rest))
}

/// An unsigned Go duration that `time.ParseDuration` accepts, in
/// nanoseconds.
fn go_duration_nanos(s: &str) -> Option<u128> {
    const UNITS: [(&str, u128); 8] = [
        ("ns", 1),
        ("us", 1_000),
        ("\u{b5}s", 1_000),
        ("\u{3bc}s", 1_000),
        ("ms", 1_000_000),
        ("s", 1_000_000_000),
        ("m", 60_000_000_000),
        ("h", 3_600_000_000_000),
    ];
    let mut rest = s;
    let mut total: u128 = 0;
    while !rest.is_empty() {
        let (int, frac, after) = duration_number(rest)?;
        let (unit, scale) = UNITS.iter().find(|(u, _)| after.starts_with(u))?;
        if int.len() > 19 {
            return None;
        }
        let whole: u128 = if int.is_empty() { 0 } else { int.parse().ok()? };
        // Go keeps the fraction's leading digits; the rest only rounds down.
        let mut f: u128 = 0;
        let mut f_scale: u128 = 1;
        for b in frac.bytes().take(30) {
            f = f * 10 + u128::from(b - b'0');
            f_scale *= 10;
        }
        total += whole * scale + f * scale / f_scale;
        if total > i64::MAX as u128 {
            return None;
        }
        rest = &after[unit.len()..];
    }
    Some(total)
}

/// `\d{1,18}(\.\d{1,9})?`: docker's `parseTimestamp` fallback, in
/// nanoseconds since the epoch.
fn unix_timestamp_nanos(s: &str) -> Option<i128> {
    let (sec, frac) = match s.split_once('.') {
        Some((a, b)) => (a, Some(b)),
        None => (s, None),
    };
    let digits =
        |p: &str, max: usize| (1..=max).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit());
    if !(digits(sec, 18) && frac.is_none_or(|f| digits(f, 9))) {
        return None;
    }
    let sec: i128 = sec.parse().ok()?;
    Some(sec * 1_000_000_000 + frac.map_or(0, frac_nanos))
}

/// A fraction's 1 to 9 digits as nanoseconds (`5` is 500 000 000).
fn frac_nanos(digits: &str) -> i128 {
    let v: i128 = digits.parse().unwrap_or(0);
    v * 10i128.pow(9 - digits.len().min(9) as u32)
}

/// A cursor over `s` for [`docker_time_nanos`].
struct Cur<'a>(&'a [u8]);

impl Cur<'_> {
    fn eat(&mut self, c: u8) -> bool {
        if self.0.first() == Some(&c) {
            self.0 = &self.0[1..];
            true
        } else {
            false
        }
    }

    /// Exactly `n` digits, as a number.
    fn num(&mut self, n: usize) -> Option<u32> {
        let d = self.0.get(..n)?;
        if !d.iter().all(u8::is_ascii_digit) {
            return None;
        }
        self.0 = &self.0[n..];
        Some(d.iter().fold(0, |a, b| a * 10 + u32::from(b - b'0')))
    }
}

fn days_in_month(y: u32, m: u32) -> u32 {
    match m {
        2 if (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days from 1970-01-01 to the proleptic Gregorian date `y-m-d` (Howard
/// Hinnant's `days_from_civil`).
fn days_from_civil(y: u32, m: u32, d: u32) -> i128 {
    let y = i128::from(y) - i128::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i128::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i128::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `YYYY-MM-DD[THH[:MM[:SS[.frac]]]][Z|±HH:MM]` with Go's range checks, in
/// nanoseconds since the epoch; without a zone, UTC.
fn docker_time_nanos(s: &str) -> Option<i128> {
    const NS: i128 = 1_000_000_000;
    let mut c = Cur(s.as_bytes());
    let y = c.num(4)?;
    c.eat(b'-').then_some(())?;
    let m = c.num(2)?;
    c.eat(b'-').then_some(())?;
    let d = c.num(2)?;
    if !((1..=12).contains(&m) && (1..=days_in_month(y, m)).contains(&d)) {
        return None;
    }
    let mut t = days_from_civil(y, m, d) * 86_400 * NS;
    if c.eat(b'T') {
        let h = c.num(2)?;
        if h > 23 {
            return None;
        }
        t += i128::from(h) * 3_600 * NS;
        if c.eat(b':') {
            let mi = c.num(2)?;
            if mi > 59 {
                return None;
            }
            t += i128::from(mi) * 60 * NS;
            if c.eat(b':') {
                let sec = c.num(2)?;
                if sec > 59 {
                    return None;
                }
                t += i128::from(sec) * NS;
                if c.eat(b'.') {
                    let n = c.0.iter().take_while(|b| b.is_ascii_digit()).count();
                    if !(1..=9).contains(&n) {
                        return None;
                    }
                    // ASCII digits, so a valid `str`.
                    t += frac_nanos(std::str::from_utf8(&c.0[..n]).ok()?);
                    c.0 = &c.0[n..];
                }
            }
        }
    }
    if c.0.is_empty() || c.0 == b"Z" {
        return Some(t);
    }
    let sign: i128 = if c.eat(b'+') {
        1
    } else if c.eat(b'-') {
        -1
    } else {
        return None;
    };
    let (Some(h), true, Some(mi)) = (c.num(2), c.eat(b':'), c.num(2)) else {
        return None;
    };
    if !(h <= 23 && mi <= 59 && c.0.is_empty()) {
        return None;
    }
    // `+02:00` is two hours ahead of UTC: subtract it.
    Some(t - sign * (i128::from(h) * 3_600 + i128::from(mi) * 60) * NS)
}

docker_newtype!(
    /// `docker exec -u` (§10.5): `[A-Za-z0-9_.-]{1,32}(:[A-Za-z0-9_.-]{1,32})?`,
    /// not starting with `-`.
    ExecUser,
    "exec user",
    |s| {
        if s.starts_with('-') {
            return Err("must not start with `-`");
        }
        let part = |p: &str| {
            (1..=32).contains(&p.len())
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        };
        let ok = match s.split_once(':') {
            Some((u, g)) => part(u) && part(g),
            None => part(s),
        };
        if ok {
            Ok(())
        } else {
            Err("must match [A-Za-z0-9_.-]{1,32}(:[A-Za-z0-9_.-]{1,32})?")
        }
    }
);

docker_newtype!(
    /// `docker exec -w` (§10.5): an absolute path inside the container, at
    /// most 4096 bytes, no NUL.
    ExecWorkdir,
    "exec workdir",
    |s| {
        if !s.starts_with('/') {
            return Err("must be absolute");
        }
        if s.len() > 4096 {
            return Err("at most 4096 bytes");
        }
        if s.contains('\0') {
            return Err("must not contain NUL");
        }
        Ok(())
    }
);

docker_newtype!(
    /// One name in `docker.exec`'s `scrub_env` (§10.5): a container env var
    /// name, which docker accepts beyond shell identifiers
    /// (`spring.datasource.password`, `DB-PASSWORD`). Not empty, at most
    /// [`DETAIL_VALUE_MAX`] bytes, no `=` and no NUL.
    ExecScrubEnvName,
    "scrub env name",
    |s| {
        if s.is_empty() {
            return Err("must not be empty");
        }
        if s.len() > DETAIL_VALUE_MAX {
            return Err("too long");
        }
        if s.contains('=') || s.contains('\0') {
            return Err("must not contain `=` or NUL");
        }
        Ok(())
    }
);

docker_newtype!(
    /// One element of a `docker.exec` argv (§10.5): at most 4 KiB, no NUL,
    /// not empty. It runs inside the container after the id, so it may start
    /// with `-`; no host shell sees it.
    ExecArg,
    "exec argv element",
    |s| {
        if s.is_empty() {
            return Err("must not be empty");
        }
        if s.len() > 4096 {
            return Err("at most 4096 bytes");
        }
        if s.contains('\0') {
            return Err("must not contain NUL");
        }
        Ok(())
    }
);

/// Declare a bounded unsigned newtype.
macro_rules! bounded_u32 {
    ($(#[$meta:meta])* $name:ident, $what:literal, $min:expr, $max:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[cfg_attr(test, derive(schemars::JsonSchema))]
        #[serde(try_from = "u32", into = "u32")]
        pub struct $name(u32);

        impl $name {
            /// # Errors
            ///
            /// [`NameError`] outside the range.
            pub fn parse(v: u32) -> Result<Self, NameError> {
                if ($min..=$max).contains(&v) {
                    Ok(Self(v))
                } else {
                    Err(name_error($what, &v.to_string(), concat!("must be in ", stringify!($min), "..=", stringify!($max))))
                }
            }

            pub const fn get(self) -> u32 {
                self.0
            }
        }

        impl TryFrom<u32> for $name {
            type Error = NameError;
            fn try_from(v: u32) -> Result<Self, NameError> {
                Self::parse(v)
            }
        }

        impl From<$name> for u32 {
            fn from(v: $name) -> u32 {
                v.0
            }
        }
    };
}

/// Declare a `u64` newtype bounded on decode, as [`bounded_u32!`] does for a
/// `u32`. Used where the bound is a stream limit, which is a `u64`.
macro_rules! bounded_u64 {
    ($(#[$meta:meta])* $name:ident, $what:literal, $min:expr, $max:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[cfg_attr(test, derive(schemars::JsonSchema))]
        #[serde(try_from = "u64", into = "u64")]
        pub struct $name(u64);

        impl $name {
            /// # Errors
            ///
            /// [`NameError`] outside the range.
            pub fn parse(v: u64) -> Result<Self, NameError> {
                if ($min..=$max).contains(&v) {
                    Ok(Self(v))
                } else {
                    Err(name_error($what, &v.to_string(), concat!("must be in ", stringify!($min), "..=", stringify!($max))))
                }
            }

            pub const fn get(self) -> u64 {
                self.0
            }
        }

        impl TryFrom<u64> for $name {
            type Error = NameError;
            fn try_from(v: u64) -> Result<Self, NameError> {
                Self::parse(v)
            }
        }

        impl From<$name> for u64 {
            fn from(v: $name) -> u64 {
                v.0
            }
        }
    };
}

bounded_u32!(
    /// `docker logs --tail` (§11.9): 1..=100000.
    LogTail,
    "tail",
    1,
    100_000
);

bounded_u32!(
    /// `docker image prune --filter until=<N>h` (§11.9): 1..=8760.
    PruneHours,
    "unused_older_than_hours",
    1,
    8760
);

bounded_u32!(
    /// `docker.exec` `timeout_secs`: 1..=[`limits::EXEC_TIMEOUT_MAX_SECS`].
    ExecTimeoutSecs,
    "timeout_secs",
    1,
    3600
);

bounded_u32!(
    /// `docker.exec` `max_output_bytes`: 1..=[`limits::EXEC_OUTPUT_MAX`].
    ExecOutputMax,
    "max_output_bytes",
    1,
    16_777_216
);

// ---------------------------------------------------------------------------
// docker.ps
// ---------------------------------------------------------------------------

/// `docker.ps`.
pub struct DockerPs;

impl Op for DockerPs {
    const METHOD: Method = Method::DockerPs;
    type Params = DockerPsParams;
    type Result = Vec<ContainerRow>;
}

/// Which containers `docker.ps` lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "PsFilterRepr", into = "PsFilterRepr")]
pub enum PsFilter {
    All,
    Project(ProjectName),
    Service(ServiceName),
    Name(ContainerName),
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(untagged)]
enum PsFilterRepr {
    Word(String),
    Project { project: ProjectName },
    Service { service: ServiceName },
    Name { name: ContainerName },
}

impl TryFrom<PsFilterRepr> for PsFilter {
    type Error = NameError;
    fn try_from(r: PsFilterRepr) -> Result<Self, NameError> {
        match r {
            PsFilterRepr::Word(w) if w == "all" => Ok(PsFilter::All),
            PsFilterRepr::Word(w) => Err(name_error(
                "filter",
                &w,
                "must be \"all\", {project}, {service} or {name}",
            )),
            PsFilterRepr::Project { project } => Ok(PsFilter::Project(project)),
            PsFilterRepr::Service { service } => Ok(PsFilter::Service(service)),
            PsFilterRepr::Name { name } => Ok(PsFilter::Name(name)),
        }
    }
}

impl From<PsFilter> for PsFilterRepr {
    fn from(f: PsFilter) -> Self {
        match f {
            PsFilter::All => PsFilterRepr::Word("all".into()),
            PsFilter::Project(project) => PsFilterRepr::Project { project },
            PsFilter::Service(service) => PsFilterRepr::Service { service },
            PsFilter::Name(name) => PsFilterRepr::Name { name },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DockerPsParams {
    pub filter: PsFilter,
    #[serde(default)]
    pub include_stopped: bool,
}

/// One container row. The compose fields are the container's
/// `com.docker.compose.*` labels, absent when empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ContainerRow {
    /// The full 64-hex id.
    pub id: String,
    pub name: String,
    pub state: String,
    pub status: String,
    pub image: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    /// The `config_files` label split on `,`, in label order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_files: Option<Vec<String>>,
    /// `.Ports` split on `", "`.
    pub ports: Vec<String>,
}

// ---------------------------------------------------------------------------
// docker.container_inspect / image_inspect
// ---------------------------------------------------------------------------

/// `docker.container_inspect`: a fixed subset, never env, mounts or the full
/// config.
pub struct DockerContainerInspect;

impl Op for DockerContainerInspect {
    const METHOD: Method = Method::DockerContainerInspect;
    type Params = ContainerParams;
    type Result = ContainerInspect;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ContainerParams {
    pub container: ContainerRef,
    /// Who the request is made for.
    pub role: Role,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ContainerInspect {
    pub id: String,
    /// Without docker's leading `/`.
    pub name: String,
    /// `.Image`: the image id the container runs.
    pub image_id: String,
    /// `.Config.Image`: the reference it was created from.
    pub image_ref: String,
    pub state: String,
    /// `.State.Pid`; 0 when not running.
    pub pid: u32,
    /// §10.6.
    pub privileged: bool,
    /// Mount sources whose reach to the daemon socket could not be judged
    /// (an untrusted symlink on the way, an I/O error), §10.6. Not counted
    /// as privileged; `docker.exec` refuses them to a tenant whose allowance
    /// lacks `exec_privileged`.
    #[serde(default)]
    pub unjudged_mounts: Vec<String>,
    /// The `com.docker.compose.*` labels only.
    pub labels: std::collections::BTreeMap<String, String>,
}

// ---------------------------------------------------------------------------
// docker.container_detail
// ---------------------------------------------------------------------------

/// `docker.container_detail`: what diagnosing a container needs beyond its
/// logs — state, health, env, mounts, networks, restart policy. Unlike
/// `docker.container_inspect` it returns env. A value whose name one of the
/// container's compose project's `secrets/` tree (any depth, any file that parses as dotenv) assigns is withheld
/// here and never leaves the helper (§8); so is every value when that
/// set cannot be established (no compose project label, the project does
/// not resolve, a secrets file cannot be read or parsed). Every other value
/// is returned unmasked: `fs.redact` masking is the controller's (only it
/// evaluates `fs.redact`).
pub struct DockerContainerDetail;

impl Op for DockerContainerDetail {
    const METHOD: Method = Method::DockerContainerDetail;
    type Params = ContainerParams;
    type Result = ContainerDetail;
}

/// The most entries `docker.container_detail` returns in each of `env`,
/// `mounts`, `networks` and `labels`; the rest are dropped and `truncated`
/// set.
pub const DETAIL_LIST_MAX: usize = 256;

/// The most bytes of any one string `docker.container_detail` returns (an env
/// value, a health probe's output, a path); a longer one is cut at a
/// character boundary and marked.
pub const DETAIL_VALUE_MAX: usize = 4096;

/// The most health probes `docker.container_detail` returns: the newest.
pub const DETAIL_HEALTH_LOG_MAX: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ContainerDetail {
    pub id: String,
    /// Without docker's leading `/`.
    pub name: String,
    /// `.Config.Image`: the reference it was created from.
    pub image_ref: String,
    pub state: DetailState,
    /// `.State.Health`; absent when the container has no healthcheck.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<DetailHealth>,
    /// `.Config.Env`, in docker's order: values unmasked except those
    /// [`EnvVar::withheld`].
    pub env: Vec<EnvVar>,
    /// How many [`env`](Self::env) entries the helper withheld the value of
    /// ([`EnvVar::withheld`]): all of them when the project's secret names
    /// could not be established. Omitted when zero.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub env_withheld: u32,
    pub mounts: Vec<DetailMount>,
    /// `.NetworkSettings.Networks`, by name.
    pub networks: Vec<DetailNetwork>,
    /// The `com.docker.compose.*` labels only.
    pub labels: std::collections::BTreeMap<String, String>,
    /// `.HostConfig.RestartPolicy.Name` (`no`, `always`, `unless-stopped`,
    /// `on-failure`; empty when docker reports none).
    pub restart_policy: String,
    /// A list passed [`DETAIL_LIST_MAX`], or a mount, network or label
    /// string passed [`DETAIL_VALUE_MAX`]. Omitted when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    /// How many secret values (§8.2) were replaced by `<redacted>` in the
    /// health output, label values and mount sources; or, when the set
    /// could not be established, how many of those were withheld whole.
    /// Omitted when 0.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub redactions: u32,
    /// The scrub set was incomplete (§8.2): a project or an entry of the
    /// node-wide set, or of what the container gets from another
    /// directory's `secrets/`, could not be read and was skipped (logged on
    /// the node). A value it held may be in the output in clear. Omitted
    /// when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub scrub_incomplete: bool,
}

/// `.State`, and `.RestartCount`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DetailState {
    /// `created`, `running`, `paused`, `restarting`, `removing`, `exited`,
    /// `dead`.
    pub status: String,
    pub exit_code: i64,
    pub restart_count: u64,
    /// RFC 3339, as docker reports it (`0001-01-01T00:00:00Z` for never).
    pub started_at: String,
    pub finished_at: String,
    pub oom_killed: bool,
    /// `.State.Error`: docker's message for why the container failed to
    /// start or run (a mount or runtime error). Free text, scrubbed with the
    /// container's set. Omitted when empty.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DetailHealth {
    /// `starting`, `healthy`, `unhealthy`.
    pub status: String,
    pub failing_streak: u64,
    /// The newest [`DETAIL_HEALTH_LOG_MAX`] probes, oldest first.
    pub log: Vec<HealthProbe>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct HealthProbe {
    pub start: String,
    pub end: String,
    pub exit_code: i64,
    /// The probe's output as docker kept it, never trimmed.
    pub output: String,
    /// `output` was cut at [`DETAIL_VALUE_MAX`]. Omitted when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

/// One `.Config.Env` entry, split at its first `=` (an entry without one is
/// a name with an empty value).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct EnvVar {
    pub name: String,
    pub value: String,
    /// The name or the value was cut at [`DETAIL_VALUE_MAX`]. Omitted when
    /// false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    /// The value never left the helper and `value` is empty: the name is
    /// assigned by one of the project's write-only `secrets/` files,
    /// or that set could not be established (§8). Omitted when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub withheld: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DetailMount {
    /// docker's mount type: `bind`, `volume`, `tmpfs`, ...
    #[serde(rename = "type")]
    pub kind: String,
    pub source: String,
    pub destination: String,
    pub rw: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DetailNetwork {
    pub name: String,
    /// `IPAddress`; empty when the container is not running.
    pub ip: String,
    pub aliases: Vec<String>,
    /// `GwPriority` (Docker Engine 28 and newer): which network's gateway
    /// the container's default route uses. Absent from an older engine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gw_priority: Option<i64>,
}

/// `docker.image_inspect`.
pub struct DockerImageInspect;

impl Op for DockerImageInspect {
    const METHOD: Method = Method::DockerImageInspect;
    type Params = ImageInspectParams;
    type Result = ImageInspect;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ImageInspectParams {
    pub image: ImageRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ImageInspect {
    pub id: String,
    pub repo_digests: Vec<String>,
    pub os: String,
    pub arch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    /// `.Config.Healthcheck`: the image's own HEALTHCHECK, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub healthcheck: Option<ImageHealthcheck>,
}

/// An image's HEALTHCHECK (`.Config.Healthcheck`), durations in
/// nanoseconds as docker reports them; zero is unset.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ImageHealthcheck {
    /// `Test`: `["CMD", ...]`, `["CMD-SHELL", "..."]` or `["NONE"]`.
    pub test: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub interval: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub timeout: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub start_period: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub retries: i64,
}

fn is_zero_i64(n: &i64) -> bool {
    *n == 0
}

// ---------------------------------------------------------------------------
// docker.logs / docker.exec
// ---------------------------------------------------------------------------

/// `docker.logs`: streams 1 and 2, then `{}` (or the flags of a cut-short read).
pub struct DockerLogs;

impl Op for DockerLogs {
    const METHOD: Method = Method::DockerLogs;
    type Params = LogsParams;
    type Result = LogsResult;
}

/// `docker.logs`' result. The read is killed after [`limits::LOGS_TIMEOUT_SECS`]
/// or [`limits::LOGS_OUTPUT_MAX`] bytes of output; either way what was streamed
/// before is the answer, and the flag says why it stops short. Both are omitted
/// when false, so a complete read is `{}`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct LogsResult {
    /// The read reached its time limit.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub timed_out: bool,
    /// The output passed its cap; only the first [`limits::LOGS_OUTPUT_MAX`]
    /// bytes were streamed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    /// How many secret values (§8.2) were replaced by `<redacted>` in the
    /// streamed output. Omitted when 0.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub redactions: u32,
    /// The scrub set was incomplete (§8.2): a project or an entry of the
    /// node-wide set, or of what the container gets from another
    /// directory's `secrets/`, could not be read and was skipped (logged on
    /// the node). A value it held may be in the output in clear. Omitted
    /// when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub scrub_incomplete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct LogsParams {
    pub container: ContainerRef,
    pub tail: LogTail,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<Since>,
    #[serde(default)]
    pub follow: bool,
    /// Who the request is made for.
    pub role: Role,
}

/// An empty result object, `{}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Empty {}

/// `docker.exec` (§10.5): stream 0 live in when `stdin`, streams 1 and 2
/// out, then `{exit_code, timed_out?, truncated?}`.
pub struct DockerExec;

impl Op for DockerExec {
    const METHOD: Method = Method::DockerExec;
    type Params = ExecParams;
    type Result = ExecResult;
    const INPUT_MAX: u64 = limits::STREAM_IN_EXEC;
}

/// The most elements a `docker.exec` argv may have.
pub const EXEC_ARGV_MAX: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ExecParams {
    pub container: ContainerRef,
    /// 1..=64 elements (checked by the handler).
    pub argv: Vec<ExecArg>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<ExecUser>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<ExecWorkdir>,
    #[serde(default)]
    pub stdin: bool,
    /// The run is killed after this long; absent is
    /// [`limits::EXEC_TIMEOUT_DEFAULT_SECS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<ExecTimeoutSecs>,
    /// Streams 1 and 2 together carry at most this many bytes; the run is
    /// killed at the byte past it. Absent is [`limits::EXEC_OUTPUT_DEFAULT`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_bytes: Option<ExecOutputMax>,
    /// Names of the container's env vars whose values the controller judged
    /// secret: the helper looks the values up in the container's own env and
    /// scrubs them from the output, as it does the project's `secrets/`
    /// content. At most [`EXEC_SCRUB_ENV_MAX`]. Names only, never values.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scrub_env: Vec<ExecScrubEnvName>,
    /// Who the request is made for.
    pub role: Role,
}

/// The most names `docker.exec`'s `scrub_env` may carry.
pub const EXEC_SCRUB_ENV_MAX: usize = 256;

impl ExecParams {
    /// The run time this request gets.
    pub fn timeout(&self) -> std::time::Duration {
        exec_timeout(self.timeout_secs)
    }

    /// The output cap this request gets.
    pub fn output_max(&self) -> usize {
        exec_output_max(self.max_output_bytes)
    }
}

/// A command run's timeout: `t`, or [`limits::EXEC_TIMEOUT_DEFAULT_SECS`].
pub(crate) fn exec_timeout(t: Option<ExecTimeoutSecs>) -> std::time::Duration {
    std::time::Duration::from_secs(u64::from(
        t.map_or(limits::EXEC_TIMEOUT_DEFAULT_SECS, ExecTimeoutSecs::get),
    ))
}

/// A command run's output cap: `m`, or [`limits::EXEC_OUTPUT_DEFAULT`].
pub(crate) fn exec_output_max(m: Option<ExecOutputMax>) -> usize {
    m.map_or(limits::EXEC_OUTPUT_DEFAULT, ExecOutputMax::get) as usize
}

/// `docker.exec`'s result: the child's code (or 128 + signal), and whether
/// the helper killed it. `timed_out`: the run reached its timeout.
/// `truncated`: the output passed its cap, and only the first
/// `max_output_bytes` were streamed. Either way `exit_code` is how the killed
/// child ended. Both are omitted when false.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ExecResult {
    pub exit_code: i32,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub timed_out: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    /// How many occurrences of a secret value were replaced by `<redacted>`
    /// in the output. Omitted when 0.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub redactions: u32,
    /// The scrub set was incomplete (§8.2): a project or an entry of the
    /// node-wide set, or of what the container gets from another
    /// directory's `secrets/`, could not be read and was skipped (logged on
    /// the node). A value it held may be in the output in clear. Omitted
    /// when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub scrub_incomplete: bool,
}

pub(crate) fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// `{exit_code}`: the child's code, or 128 + signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ExitResult {
    pub exit_code: i32,
    /// How many secret values (§8.2) were replaced by `<redacted>` in the
    /// streamed output. Omitted when 0.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub redactions: u32,
}

// ---------------------------------------------------------------------------
// docker.image_prune / image_ls / df
// ---------------------------------------------------------------------------

/// `docker.image_prune`: images only.
pub struct DockerImagePrune;

impl Op for DockerImagePrune {
    const METHOD: Method = Method::DockerImagePrune;
    type Params = ImagePruneParams;
    type Result = ImagePruneResult;
}

/// What `docker.image_prune` removes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "PruneModeRepr", into = "PruneModeRepr")]
pub enum PruneMode {
    /// Dangling images only (`image prune -f`).
    Dangling,
    /// Every unused image older than N hours (`-a --filter until=<N>h`).
    UnusedOlderThan(PruneHours),
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(untagged)]
enum PruneModeRepr {
    Word(String),
    Unused { unused_older_than_hours: PruneHours },
}

impl TryFrom<PruneModeRepr> for PruneMode {
    type Error = NameError;
    fn try_from(r: PruneModeRepr) -> Result<Self, NameError> {
        match r {
            PruneModeRepr::Word(w) if w == "dangling" => Ok(PruneMode::Dangling),
            PruneModeRepr::Word(w) => Err(name_error(
                "mode",
                &w,
                "must be \"dangling\" or {unused_older_than_hours}",
            )),
            PruneModeRepr::Unused {
                unused_older_than_hours,
            } => Ok(PruneMode::UnusedOlderThan(unused_older_than_hours)),
        }
    }
}

impl From<PruneMode> for PruneModeRepr {
    fn from(m: PruneMode) -> Self {
        match m {
            PruneMode::Dangling => PruneModeRepr::Word("dangling".into()),
            PruneMode::UnusedOlderThan(h) => PruneModeRepr::Unused {
                unused_older_than_hours: h,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ImagePruneParams {
    pub mode: PruneMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ImagePruneResult {
    /// The `deleted:` lines' values (image and layer ids).
    pub deleted: Vec<String>,
    /// The `untagged:` lines' values (references).
    pub untagged: Vec<String>,
    /// docker's `Total reclaimed space:` text, e.g. `1.2GB`.
    pub space_reclaimed: String,
}

/// `docker.image_ls`.
pub struct DockerImageLs;

impl Op for DockerImageLs {
    const METHOD: Method = Method::DockerImageLs;
    type Params = NoParams;
    type Result = Vec<ImageRow>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ImageRow {
    pub id: String,
    pub repository: String,
    pub tag: String,
    pub digest: String,
    pub created_at: String,
    pub size: String,
}

/// A docker network by name, and its definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct NamedNetwork {
    pub name: String,
    pub spec: NetworkSpec,
    /// `true`: the live docker network. `false`: what the compose file
    /// that declares it says (the network does not exist yet).
    pub live: bool,
}

/// `docker.df`.
pub struct DockerDf;

impl Op for DockerDf {
    const METHOD: Method = Method::DockerDf;
    type Params = NoParams;
    type Result = DfResult;
}

/// One `docker system df` row, docker's own text per column.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DfRow {
    pub total: String,
    pub active: String,
    pub size: String,
    pub reclaimable: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DfResult {
    pub images: DfRow,
    pub containers: DfRow,
    pub volumes: DfRow,
    pub build_cache: DfRow,
}

// ---------------------------------------------------------------------------
// docker.networks / docker.volumes / docker.container_labels
// ---------------------------------------------------------------------------

/// The most networks `docker.networks` reports.
pub const NETWORKS_MAX: usize = 1000;
/// The most members `docker.networks` reports per network.
pub const NETWORK_MEMBERS_MAX: usize = 1000;
/// The most volumes `docker.volumes` reports.
pub const VOLUMES_MAX: usize = 1000;
/// The most containers `docker.container_labels` reports.
pub const LABEL_ROWS_MAX: usize = 1000;

/// `docker.networks`: every network of the node (`docker network ls`, the
/// helper's own list), with what it is and who is attached. The admin's;
/// a tenant is `denied` (`tenant_scope`): other projects' networks are
/// outside its scope.
pub struct DockerNetworks;

impl Op for DockerNetworks {
    const METHOD: Method = Method::DockerNetworks;
    type Params = RoleParams;
    type Result = NetworksResult;
}

/// The params of an op that takes nothing but the caller's role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RoleParams {
    /// Who the request is made for.
    pub role: Role,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct NetworksResult {
    /// At most [`NETWORKS_MAX`], in `docker network ls` order.
    pub networks: Vec<NetworkRow>,
    /// More networks exist than were reported.
    pub truncated: bool,
}

/// One network, as `docker network inspect` describes it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct NetworkRow {
    pub name: String,
    /// The full id.
    pub id: String,
    pub driver: String,
    pub internal: bool,
    /// `.IPAM.Config[].Subnet`, in docker's order.
    pub subnets: Vec<String>,
    pub labels: std::collections::BTreeMap<String, String>,
    /// The containers attached (`.Containers`), at most
    /// [`NETWORK_MEMBERS_MAX`], by container name.
    pub members: Vec<NetworkMember>,
    /// More members exist than were reported.
    pub members_truncated: bool,
}

impl NetworkRow {
    /// The compose project that created the network, by its
    /// `com.docker.compose.project` label.
    pub fn compose_project(&self) -> Option<&str> {
        self.labels
            .get(WellKnownLabel::ComposeProject.as_str())
            .map(String::as_str)
    }
}

/// A container attached to a network.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct NetworkMember {
    /// The container's name, without docker's leading `/`.
    pub container: String,
    /// The endpoint's IPv4 address with its prefix length
    /// (`172.18.0.2/16`), when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<String>,
}

/// `docker.network_remove`: remove one network docker lists, by the id the
/// helper resolved, once nothing is attached to it.
pub struct DockerNetworkRemove;

impl Op for DockerNetworkRemove {
    const METHOD: Method = Method::DockerNetworkRemove;
    type Params = NetworkRemoveParams;
    type Result = NetworkRemoveResult;
}

/// The networks docker itself maintains, which `docker.network_remove`
/// never removes.
pub const BUILTIN_NETWORKS: &[&str] = &["bridge", "host", "none", "ingress", "docker_gwbridge"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NetworkRemoveParams {
    /// A lookup key into `docker network ls`.
    pub name: super::role::NetworkName,
    /// When given, the network's `com.docker.compose.project` label must
    /// name this project (`conflict`, reason `project_mismatch`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect_project: Option<ProjectName>,
    /// Who the request is made for.
    pub role: Role,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct NetworkRemoveResult {
    pub name: String,
    /// The full id removed.
    pub id: String,
    /// The network's compose project label, when it had one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
}

/// `docker.volumes`: the volumes compose created for a project (labelled
/// `com.docker.compose.project=<project>`), by name. A read: nothing is
/// deleted. A tenant only for its own projects (`tenant_scope`).
pub struct DockerVolumes;

impl Op for DockerVolumes {
    const METHOD: Method = Method::DockerVolumes;
    type Params = VolumesParams;
    type Result = VolumesResult;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct VolumesParams {
    pub project: ProjectName,
    /// Who the request is made for.
    pub role: Role,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct VolumesResult {
    /// At most [`VOLUMES_MAX`].
    pub volumes: Vec<VolumeRow>,
    /// More volumes exist than were reported.
    pub truncated: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct VolumeRow {
    pub name: String,
    pub driver: String,
}

/// `docker.volume_ls`: every volume of the node (`docker volume ls`, the
/// helper's own list, inspected) with the compose labels it carries, the
/// containers that reference it (running or stopped, from the containers'
/// own mounts) and whether none does. A read; the admin's: a tenant is
/// `denied` (`tenant_scope`), as for `docker.networks`.
pub struct DockerVolumeLs;

impl Op for DockerVolumeLs {
    const METHOD: Method = Method::DockerVolumeLs;
    type Params = VolumeLsParams;
    type Result = VolumeLsResult;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct VolumeLsParams {
    /// Also report each volume's size, as `docker system df -v` prints it.
    /// That walks every volume's data and can be slow on a large node.
    #[serde(default)]
    pub include_size: bool,
    /// Who the request is made for.
    pub role: Role,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct VolumeLsResult {
    /// At most [`VOLUMES_MAX`], in `docker volume ls` order.
    pub volumes: Vec<VolumeDetail>,
    /// More volumes exist than were reported.
    pub truncated: bool,
}

/// One volume of `docker.volume_ls`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct VolumeDetail {
    pub name: String,
    pub driver: String,
    /// The size as docker prints it (`1.2GB`); absent when not asked for or
    /// docker did not report one. Never the mountpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<String>,
    /// The `com.docker.compose.project` label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// The `com.docker.compose.volume` label: the volume's key in the
    /// compose file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose_volume: Option<String>,
    /// Every container that mounts the volume, running or not, at most
    /// [`VOLUME_USERS_MAX`].
    pub containers: Vec<VolumeUser>,
    /// More containers reference the volume than were reported.
    pub containers_truncated: bool,
    /// No container references the volume.
    pub orphan: bool,
}

/// The most referencing containers `docker.volume_ls` reports per volume.
pub const VOLUME_USERS_MAX: usize = 100;

/// A container that mounts a volume.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct VolumeUser {
    /// The container's name.
    pub container: String,
    pub running: bool,
}

/// `docker.volume_remove`: remove one volume docker lists, by the name the
/// helper resolved, once no container references it. Irreversible.
pub struct DockerVolumeRemove;

impl Op for DockerVolumeRemove {
    const METHOD: Method = Method::DockerVolumeRemove;
    type Params = VolumeRemoveParams;
    type Result = VolumeRemoveResult;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct VolumeRemoveParams {
    /// A lookup key into `docker volume ls`.
    pub name: super::role::VolumeName,
    /// When given, the volume's `com.docker.compose.project` label must
    /// name this project (`conflict`, reason `project_mismatch`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect_project: Option<ProjectName>,
    /// Who the request is made for. A tenant removes only a volume labelled
    /// with one of its own projects.
    pub role: Role,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct VolumeRemoveResult {
    pub name: String,
    /// The volume's compose project label, when it had one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
}

/// `docker.container_remove`: remove one container the helper resolved by
/// name, and only when it is what the request says it is: an orphan (its
/// service is no longer in the project's rendered config) or a finished job
/// (a compose one-off named `<project>-<service>-job-<16 hex>`).
pub struct DockerContainerRemove;

impl Op for DockerContainerRemove {
    const METHOD: Method = Method::DockerContainerRemove;
    type Params = ContainerRemoveParams;
    type Result = ContainerRemoveResult;
}

/// Which container `docker.container_remove` may remove: a closed set, so
/// nothing else is representable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum ContainerRemoveKind {
    /// A container that carries both compose labels, whose service is absent
    /// from the project's rendered services with every profile enabled.
    Orphan,
    /// A compose one-off: its name is `<project>-<service>-job-<16 lowercase
    /// hex>` for its own labels, and `com.docker.compose.oneoff` is `True`.
    Job,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ContainerRemoveParams {
    /// A lookup key into `docker ps -a`.
    pub container: ContainerRef,
    /// What the container must turn out to be. Anything else is a `conflict`.
    pub kind: ContainerRemoveKind,
    /// Remove a running container too: `docker stop` first, with the helper's
    /// own grace. Without it a running container is `conflict`
    /// (reason `running`).
    #[serde(default)]
    pub stop: bool,
    /// Who the request is made for. A tenant removes only a container one of
    /// its own projects labels.
    pub role: Role,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ContainerRemoveResult {
    /// The container's name, as `docker ps` lists it.
    pub container: String,
    /// The full 64-hex id that was removed.
    pub id: String,
    /// Its `com.docker.compose.project` label.
    pub project: String,
    /// Its `com.docker.compose.service` label.
    pub service: String,
    /// Always true: a removal that did not happen is an error.
    pub removed: bool,
}

/// `docker.copy_in`: put one file into a container from the request's input
/// stream, which the params declare exactly (`size` and `sha256`) before a
/// byte of it is read.
pub struct DockerCopyIn;

impl Op for DockerCopyIn {
    const METHOD: Method = Method::DockerCopyIn;
    type Params = CopyInParams;
    type Result = CopyInResult;
    const INPUT_MAX: u64 = limits::STREAM_IN_COPY;
}

bounded_u64!(
    /// `docker.copy_in` `size`: the bytes the input stream carries,
    /// 0..=[`limits::STREAM_IN_COPY`].
    CopyInSize,
    "size",
    0,
    limits::STREAM_IN_COPY
);

bounded_u32!(
    /// `docker.copy_in` `mode`: the file's mode — the 12 permission bits,
    /// `0..=0o7777`, and nothing above them.
    CopyInMode,
    "mode",
    0,
    0o7777
);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CopyInParams {
    /// A lookup key into `docker ps -a`.
    pub container: ContainerRef,
    /// The path the file lands at inside the container.
    pub path: ContainerPath,
    /// The exact number of bytes the input stream carries.
    pub size: CopyInSize,
    /// The sha256 of those bytes: the stream must hash to this.
    pub sha256: Sha256Hex,
    /// The mode to give the file; absent asks the helper's default. Over a
    /// file that is already there, the default is that file's own permission
    /// bits with setuid and sticky dropped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<CopyInMode>,
    /// The owner uid to give the file; absent asks the helper's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    /// The owner gid to give the file; absent asks the helper's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
    /// Whether a file already at `path` may be replaced.
    #[serde(default)]
    pub overwrite: bool,
    /// Who the request is made for.
    pub role: Role,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct CopyInResult {
    /// The path the file was written to, as the request named it.
    pub path: ContainerPath,
    /// The bytes the container gave back — the request's own size when
    /// nothing came back to read.
    pub size: u64,
    /// The sha256 of what the container holds at `path`.
    pub sha256: Sha256Hex,
    /// The file was read back from the container and hashed to `sha256`.
    pub verified: bool,
    /// Whether a file that was already there was replaced.
    pub replaced: bool,
}

/// A container label `docker.container_labels` may read: a closed set, so
/// no other label (and no value a label might carry for an app) is
/// representable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub enum WellKnownLabel {
    #[serde(rename = "traefik.enable")]
    TraefikEnable,
    #[serde(rename = "traefik.docker.network")]
    TraefikDockerNetwork,
    #[serde(rename = "com.docker.compose.project")]
    ComposeProject,
    #[serde(rename = "com.docker.compose.service")]
    ComposeService,
    #[serde(rename = "com.docker.compose.config-hash")]
    ComposeConfigHash,
}

impl WellKnownLabel {
    pub const ALL: &'static [WellKnownLabel] = &[
        WellKnownLabel::TraefikEnable,
        WellKnownLabel::TraefikDockerNetwork,
        WellKnownLabel::ComposeProject,
        WellKnownLabel::ComposeService,
        WellKnownLabel::ComposeConfigHash,
    ];

    /// The label key.
    pub const fn as_str(self) -> &'static str {
        match self {
            WellKnownLabel::TraefikEnable => "traefik.enable",
            WellKnownLabel::TraefikDockerNetwork => "traefik.docker.network",
            WellKnownLabel::ComposeProject => "com.docker.compose.project",
            WellKnownLabel::ComposeService => "com.docker.compose.service",
            WellKnownLabel::ComposeConfigHash => "com.docker.compose.config-hash",
        }
    }
}

impl fmt::Display for WellKnownLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `docker.container_labels`: the values of some [`WellKnownLabel`]s on
/// each container. Running containers only unless `include_stopped`. The
/// admin may list every container, or one project's; a tenant must name a
/// project of its own (`tenant_scope`).
pub struct DockerContainerLabels;

impl Op for DockerContainerLabels {
    const METHOD: Method = Method::DockerContainerLabels;
    type Params = ContainerLabelsParams;
    type Result = ContainerLabelsResult;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ContainerLabelsParams {
    /// The labels to read: at least one, no duplicate.
    pub keys: LabelKeys,
    /// Only this project's containers (`com.docker.compose.project`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectName>,
    #[serde(default)]
    pub include_stopped: bool,
    /// Who the request is made for.
    pub role: Role,
}

/// A non-empty, duplicate-free list of [`WellKnownLabel`]s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "Vec<WellKnownLabel>", into = "Vec<WellKnownLabel>")]
pub struct LabelKeys(Vec<WellKnownLabel>);

impl LabelKeys {
    /// # Errors
    ///
    /// [`NameError`] for an empty list or a duplicate.
    pub fn new(keys: Vec<WellKnownLabel>) -> Result<Self, NameError> {
        if keys.is_empty() {
            return Err(name_error("keys", "", "must name at least one label"));
        }
        let mut seen = std::collections::BTreeSet::new();
        if let Some(dup) = keys.iter().find(|k| !seen.insert(**k)) {
            return Err(name_error("keys", dup.as_str(), "is named twice"));
        }
        Ok(Self(keys))
    }

    pub fn iter(&self) -> impl Iterator<Item = WellKnownLabel> + '_ {
        self.0.iter().copied()
    }
}

impl TryFrom<Vec<WellKnownLabel>> for LabelKeys {
    type Error = NameError;
    fn try_from(v: Vec<WellKnownLabel>) -> Result<Self, NameError> {
        Self::new(v)
    }
}

impl From<LabelKeys> for Vec<WellKnownLabel> {
    fn from(k: LabelKeys) -> Self {
        k.0
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ContainerLabelsResult {
    /// At most [`LABEL_ROWS_MAX`].
    pub containers: Vec<ContainerLabelsRow>,
    /// More containers exist than were reported.
    pub truncated: bool,
}

/// One container's values of the labels asked for. A label the container
/// does not carry (or carries empty) is absent from `values`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ContainerLabelsRow {
    /// The container's name.
    pub container: String,
    /// The full 64-hex id.
    pub id: String,
    /// Keyed by the label ([`WellKnownLabel::as_str`]).
    pub values: std::collections::BTreeMap<String, String>,
}

// ---------------------------------------------------------------------------
// compose.*
// ---------------------------------------------------------------------------

/// Where a project's enumeration entry came from (§10.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum ProjectSource {
    /// A compose file found at depth 2 of a `projects = true` root.
    Probe,
    /// The labels of a container in `docker ps -a`.
    Label,
}

/// `compose.discover`.
pub struct ComposeDiscover;

impl Op for ComposeDiscover {
    const METHOD: Method = Method::ComposeDiscover;
    type Params = DiscoverParams;
    type Result = DiscoverResult;
}

/// `compose.discover`'s result: the projects, and every directory under a
/// projects root that the probe skipped (never silently dropped).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DiscoverResult {
    pub projects: Vec<DiscoveredProject>,
    pub skipped: Vec<SkippedDir>,
}

/// A directory directly under a projects root that is not probed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct SkippedDir {
    pub root: RootName,
    /// The directory's name; lossily decoded (U+FFFD) when it is not UTF-8.
    pub name: String,
    pub reason: SkipReason,
}

/// Why a directory under a projects root is skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    /// The name starts with `.`.
    Hidden,
    /// A built-in ignored name (`archive`, `repositories`).
    Ignored,
    /// The name is not UTF-8.
    NotUtf8,
    /// A control character, or over 255 bytes.
    BadName,
    /// No compose project name is left after docker compose's
    /// normalisation (or it is over 64 bytes).
    NoProjectName,
    /// A symlink, or not openable as a directory.
    Unopenable,
    /// A `.hlctrl.yaml` that applies nothing: not valid, or refused. The
    /// skipped name is the file's path beneath the root.
    BadHlctrl,
    /// A `.hlctrl.yaml` search stopped at its entry limit. The skipped name
    /// is the directory the search began in.
    ScanLimit,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DiscoverParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<RootName>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DiscoveredProject {
    pub project: ProjectName,
    pub root: RootName,
    pub dir: PathRef,
    /// The compose files, relative to `dir`, in `-f` order.
    pub files: Vec<RelPath>,
    pub from: ProjectSource,
}

/// `compose.locate`.
pub struct ComposeLocate;

impl Op for ComposeLocate {
    const METHOD: Method = Method::ComposeLocate;
    type Params = ProjectParams;
    type Result = LocateResult;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ProjectParams {
    pub project: ProjectName,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct LocateResult {
    pub dir: PathRef,
    pub files: Vec<RelPath>,
    pub from: ProjectSource,
}

/// The kind of a host path a container gets or compose reads (§10.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum HostPathKind {
    /// `services.*.volumes[]` of type `bind`.
    VolumeBind,
    /// A named volume to be created with `driver_opts` binding a device.
    VolumeDriverOpts,
    /// An existing named volume whose options bind a device.
    VolumeExisting,
    /// Top-level `secrets.<n>.file`.
    SecretFile,
    /// Top-level `configs.<n>.file`.
    ConfigFile,
    /// `services.*.env_file[]`: delivered into the container's environment.
    EnvFile,
    /// `include[].env_file`: compose interpolates the included file from it,
    /// so its values can end up in any rendered field, host paths included.
    IncludeEnvFile,
    /// Top-level `include[]` paths.
    Include,
    /// `services.*.extends.file`.
    Extends,
    /// `services.*.build.context` (local).
    BuildContext,
    /// `services.*.build.dockerfile`.
    Dockerfile,
    /// `services.*.build.additional_contexts.*` (local).
    AdditionalContext,
    /// `services.*.build.ssh[]` `id=<path>`.
    BuildSsh,
    /// `services.*.devices[]`.
    Device,
    /// A `-f` compose file compose reads (pre-check, §10.2).
    ComposeFile,
    /// The project's `.env` compose reads (pre-check, §10.2).
    Dotenv,
    /// `services.*.label_file[]`: compose reads it into labels, which
    /// `docker inspect` shows to anyone who can list containers.
    LabelFile,
    /// `services.*.volumes_from[]` naming `container:<name>`: every mount of
    /// a container outside the project (`container_ref`): admitted for an
    /// admin; for a tenant, refused unless its baseline holds it.
    VolumesFrom,
    /// Not a path: a container capability a service sets (§10.10). The
    /// report's `path` names it (`privileged`, `cap_add:NET_ADMIN`,
    /// `network_mode:host`, `gpus`, ...). Admitted for an admin; for a tenant,
    /// only by its allowance (or the project's baseline).
    Capability,
}

impl HostPathKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            HostPathKind::VolumeBind => "volume_bind",
            HostPathKind::VolumeDriverOpts => "volume_driver_opts",
            HostPathKind::VolumeExisting => "volume_existing",
            HostPathKind::SecretFile => "secret_file",
            HostPathKind::ConfigFile => "config_file",
            HostPathKind::EnvFile => "env_file",
            HostPathKind::IncludeEnvFile => "include_env_file",
            HostPathKind::Include => "include",
            HostPathKind::Extends => "extends",
            HostPathKind::BuildContext => "build_context",
            HostPathKind::Dockerfile => "dockerfile",
            HostPathKind::AdditionalContext => "additional_context",
            HostPathKind::BuildSsh => "build_ssh",
            HostPathKind::Device => "device",
            HostPathKind::ComposeFile => "compose_file",
            HostPathKind::Dotenv => "dotenv",
            HostPathKind::LabelFile => "label_file",
            HostPathKind::VolumesFrom => "volumes_from",
            HostPathKind::Capability => "capability",
        }
    }

    /// The kinds a container receives as a mount: the bind-mount floor
    /// (§10.3) applies to them.
    pub const fn is_mount(self) -> bool {
        matches!(
            self,
            HostPathKind::VolumeBind
                | HostPathKind::VolumeDriverOpts
                | HostPathKind::VolumeExisting
                | HostPathKind::Device
        )
    }
}

impl fmt::Display for HostPathKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One host path and the bind policy's verdict on it (§10.2, §10.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct HostPathReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    pub kind: HostPathKind,
    /// The path as compose rendered it (made absolute against the project
    /// directory when relative).
    pub path: String,
    pub read_only: bool,
    pub allowed: bool,
    /// The rule that allowed it or refused it (§10.3, §10.10). Allowed: what
    /// the project may use on its own (`project_local`, `secrets_delivery`);
    /// for an admin, `admin` for anything else short of the floor; for a
    /// tenant, `allowance:<field>` for what its grant's allowance admits
    /// (`allowance:binds`, `allowance:networks`, ...) and `baseline` for what
    /// the project's baseline holds.
    /// Refused: a [`BindRule`] id.
    pub rule: String,
    /// A path compose reads written with variables (`${VAR}`) that the
    /// helper resolved from the project's env files: the path as written.
    /// `path` is then the resolved path, judged as if written so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub written: Option<String>,
    /// A path whose variables the helper could not resolve: why, naming the
    /// variable or form (`PROJECT_BASE_PATH unset`). `path` is then as
    /// written, and the rule `interpolated` for a tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// One refusal in a `bind_denied` error's `data.violations` (§4.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct BindViolation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    pub kind: HostPathKind,
    pub path: String,
    pub rule: String,
    /// For a tenant refused an item outside its project: the item, so the
    /// refusal can name the grant allowance field that would admit it.
    /// Absent for a refusal no allowance lifts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item: Option<crate::baseline::item::Item>,
    /// As [`HostPathReport::written`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub written: Option<String>,
    /// As [`HostPathReport::detail`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// For a tenant's refusal: what would lift it. `floor` (no allowance
    /// field and no baseline entry admits it), `allowance:<field>` (that
    /// grant allowance field would, which only the owner sets), `baseline`
    /// (only the project's baseline would, which only the admin records) or
    /// `listed` (an allowance entry the call consulted lists the item under
    /// the field that would admit it, possibly for another service, and it
    /// was refused anyway: a mismatch to report). Absent for an admin's
    /// refusal and for one the check does not classify.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lift: Option<String>,
}

/// One line of a `bind_denied` message: `[service <s>: ]<kind> <path>
/// (<rule>)`, the path as written first when it was resolved
/// (`env_file ${BASE}/x.env -> /p/x.env (floor:other_project)`), why it
/// was not beside the rule (`(interpolated: BASE unset)`), and for a
/// tenant what would lift it (`(not_allowed; lift: allowance:binds)`).
impl fmt::Display for BindViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(s) = &self.service {
            write!(f, "service {s}: ")?;
        }
        write!(f, "{} ", self.kind)?;
        if let Some(w) = &self.written {
            write!(f, "{w} -> ")?;
        }
        write!(f, "{} ({}", self.path, self.rule)?;
        if let Some(d) = &self.detail {
            write!(f, ": {d}")?;
        }
        if let Some(l) = &self.lift {
            write!(f, "; lift: {l}")?;
        }
        f.write_str(")")
    }
}

/// A bind-policy refusal (§10.3): the one definition of every rule id a
/// [`HostPathReport`] or [`BindViolation`] carries when it refuses. On the
/// wire the rule stays its id string ([`BindRule::id`]); the controller reads
/// it back with [`BindRule::parse`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum BindRule {
    /// A floor path a bind may not reach without an allowance (`floor:<id>`):
    /// only a [`FloorRule`] for which [`is_bind_floor`] holds. The write-only
    /// floors are never a bind refusal of their own (a path holding a
    /// `secrets/` directory is [`FixedBindRule::SecretDir`]), and a
    /// `.zfs`/`.snapshots` path is judged as an ordinary bind source.
    Floor(FloorRule),
    /// A refusal whose id is fixed.
    Fixed(FixedBindRule),
}

crate::floor::id_enum! {
    /// A bind refusal whose id carries no data. Which caller each one
    /// refuses is the compose judge's class of it
    /// (`crate::compose::judge::class_of`): an admin is refused only what
    /// cannot be judged at all; a tenant also what is outside its project
    /// and its allowance ("not granted" below), and what the helper cannot
    /// vouch for between the check and the verb.
    pub enum FixedBindRule {
        /// The project directory or a parent of it.
        ProjectDir => "floor:project_dir",
        /// One of the project's compose files or its `.env`.
        ProjectFile => "floor:project_file",
        /// A `secrets/` directory, a path in one, or a path that contains one.
        SecretDir => "floor:secret_dir",
        /// Another project's directory, compose file or `.env`.
        OtherProject => "floor:other_project",
        /// A file delivered (`env_file`, `secret_file`, `config_file`) from a
        /// `secrets/` directory that is not the project's own top-level
        /// `secrets/`: another project's, or one deeper in this tree.
        ForeignSecret => "floor:foreign_secret",
        /// Too large to prove free of `secrets/` directories.
        ScanLimit => "floor:scan_limit",
        /// A symlink on the path.
        Symlink => "symlink",
        /// A file compose reads that is not a regular file.
        NotRegularFile => "not_regular_file",
        /// A raw path whose variables the helper could not resolve from
        /// the project's env files.
        Interpolated => "interpolated",
        /// A file compose interpolates from in a `secrets/` directory other
        /// than the project's own: its values are outside the project's
        /// scrub set.
        SecretsInterpolation => "secrets_interpolation",
        /// An `include` or `extends` file outside the project.
        OutsideProject => "outside_project",
        /// A writable mount whose source contains another mount's source
        /// (a bind, a bound volume, a secret or config file) of the project:
        /// the container could replace that source before docker mounts it
        /// again at the next start.
        WritableContainsMount => "writable_contains_mount",
        /// A writable mount covering a file compose reads (a compose file,
        /// `.env`, an `include`d or `extends` file, an `env_file` or
        /// `label_file`): the container could change it between the check's
        /// render and the verb.
        WritableContainsComposeFile => "writable_contains_compose_file",
        /// An `include` or `extends` naming a remote resource (an OCI
        /// artifact, a git URL), which the pre-check cannot read.
        RemoteInclude => "remote_include",
        /// `volumes_from` another container.
        ContainerRef => "container_ref",
        /// No rule admits the path.
        NotAllowed => "not_allowed",
        /// The docker socket mounted by a read-tier socket proxy, which the
        /// tenant's baseline does not hold under the service's definition
        /// (no allowance admits the socket).
        SocketProxyNotAllowed => "socket_proxy_not_allowed",
        /// The docker socket mounted by a write-tier socket proxy, which the
        /// tenant's baseline does not hold under the service's definition
        /// (no allowance admits the socket).
        SocketProxyWriteNotAllowed => "socket_proxy_write_not_allowed",
        /// The path cannot be resolved (empty, `~user`).
        InvalidPath => "invalid_path",
        /// The helper failed to inspect the path; not a policy refusal.
        Io => "io",
        /// `privileged: true`, not granted (§10.10).
        CapPrivileged => "capability:privileged",
        /// A `cap_add` entry not granted.
        CapAdd => "capability:cap_add",
        /// `network_mode: host`, not granted.
        CapHostNetwork => "capability:host_network",
        /// `pid`, `ipc`, `uts`, `cgroup` or `userns_mode: host`, not granted.
        CapHostNamespace => "capability:host_namespace",
        /// A `security_opt` that disables confinement, not granted.
        CapUnconfined => "capability:unconfined",
        /// A `device_cgroup_rules` entry, not granted.
        CapDeviceCgroupRules => "capability:device_cgroup_rules",
        /// A device request for any device (`gpus`,
        /// `deploy.resources.reservations.devices` with no `device_ids`, a
        /// `count`, an unknown driver or `options`), or a `runtime` other
        /// than `runc`, not granted.
        CapGpu => "capability:gpu",
        /// A named device (a CDI name in `devices`, or a `device_ids` entry
        /// of a device request) the tenant's allowance `devices` does not list.
        CapDevices => "capability:devices",
        /// A `group_add` entry not granted.
        CapGroupAdd => "capability:group_add",
        /// An `annotations` entry, not granted.
        CapAnnotations => "capability:annotations",
        /// A `logging` driver that sends the log off the node, or an option
        /// outside the local drivers' harmless ones, not granted.
        CapLogging => "capability:logging",
        /// A negative `oom_score_adj` or `oom_kill_disable`, not granted.
        CapOom => "capability:oom",
        /// A rendered compose key (or a value of one) the check neither
        /// judges nor knows to be harmless: out of a tenant's scope.
        UnjudgedKey => "unjudged_key",
        /// A named volume with a driver other than `local`, or `driver_opts`
        /// that are neither a bind the bind check judges nor a plain
        /// `tmpfs`: out of a tenant's scope.
        VolumeDriver => "volume_driver",
        /// An existing volume labelled with another compose project.
        OtherProjectVolume => "other_project_volume",
        /// An external volume, or an existing volume with no compose project
        /// label: not this project's own.
        UnownedVolume => "unowned_volume",
        /// `start` or `restart` of a container compose created from a config
        /// other than the one the check judged (its config-hash label differs
        /// from the rendered service's): run `up` to recreate it.
        StaleContainer => "stale_container",
        /// A network definition (a project item), or an existing network a
        /// service attaches to, whose driver is not `bridge`, or whose
        /// options are not the harmless bridge ones.
        NetworkDriver => "network_driver",
        /// An existing network labelled with another compose project.
        OtherProjectNetwork => "other_project_network",
        /// An external network, or an existing network with no compose
        /// project label: not this project's own.
        UnownedNetwork => "unowned_network",
    }
}

impl From<FixedBindRule> for BindRule {
    fn from(r: FixedBindRule) -> Self {
        BindRule::Fixed(r)
    }
}

/// Whether a [`FloorRule`] is a bind rule of its own (`floor:<id>`): the
/// docker state and host secret store floors. No wildcard arm.
pub const fn is_bind_floor(rule: FloorRule) -> bool {
    match rule {
        FloorRule::DockerSystem | FloorRule::RunSecrets => true,
        // The file ops alone: a bind is judged by the bind rules.
        FloorRule::SnapshotDir
        | FloorRule::SecretDir
        | FloorRule::SecretName
        | FloorRule::SecretContent
        | FloorRule::PseudoFs
        | FloorRule::HelperIntegrity => false,
    }
}

impl BindRule {
    const FLOOR: &'static str = "floor:";

    /// The rule id as the wire carries it.
    pub fn id(&self) -> String {
        self.to_string()
    }

    /// The rule a wire id names, or `None` for an id no variant produces.
    pub fn parse(id: &str) -> Option<BindRule> {
        if let Some(r) = FixedBindRule::ALL.iter().find(|r| r.id() == id) {
            return Some(BindRule::Fixed(*r));
        }
        let floor = id.strip_prefix(Self::FLOOR)?;
        FloorRule::ALL
            .iter()
            .find(|r| is_bind_floor(**r) && r.id() == floor)
            .map(|r| BindRule::Floor(*r))
    }
}

impl fmt::Display for BindRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BindRule::Floor(r) => write!(f, "{}{}", Self::FLOOR, r.id()),
            BindRule::Fixed(r) => f.write_str(r.id()),
        }
    }
}
/// `compose.config`: reports, never refuses; never returns the rendered
/// config.
pub struct ComposeConfig;

impl Op for ComposeConfig {
    const METHOD: Method = Method::ComposeConfig;
    type Params = ConfigParams;
    type Result = ConfigReport;

    fn input_stream(params: &ConfigParams) -> Option<&StreamIn> {
        params.candidate.as_ref().map(|c| &c.content)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ConfigParams {
    pub project: ProjectName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate: Option<Candidate>,
    /// Who the request is made for.
    pub role: Role,
    /// The `shared` allowance fields of the server's policy, for the report
    /// only: an item they would admit is reported `in_shared` rather than
    /// `new` ([`ItemStatus::InShared`]). They admit nothing: the refusals and
    /// every verdict are this role's alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_shared: Option<super::role::AllowanceFields>,
}

/// A proposed replacement for one of the project's compose files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    /// One of the project's compose files, relative to its directory.
    pub file: RelPath,
    /// At most 1 MiB.
    pub content: StreamIn,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ConfigReport {
    /// Compose rendered the project.
    pub ok: bool,
    /// Why not: compose's bounded stderr, or the pre-check's refusal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub services: Vec<String>,
    pub host_paths: Vec<HostPathReport>,
    /// Every out-of-scope item of the render (every profile enabled), each
    /// `(service, item)` once, with its status for this role.
    #[serde(default)]
    pub items: Vec<RenderItem>,
    /// What a run of the project by this role would refuse (every profile
    /// enabled): the refused entries of `host_paths`, as `bind_denied`
    /// carries them.
    #[serde(default)]
    pub refusals: Vec<BindViolation>,
    /// Where the baseline the report judged with came from.
    #[serde(default)]
    pub baseline: BaselineSource,
    /// Each rendered service (every profile enabled) and the services it
    /// depends on: every `depends_on` edge, `required: false` ones included.
    /// A run naming services also deploys what they depend on
    /// ([`dependency_closure`]), and that is what its approval covers.
    /// Omitted when the project did not render.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub depends_on: std::collections::BTreeMap<String, Vec<String>>,
    /// How many secret values (§8.2) were replaced by `<redacted>` in
    /// `error`, the paths and the items. Omitted when 0.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub redactions: u32,
    /// What the controller's compose standards checks read
    /// (`hlctrl_core::standards`): the raw compose files and the render.
    /// Omitted when the project did not render, and by a helper that
    /// predates it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standards: Option<StandardsSources>,
}

/// The sources of a project's compose standards check: what a render no
/// longer shows (relative paths as written, the list or mapping form of a
/// network attachment, comments, line numbers) comes from the raw files, and
/// what compose decided (merged `extends`, interpolated values, the implicit
/// `default` network) from the render. Known secret values are scrubbed
/// from both, as from the rest of the report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct StandardsSources {
    /// The project directory, absolute.
    pub project_dir: String,
    /// Every compose file compose reads for the project, the `-f` files
    /// first (a candidate in place of its file), then each file reached
    /// through `include` or `extends` inside the project directory.
    pub files: Vec<StandardsFile>,
    /// The project's render (`docker compose config --format json`, every
    /// profile enabled), cut to the keys the standards read
    /// ([`STANDARDS_SERVICE_KEYS`]): no environment.
    pub render: serde_json::Value,
    /// Files left out of `files` because the sources would exceed
    /// [`STANDARDS_SOURCES_MAX`] bytes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub omitted: Vec<String>,
    /// The live docker network of each network the render names (by its
    /// docker name), for those that exist: driver, `internal` and labels
    /// decide the `gw_priority` an attachment to it must carry.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<NamedNetwork>,
    /// The image-level HEALTHCHECK of each image a service without its own
    /// `healthcheck` runs, for the images the node has that carry one: the
    /// standards suggest it as the line to add (an image's check does not
    /// count as the service's own).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub image_healthchecks: std::collections::BTreeMap<String, ImageHealthcheck>,
    /// What each image a service with no healthcheck of its own (or a
    /// disabled one) runs contains to probe with, for the images whose
    /// files the helper could read (overlay2 layers, existence only):
    /// which real check the standards suggest. An image left out is not
    /// known, and gets no tool-based suggestion.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub image_tools: std::collections::BTreeMap<String, ImageTools>,
}

/// Which probing tools an image's files hold (literal paths, never
/// followed through a symlink; existence only).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ImageTools {
    /// `bin/sh` or `usr/bin/sh`.
    pub shell: bool,
    /// `usr/bin/curl`, `bin/curl` or `usr/local/bin/curl`.
    pub curl: bool,
    /// `usr/bin/wget` or `bin/wget`.
    pub wget: bool,
    /// `bin/busybox` or `usr/bin/busybox`.
    pub busybox: bool,
}

/// One raw compose file of [`StandardsSources`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct StandardsFile {
    /// Absolute.
    pub path: String,
    pub text: String,
    /// Reached through an `include` (directly, or through a file that was).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub included: bool,
    /// `${PROJECT_BASE_PATH}` as compose resolves it in this file: from
    /// the project's `.env`, and in an included file the including file's
    /// value first. `None` when no env file sets it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_path: Option<String>,
    /// Why `${PROJECT_BASE_PATH}` could not be resolved here, when an env
    /// file might set it but the helper could not read it as compose would.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_path_unresolved: Option<String>,
}

/// The service keys a [`StandardsSources::render`] keeps.
pub const STANDARDS_SERVICE_KEYS: &[&str] = &[
    "image",
    "build",
    "networks",
    "network_mode",
    "labels",
    "volumes",
    "user",
    "read_only",
    "cap_drop",
    "command",
    "entrypoint",
    "env_file",
    "ports",
    "security_opt",
    "cap_add",
    "privileged",
    "healthcheck",
];

/// The most bytes of raw file text a [`StandardsSources`] carries.
pub const STANDARDS_SOURCES_MAX: usize = 4 * 1024 * 1024;

/// `services` and every service they depend on in `depends_on` (each
/// service's dependencies, [`ConfigReport::depends_on`]), transitively: what
/// a compose run naming `services` starts. A dependency `depends_on` does
/// not list is kept by name.
pub fn dependency_closure<'a>(
    depends_on: &std::collections::BTreeMap<String, Vec<String>>,
    services: impl IntoIterator<Item = &'a str>,
) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    let mut todo: Vec<String> = services.into_iter().map(str::to_string).collect();
    while let Some(s) = todo.pop() {
        if !out.insert(s.clone()) {
            continue;
        }
        if let Some(deps) = depends_on.get(&s) {
            todo.extend(deps.iter().cloned());
        }
    }
    out
}

/// One out-of-scope item of a `compose.config` render.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct RenderItem {
    /// The service it belongs to; absent for a project item.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    pub item: crate::baseline::item::Item,
    /// Root equivalent on the host (`baseline::item::elevated`, the one
    /// definition).
    pub elevated: bool,
    /// The rule id that names it (the refusal a tenant gets when nothing
    /// admits it).
    pub rule: String,
    pub status: ItemStatus,
}

/// What admits a [`RenderItem`] for the role the report is for, the first
/// that applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ItemStatus {
    /// The project's baseline holds it (an elevated item only while its
    /// definition pin holds).
    InBaseline,
    /// A tenant's allowance admits it.
    InAllowance,
    /// The request's `report_shared` fields would admit it (reported only).
    InShared,
    /// Nothing does.
    New,
}

/// The baseline a `compose.config` report judged with.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum BaselineSource {
    /// The project's record.
    Recorded,
    /// No record: one seeded in memory from the project's containers.
    Seeded,
    /// None was read: the pre-check refused before the render.
    #[default]
    None,
}

/// The signal a `kill` sends: a closed set, named without the `SIG` prefix
/// on the wire (`"KILL"`). No number and no other name is representable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "UPPERCASE")]
pub enum Signal {
    Kill,
    Term,
    Hup,
    Int,
    Usr1,
    Usr2,
    Stop,
    Cont,
}

impl Signal {
    /// Every signal, in declaration order.
    pub const ALL: &'static [Signal] = &[
        Signal::Kill,
        Signal::Term,
        Signal::Hup,
        Signal::Int,
        Signal::Usr1,
        Signal::Usr2,
        Signal::Stop,
        Signal::Cont,
    ];

    /// The wire name (`KILL`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Signal::Kill => "KILL",
            Signal::Term => "TERM",
            Signal::Hup => "HUP",
            Signal::Int => "INT",
            Signal::Usr1 => "USR1",
            Signal::Usr2 => "USR2",
            Signal::Stop => "STOP",
            Signal::Cont => "CONT",
        }
    }

    /// Look a wire name up. Exact match only: no `SIG` prefix, no case
    /// folding, no number.
    pub fn parse(s: &str) -> Option<Signal> {
        Signal::ALL.iter().copied().find(|g| g.as_str() == s)
    }

    /// `kill -s SIG<name>`: static words, so the signal never reaches argv
    /// as a value.
    const fn kill_words(self) -> &'static [&'static str] {
        match self {
            Signal::Kill => &["kill", "-s", "SIGKILL"],
            Signal::Term => &["kill", "-s", "SIGTERM"],
            Signal::Hup => &["kill", "-s", "SIGHUP"],
            Signal::Int => &["kill", "-s", "SIGINT"],
            Signal::Usr1 => &["kill", "-s", "SIGUSR1"],
            Signal::Usr2 => &["kill", "-s", "SIGUSR2"],
            Signal::Stop => &["kill", "-s", "SIGSTOP"],
            Signal::Cont => &["kill", "-s", "SIGCONT"],
        }
    }
}

impl fmt::Display for Signal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The line `compose.run` `rmi` writes to stream 2, before compose's own
/// output, when it runs with compose's default profiles because it could not
/// enable every one: what compose said about it is not repeated.
pub const RMI_WITHOUT_PROFILES: &str = "rmi: the project's profiles could not all be enabled, \
     so the containers and images of services behind one may be left";

/// A `compose.run` verb (§11.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum ComposeVerb {
    Up,
    Rebuild,
    Start,
    Stop,
    Restart,
    Down,
    Rm,
    Rmi,
    Pull,
    /// `kill -s <signal>` of named services: nothing is removed. On the
    /// wire `{"kill": "<SIGNAL>"}`.
    Kill(Signal),
}

impl ComposeVerb {
    /// The static argv words (`ComposeCmd::op_literal`).
    pub const fn words(self) -> &'static [&'static str] {
        match self {
            ComposeVerb::Up => &["up", "-d"],
            ComposeVerb::Rebuild => &["up", "-d", "--build"],
            ComposeVerb::Start => &["start"],
            ComposeVerb::Stop => &["stop"],
            ComposeVerb::Restart => &["restart"],
            ComposeVerb::Down => &["down"],
            ComposeVerb::Rm => &["rm", "-f"],
            ComposeVerb::Rmi => &["down", "--rmi", "all"],
            ComposeVerb::Pull => &["pull"],
            ComposeVerb::Kill(s) => s.kill_words(),
        }
    }

    /// Whether the verb creates or starts containers: the full bind check
    /// runs (§10.2). Docker resolves every bind source again at each start,
    /// so `start` and `restart` are judged as `up` is.
    pub const fn starts_containers(self) -> bool {
        matches!(
            self,
            ComposeVerb::Up | ComposeVerb::Rebuild | ComposeVerb::Start | ComposeVerb::Restart
        )
    }

    /// Whether `services` may be given.
    pub const fn takes_services(self) -> bool {
        !matches!(self, ComposeVerb::Down | ComposeVerb::Rmi)
    }

    /// Whether `services` must be given: a `kill` signals named services
    /// only, never a whole project.
    pub const fn requires_services(self) -> bool {
        matches!(self, ComposeVerb::Kill(_))
    }
}

/// `compose.run`: streams 1 and 2, then `{exit_code}`.
pub struct ComposeRun;

impl Op for ComposeRun {
    const METHOD: Method = Method::ComposeRun;
    type Params = RunParams;
    type Result = ExitResult;
}

/// The most services a `compose.run` may name.
pub const RUN_SERVICES_MAX: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RunParams {
    pub project: ProjectName,
    pub verb: ComposeVerb,
    /// 1..=64; refused for `down` and `rmi` (checked by the handler).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub services: Option<Vec<ServiceName>>,
    /// `--force-recreate` for `up` and `rebuild`; refused for every other verb
    /// (checked by the handler). Absent is false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub force_recreate: Option<bool>,
    /// Who the request is made for.
    pub role: Role,
}

/// `compose.build`: streams 1 and 2, then `{exit_code}`.
pub struct ComposeBuild;

impl Op for ComposeBuild {
    const METHOD: Method = Method::ComposeBuild;
    type Params = BuildParams;
    type Result = ExitResult;
}

/// `compose.build`: `docker compose build` of the project, or of the named
/// services and the services they depend on. Nothing is created or started.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BuildParams {
    pub project: ProjectName,
    /// 1..=64 ([`RUN_SERVICES_MAX`]); absent builds the whole project.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub services: Option<Vec<ServiceName>>,
    /// Build with `--no-cache`. Absent is false.
    #[serde(default, skip_serializing_if = "is_false")]
    pub no_cache: bool,
    /// Build with `--pull`. Absent is false.
    #[serde(default, skip_serializing_if = "is_false")]
    pub pull: bool,
    /// Who the request is made for.
    pub role: Role,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// `compose.oneshot` (§10.5, §11.10): one argv in a new container of one
/// compose service (`docker compose run --rm`), streams 1 and 2 out, then
/// `{exit_code, timed_out?, truncated?, redactions?, container_left?}`. No
/// stdin.
pub struct ComposeOneshot;

impl Op for ComposeOneshot {
    const METHOD: Method = Method::ComposeOneshot;
    type Params = OneshotParams;
    type Result = OneshotResult;
}

/// `compose.oneshot`'s request. The service is a lookup key into the
/// project's own rendered services; every flag of the run is the op's own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct OneshotParams {
    pub project: ProjectName,
    pub service: ServiceName,
    /// 1..=[`EXEC_ARGV_MAX`] elements (checked by the handler).
    pub argv: Vec<ExecArg>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<ExecUser>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<ExecWorkdir>,
    /// The run is killed after this long; absent is
    /// [`limits::EXEC_TIMEOUT_DEFAULT_SECS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<ExecTimeoutSecs>,
    /// Streams 1 and 2 together carry at most this many bytes; the run is
    /// killed at the byte past it. Absent is [`limits::EXEC_OUTPUT_DEFAULT`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_bytes: Option<ExecOutputMax>,
    /// Who the request is made for.
    pub role: Role,
}

impl OneshotParams {
    /// The run time this request gets.
    pub fn timeout(&self) -> std::time::Duration {
        exec_timeout(self.timeout_secs)
    }

    /// The output cap this request gets.
    pub fn output_max(&self) -> usize {
        exec_output_max(self.max_output_bytes)
    }
}

/// `compose.oneshot`'s result: as [`ExecResult`], and `container_left`:
/// after a killed run the helper could not remove the one-off container
/// (`docker rm -f` of the name it gave it failed), which may still be
/// running. Omitted when false.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct OneshotResult {
    pub exit_code: i32,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub timed_out: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub redactions: u32,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub container_left: bool,
}

/// `compose.job_start` (§10.5.1, §11.10): start one argv in a new container
/// of one compose service and leave it (`docker compose run -d`), so a
/// long-running job is not bounded by the call that started it. The reply is
/// the job's identity, not its output: the container's logs and exit code
/// are read afterwards with `docker.logs` and `docker.container_detail`,
/// and the container is removed by `docker.container_remove` (kind `job`).
pub struct ComposeJobStart;

impl Op for ComposeJobStart {
    const METHOD: Method = Method::ComposeJobStart;
    type Params = ComposeJobStartParams;
    type Result = JobStartResult;
}

/// How many job containers one project may have, running or not.
pub const JOB_MAX: usize = 16;

/// `compose.job_start`'s request. The service is a lookup key into the
/// project's own rendered services; every flag of the run is the op's own,
/// and the container's name is the helper's, never the request's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ComposeJobStartParams {
    pub project: ProjectName,
    pub service: ServiceName,
    /// 1..=[`EXEC_ARGV_MAX`] elements (checked by the handler).
    pub argv: Vec<ExecArg>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<ExecUser>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<ExecWorkdir>,
    /// Who the request is made for.
    pub role: Role,
}

/// `compose.job_start`'s result: the job the run started, as the helper
/// named it and as docker lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct JobStartResult {
    /// The 16 lowercase hex the container's name ends with: the handle a
    /// later call names the job by.
    pub job_id: String,
    /// The container's name: `<project>-<service>-job-<job_id>`.
    pub container: String,
    /// The project the service belongs to.
    pub project: String,
    /// The service the job runs.
    pub service: String,
}

/// `compose.networks`: the project's top-level networks as compose renders
/// them (every profile enabled), each beside the live docker network of
/// that name. Reads only; the admin's alone (`denied`, rule `admin_only`,
/// for a tenant). The MCP server asks it for its own self-network guard,
/// whatever the caller.
pub struct ComposeNetworks;

impl Op for ComposeNetworks {
    const METHOD: Method = Method::ComposeNetworks;
    type Params = NetworksParams;
    type Result = NetworksReport;
}

/// `compose.networks`'s request: the project, and who asks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NetworksParams {
    pub project: ProjectName,
    /// Who the request is made for: an admin.
    pub role: Role,
}

/// `compose.networks`'s result.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct NetworksReport {
    /// Compose rendered the project.
    pub ok: bool,
    /// Why not: compose's bounded stderr, or the pre-check's refusal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Every top-level network the render declares, by key.
    #[serde(default)]
    pub networks: Vec<ProjectNetwork>,
    /// How many secret values (§8.2) were replaced by `<redacted>`. Omitted
    /// when 0.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub redactions: u32,
}

/// One top-level network of a project's render.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ProjectNetwork {
    /// Its key under the render's `networks`.
    pub key: String,
    /// The docker name compose gives it: its `name`, else the key when
    /// external, else `<project>_<key>`.
    pub name: String,
    /// `external`: compose never creates, recreates or removes it.
    pub external: bool,
    /// What the render sets; a field it leaves out is `None` (or empty).
    pub rendered: NetworkSpec,
    /// The docker network of that name, when one exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live: Option<LiveNetwork>,
}

/// A network's definition, as compose renders it or as `docker network
/// inspect` reports it. In a render, a field compose leaves out is `None`
/// (or empty); a live network fills every field.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct NetworkSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_ipv6: Option<bool>,
    /// `driver_opts` / `.Options`.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub options: std::collections::BTreeMap<String, String>,
    /// `ipam.driver` / `.IPAM.Driver`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipam_driver: Option<String>,
    /// `ipam.config` / `.IPAM.Config`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipam: Vec<IpamPool>,
    /// `labels` / `.Labels`, less compose's own `com.docker.compose.*`.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub labels: std::collections::BTreeMap<String, String>,
}

/// One IPAM pool of a network.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct IpamPool {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subnet: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_range: Option<String>,
}

/// A live docker network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct LiveNetwork {
    pub spec: NetworkSpec,
    /// Its `com.docker.compose.project` label: the project that created it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
}

/// `compose.ps`.
pub struct ComposePs;

impl Op for ComposePs {
    const METHOD: Method = Method::ComposePs;
    type Params = PsParams;
    type Result = Vec<ComposePsRow>;
}

/// `compose.ps`'s request: the project, and who asks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PsParams {
    pub project: ProjectName,
    /// Who the request is made for.
    pub role: Role,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ComposePsRow {
    pub name: String,
    pub service: String,
    pub state: String,
    pub image: String,
}

/// `compose.baseline`: a project's baseline (the ceiling of out-of-scope
/// items an admin established, which a tenant may work up to), or, when none
/// is recorded, what seeding it from the project's containers would record
/// now. Reads only; never writes the record.
pub struct ComposeBaseline;

impl Op for ComposeBaseline {
    const METHOD: Method = Method::ComposeBaseline;
    type Params = BaselineParams;
    type Result = BaselineView;
}

/// `compose.baseline`'s request: the project, and who asks (a tenant only
/// for one of its own projects).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BaselineParams {
    pub project: ProjectName,
    /// Who the request is made for.
    pub role: Role,
}

/// Who wrote a baseline record last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum BaselineOrigin {
    /// An admin wrote it: a run that judged the project (the record is its
    /// render), or `compose.baseline_set`, `_add` or `_remove`.
    AdminRun,
    /// Seeded from the project's containers when a tenant first ran it
    /// (or, in a view with `exists: false`, what seeding would record).
    Seed,
}

/// A project's baseline as `compose.baseline` reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct BaselineView {
    /// A record exists. `false`: the view is a seed preview, what a tenant's
    /// first run would seed from the containers (no definition digest is
    /// taken without a render).
    pub exists: bool,
    pub origin: BaselineOrigin,
    /// When the record was written (RFC 3339, UTC); absent for a preview.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated: Option<String>,
    /// The project items: network and volume definitions, top-level keys,
    /// include and extends files.
    pub project_items: Vec<crate::baseline::item::Item>,
    /// Per service.
    pub services: std::collections::BTreeMap<String, BaselineServiceView>,
}

/// One service's baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct BaselineServiceView {
    /// The service definition's digest without its image tag and digest,
    /// recorded when the service has an elevated item: a tenant is admitted
    /// an elevated item only while the definition has this digest and the
    /// service builds no image, unless its allowance names the item.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition_digest: Option<String>,
    /// The service built its image when the record was written.
    pub built: bool,
    pub items: Vec<BaselineItemView>,
}

/// `compose.drift`: whether each container of a project was created from
/// the config its current files render. A read. A tenant only for its own
/// projects (`tenant_scope`).
pub struct ComposeDrift;

impl Op for ComposeDrift {
    const METHOD: Method = Method::ComposeDrift;
    type Params = DriftParams;
    type Result = DriftResult;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DriftParams {
    pub project: ProjectName,
    /// Who the request is made for.
    pub role: Role,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DriftResult {
    /// Every container of the project (`compose run` one-offs aside).
    pub containers: Vec<DriftContainer>,
    /// The rendered services (every profile enabled) with no container: a
    /// fact, not a fault (a profile not run, a service never started).
    pub not_created: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DriftContainer {
    pub service: String,
    pub container: String,
    pub status: DriftStatus,
}

/// How a container stands against the current files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DriftStatus {
    /// Its config hash is one of its service's in the current render.
    Current,
    /// It was created from another config: an `up` would recreate it.
    Stale,
    /// The current render has no such service.
    OrphanService,
}

/// `compose.baseline_add`: add items to a project's baseline record, for
/// the admin only, under the project's EX lock. What the server sends after
/// the owner approved a change, so the next run does not ask again.
pub struct ComposeBaselineAdd;

impl Op for ComposeBaselineAdd {
    const METHOD: Method = Method::ComposeBaselineAdd;
    type Params = BaselineAddParams;
    type Result = BaselineAddResult;
}

/// The most items one `compose.baseline_add` takes.
pub const BASELINE_ADD_ITEMS_MAX: usize = 256;

/// `compose.baseline_add`'s request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BaselineAddParams {
    pub project: ProjectName,
    /// Who the request is made for: the admin, or it is `denied`.
    pub role: Role,
    /// 1 to [`BASELINE_ADD_ITEMS_MAX`] items.
    pub items: Vec<BaselineAddItem>,
    /// Report the changes the call would make and write nothing (no record
    /// is created either): what an approval shows before the call is made.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dry_run: bool,
    /// The `plan` of this call's `dry_run` that a human approved. The helper
    /// recomputes the plan under the project's lock and, when it differs (the
    /// compose files or the record changed since the preview), writes nothing
    /// and answers `conflict` with reason `changed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect: Option<String>,
}

/// One item to add: a service's (`service` set) or a project item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BaselineAddItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<ServiceName>,
    pub item: crate::baseline::item::Item,
}

/// What `compose.baseline_add` did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct BaselineAddResult {
    /// No readable record existed: one was created (seeded from the
    /// containers, then the items added); with `dry_run`, one would be.
    pub created: bool,
    /// How many of the items the record did not already admit.
    pub added: usize,
    /// What the call changed, per service and for the project's own items.
    #[serde(default)]
    pub changes: Vec<BaselineChange>,
    /// A digest of everything the call writes (the changes and the records
    /// they leave): pass a `dry_run`'s as the next call's `expect`.
    #[serde(default)]
    pub plan: String,
}

/// One change to a project's baseline record, in one scope: the project's
/// own items (`service` absent) or one service's. Every op that writes a
/// record reports its changes as these, so a caller can keep a history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct BaselineChange {
    pub project: ProjectName,
    /// The compose service whose entry changed; absent for the project's
    /// own items.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// Items the record now holds that it did not.
    pub added: Vec<BaselineItemView>,
    /// Items the record held that it no longer does.
    pub removed: Vec<BaselineItemView>,
    /// The service's recorded definition digest changed: a tenant's
    /// elevated items are now pinned to another definition (or to none).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub repinned: bool,
    /// The record did not exist and was seeded from the project's running
    /// containers: `added` is that seed, what a tenant is admitted without
    /// the owner having named it. Reported ahead of the call's own changes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub seeded: bool,
}

/// `compose.baseline_set`: a service's ceiling becomes what the project's
/// compose files render for it now, replacing its entry. The admin's only,
/// under the project's EX lock; a tenant is `denied` (rule `admin_only`).
///
/// The project is rendered with every profile enabled and judged for the
/// admin (the floor refuses what no caller may run). A service the project
/// does not define is `not_found`. With no readable record, one is seeded
/// from the running containers first (no elevated item), then the service's
/// entry replaced. Nothing is written when the entry already is the render.
pub struct ComposeBaselineSet;

impl Op for ComposeBaselineSet {
    const METHOD: Method = Method::ComposeBaselineSet;
    type Params = BaselineSetParams;
    type Result = BaselineChangeResult;
}

/// `compose.baseline_set`'s request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BaselineSetParams {
    pub project: ProjectName,
    /// Who the request is made for: the admin, or it is `denied`.
    pub role: Role,
    /// The compose service whose ceiling is set.
    pub service: ServiceName,
    /// Report the changes the call would make and write nothing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dry_run: bool,
    /// The `plan` of this call's `dry_run` that a human approved: see
    /// [`BaselineAddParams::expect`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect: Option<String>,
}

/// `compose.baseline_remove`: one item dropped from a service's ceiling (or
/// from the project's own items), exactly as `compose.baseline` reports it.
/// The admin's only, under the project's EX lock; a tenant is `denied` (rule
/// `admin_only`). `not_found` when the project has no record, or the record
/// does not hold exactly that item for that scope. Reads no compose file and
/// seeds nothing.
pub struct ComposeBaselineRemove;

impl Op for ComposeBaselineRemove {
    const METHOD: Method = Method::ComposeBaselineRemove;
    type Params = BaselineRemoveParams;
    type Result = BaselineChangeResult;
}

/// `compose.baseline_remove`'s request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BaselineRemoveParams {
    pub project: ProjectName,
    /// Who the request is made for: the admin, or it is `denied`.
    pub role: Role,
    /// The compose service whose entry holds the item; absent for a project
    /// item.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<ServiceName>,
    pub item: crate::baseline::item::Item,
    /// Report the changes the call would make and write nothing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dry_run: bool,
    /// The `plan` of this call's `dry_run` that a human approved: see
    /// [`BaselineAddParams::expect`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect: Option<String>,
}

/// `compose.baseline_forget`: the whole baseline record of a project that no
/// longer exists is deleted. The admin's only (a tenant is `denied`, rule
/// `admin_only`), under the project's EX lock; no compose file is read and
/// nothing is seeded. A project with no record is answered `removed: false`,
/// so a repeat is a no-op.
///
/// The record is named by the project and locked under a directory name
/// (the project's lock unit), which a directory that is gone can no longer
/// supply, so the request carries it:
///
/// - `dir` set: the lock unit of the directory a teardown just destroyed.
///   The caller states it; the helper does not look the project up.
/// - `dir` absent: an orphan record. The project's own name is the lock
///   unit, and the helper first checks that no directory defines the project
///   (the enumeration does not find it): a project that still exists is
///   `conflict` (reason `project_exists`) and nothing is removed.
pub struct ComposeBaselineForget;

impl Op for ComposeBaselineForget {
    const METHOD: Method = Method::ComposeBaselineForget;
    type Params = BaselineForgetParams;
    type Result = BaselineForgetResult;
}

/// `compose.baseline_forget`'s request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BaselineForgetParams {
    pub project: ProjectName,
    /// Who the request is made for: the admin, or it is `denied`.
    pub role: Role,
    /// The lock unit (top-level directory name) the project lived in; absent
    /// for an orphan record, whose directory the helper proves absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir: Option<LockName>,
}

/// What `compose.baseline_forget` did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct BaselineForgetResult {
    /// A record existed (readable or not) and was deleted; `false` when the
    /// project had none.
    pub removed: bool,
}

/// What `compose.baseline_set` and `compose.baseline_remove` did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct BaselineChangeResult {
    /// No readable record existed: one was created (seeded from the
    /// containers, then changed); with `dry_run`, one would be.
    pub created: bool,
    /// What changed (with `dry_run`, what would); empty when the record
    /// already is as asked.
    pub changes: Vec<BaselineChange>,
    /// A digest of everything the call writes (the changes and the records
    /// they leave): pass a `dry_run`'s as the next call's `expect`.
    #[serde(default)]
    pub plan: String,
}

/// One baseline item, and whether it is elevated (root equivalent on the
/// host, `baseline::item::elevated`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct BaselineItemView {
    pub item: crate::baseline::item::Item,
    pub elevated: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// One of every rule: each fixed rule and each bind floor.
    fn bind_rule_examples() -> Vec<BindRule> {
        FixedBindRule::ALL
            .iter()
            .map(|r| BindRule::Fixed(*r))
            .chain(
                FloorRule::ALL
                    .iter()
                    .filter(|r| is_bind_floor(**r))
                    .map(|r| BindRule::Floor(*r)),
            )
            .collect()
    }

    #[test]
    fn bind_rule_ids_round_trip_and_are_distinct() {
        let all = bind_rule_examples();
        let mut ids: Vec<String> = all.iter().map(BindRule::id).collect();
        for (r, id) in all.iter().zip(&ids) {
            assert_eq!(BindRule::parse(id).as_ref(), Some(r), "{id}");
        }
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), all.len(), "two rules share an id");
    }

    #[test]
    fn every_bind_rule_wire_id_is_unchanged() {
        use FixedBindRule as F;
        let table = [
            ("floor:project_dir", BindRule::Fixed(F::ProjectDir)),
            ("floor:project_file", BindRule::Fixed(F::ProjectFile)),
            ("floor:secret_dir", BindRule::Fixed(F::SecretDir)),
            ("floor:other_project", BindRule::Fixed(F::OtherProject)),
            ("floor:foreign_secret", BindRule::Fixed(F::ForeignSecret)),
            ("floor:scan_limit", BindRule::Fixed(F::ScanLimit)),
            (
                "floor:docker_system",
                BindRule::Floor(FloorRule::DockerSystem),
            ),
            ("floor:run_secrets", BindRule::Floor(FloorRule::RunSecrets)),
            ("symlink", BindRule::Fixed(F::Symlink)),
            ("not_regular_file", BindRule::Fixed(F::NotRegularFile)),
            ("interpolated", BindRule::Fixed(F::Interpolated)),
            (
                "secrets_interpolation",
                BindRule::Fixed(F::SecretsInterpolation),
            ),
            ("outside_project", BindRule::Fixed(F::OutsideProject)),
            (
                "writable_contains_mount",
                BindRule::Fixed(F::WritableContainsMount),
            ),
            (
                "writable_contains_compose_file",
                BindRule::Fixed(F::WritableContainsComposeFile),
            ),
            ("remote_include", BindRule::Fixed(F::RemoteInclude)),
            ("container_ref", BindRule::Fixed(F::ContainerRef)),
            ("not_allowed", BindRule::Fixed(F::NotAllowed)),
            (
                "socket_proxy_not_allowed",
                BindRule::Fixed(F::SocketProxyNotAllowed),
            ),
            (
                "socket_proxy_write_not_allowed",
                BindRule::Fixed(F::SocketProxyWriteNotAllowed),
            ),
            ("invalid_path", BindRule::Fixed(F::InvalidPath)),
            ("io", BindRule::Fixed(F::Io)),
            ("capability:privileged", BindRule::Fixed(F::CapPrivileged)),
            ("capability:cap_add", BindRule::Fixed(F::CapAdd)),
            (
                "capability:host_network",
                BindRule::Fixed(F::CapHostNetwork),
            ),
            (
                "capability:host_namespace",
                BindRule::Fixed(F::CapHostNamespace),
            ),
            ("capability:unconfined", BindRule::Fixed(F::CapUnconfined)),
            (
                "capability:device_cgroup_rules",
                BindRule::Fixed(F::CapDeviceCgroupRules),
            ),
            ("capability:gpu", BindRule::Fixed(F::CapGpu)),
            ("capability:devices", BindRule::Fixed(F::CapDevices)),
            ("capability:group_add", BindRule::Fixed(F::CapGroupAdd)),
            ("capability:annotations", BindRule::Fixed(F::CapAnnotations)),
            ("capability:logging", BindRule::Fixed(F::CapLogging)),
            ("capability:oom", BindRule::Fixed(F::CapOom)),
            ("unjudged_key", BindRule::Fixed(F::UnjudgedKey)),
            ("volume_driver", BindRule::Fixed(F::VolumeDriver)),
            (
                "other_project_volume",
                BindRule::Fixed(F::OtherProjectVolume),
            ),
            ("unowned_volume", BindRule::Fixed(F::UnownedVolume)),
            ("stale_container", BindRule::Fixed(F::StaleContainer)),
            ("network_driver", BindRule::Fixed(F::NetworkDriver)),
            (
                "other_project_network",
                BindRule::Fixed(F::OtherProjectNetwork),
            ),
            ("unowned_network", BindRule::Fixed(F::UnownedNetwork)),
        ];
        for (id, want) in &table {
            assert_eq!(BindRule::parse(id).as_ref(), Some(want), "{id}");
            assert_eq!(want.id(), *id);
        }
        // The table covers every rule there is.
        for r in bind_rule_examples() {
            assert!(
                table.iter().any(|(_, want)| *want == r),
                "{r} is missing from the table"
            );
        }
    }
    #[test]
    fn unknown_bind_rule_ids_do_not_parse() {
        for id in [
            "",
            "nope",
            "floor:",
            "floor:nope",
            "floor:secret_name",
            "floor:snapshot_dir",
            "read_only_required",
            "read_only_required:gpu",
            "secret_dir",
            "secrets_delivery",
            "project_local",
        ] {
            assert_eq!(BindRule::parse(id), None, "{id:?}");
        }
    }

    #[test]
    fn container_ref_grammar_and_prefix() {
        let r = ContainerRef::parse("web-1").unwrap();
        assert_eq!(r.as_id_prefix(), None);
        let id = ContainerRef::parse("0123456789ab").unwrap();
        assert_eq!(id.as_id_prefix(), Some("0123456789ab"));
        assert_eq!(
            ContainerRef::parse("0123456789a").unwrap().as_id_prefix(),
            None
        );
        assert_eq!(
            ContainerRef::parse("0123456789AB").unwrap().as_id_prefix(),
            None
        );
        for bad in ["", "-x", ".x", "a/b", "a b", "a:b", &"a".repeat(129)] {
            assert!(ContainerRef::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn image_ref_grammar() {
        for ok in [
            "nginx",
            "nginx:1.27",
            "ghcr.io/a/b:tag",
            "registry:5000/x@sha256:abc",
            "sha256:0123abcd",
        ] {
            assert!(ImageRef::parse(ok).is_ok(), "{ok:?}");
        }
        for bad in ["", "-x", "a b", "a//b", "a..b", "a::b", "a$b", "/abs"] {
            assert!(ImageRef::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn since_grammar() {
        for ok in [
            // Go durations.
            "10m",
            "1s",
            "1h30m",
            "1.5h",
            ".5h",
            "1.h",
            "300ms",
            "2us",
            "2\u{b5}s",
            "2\u{3bc}s",
            "100ns",
            "1000000s",
            "2562047h",
            // Unix timestamps.
            "0",
            "1700000000",
            "1700000000.123456789",
            // RFC 3339 / Nano.
            "2024-01-02T03:04:05Z",
            "2024-01-02T03:04:05.123+02:00",
            "2024-01-02T03:04:05.123456789-07:00",
            // Local forms.
            "2024-01-02T03:04:05",
            "2024-01-02T03:04:05.5",
            "2024-01-02T03:04",
            "2024-01-02T03",
            "2024-01-02",
            "2024-02-29",
            // Zone forms.
            "2024-01-02Z",
            "2024-01-02+02:00",
            "2024-01-02-07:00",
            "2024-01-02T03:04Z",
            "2024-01-02T03-07:00",
        ] {
            assert!(Since::parse(ok).is_ok(), "{ok:?}");
        }
        for bad in [
            "",
            "m",
            "h1",
            ".h",
            "7d",
            "999999d",
            "10w",
            "1H",
            "-1h",
            "+1h",
            "-1700000000",
            "2562048h",
            "1.2.3",
            "1700000000.",
            "1700000000.1234567890",
            "2024-01-02T03:04:05+0200",
            "2024-01-02T03:04:05.Z",
            "2024-01-02T03:04:05.1234567890Z",
            "2024-01-02t03:04:05Z",
            "2024-01-02T03:04:05z",
            "2024-13-02",
            "2023-02-29",
            "2024-01-02T24:00",
            "2024-01-02T03:60",
            "2024-01-02T03:04:60",
            "2024-01-02T03:04.5",
            "2024-01-02T03:04:05+24:00",
            "2024-1-02",
            "2024-01-02 03:04:05",
            "10m;x",
            "1h 30m",
            &"1".repeat(65),
        ] {
            assert!(Since::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn since_to_unix_nanos() {
        const S: i128 = 1_000_000_000;
        let now = 1_700_000_000 * S;
        let at = |s: &str| Since::parse(s).unwrap().to_unix_nanos(now).unwrap();
        // Durations count back from now.
        assert_eq!(at("10m"), now - 600 * S);
        assert_eq!(at("1h30m"), now - 5_400 * S);
        assert_eq!(at("1.5h"), now - 5_400 * S);
        assert_eq!(at("300ms"), now - 300_000_000);
        assert_eq!(
            Since::parse("1h").unwrap().duration_nanos(),
            Some(3_600 * S as u128)
        );
        // Unix timestamps are exact.
        assert_eq!(at("0"), 0);
        assert_eq!(at("1700000000"), 1_700_000_000 * S);
        assert_eq!(at("1700000000.5"), 1_700_000_000 * S + 500_000_000);
        assert_eq!(at("1700000000.123456789"), 1_700_000_000 * S + 123_456_789);
        assert_eq!(Since::parse("1700000000").unwrap().duration_nanos(), None);
        // Dates: zone-less is UTC.
        assert_eq!(at("1970-01-01"), 0);
        assert_eq!(at("2023-11-14T22:13:20"), 1_700_000_000 * S);
        assert_eq!(at("2023-11-14T22:13:20Z"), 1_700_000_000 * S);
        assert_eq!(
            at("2023-11-14T22:13:20.25Z"),
            1_700_000_000 * S + 250_000_000
        );
        assert_eq!(at("2023-11-15T00:13:20+02:00"), 1_700_000_000 * S);
        assert_eq!(at("2023-11-14T15:13:20-07:00"), 1_700_000_000 * S);
        assert_eq!(at("2023-11-14T22"), (1_700_000_000 - 13 * 60 - 20) * S);
        assert_eq!(at("2024-02-29"), 1_709_164_800 * S);
        assert_eq!(at("2000-03-01Z"), 951_868_800 * S);
        assert_eq!(Since::parse("2024-02-29").unwrap().duration_nanos(), None);
    }

    #[test]
    fn exec_newtypes() {
        assert!(ExecUser::parse("www-data").is_ok());
        assert!(ExecUser::parse("1000:1000").is_ok());
        for bad in ["", "-u", "a:b:c", "a b", ":x", &"a".repeat(33)] {
            assert!(ExecUser::parse(bad).is_err(), "{bad:?}");
        }
        assert!(ExecWorkdir::parse("/app").is_ok());
        assert!(ExecWorkdir::parse("app").is_err());
        assert!(ExecWorkdir::parse("/a\0").is_err());
        assert!(ExecArg::parse("--version").is_ok());
        assert!(ExecArg::parse("").is_err());
        assert!(ExecArg::parse("a\0b").is_err());
        assert!(ExecArg::parse(&"a".repeat(4097)).is_err());
        // The bounds are the limits' constants.
        let max = limits::EXEC_TIMEOUT_MAX_SECS;
        assert!(ExecTimeoutSecs::parse(max).is_ok());
        assert!(ExecTimeoutSecs::parse(max + 1).is_err());
        assert!(ExecTimeoutSecs::parse(0).is_err());
        let max = limits::EXEC_OUTPUT_MAX;
        assert!(ExecOutputMax::parse(max).is_ok());
        assert!(ExecOutputMax::parse(max + 1).is_err());
        assert!(ExecOutputMax::parse(0).is_err());
        const {
            assert!(limits::EXEC_TIMEOUT_DEFAULT_SECS <= limits::EXEC_TIMEOUT_MAX_SECS);
            assert!(limits::EXEC_OUTPUT_DEFAULT <= limits::EXEC_OUTPUT_MAX);
        }
    }

    #[test]
    fn bounded_numbers() {
        assert!(serde_json::from_value::<LogTail>(json!(0)).is_err());
        assert!(serde_json::from_value::<LogTail>(json!(100_001)).is_err());
        assert_eq!(
            serde_json::from_value::<LogTail>(json!(50)).unwrap().get(),
            50
        );
        assert!(serde_json::from_value::<PruneHours>(json!(8761)).is_err());
    }

    #[test]
    fn filter_and_prune_shapes() {
        let f: PsFilter = serde_json::from_value(json!("all")).unwrap();
        assert_eq!(f, PsFilter::All);
        let f: PsFilter = serde_json::from_value(json!({"project": "web"})).unwrap();
        assert!(matches!(f, PsFilter::Project(_)));
        assert!(serde_json::from_value::<PsFilter>(json!("any")).is_err());
        assert!(serde_json::from_value::<PsFilter>(json!({"project": "Web"})).is_err());
        assert_eq!(serde_json::to_value(PsFilter::All).unwrap(), json!("all"));
        let m: PruneMode = serde_json::from_value(json!("dangling")).unwrap();
        assert_eq!(m, PruneMode::Dangling);
        let m: PruneMode = serde_json::from_value(json!({"unused_older_than_hours": 24})).unwrap();
        assert!(matches!(m, PruneMode::UnusedOlderThan(h) if h.get() == 24));
        assert!(serde_json::from_value::<PruneMode>(json!("all")).is_err());
    }

    #[test]
    fn verbs() {
        let v: ComposeVerb = serde_json::from_value(json!("rebuild")).unwrap();
        assert_eq!(v.words(), ["up", "-d", "--build"]);
        assert!(v.starts_containers());
        assert!(!ComposeVerb::Down.takes_services());
        // Every verb after which a container may run again is bind-checked.
        for v in [
            ComposeVerb::Up,
            ComposeVerb::Rebuild,
            ComposeVerb::Start,
            ComposeVerb::Restart,
        ] {
            assert!(v.starts_containers(), "{v:?}");
        }
        for v in [
            ComposeVerb::Stop,
            ComposeVerb::Down,
            ComposeVerb::Rm,
            ComposeVerb::Rmi,
            ComposeVerb::Pull,
        ] {
            assert!(!v.starts_containers(), "{v:?}");
        }
        assert!(serde_json::from_value::<ComposeVerb>(json!("exec")).is_err());
    }

    #[test]
    fn signals_are_a_closed_set_of_plain_names() {
        for s in Signal::ALL {
            assert_eq!(Signal::parse(s.as_str()), Some(*s));
            assert_eq!(serde_json::to_value(s).unwrap(), json!(s.as_str()));
            assert_eq!(
                serde_json::from_value::<Signal>(json!(s.as_str())).unwrap(),
                *s
            );
            let words = ComposeVerb::Kill(*s).words();
            assert_eq!(words[..2], ["kill", "-s"]);
            assert_eq!(words[2], format!("SIG{s}"));
        }
        let names: Vec<&str> = Signal::ALL.iter().map(|s| s.as_str()).collect();
        assert_eq!(
            names,
            ["KILL", "TERM", "HUP", "INT", "USR1", "USR2", "STOP", "CONT"]
        );
        for bad in ["SIGKILL", "kill", "Kill", "9", " KILL", "KILL ", "SEGV", ""] {
            assert_eq!(Signal::parse(bad), None, "{bad:?}");
            assert!(
                serde_json::from_value::<Signal>(json!(bad)).is_err(),
                "{bad:?}"
            );
        }
        assert!(serde_json::from_value::<Signal>(json!(9)).is_err());
    }

    #[test]
    fn kill_is_a_verb_carrying_its_signal_and_needing_services() {
        let v: ComposeVerb = serde_json::from_value(json!({"kill": "TERM"})).unwrap();
        assert_eq!(v, ComposeVerb::Kill(Signal::Term));
        assert_eq!(v.words(), ["kill", "-s", "SIGTERM"]);
        assert_eq!(serde_json::to_value(v).unwrap(), json!({"kill": "TERM"}));
        assert!(v.takes_services() && v.requires_services());
        assert!(!v.starts_containers());
        assert!(!ComposeVerb::Stop.requires_services());
        for bad in [json!("kill"), json!({"kill": null}), json!({"kill": "9"})] {
            assert!(
                serde_json::from_value::<ComposeVerb>(bad.clone()).is_err(),
                "{bad}"
            );
        }
    }

    /// `compose.oneshot` takes exactly its typed fields: no flag of `docker
    /// compose run` beyond them is representable, and the defaults are
    /// `docker.exec`'s.
    #[test]
    fn oneshot_params_are_closed_and_default_like_exec() {
        let base = json!({"project": "web", "service": "web", "argv": ["id"], "role": "admin"});
        let p: OneshotParams = serde_json::from_value(base.clone()).unwrap();
        assert_eq!(
            p.timeout(),
            std::time::Duration::from_secs(u64::from(limits::EXEC_TIMEOUT_DEFAULT_SECS))
        );
        assert_eq!(p.output_max(), limits::EXEC_OUTPUT_DEFAULT as usize);
        assert_eq!(serde_json::to_value(&p).unwrap(), base);
        for (k, v) in [
            ("tty", json!(true)),
            ("stdin", json!(true)),
            ("env", json!(["A=1"])),
            ("volumes", json!(["/:/h"])),
            ("ports", json!(["80:80"])),
            ("entrypoint", json!("sh")),
            ("privileged", json!(true)),
            ("name", json!("x")),
            ("container", json!("web-1")),
        ] {
            let mut bad = base.clone();
            bad[k] = v;
            assert!(serde_json::from_value::<OneshotParams>(bad).is_err(), "{k}");
        }
        let r = OneshotResult {
            exit_code: 0,
            timed_out: false,
            truncated: false,
            redactions: 0,
            container_left: false,
        };
        assert_eq!(serde_json::to_value(r).unwrap(), json!({"exit_code": 0}));
        let left = OneshotResult {
            container_left: true,
            ..r
        };
        assert_eq!(
            serde_json::from_value::<OneshotResult>(serde_json::to_value(left).unwrap()).unwrap(),
            left
        );
    }

    /// `compose.job_start` takes exactly its typed fields: no flag of
    /// `docker compose run` beyond them is representable, and a request
    /// never names the container.
    #[test]
    fn job_start_params_are_closed_and_validated_on_decode() {
        let base = json!({"project": "web", "service": "web", "argv": ["id"], "role": "admin"});
        let p: ComposeJobStartParams = serde_json::from_value(base.clone()).unwrap();
        assert_eq!((p.user.as_ref(), p.workdir.as_ref()), (None, None));
        assert_eq!(serde_json::to_value(&p).unwrap(), base);
        let full = json!({"project": "web", "service": "web", "argv": ["id"],
                          "user": "www-data", "workdir": "/app", "role": "admin"});
        let p: ComposeJobStartParams = serde_json::from_value(full.clone()).unwrap();
        assert_eq!(p.user.as_ref().unwrap().as_str(), "www-data");
        assert_eq!(p.workdir.as_ref().unwrap().as_str(), "/app");
        assert_eq!(serde_json::to_value(&p).unwrap(), full);
        for (k, v) in [
            ("tty", json!(true)),
            ("stdin", json!(true)),
            ("env", json!(["A=1"])),
            ("volumes", json!(["/:/h"])),
            ("ports", json!(["80:80"])),
            ("entrypoint", json!("sh")),
            ("privileged", json!(true)),
            ("name", json!("x")),
            ("container", json!("web-1")),
            ("rm", json!(true)),
            ("detach", json!(true)),
            ("timeout_secs", json!(5)),
            ("max_output_bytes", json!(10)),
            ("argv", json!(["a".repeat(4097)])),
            ("argv", json!([""])),
            ("user", json!("-u")),
            ("workdir", json!("app")),
        ] {
            let mut bad = base.clone();
            bad[k] = v;
            assert!(
                serde_json::from_value::<ComposeJobStartParams>(bad).is_err(),
                "{k}"
            );
        }
        let mut no_role = base.clone();
        no_role.as_object_mut().unwrap().remove("role");
        let e =
            crate::proto::ops::parse_params::<ComposeJobStartParams>(no_role.as_object().cloned())
                .unwrap_err();
        assert_eq!(e.kind, crate::proto::error::ErrorKind::Schema);
        assert_eq!(e.data["field"], json!("role"), "{e:?}");
    }

    #[test]
    fn job_start_result_round_trips() {
        let r = JobStartResult {
            job_id: "0123456789abcdef".into(),
            container: "web-web-job-0123456789abcdef".into(),
            project: "web".into(),
            service: "web".into(),
        };
        assert_eq!(
            serde_json::to_value(&r).unwrap(),
            json!({
                "job_id": "0123456789abcdef",
                "container": "web-web-job-0123456789abcdef",
                "project": "web",
                "service": "web",
            })
        );
        assert_eq!(
            serde_json::from_value::<JobStartResult>(serde_json::to_value(&r).unwrap()).unwrap(),
            r
        );
    }

    /// A path inside a container is absolute, already in its one spelling,
    /// and never `/` itself. Nothing is collapsed or trimmed: a doubled `/`,
    /// a `.` or a `..` component, and a trailing `/` are refusals.
    #[test]
    fn container_paths_are_absolute_and_already_normal() {
        for ok in [
            "/a",
            "/etc/app.conf",
            "/a/b/c",
            "/a b",
            "/a..b",
            "/a~b",
            &format!("/{}", "a".repeat(4095)),
        ] {
            assert!(ContainerPath::parse(ok).is_ok(), "{ok:?}");
        }
        for bad in [
            "",
            "/",
            "//",
            "a",
            "a/b",
            "./a",
            "/a/",
            "/a//b",
            "/a/./b",
            "/a/../b",
            "/..",
            "/a\u{0}b",
            "/a\nb",
            &format!("/{}", "a".repeat(4096)),
        ] {
            assert!(ContainerPath::parse(bad).is_err(), "{bad:?}");
        }
    }

    /// A `ContainerPath` is validated on decode, so a params struct never
    /// holds a raw path string.
    #[test]
    fn container_path_validates_on_decode() {
        assert_eq!(
            serde_json::from_value::<ContainerPath>(json!("/etc/app.conf"))
                .unwrap()
                .as_str(),
            "/etc/app.conf"
        );
        assert_eq!(
            serde_json::to_value(ContainerPath::parse("/etc/app.conf").unwrap()).unwrap(),
            json!("/etc/app.conf")
        );
        for bad in [
            json!("etc/app.conf"),
            json!("/a/../b"),
            json!("/"),
            json!(42),
        ] {
            assert!(
                serde_json::from_value::<ContainerPath>(bad.clone()).is_err(),
                "{bad}"
            );
        }
    }

    /// `docker.copy_in` takes exactly its typed fields, and each one is
    /// validated on decode: the stream's size and digest, the mode's 12
    /// permission bits, the container and path grammars.
    #[test]
    fn copy_in_params_are_closed_and_validated_on_decode() {
        let base = json!({
            "container": "web-1",
            "path": "/etc/app.conf",
            "size": 5,
            "sha256": Sha256Hex::of(b"hello").as_str(),
            "role": "admin",
        });
        let p: CopyInParams = serde_json::from_value(base.clone()).unwrap();
        assert_eq!(p.size.get(), 5);
        assert_eq!((p.mode, p.uid, p.gid), (None, None, None));
        assert!(!p.overwrite);
        // Only the absent optionals drop out of the wire form; a bool is
        // always carried, as in every other params struct here.
        let mut wire = base.clone();
        wire["overwrite"] = json!(false);
        assert_eq!(serde_json::to_value(&p).unwrap(), wire);

        let full = json!({
            "container": "web-1",
            "path": "/etc/app.conf",
            "size": 0,
            "sha256": Sha256Hex::of(b"").as_str(),
            "mode": 0o4755,
            "uid": 0,
            "gid": 1000,
            "overwrite": true,
            "role": "admin",
        });
        let p: CopyInParams = serde_json::from_value(full.clone()).unwrap();
        assert_eq!(p.mode.map(CopyInMode::get), Some(0o4755));
        assert!(p.overwrite);
        assert_eq!(serde_json::to_value(&p).unwrap(), full);

        for (k, v) in [
            ("size", json!(limits::STREAM_IN_COPY + 1)),
            ("size", json!(-1)),
            ("size", json!("5")),
            ("mode", json!(0o10000)),
            ("mode", json!(-1)),
            ("uid", json!(-1)),
            ("sha256", json!("0".repeat(63))),
            (
                "sha256",
                json!(Sha256Hex::of(b"hello").to_string().to_uppercase()),
            ),
            (
                "sha256",
                json!("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"),
            ),
            ("path", json!("etc/app.conf")),
            ("path", json!("/a/../b")),
            ("container", json!("-x")),
            ("container", json!("web/1")),
            ("overwrite", json!("yes")),
            ("argv", json!(["sh"])),
            ("stdin", json!(true)),
            ("tty", json!(true)),
        ] {
            let mut bad = base.clone();
            bad[k] = v;
            assert!(
                serde_json::from_value::<CopyInParams>(bad.clone()).is_err(),
                "{bad}"
            );
        }

        let mut no_role = base.clone();
        no_role.as_object_mut().unwrap().remove("role");
        let e = crate::proto::ops::parse_params::<CopyInParams>(no_role.as_object().cloned())
            .unwrap_err();
        assert_eq!(e.kind, crate::proto::error::ErrorKind::Schema);
        assert_eq!(e.data["field"], json!("role"), "{e:?}");
    }

    /// The input stream a `docker.copy_in` request may declare is bounded by
    /// the copy limit, the way `docker.exec`'s stdin is bounded by its own.
    #[test]
    fn copy_in_takes_the_copy_stream_limit() {
        assert_eq!(DockerCopyIn::INPUT_MAX, limits::STREAM_IN_COPY);
        assert_eq!(
            CopyInSize::parse(limits::STREAM_IN_COPY).unwrap().get(),
            limits::STREAM_IN_COPY
        );
        assert!(CopyInSize::parse(limits::STREAM_IN_COPY + 1).is_err());
    }

    #[test]
    fn copy_in_result_round_trips() {
        let r = CopyInResult {
            path: ContainerPath::parse("/etc/app.conf").unwrap(),
            size: 5,
            sha256: Sha256Hex::of(b"hello"),
            verified: true,
            replaced: false,
        };
        assert_eq!(
            serde_json::to_value(&r).unwrap(),
            json!({
                "path": "/etc/app.conf",
                "size": 5,
                "sha256": Sha256Hex::of(b"hello").as_str(),
                "verified": true,
                "replaced": false,
            })
        );
        assert_eq!(
            serde_json::from_value::<CopyInResult>(serde_json::to_value(&r).unwrap()).unwrap(),
            r
        );
    }
}
