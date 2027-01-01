//! A Loki log source: typed queries against Loki's `query_range` API.
//!
//! The homelab ships every node's container logs and host journal to one Loki
//! (Grafana Alloy on each node): container lines carry the labels
//! `{job="docker", node, container, project, service, stream, level}`, host
//! journal lines `{job="journald", node, unit, hostname, priority,
//! transport}`. This module reads them back for the logs surface; it decides
//! nothing about who may call (the MCP server authorizes first, the CLI runs
//! as the operator) or which container a service is (the caller resolves
//! that and hands this module the resolved names).
//!
//! # Configuration
//!
//! Loki is optional: the node helper's `docker.logs` is the log source that
//! always exists, and without Loki only a request that needs it is refused
//! ([`crate::logs`]). Loki's base URL is the `loki.url` key of `server.yaml` in the config
//! repo ([`LokiSection`]); a file without a `loki` section leaves Loki
//! disabled ([`Setup::Disabled`]). The section holds nothing secret: the
//! optional bearer token is [`TOKEN_VAR`] or `<TOKEN_VAR>_FILE` in the
//! environment ([`LokiToken`]; both set is an error), and a token without a
//! configured URL enables nothing. The request timeout and the widest window
//! come from [`Config::loki_timeout_secs`] and [`Config::loki_max_range_hours`].
//! [`Loki::from_settings`] builds the client from the three.
//!
//! The MCP server validates the section as part of `server.yaml` and
//! rebuilds its client on every reload of that file; the CLI reads only the
//! `loki` key of its state clone's copy ([`LokiSection::load`]).
//! [`IGNORED_URL_VAR`] in the environment is not a setting:
//! [`ignored_url_var_warning`] is the warning both print when it is set.
//!
//! A value that is set but invalid is an error, never a silent default.
//!
//! # Queries are typed, never LogQL from a caller
//!
//! A [`LokiQuery`] is built from a [`Selector`] and validated parts
//! ([`LokiArgs`]); its LogQL is rendered by this module from static fragments
//! and quoted values only:
//!
//! - [`Selector::Container`] renders `{job="docker",node="…",container="…"}`,
//!   with `,stream="…"` ([`Stream`]) and a `level` matcher ([`Level`]) when
//!   asked; [`Selector::Host`] renders `{job="journald",node="…"}`, with
//!   `,unit="…"` for a validated [`Unit`]. `level` and `stream` are container
//!   labels; on a host selector they are refused.
//! - [`Grep`] is never sent to Loki. A query with a `grep` fetches up to
//!   [`GREP_FETCH_MAX`] lines of the window instead ([`LokiQuery::fetch_limit`]);
//!   the caller keeps the lines that hold the substring and cuts them to
//!   `limit` ([`LokiLines::grep`]).
//! - Every value spliced into the query passes through one function,
//!   [`quote`]: a value with a control character, or empty, or too long, is
//!   refused; `\` and `"` are escaped. Nothing is stripped or replaced, so a
//!   value either renders as exactly one string literal or is refused.
//!
//! # Time
//!
//! `since` and `until` take the docker `since` grammar ([`Since`]: a Go
//! duration, a unix timestamp, a date) plus a leading day count (`7d`,
//! `1d12h`, [`LokiTime`]). A duration means that long before now, for both.
//! A date without a zone is **UTC** (Loki has no notion of the node's local
//! time). `until` defaults to now and `since` to [`DEFAULT_SINCE`] before
//! `until`; a window wider than [`Config::loki_max_range_hours`], or empty,
//! is refused. `limit` is clamped to `1..=Config::log_tail_max`, and to at most
//! [`MAX_FETCH_LIMIT`] whatever `log_tail_max` is, so the request stays inside
//! Loki's per-query entry limit ([`LOKI_MAX_ENTRIES`]).
//!
//! # Results
//!
//! [`Direction::Newest`] (the default) asks Loki `direction=backward`, so the
//! limit keeps the newest lines; [`Direction::Oldest`] asks `forward`. Either
//! way the streams Loki returns are merged by timestamp (stable) and returned
//! oldest first, as `docker logs` prints them ([`LokiLines`]). Loki is asked
//! for one line more than the limit: when it returns more than the limit, the
//! line outside the direction's end is dropped and the result is `truncated`;
//! a window holding exactly the limit is not. With a `grep` the limit asked
//! is the fetch cap ([`GREP_FETCH_MAX`]; `limit` never exceeds it): the match
//! is made within the newest (or, with [`Direction::Oldest`], the oldest)
//! that many lines of the window, and `truncated` also says the window held
//! more than that, so a match beyond them was not looked for.
//!
//! A response body larger than [`MAX_RESPONSE_BYTES`] is refused as
//! `bad_query` (the caller narrows the window or the filter, or lowers the
//! limit), never parsed in part.
//!
//! A `values` entry is `[timestamp, line]`, optionally followed by more
//! elements (Loki's structured metadata); those are ignored.
//!
//! Each Loki entry is one log line. Its text is kept as Loki stored it except
//! for one trailing line ending, removed by [`strip_line_ending`]: that is the
//! record's terminator (a shipper that keeps docker's `\n` stores it), the
//! same byte the helper's `docker.logs` stream drops, so both sources return
//! the same text. Nothing else is trimmed, and an entry is never re-split.
//!
//! # Errors
//!
//! A failure keeps its structure as [`HlError::Loki`] (`kind`, HTTP `status`,
//! Loki's message cut to 512 bytes, the cause as `source`); a connection
//! failure or timeout is [`HlError::Unreachable`] naming [`UNREACHABLE_NODE`].
//! Neither ever carries Loki's URL or the token.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hlctrl_priv::proto::docker_ops::Since;
use reqwest::StatusCode;
use reqwest::header::{HeaderValue, InvalidHeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::Config;
use crate::error::{HlError, Result, error_chain};
use crate::line::strip_line_ending;

/// The `server.yaml` key of the Loki section ([`LokiSection`]).
pub const SECTION_KEY: &str = "loki";
/// An environment variable that is not a setting: Loki's URL is `loki.url`
/// in `server.yaml`. When it is set, [`ignored_url_var_warning`] says so.
pub const IGNORED_URL_VAR: &str = "LOKI_URL";
/// The optional bearer token (or `<VAR>_FILE`).
pub const TOKEN_VAR: &str = "LOKI_TOKEN";
/// The query API path, relative to the base URL.
pub const QUERY_RANGE_PATH: &str = "/loki/api/v1/query_range";
/// The `node` an [`HlError::Unreachable`] for Loki names.
pub const UNREACHABLE_NODE: &str = "loki";
/// The window `since` covers when the caller names none.
pub const DEFAULT_SINCE: Duration = Duration::from_secs(3_600);

/// Longest label value spliced into a selector, in bytes.
pub const MAX_LABEL_VALUE_BYTES: usize = 1024;
/// Longest [`Grep`] substring, in bytes.
pub const MAX_GREP_BYTES: usize = 512;
/// Longest [`Unit`] name, suffix included (systemd's `UNIT_NAME_MAX`).
pub const MAX_UNIT_BYTES: usize = 256;
/// Largest response body read from Loki, in bytes.
pub const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// Most entries Loki returns for one query (its default
/// `max_entries_limit_per_query`); a request above it is a 400. Loki is asked
/// for one line more than the fetch limit (to tell a full window apart), so a
/// fetch limit may be at most one less ([`MAX_FETCH_LIMIT`]).
pub const LOKI_MAX_ENTRIES: u32 = 5_000;
/// The largest fetch limit: [`LOKI_MAX_ENTRIES`] less the one probe line.
pub const MAX_FETCH_LIMIT: u32 = LOKI_MAX_ENTRIES - 1;
/// How many lines of the window a query with a [`Grep`] fetches (its
/// `limit` is held to this too): the substring is matched on the controller, never
/// by Loki. With the probe line the
/// request is exactly [`LOKI_MAX_ENTRIES`].
pub const GREP_FETCH_MAX: u32 = MAX_FETCH_LIMIT;
/// Longest Loki message kept from an error body, in bytes.
const MAX_LOKI_MESSAGE: usize = 512;
/// Most digits of a [`LokiTime`] day count.
const MAX_DAY_DIGITS: usize = 5;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const NS_PER_SEC: i128 = 1_000_000_000;
const NS_PER_DAY: u128 = 86_400 * 1_000_000_000;

fn invalid(message: impl Into<String>) -> HlError {
    HlError::InvalidInput {
        message: message.into(),
    }
}

// ---------------------------------------------------------------------------
// Values
// ---------------------------------------------------------------------------

/// `value` as one LogQL string literal, quotes included: the one place a
/// value enters a query. `kind` names it in a refusal.
///
/// A value that is empty, longer than `max` bytes, or holds any control
/// character (NUL, newline, tab, …) is refused; `\` and `"` are escaped.
/// Nothing is removed, so the literal holds exactly `value`.
fn quote(kind: &str, value: &str, max: usize) -> Result<String> {
    if value.is_empty() {
        return Err(invalid(format!("{kind} must not be empty")));
    }
    if value.len() > max {
        return Err(invalid(format!("{kind} is longer than {max} bytes")));
    }
    if value.chars().any(char::is_control) {
        return Err(invalid(format!("{kind} contains a control character")));
    }
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        if matches!(c, '\\' | '"') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    Ok(out)
}

/// A systemd unit name for [`Selector::Host`]: `[A-Za-z0-9:_.@\-]` and `\`
/// (systemd's escapes, `\x2d`), not starting with `-` or `.`, at most
/// [`MAX_UNIT_BYTES`] bytes. A name without one of the unit-type suffixes
/// ([`UNIT_SUFFIXES`]) is a service: `.service` is appended, as `systemctl`
/// does. Wildcards (`*`, `?`, `[`) are refused, not expanded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unit(String);

/// The unit-type suffixes a [`Unit`] may end in.
pub const UNIT_SUFFIXES: [&str; 11] = [
    ".service",
    ".socket",
    ".timer",
    ".mount",
    ".automount",
    ".target",
    ".path",
    ".slice",
    ".scope",
    ".swap",
    ".device",
];

impl Unit {
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] naming the rule broken.
    pub fn parse(value: &str) -> Result<Self> {
        const RULE: &str = "unit must be a systemd unit name: [A-Za-z0-9:_.@\\-] (and `\\` \
                            escapes), not starting with `-` or `.`";
        if value.is_empty() {
            return Err(invalid("unit must not be empty"));
        }
        if value.contains(['*', '?', '[']) {
            return Err(invalid("unit: wildcards are not accepted; name one unit"));
        }
        if value.starts_with(['-', '.']) {
            return Err(invalid(RULE));
        }
        if !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '_' | '.' | '@' | '\\' | '-'))
        {
            return Err(invalid(RULE));
        }
        let name = if UNIT_SUFFIXES.iter().any(|s| value.ends_with(s)) {
            value.to_string()
        } else {
            format!("{value}.service")
        };
        if name.len() > MAX_UNIT_BYTES {
            return Err(invalid(format!(
                "unit is longer than {MAX_UNIT_BYTES} bytes"
            )));
        }
        Ok(Self(name))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A line filter: a plain substring (never a pattern), 1 to
/// [`MAX_GREP_BYTES`] bytes, no control character. Matched on the
/// returned lines ([`LokiLines::grep`]), never sent to Loki.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grep(String);

impl Grep {
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for an empty, over-long or control-character
    /// value.
    pub fn parse(value: &str) -> Result<Self> {
        quote("grep", value, MAX_GREP_BYTES)?;
        Ok(Self(value.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A container line's `level` label, as Alloy normalises it (lower case,
/// from the line's JSON `level` or the first level word in its text).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Debug,
    Info,
    /// `warn` or `warning`.
    Warn,
    Error,
    Fatal,
    Critical,
    Panic,
}

impl Level {
    /// The label matcher, from static text only.
    fn matcher(self) -> &'static str {
        match self {
            Level::Debug => r#"level="debug""#,
            Level::Info => r#"level="info""#,
            Level::Warn => r#"level=~"warn|warning""#,
            Level::Error => r#"level="error""#,
            Level::Fatal => r#"level="fatal""#,
            Level::Critical => r#"level="critical""#,
            Level::Panic => r#"level="panic""#,
        }
    }
}

/// A container line's `stream` label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Stream {
    Stdout,
    Stderr,
}

impl Stream {
    fn matcher(self) -> &'static str {
        match self {
            Stream::Stdout => r#"stream="stdout""#,
            Stream::Stderr => r#"stream="stderr""#,
        }
    }
}

/// Which end of the window a `limit` keeps. The result is oldest first
/// either way.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// The newest lines (Loki `direction=backward`).
    #[default]
    Newest,
    /// The oldest lines (Loki `direction=forward`).
    Oldest,
}

impl Direction {
    fn as_param(self) -> &'static str {
        match self {
            Direction::Newest => "backward",
            Direction::Oldest => "forward",
        }
    }
}

/// What a query reads. The names are resolved by the caller (an inventory
/// node, a container discovery enumerated), and still pass through [`quote`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selector {
    /// A container's logs: `{job="docker",node=…,container=…}`.
    Container { node: String, container: String },
    /// The logs of a k3s container, over every pod that had it:
    /// `{job="k3s",node=…,project=<namespace>,container=…[,workload=…]}`.
    Pod {
        node: String,
        namespace: String,
        /// The Deployment, when one owns the pod; the collector labels no
        /// other workload.
        workload: Option<String>,
        container: String,
    },
    /// A node's host journal, or one unit's: `{job="journald",node=…[,unit=…]}`.
    Host { node: String, unit: Option<Unit> },
}

/// A `since` or `until`: the docker `since` grammar ([`Since`]) or a day
/// count with an optional Go duration after it (`7d`, `1d12h`). A duration is
/// a span back from now; a timestamp or a date is an instant (a date without
/// a zone is UTC, [`Since::to_unix_nanos`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LokiTime {
    /// That many nanoseconds before now.
    Ago(u128),
    /// Nanoseconds since the unix epoch.
    At(i128),
}

impl LokiTime {
    /// `field` (`since`, `until`) names the value in a refusal.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] outside the grammar.
    pub fn parse(field: &str, value: &str) -> Result<Self> {
        let refuse = || {
            invalid(format!(
                "{field} must be a duration (10m, 1h30m, 7d, 1d12h), a unix timestamp, or \
                 YYYY-MM-DD[THH[:MM[:SS[.frac]]]][Z|±HH:MM] (UTC without a zone); got {value:?}"
            ))
        };
        let days = value.bytes().take_while(u8::is_ascii_digit).count();
        if days > 0 && value.as_bytes().get(days) == Some(&b'd') {
            if days > MAX_DAY_DIGITS {
                return Err(refuse());
            }
            let n: u128 = value[..days].parse().map_err(|_| refuse())?;
            let rest = &value[days + 1..];
            let extra = if rest.is_empty() {
                0
            } else {
                Since::parse(rest)
                    .ok()
                    .and_then(|s| s.duration_nanos())
                    .ok_or_else(refuse)?
            };
            return Ok(LokiTime::Ago(n * NS_PER_DAY + extra));
        }
        let since = Since::parse(value).map_err(|_| refuse())?;
        match since.duration_nanos() {
            Some(d) => Ok(LokiTime::Ago(d)),
            // An instant does not depend on now.
            None => Ok(LokiTime::At(since.to_unix_nanos(0).map_err(|_| refuse())?)),
        }
    }

    /// The instant, in nanoseconds since the epoch, given now.
    pub fn at(self, now_ns: i128) -> i128 {
        match self {
            LokiTime::Ago(d) => now_ns.saturating_sub(i128::try_from(d).unwrap_or(i128::MAX)),
            LokiTime::At(t) => t,
        }
    }
}

/// The caller's query parts, unvalidated: what [`LokiQuery::parse`] checks.
#[derive(Debug, Clone, Default)]
pub struct LokiArgs<'a> {
    pub grep: Option<&'a str>,
    pub level: Option<Level>,
    pub stream: Option<Stream>,
    pub since: Option<&'a str>,
    pub until: Option<&'a str>,
    /// Clamped to `1..=Config::log_tail_max`.
    pub limit: u32,
    pub direction: Direction,
}

/// A validated query: its LogQL, window, limit and direction. It keeps the
/// `since`/`until` it was made from, so [`Self::at`] can place the same
/// window relative to a later now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LokiQuery {
    logql: String,
    grep: Option<Grep>,
    start_ns: i128,
    end_ns: i128,
    limit: u32,
    direction: Direction,
    since: Option<LokiTime>,
    until: Option<LokiTime>,
    max_range_hours: u32,
}

fn unix_nanos(t: SystemTime) -> i128 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i128)
        .unwrap_or(0)
}

/// The `since..until` window at `now_ns`, validated: not empty, not before
/// the epoch, at most `max_range_hours` wide.
fn window(
    since: Option<LokiTime>,
    until: Option<LokiTime>,
    max_range_hours: u32,
    now_ns: i128,
) -> Result<(i128, i128)> {
    let end_ns = until.map_or(now_ns, |u| u.at(now_ns));
    let start_ns = since.map_or(end_ns - DEFAULT_SINCE.as_nanos() as i128, |s| s.at(now_ns));
    if start_ns >= end_ns {
        return Err(invalid("since must be before until"));
    }
    if start_ns < 0 {
        return Err(invalid("since is before the unix epoch"));
    }
    let max_ns = i128::from(max_range_hours) * 3_600 * NS_PER_SEC;
    if end_ns - start_ns > max_ns {
        return Err(invalid(format!(
            "the since..until window is wider than {max_range_hours} hours (LOKI_MAX_RANGE_HOURS)"
        )));
    }
    Ok((start_ns, end_ns))
}

impl LokiQuery {
    /// Validate `args` for `selector` at `now`, under `cfg`'s caps.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for the first value refused: a label value
    /// or `grep` [`quote`] refuses, `level`/`stream` on a host selector, a
    /// `since`/`until` outside [`LokiTime`]'s grammar, a window that is empty,
    /// starts before the epoch, or is wider than `cfg.loki_max_range_hours`.
    pub fn parse(
        cfg: &Config,
        selector: &Selector,
        args: &LokiArgs<'_>,
        now: SystemTime,
    ) -> Result<Self> {
        let grep = args.grep.map(Grep::parse).transpose()?;
        let logql = render(selector, args.level, args.stream)?;

        let since = args
            .since
            .map(|s| LokiTime::parse("since", s))
            .transpose()?;
        let until = args
            .until
            .map(|s| LokiTime::parse("until", s))
            .transpose()?;
        let (start_ns, end_ns) = window(since, until, cfg.loki_max_range_hours, unix_nanos(now))?;

        Ok(Self {
            logql,
            grep,
            start_ns,
            end_ns,
            limit: args
                .limit
                .clamp(1, cfg.log_tail_max.clamp(1, MAX_FETCH_LIMIT)),
            direction: args.direction,
            since,
            until,
            max_range_hours: cfg.loki_max_range_hours,
        })
    }

    /// This query with its window placed at `now`: a duration `since` or
    /// `until` (and the default `until`) counts back from `now`; an instant
    /// stays where it is.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] when the window at `now` breaks a rule
    /// [`Self::parse`] checks (empty, before the epoch, too wide).
    pub fn at(&self, now: SystemTime) -> Result<Self> {
        let (start_ns, end_ns) = window(
            self.since,
            self.until,
            self.max_range_hours,
            unix_nanos(now),
        )?;
        Ok(Self {
            start_ns,
            end_ns,
            ..self.clone()
        })
    }

    /// The LogQL sent to Loki.
    pub fn logql(&self) -> &str {
        &self.logql
    }

    /// The window's start (inclusive), nanoseconds since the epoch.
    pub fn start_ns(&self) -> i128 {
        self.start_ns
    }

    /// The window's end (exclusive), nanoseconds since the epoch.
    pub fn end_ns(&self) -> i128 {
        self.end_ns
    }

    pub fn limit(&self) -> u32 {
        self.limit
    }

    /// The line filter, matched on the fetched lines ([`LokiLines::grep`]).
    pub fn grep(&self) -> Option<&str> {
        self.grep.as_ref().map(Grep::as_str)
    }

    /// How many lines Loki is asked for (one more is fetched, to tell a full
    /// window apart): `limit`, or with a `grep` at least [`GREP_FETCH_MAX`],
    /// since the filter runs after the fetch. Never above [`MAX_FETCH_LIMIT`],
    /// so the request with its probe line is within [`LOKI_MAX_ENTRIES`].
    pub fn fetch_limit(&self) -> u32 {
        match self.grep {
            Some(_) => GREP_FETCH_MAX.max(self.limit),
            None => self.limit,
        }
        .min(MAX_FETCH_LIMIT)
    }

    pub fn direction(&self) -> Direction {
        self.direction
    }
}

/// The LogQL of a selector and its optional label matchers. It has no line
/// filter: a `grep` is matched on the fetched lines ([`LokiLines::grep`]).
fn render(selector: &Selector, level: Option<Level>, stream: Option<Stream>) -> Result<String> {
    let mut q = String::from("{");
    match selector {
        Selector::Container { node, container } => {
            q.push_str(r#"job="docker",node="#);
            q.push_str(&quote("node", node, MAX_LABEL_VALUE_BYTES)?);
            q.push_str(",container=");
            q.push_str(&quote("container", container, MAX_LABEL_VALUE_BYTES)?);
            push_matchers(&mut q, level, stream);
        }
        Selector::Pod {
            node,
            namespace,
            workload,
            container,
        } => {
            q.push_str(r#"job="k3s",node="#);
            q.push_str(&quote("node", node, MAX_LABEL_VALUE_BYTES)?);
            q.push_str(",project=");
            q.push_str(&quote("namespace", namespace, MAX_LABEL_VALUE_BYTES)?);
            q.push_str(",container=");
            q.push_str(&quote("container", container, MAX_LABEL_VALUE_BYTES)?);
            if let Some(w) = workload {
                q.push_str(",workload=");
                q.push_str(&quote("workload", w, MAX_LABEL_VALUE_BYTES)?);
            }
            push_matchers(&mut q, level, stream);
        }
        Selector::Host { node, unit } => {
            if level.is_some() || stream.is_some() {
                return Err(invalid(
                    "level and stream select container logs; a host journal has neither",
                ));
            }
            q.push_str(r#"job="journald",node="#);
            q.push_str(&quote("node", node, MAX_LABEL_VALUE_BYTES)?);
            if let Some(u) = unit {
                q.push_str(",unit=");
                q.push_str(&quote("unit", u.as_str(), MAX_UNIT_BYTES)?);
            }
        }
    }
    q.push('}');
    Ok(q)
}

/// The matchers a container read may add.
fn push_matchers(q: &mut String, level: Option<Level>, stream: Option<Stream>) {
    let matchers = [stream.map(Stream::matcher), level.map(Level::matcher)];
    for m in matchers.into_iter().flatten() {
        q.push(',');
        q.push_str(m);
    }
}

/// An instant as RFC 3339 UTC with nanoseconds
/// (`2024-01-02T03:04:05.000000000Z`); `None` when `ns` does not fit an `i64` of nanoseconds.
pub fn rfc3339_nanos(ns: i128) -> Option<String> {
    let ns = i64::try_from(ns).ok()?;
    let ts = jiff::Timestamp::from_nanosecond(i128::from(ns)).ok()?;
    Some(format!("{ts:.9}"))
}

/// What a query returned, oldest first: each line with its timestamp at the
/// same index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LokiLines {
    pub lines: Vec<String>,
    /// RFC 3339 UTC with nanoseconds ([`rfc3339_nanos`]).
    pub timestamps: Vec<String>,
    /// The window holds more lines than the query's `limit` (its fetch limit
    /// before [`Self::grep`]); the ones outside the direction's end were
    /// dropped.
    pub truncated: bool,
}

impl LokiLines {
    /// The lines that hold `grep`, cut to `limit` from the end `direction`
    /// keeps. `truncated` when the fetch was cut or more than
    /// `limit` lines match.
    #[must_use]
    pub fn grep(self, grep: &str, limit: u32, direction: Direction) -> Self {
        let mut kept: Vec<(String, String)> = self
            .lines
            .into_iter()
            .zip(self.timestamps)
            .filter(|(l, _)| l.contains(grep))
            .collect();
        let limit = limit as usize;
        let over = kept.len() > limit;
        if over {
            match direction {
                Direction::Newest => {
                    kept.drain(..kept.len() - limit);
                }
                Direction::Oldest => kept.truncate(limit),
            }
        }
        let (lines, timestamps) = kept.into_iter().unzip();
        Self {
            lines,
            timestamps,
            truncated: self.truncated || over,
        }
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// The `kind` of an [`HlError::Loki`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LokiErrorKind {
    /// 401 or 403: the token is missing or wrong.
    Unauthorized,
    /// 404: no query API at the configured URL.
    NotFound,
    /// 429: Loki's rate or query limits.
    RateLimited,
    /// 400, 413 or 422: Loki refused the query (any other 4xx too).
    BadQuery,
    /// 5xx.
    Server,
    /// A body that is not a successful `streams` result, or a status this
    /// client does not expect (a redirect, which it does not follow).
    BadResponse,
}

impl LokiErrorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            LokiErrorKind::Unauthorized => "unauthorized",
            LokiErrorKind::NotFound => "not_found",
            LokiErrorKind::RateLimited => "rate_limited",
            LokiErrorKind::BadQuery => "bad_query",
            LokiErrorKind::Server => "server",
            LokiErrorKind::BadResponse => "bad_response",
        }
    }

    fn of_status(status: StatusCode) -> Self {
        match status.as_u16() {
            401 | 403 => LokiErrorKind::Unauthorized,
            404 => LokiErrorKind::NotFound,
            429 => LokiErrorKind::RateLimited,
            400..=499 => LokiErrorKind::BadQuery,
            500..=599 => LokiErrorKind::Server,
            _ => LokiErrorKind::BadResponse,
        }
    }
}

impl fmt::Display for LokiErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn loki_error(
    kind: LokiErrorKind,
    status: Option<u16>,
    message: impl Into<String>,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
) -> HlError {
    HlError::Loki {
        kind,
        status,
        message: cut(message.into()),
        source,
    }
}

/// `s` cut to at most [`MAX_LOKI_MESSAGE`] bytes, on a character boundary.
fn cut(mut s: String) -> String {
    if s.len() > MAX_LOKI_MESSAGE {
        let mut end = MAX_LOKI_MESSAGE;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// Loki's text from an error body: a JSON `error` or `message` field when
/// the body is JSON, else the body itself.
fn loki_message(body: &str) -> String {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| {
            ["error", "message"]
                .iter()
                .find_map(|k| v.get(k).and_then(Value::as_str).map(str::to_string))
        })
        .unwrap_or_else(|| body.to_string())
}

/// A request that did not complete. Connection failures and timeouts are
/// [`HlError::Unreachable`]; anything else is a `bad_response`. The URL is
/// removed from the cause before it is kept.
fn transport_error(e: reqwest::Error) -> HlError {
    let e = e.without_url();
    if e.is_connect() || e.is_timeout() {
        HlError::unreachable(
            UNREACHABLE_NODE,
            format!("Loki did not answer: {}", error_chain(&e)),
        )
    } else {
        loki_error(
            LokiErrorKind::BadResponse,
            None,
            "the request to Loki failed",
            Some(Box::new(e)),
        )
    }
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Why a Loki setting was refused. No variant carries the URL's text (it
/// could hold credentials) or the token.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{SECTION_KEY}.url is not a usable base URL: {why}")]
    Url { why: String },
    #[error("{TOKEN_VAR} is not a valid HTTP header value")]
    Token(#[source] InvalidHeaderValue),
    #[error("cannot build the Loki HTTP client")]
    Client(#[source] reqwest::Error),
}

/// Why [`LokiToken::from_env`] failed.
#[derive(Debug, thiserror::Error)]
pub enum SetupError {
    /// [`TOKEN_VAR`] and `<TOKEN_VAR>_FILE` are both set, or the file is
    /// unreadable.
    #[error(transparent)]
    Token(#[from] oauth_resource_server::env::EnvError),
    /// A configured value is invalid.
    #[error(transparent)]
    Config(#[from] ConfigError),
}

/// The outcome of reading the configuration.
pub enum Setup {
    Enabled(Loki),
    /// No `loki` section (no `loki.url`) is configured.
    Disabled,
}

/// The `loki` section of `server.yaml`:
///
/// ```yaml
/// loki:
///   url: http://loki:3100
/// ```
///
/// `url` is required and is Loki's base URL: `http` or `https`, a host, no
/// credentials (the token is [`TOKEN_VAR`]), no query or fragment; a
/// trailing `/` is dropped and surrounding whitespace is noise. Any other key
/// is refused. A refusal never repeats the URL's text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LokiSection {
    /// The validated base URL, without a trailing `/`.
    url: String,
}

impl<'de> Deserialize<'de> for LokiSection {
    /// Read by a visitor that never hands a scalar to serde's own "invalid
    /// type" message, which quotes the value it was given: for `loki: <url>`
    /// that value is the URL. A refusal names the rule and the keys, never a
    /// value.
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        d.deserialize_any(SectionVisitor)
    }
}

/// The visitor of [`LokiSection`]: a mapping with the one key `url`;
/// anything else is refused without its text.
struct SectionVisitor;

fn not_a_mapping<E: serde::de::Error>() -> E {
    E::custom(format!("{SECTION_KEY} must be a mapping with a `url` key"))
}

/// Every scalar visit refuses the same way, quoting nothing.
macro_rules! refuse_scalar {
    ($($name:ident: $ty:ty),* $(,)?) => {
        $(fn $name<E: serde::de::Error>(self, _: $ty) -> std::result::Result<Self::Value, E> {
            Err(not_a_mapping())
        })*
    };
}

impl<'de> serde::de::Visitor<'de> for SectionVisitor {
    type Value = LokiSection;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "a mapping with a `url` key")
    }

    refuse_scalar!(
        visit_bool: bool,
        visit_i64: i64,
        visit_u64: u64,
        visit_i128: i128,
        visit_u128: u128,
        visit_f64: f64,
        visit_str: &str,
        visit_bytes: &[u8],
    );

    fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
        Err(not_a_mapping())
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(
        self,
        _: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        Err(not_a_mapping())
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(
        self,
        mut map: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        use serde::de::Error;
        let mut url: Option<String> = None;
        // A key is the file's structure, not a value: naming an unknown one
        // is what a `deny_unknown_fields` refusal does.
        while let Some(key) = map.next_key::<String>()? {
            if key != "url" {
                return Err(A::Error::custom(format!(
                    "{SECTION_KEY}: unknown field `{key}`, expected `url`"
                )));
            }
            if url.is_some() {
                return Err(A::Error::custom(format!(
                    "{SECTION_KEY}: duplicate field `url`"
                )));
            }
            // The YAML layer's type error names what it expected, never the
            // value found.
            let value = map
                .next_value::<String>()
                .map_err(|e| A::Error::custom(format!("{SECTION_KEY}: {e}")))?;
            url = Some(value);
        }
        let url =
            url.ok_or_else(|| A::Error::custom(format!("{SECTION_KEY}: missing field `url`")))?;
        LokiSection::new(&url).map_err(A::Error::custom)
    }
}

/// What [`LokiSection::load`] reads of `server.yaml`: the `loki` key only.
/// Every other key is the server's to validate (the MCP server refuses the
/// whole file when any key is unknown or invalid), so a CLI built from a
/// different revision still reads the one key it needs.
#[derive(Deserialize, Default)]
struct LokiOnly {
    #[serde(default)]
    loki: Option<LokiSection>,
}

/// Why [`LokiSection::load`] failed. No variant carries the URL's text.
#[derive(Debug, thiserror::Error)]
pub enum SectionError {
    #[error("cannot read {path}")]
    Io {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// An anchor or alias, refused as the server refuses it.
    #[error("{0}")]
    Anchor(hlctrl_priv::yaml_guard::AnchorAt),
    /// A repeated map key, refused as the server refuses it.
    #[error("duplicate map key `{0}`")]
    DuplicateKey(String),
    /// Not YAML, or an invalid `loki` section.
    #[error(transparent)]
    Yaml(#[from] hlctrl_priv::yaml::Error),
}

impl LokiSection {
    /// A section for `url`, validated as the file's value is.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Url`] naming the rule broken, never the URL.
    pub fn new(url: &str) -> std::result::Result<Self, ConfigError> {
        // A configured value: surrounding whitespace is noise.
        let url = url.trim();
        if url.is_empty() {
            return Err(ConfigError::Url {
                why: format!("it is empty; remove the {SECTION_KEY} section to disable Loki"),
            });
        }
        let url =
            crate::infra_issue::check_base_url(url).map_err(|why| ConfigError::Url { why })?;
        Ok(Self { url })
    }

    /// The base URL, without a trailing `/`.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// `host:port` of the URL (the port when it is explicit), for a log
    /// line. The URL holds no credentials, so this is safe to log.
    pub fn host_port(&self) -> String {
        match reqwest::Url::parse(&self.url) {
            Ok(u) => match (u.host_str(), u.port()) {
                (Some(h), Some(p)) => format!("{h}:{p}"),
                (Some(h), None) => h.to_string(),
                (None, _) => String::new(),
            },
            Err(_) => String::new(),
        }
    }

    /// The `loki` section of the `server.yaml` text `text`, ignoring every
    /// other key; `None` when there is none (an empty file included).
    /// Anchors, aliases and repeated keys are refused, as the server refuses
    /// them, so both read the same `loki` from the same text.
    ///
    /// # Errors
    ///
    /// [`SectionError`] for text that is not YAML, an anchor, alias or
    /// repeated key, or an invalid `loki` section.
    pub fn from_server_yaml(text: &str) -> std::result::Result<Option<Self>, SectionError> {
        if let Some(at) = hlctrl_priv::yaml_guard::find_anchor_or_alias(text) {
            return Err(SectionError::Anchor(at));
        }
        hlctrl_priv::yaml_guard::check_duplicate_keys(text).map_err(|e| match e {
            hlctrl_priv::yaml_guard::KeyCheckError::Parse(e) => SectionError::Yaml(e),
            hlctrl_priv::yaml_guard::KeyCheckError::Duplicate { key } => {
                SectionError::DuplicateKey(key)
            }
        })?;
        let only: Option<LokiOnly> =
            hlctrl_priv::yaml::from_str_opt(text, hlctrl_priv::yaml::Profile::Config)?;
        Ok(only.unwrap_or_default().loki)
    }

    /// The `loki` section of the `server.yaml` at `path` (the CLI's config
    /// clone, [`Config::server_config_path`]): `None` when the file is
    /// absent or has no `loki` section. Only that key is read
    /// ([`Self::from_server_yaml`]); the MCP server, which loads the whole
    /// file, is the validator of the rest.
    ///
    /// # Errors
    ///
    /// [`SectionError::Io`] for a file that exists but cannot be read; as
    /// [`Self::from_server_yaml`] otherwise.
    pub fn load(path: &std::path::Path) -> std::result::Result<Option<Self>, SectionError> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::from_server_yaml(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(SectionError::Io {
                path: path.to_path_buf(),
                source,
            }),
        }
    }
}

/// The optional bearer token sent to Loki: `Authorization: Bearer <token>`,
/// marked sensitive. Its `Debug` never shows it.
#[derive(Clone)]
pub struct LokiToken(HeaderValue);

impl fmt::Debug for LokiToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LokiToken(<redacted>)")
    }
}

impl LokiToken {
    /// `token` as a header value; blank is none. The token arrives trimmed
    /// from `secret_from_lookup`; surrounding whitespace is noise.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Token`] for a value no header can carry.
    pub fn new(token: &str) -> std::result::Result<Option<Self>, ConfigError> {
        let t = token.trim();
        if t.is_empty() {
            return Ok(None);
        }
        let mut v = HeaderValue::from_str(&format!("Bearer {t}")).map_err(ConfigError::Token)?;
        v.set_sensitive(true);
        Ok(Some(Self(v)))
    }

    /// Read [`TOKEN_VAR`] or `<TOKEN_VAR>_FILE` from the environment;
    /// neither set (or blank) is none.
    ///
    /// # Errors
    ///
    /// [`SetupError::Token`] for an unusable token source,
    /// [`SetupError::Config`] for a value no header can carry.
    pub fn from_env() -> std::result::Result<Option<Self>, SetupError> {
        Self::from_lookup(
            |v| std::env::var(v).ok(),
            oauth_resource_server::env::read_secret_file,
        )
    }

    /// [`Self::from_env`] with the variable lookup and the file reader
    /// injected.
    ///
    /// # Errors
    ///
    /// As [`Self::from_env`].
    pub fn from_lookup(
        lookup: impl Fn(&str) -> Option<String>,
        read_file: impl Fn(&str) -> std::io::Result<String>,
    ) -> std::result::Result<Option<Self>, SetupError> {
        match oauth_resource_server::env::secret_from_lookup(TOKEN_VAR, &lookup, read_file)? {
            Some(t) => Ok(Self::new(&t)?),
            None => Ok(None),
        }
    }
}

/// The warning for [`IGNORED_URL_VAR`] set (and not blank) in the
/// environment `lookup` reads: it is not a setting, `loki.url` in
/// `server.yaml` is. `None` when it is unset or blank.
pub fn ignored_url_var_warning(lookup: impl Fn(&str) -> Option<String>) -> Option<String> {
    lookup(IGNORED_URL_VAR)
        .filter(|v| !v.trim().is_empty())
        .map(|_| {
            format!(
                "{IGNORED_URL_VAR} is set but is not a setting and is ignored: Loki's URL is \
                 `{SECTION_KEY}.url` in {} in the state repo; unset {IGNORED_URL_VAR}",
                crate::config::SERVER_CONFIG_FILE
            )
        })
}

/// A Loki client: one base URL, an optional bearer token, no redirects (the
/// token never follows one), bounded timeouts.
pub struct Loki {
    http: reqwest::Client,
    /// `<base>/loki/api/v1/query_range`.
    endpoint: String,
    /// `Bearer <token>`, marked sensitive.
    auth: Option<HeaderValue>,
    /// The largest body read ([`MAX_RESPONSE_BYTES`]).
    max_response_bytes: usize,
}

impl fmt::Debug for Loki {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Loki")
            .field("auth", &self.auth.as_ref().map(|_| "<redacted>"))
            .finish_non_exhaustive()
    }
}

impl Loki {
    /// Build from the settings: `section` (the `loki` section of
    /// `server.yaml`; `None` disables Loki, a token alone enables nothing),
    /// the environment's `token`, and `cfg`'s timeout.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Client`] when the HTTP client cannot be built.
    pub fn from_settings(
        cfg: &Config,
        section: Option<&LokiSection>,
        token: Option<&LokiToken>,
    ) -> std::result::Result<Setup, ConfigError> {
        let Some(section) = section else {
            return Ok(Setup::Disabled);
        };
        Ok(Setup::Enabled(Self::build(
            section,
            token,
            Duration::from_secs(u64::from(cfg.loki_timeout_secs)),
        )?))
    }

    /// Build from raw values, for tests: validated as [`LokiSection::new`]
    /// and [`LokiToken::new`] validate them, with an explicit timeout. `url`
    /// unset or blank: disabled (a token alone enables nothing).
    ///
    /// # Errors
    ///
    /// [`ConfigError`] for a set but invalid value.
    #[cfg(any(test, feature = "test-support"))]
    pub fn from_parts(
        url: Option<String>,
        token: Option<String>,
        timeout: Duration,
    ) -> std::result::Result<Setup, ConfigError> {
        let Some(url) = url.filter(|s| !s.trim().is_empty()) else {
            return Ok(Setup::Disabled);
        };
        let section = LokiSection::new(&url)?;
        let token = token.as_deref().map(LokiToken::new).transpose()?.flatten();
        Ok(Setup::Enabled(Self::build(
            &section,
            token.as_ref(),
            timeout,
        )?))
    }

    fn build(
        section: &LokiSection,
        token: Option<&LokiToken>,
        timeout: Duration,
    ) -> std::result::Result<Self, ConfigError> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .connect_timeout(CONNECT_TIMEOUT.min(timeout))
            .user_agent(concat!("hlctrl/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(ConfigError::Client)?;
        Ok(Self {
            http,
            endpoint: format!("{}{QUERY_RANGE_PATH}", section.url()),
            auth: token.map(|t| t.0.clone()),
            max_response_bytes: MAX_RESPONSE_BYTES,
        })
    }

    /// This client with a smaller body cap, for the tests of an oversize
    /// answer.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_max_response_bytes(mut self, max: usize) -> Self {
        self.max_response_bytes = max;
        self
    }

    /// Run `q`: the lines Loki holds for it, oldest first.
    ///
    /// # Errors
    ///
    /// [`HlError::Unreachable`] when Loki was not reached or did not answer
    /// in time; [`HlError::Loki`] for a failure status or an unexpected body,
    /// `bad_query` for a body larger than [`MAX_RESPONSE_BYTES`].
    pub async fn query(&self, q: &LokiQuery) -> Result<LokiLines> {
        let params = [
            ("query", q.logql.clone()),
            ("start", q.start_ns.to_string()),
            ("end", q.end_ns.to_string()),
            // One more than the limit, so a window holding exactly the limit
            // is told apart from one holding more.
            ("limit", (u64::from(q.fetch_limit()) + 1).to_string()),
            ("direction", q.direction.as_param().to_string()),
        ];
        let mut req = self
            .http
            .get(&self.endpoint)
            .query(&params)
            .header(reqwest::header::ACCEPT, "application/json");
        if let Some(auth) = &self.auth {
            req = req.header(reqwest::header::AUTHORIZATION, auth.clone());
        }
        let resp = req.send().await.map_err(transport_error)?;
        let status = resp.status();
        let max = self.max_response_bytes;
        let declared_over = resp
            .content_length()
            .is_some_and(|n| usize::try_from(n).map_or(true, |n| n > max));
        let (body, complete) = if status.is_success() && declared_over {
            (Vec::new(), false)
        } else {
            read_bounded(resp, max).await?
        };
        if !status.is_success() {
            // An error body is only cut into a message: its head is enough.
            let text = String::from_utf8_lossy(&body);
            return Err(loki_error(
                LokiErrorKind::of_status(status),
                Some(status.as_u16()),
                loki_message(&text),
                None,
            ));
        }
        if !complete {
            return Err(loki_error(
                LokiErrorKind::BadQuery,
                None,
                format!(
                    "Loki's answer is larger than {max} bytes; narrow since/until, level or \
                     stream, or lower tail"
                ),
                None,
            ));
        }
        parse_response(&body, q)
    }
}

/// At most `max` bytes of `resp`'s body, and whether that is the whole body.
async fn read_bounded(mut resp: reqwest::Response, max: usize) -> Result<(Vec<u8>, bool)> {
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(transport_error)? {
        if body.len() + chunk.len() > max {
            let room = max - body.len();
            body.extend_from_slice(&chunk[..room]);
            return Ok((body, false));
        }
        body.extend_from_slice(&chunk);
    }
    Ok((body, true))
}

// ---------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ApiResponse {
    status: String,
    #[serde(default)]
    data: Option<ApiData>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
struct ApiData {
    #[serde(rename = "resultType")]
    result_type: String,
    result: Vec<ApiStream>,
}

#[derive(Deserialize)]
struct ApiStream {
    values: Vec<ApiEntry>,
}

/// One `values` entry: `[timestamp, line, ...]`. Elements after the line
/// (structured metadata) are ignored.
struct ApiEntry {
    ts: String,
    line: String,
}

impl<'de> Deserialize<'de> for ApiEntry {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = ApiEntry;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an array [timestamp, line, ...]")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<ApiEntry, A::Error> {
                use serde::de::Error;
                let ts = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::invalid_length(0, &self))?;
                let line = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::invalid_length(1, &self))?;
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(ApiEntry { ts, line })
            }
        }
        d.deserialize_seq(V)
    }
}

fn bad_response(message: impl Into<String>) -> HlError {
    loki_error(LokiErrorKind::BadResponse, None, message, None)
}

/// A success body: every stream's entries merged by timestamp, oldest
/// first, cut to `q`'s limit from the end its direction keeps; `truncated`
/// when more than the limit came back.
fn parse_response(body: &[u8], q: &LokiQuery) -> Result<LokiLines> {
    let resp: ApiResponse = serde_json::from_slice(body).map_err(|e| {
        loki_error(
            LokiErrorKind::BadResponse,
            None,
            "Loki's answer is not the query_range JSON",
            Some(Box::new(e)),
        )
    })?;
    if resp.status != "success" {
        return Err(bad_response(format!(
            "Loki answered status {:?}: {}",
            resp.status,
            resp.error.unwrap_or_default()
        )));
    }
    let data = resp
        .data
        .ok_or_else(|| bad_response("Loki's answer has no data"))?;
    if data.result_type != "streams" {
        return Err(bad_response(format!(
            "Loki answered resultType {:?}, not streams",
            data.result_type
        )));
    }

    let mut entries: Vec<(i128, String)> = Vec::new();
    for stream in data.result {
        let mut values = stream.values;
        // Loki orders each stream in the query's direction; ascending first,
        // so the stable sort below keeps a stream's own order on a tie.
        if q.direction == Direction::Newest {
            values.reverse();
        }
        for ApiEntry { ts, line } in values {
            let ns = parse_ts(&ts)?;
            entries.push((ns, strip_line_ending(&line).to_string()));
        }
    }
    entries.sort_by_key(|(ns, _)| *ns);

    let limit = q.fetch_limit() as usize;
    // Loki was asked for `limit + 1`: more than `limit` means the window
    // holds more.
    let truncated = entries.len() > limit;
    if entries.len() > limit {
        match q.direction {
            Direction::Newest => {
                entries.drain(..entries.len() - limit);
            }
            Direction::Oldest => entries.truncate(limit),
        }
    }
    let mut lines = Vec::with_capacity(entries.len());
    let mut timestamps = Vec::with_capacity(entries.len());
    for (ns, line) in entries {
        timestamps.push(
            rfc3339_nanos(ns)
                .ok_or_else(|| bad_response(format!("timestamp {ns} is out of range")))?,
        );
        lines.push(line);
    }
    Ok(LokiLines {
        lines,
        timestamps,
        truncated,
    })
}

/// A Loki timestamp: decimal nanoseconds since the epoch.
fn parse_ts(ts: &str) -> Result<i128> {
    if ts.is_empty() || ts.len() > 30 || !ts.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad_response(format!(
            "timestamp {:?} is not nanoseconds",
            cut(ts.to_string())
        )));
    }
    ts.parse()
        .map_err(|_| bad_response("timestamp is not nanoseconds"))
}

// ---------------------------------------------------------------------------
// An in-process fake Loki, for the tests of this module, the server and the CLI
// ---------------------------------------------------------------------------

#[cfg(any(test, feature = "test-support"))]
pub mod fake {
    //! [`FakeLoki`]: serves `/loki/api/v1/query_range` from preloaded
    //! streams, honouring `start` (inclusive), `end` (exclusive), `limit`
    //! (across streams) and `direction`, and records every request. A `limit`
    //! above [`super::LOKI_MAX_ENTRIES`] is a 400 with Loki's message, as a
    //! default Loki answers. It does not evaluate LogQL: every stream is a
    //! candidate.

    use std::collections::{BTreeMap, HashMap};
    use std::sync::{Arc, Mutex};

    use axum::extract::{Query, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::{IntoResponse, Response};
    use axum::routing::get;
    use axum::{Json, Router};
    use serde_json::json;

    pub const TOKEN: &str = "loki-test-token";

    /// One preloaded stream: its labels and `(timestamp ns, line)` entries.
    #[derive(Debug, Clone, Default)]
    pub struct FakeStream {
        pub labels: BTreeMap<String, String>,
        pub entries: Vec<(i128, String)>,
    }

    /// How the fake answers.
    #[derive(Debug, Clone, Default)]
    pub enum Reply {
        /// The preloaded streams.
        #[default]
        Serve,
        /// This status and body.
        Status(u16, String),
        /// A 200 with this body (garbage, or an unexpected shape).
        Body(String),
        /// No answer for this long, then the preloaded streams (a client
        /// with a shorter timeout gives up first).
        Delay(std::time::Duration),
    }

    /// One request, as received.
    #[derive(Debug, Clone)]
    pub struct Recorded {
        pub params: HashMap<String, String>,
        pub authorization: Option<String>,
    }

    #[derive(Debug, Default)]
    pub struct FakeState {
        pub streams: Vec<FakeStream>,
        pub reply: Reply,
        /// When set, a request without `Bearer <token>` gets a 401.
        pub require_token: Option<String>,
        pub requests: Vec<Recorded>,
    }

    type Shared = Arc<Mutex<FakeState>>;

    async fn query_range(
        State(state): State<Shared>,
        headers: HeaderMap,
        Query(q): Query<HashMap<String, String>>,
    ) -> Response {
        let authorization = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let delay = {
            let mut s = state.lock().unwrap();
            s.requests.push(Recorded {
                params: q.clone(),
                authorization: authorization.clone(),
            });
            match s.reply {
                Reply::Delay(d) => Some(d),
                _ => None,
            }
        };
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
        let s = state.lock().unwrap();
        if let Some(t) = &s.require_token
            && authorization.as_deref() != Some(&format!("Bearer {t}"))
        {
            return (StatusCode::UNAUTHORIZED, "no org id\n").into_response();
        }
        match &s.reply {
            Reply::Status(code, body) => {
                let code = StatusCode::from_u16(*code).unwrap_or(StatusCode::IM_A_TEAPOT);
                return (code, body.clone()).into_response();
            }
            Reply::Body(body) => return (StatusCode::OK, body.clone()).into_response(),
            Reply::Serve | Reply::Delay(_) => {}
        }
        let num = |k: &str| q.get(k).and_then(|v| v.parse::<i128>().ok());
        let start = num("start").unwrap_or(i128::MIN);
        let end = num("end").unwrap_or(i128::MAX);
        let limit_param = num("limit").unwrap_or(100);
        if limit_param > i128::from(super::LOKI_MAX_ENTRIES) {
            // A request above the per-query entry limit is refused, never cut.
            return (
                StatusCode::BAD_REQUEST,
                format!(
                    "max entries limit per query exceeded, limit > max_entries_limit_per_query ({limit_param} > {})\n",
                    super::LOKI_MAX_ENTRIES
                ),
            )
                .into_response();
        }
        let limit = limit_param.max(0) as usize;
        let backward = q.get("direction").map(String::as_str) != Some("forward");

        let mut picked: Vec<(usize, i128, &str)> = s
            .streams
            .iter()
            .enumerate()
            .flat_map(|(i, st)| st.entries.iter().map(move |(ts, l)| (i, *ts, l.as_str())))
            .filter(|(_, ts, _)| (start..end).contains(ts))
            .collect();
        picked.sort_by_key(|(_, ts, _)| *ts);
        if backward {
            picked.reverse();
        }
        picked.truncate(limit);
        let result: Vec<_> = s
            .streams
            .iter()
            .enumerate()
            .filter_map(|(i, st)| {
                let values: Vec<_> = picked
                    .iter()
                    .filter(|(j, _, _)| *j == i)
                    .map(|(_, ts, l)| json!([ts.to_string(), l]))
                    .collect();
                (!values.is_empty()).then(|| json!({"stream": st.labels, "values": values}))
            })
            .collect();
        Json(json!({
            "status": "success",
            "data": {"resultType": "streams", "result": result, "stats": {}},
        }))
        .into_response()
    }

    /// A fake Loki, until dropped.
    pub struct FakeLoki {
        pub base: String,
        pub state: Shared,
        _shutdown: tokio::sync::oneshot::Sender<()>,
    }

    impl FakeLoki {
        pub async fn start() -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let base = format!("http://{}", listener.local_addr().expect("addr"));
            let state: Shared = Arc::new(Mutex::new(FakeState::default()));
            let app = Router::new()
                .route(super::QUERY_RANGE_PATH, get(query_range))
                .with_state(Arc::clone(&state));
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            tokio::spawn(async move {
                axum::serve(listener, app)
                    .with_graceful_shutdown(async move {
                        let _ = rx.await;
                    })
                    .await
                    .ok();
            });
            Self {
                base,
                state,
                _shutdown: tx,
            }
        }

        /// Preload a stream with `labels` and `(timestamp ns, line)` entries.
        pub fn push(&self, labels: &[(&str, &str)], entries: &[(i128, &str)]) {
            self.state.lock().unwrap().streams.push(FakeStream {
                labels: labels
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                entries: entries.iter().map(|(t, l)| (*t, l.to_string())).collect(),
            });
        }

        pub fn set_reply(&self, reply: Reply) {
            self.state.lock().unwrap().reply = reply;
        }

        pub fn require_token(&self, token: &str) {
            self.state.lock().unwrap().require_token = Some(token.to_string());
        }

        pub fn requests(&self) -> Vec<Recorded> {
            self.state.lock().unwrap().requests.clone()
        }

        /// A client pointed at this fake, with `token` (none for `None`).
        pub fn loki_with_token(&self, token: Option<&str>) -> super::Loki {
            client(&self.base, token)
        }

        /// A client pointed at this fake, with [`TOKEN`].
        pub fn loki(&self) -> super::Loki {
            self.loki_with_token(Some(TOKEN))
        }
    }

    /// A client for `base`, 5 s timeout.
    pub fn client(base: &str, token: Option<&str>) -> super::Loki {
        match super::Loki::from_parts(
            Some(base.to_string()),
            token.map(str::to_string),
            std::time::Duration::from_secs(5),
        )
        .expect("config")
        {
            super::Setup::Enabled(l) => l,
            super::Setup::Disabled => panic!("disabled"),
        }
    }

    /// A base URL nothing listens on, for as long as the returned value is
    /// held: a request is refused at connect and no parallel fake can take
    /// the port. Bind it to a name; see [`crate::test_port::RefusedPort`].
    pub fn refused_base() -> crate::test_port::RefusedPort {
        crate::test_port::RefusedPort::hold()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::io;

    use super::fake::{FakeLoki, Reply, TOKEN};
    use super::*;

    const S: i128 = NS_PER_SEC;
    /// 2023-11-14T22:13:20Z.
    const NOW_S: u64 = 1_700_000_000;

    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(NOW_S)
    }

    fn now_ns() -> i128 {
        i128::from(NOW_S) * S
    }

    fn cfg() -> Config {
        Config::with_state_root("/tmp/state")
    }

    fn container() -> Selector {
        Selector::Container {
            node: "box4".into(),
            container: "jellyfin".into(),
        }
    }

    fn args(limit: u32) -> LokiArgs<'static> {
        LokiArgs {
            limit,
            ..LokiArgs::default()
        }
    }

    fn q(selector: &Selector, a: &LokiArgs<'_>) -> Result<LokiQuery> {
        LokiQuery::parse(&cfg(), selector, a, now())
    }

    fn is_invalid(r: Result<LokiQuery>) -> bool {
        matches!(r, Err(HlError::InvalidInput { .. }))
    }

    /// The query with every string literal removed (escapes honoured): the
    /// structure an injected value would have to change.
    fn skeleton(logql: &str) -> String {
        let mut out = String::new();
        let mut chars = logql.chars();
        while let Some(c) = chars.next() {
            if c != '"' {
                out.push(c);
                continue;
            }
            out.push_str("\"\"");
            loop {
                match chars.next() {
                    Some('\\') => {
                        chars.next();
                    }
                    Some('"') => break,
                    Some(_) => {}
                    None => panic!("unterminated literal in {logql}"),
                }
            }
        }
        out
    }

    // ── LogQL ────────────────────────────────────────────────────────────────

    #[test]
    fn logql_for_each_selector_shape() {
        let cases: Vec<(Selector, LokiArgs<'_>, &str)> = vec![
            (
                container(),
                args(10),
                r#"{job="docker",node="box4",container="jellyfin"}"#,
            ),
            (
                container(),
                LokiArgs {
                    grep: Some("error: disk"),
                    level: Some(Level::Error),
                    stream: Some(Stream::Stderr),
                    ..args(10)
                },
                r#"{job="docker",node="box4",container="jellyfin",stream="stderr",level="error"}"#,
            ),
            (
                container(),
                LokiArgs {
                    level: Some(Level::Warn),
                    ..args(10)
                },
                r#"{job="docker",node="box4",container="jellyfin",level=~"warn|warning"}"#,
            ),
            (
                Selector::Host {
                    node: "box4".into(),
                    unit: None,
                },
                args(10),
                r#"{job="journald",node="box4"}"#,
            ),
            (
                Selector::Host {
                    node: "box4".into(),
                    unit: Some(Unit::parse("sshd").unwrap()),
                },
                LokiArgs {
                    grep: Some("Accepted"),
                    ..args(10)
                },
                r#"{job="journald",node="box4",unit="sshd.service"}"#,
            ),
        ];
        for (sel, a, want) in cases {
            let query = q(&sel, &a).unwrap();
            assert_eq!(query.logql(), want);
            assert_eq!(query.grep(), a.grep);
        }
    }

    /// A `grep` never reaches Loki: the LogQL has no line filter, and the fetch
    /// takes up to `GREP_FETCH_MAX` lines for the match made afterwards.
    #[test]
    fn grep_is_never_sent_to_loki() {
        let plain = q(&container(), &args(10)).unwrap();
        assert_eq!(plain.fetch_limit(), 10);
        let grep = q(
            &container(),
            &LokiArgs {
                grep: Some("password=a"),
                ..args(10)
            },
        )
        .unwrap();
        assert!(!grep.logql().contains("password"), "{}", grep.logql());
        assert!(!grep.logql().contains("|="), "{}", grep.logql());
        assert_eq!(grep.fetch_limit(), GREP_FETCH_MAX);
        assert_eq!(grep.limit(), 10);
    }

    /// The match runs on the lines as given, keeps the
    /// direction's end, and says when it cut.
    #[test]
    fn grep_filters_the_lines_it_is_given() {
        let lines = LokiLines {
            lines: vec!["a x".into(), "b".into(), "c x".into(), "d x".into()],
            timestamps: vec!["1".into(), "2".into(), "3".into(), "4".into()],
            truncated: false,
        };
        let newest = lines.clone().grep("x", 2, Direction::Newest);
        assert_eq!(newest.lines, ["c x", "d x"]);
        assert_eq!(newest.timestamps, ["3", "4"]);
        assert!(newest.truncated);
        let oldest = lines.clone().grep("x", 2, Direction::Oldest);
        assert_eq!(oldest.lines, ["a x", "c x"]);
        assert!(oldest.truncated);
        let all = lines.clone().grep("x", 3, Direction::Newest);
        assert_eq!(all.lines, ["a x", "c x", "d x"]);
        assert!(!all.truncated);
        // A value already replaced by the scrub cannot be matched.
        let scrubbed = LokiLines {
            lines: vec!["password=<redacted>".into()],
            timestamps: vec!["1".into()],
            truncated: false,
        };
        assert!(
            scrubbed
                .grep("password=a", 5, Direction::Newest)
                .lines
                .is_empty()
        );
    }

    #[test]
    fn level_and_stream_are_refused_on_a_host_selector() {
        let host = Selector::Host {
            node: "box4".into(),
            unit: None,
        };
        for a in [
            LokiArgs {
                level: Some(Level::Info),
                ..args(1)
            },
            LokiArgs {
                stream: Some(Stream::Stdout),
                ..args(1)
            },
        ] {
            assert!(is_invalid(q(&host, &a)));
        }
    }

    #[test]
    fn injection_attempts_are_escaped_into_one_literal_or_refused() {
        // Escaped: each stays one literal; the structure is unchanged.
        let escaped = [
            ("a\"b", r#""a\"b""#),
            ("a\\b", r#""a\\b""#),
            ("\"} or {job=~\".+\"", r#""\"} or {job=~\".+\"""#),
            ("x\"} |~ \".*", r#""x\"} |~ \".*""#),
            ("\\\"", r#""\\\"""#),
            (".*", r#"".*""#),
            ("*", r#""*""#),
            ("caf\u{e9} \u{1f600}", "\"caf\u{e9} \u{1f600}\""),
            ("`raw`", r#""`raw`""#),
        ];
        for (value, literal) in escaped {
            let grep = q(
                &container(),
                &LokiArgs {
                    grep: Some(value),
                    ..args(1)
                },
            )
            .unwrap();
            // A grep is not part of the LogQL at all.
            assert_eq!(
                grep.logql(),
                r#"{job="docker",node="box4",container="jellyfin"}"#,
                "{value:?}"
            );
            assert_eq!(grep.grep(), Some(value));
            let named = Selector::Container {
                node: "box4".into(),
                container: value.into(),
            };
            assert_eq!(
                q(&named, &args(1)).unwrap().logql(),
                format!(r#"{{job="docker",node="box4",container={literal}}}"#),
                "{value:?}"
            );
            let sel = Selector::Container {
                node: value.into(),
                container: value.into(),
            };
            let label = q(&sel, &args(1)).unwrap();
            assert_eq!(skeleton(label.logql()), r#"{job="",node="",container=""}"#);
        }
        // Refused: control characters, empty, over-long.
        for value in [
            "a\nb",
            "a\rb",
            "a\0b",
            "a\tb",
            "\u{7f}",
            "\u{85}",
            "",
            &"x".repeat(MAX_GREP_BYTES + 1),
        ] {
            assert!(
                is_invalid(q(
                    &container(),
                    &LokiArgs {
                        grep: Some(value),
                        ..args(1)
                    }
                )),
                "grep {value:?}"
            );
        }
        for value in ["a\nb", "a\0b", "", &"n".repeat(MAX_LABEL_VALUE_BYTES + 1)] {
            let sel = Selector::Container {
                node: "box4".into(),
                container: value.into(),
            };
            assert!(is_invalid(q(&sel, &args(1))), "container {value:?}");
        }
        assert!(Grep::parse(&"x".repeat(MAX_GREP_BYTES)).is_ok());
    }

    #[test]
    fn unit_grammar() {
        for (value, want) in [
            ("sshd", "sshd.service"),
            ("sshd.service", "sshd.service"),
            ("docker.socket", "docker.socket"),
            ("logrotate.timer", "logrotate.timer"),
            ("tank-data.mount", "tank-data.mount"),
            ("multi-user.target", "multi-user.target"),
            ("user@1000.service", "user@1000.service"),
            ("getty@tty1", "getty@tty1.service"),
            (
                "dev-disk-by\\x2duuid-abc.device",
                "dev-disk-by\\x2duuid-abc.device",
            ),
            ("system-getty.slice", "system-getty.slice"),
            ("session-3.scope", "session-3.scope"),
            ("dev-zram0.swap", "dev-zram0.swap"),
            ("cups.path", "cups.path"),
            (
                "dbus-org.freedesktop.login1",
                "dbus-org.freedesktop.login1.service",
            ),
            ("a:b_c", "a:b_c.service"),
        ] {
            assert_eq!(Unit::parse(value).unwrap().as_str(), want, "{value:?}");
        }
        for bad in [
            "",
            "*",
            "ssh*",
            "ssh?.service",
            "[ab].service",
            ".service",
            "-x.service",
            "a b",
            "a\"b",
            "a'b",
            "a\nb",
            "a/b",
            "a|b",
            "a+b",
            "(a)",
            "a$",
            "a^",
            "a{1}",
            "a,b",
            "a=b",
            "caf\u{e9}",
            &"u".repeat(MAX_UNIT_BYTES - ".service".len() + 1),
            &format!("{}.timer", "u".repeat(MAX_UNIT_BYTES)),
        ] {
            assert!(
                matches!(Unit::parse(bad), Err(HlError::InvalidInput { .. })),
                "{bad:?}"
            );
        }
        assert!(Unit::parse(&"u".repeat(MAX_UNIT_BYTES - ".service".len())).is_ok());
    }

    // ── Time ─────────────────────────────────────────────────────────────────

    #[test]
    fn loki_time_grammar() {
        let ago = |v: &str| match LokiTime::parse("since", v).unwrap() {
            LokiTime::Ago(d) => d,
            other => panic!("{v}: {other:?}"),
        };
        let h = 3_600 * NS_PER_SEC as u128;
        assert_eq!(ago("1h"), h);
        assert_eq!(ago("90m"), h * 3 / 2);
        assert_eq!(ago("7d"), 7 * 24 * h);
        assert_eq!(ago("1d12h"), 36 * h);
        assert_eq!(ago("0d30m"), h / 2);
        assert_eq!(
            LokiTime::parse("until", "2023-11-14T22:13:20").unwrap(),
            LokiTime::At(now_ns())
        );
        assert_eq!(
            LokiTime::parse("until", "2023-11-14T23:13:20+01:00").unwrap(),
            LokiTime::At(now_ns())
        );
        assert_eq!(
            LokiTime::parse("until", "1700000000").unwrap(),
            LokiTime::At(now_ns())
        );
        for bad in [
            "",
            "d",
            "7D",
            "-7d",
            "7d7d",
            "7d1700000000",
            "7d2024-01-01",
            "1.5d",
            "123456d",
            "7 d",
            "7d ",
            "1w",
            "now",
        ] {
            let r = LokiTime::parse("since", bad);
            assert!(
                matches!(r, Err(HlError::InvalidInput { .. })),
                "{bad:?}: {r:?}"
            );
        }
        // `7` alone is a unix timestamp in the docker grammar.
        assert_eq!(LokiTime::parse("since", "7").unwrap(), LokiTime::At(7 * S));
    }

    #[test]
    fn window_defaults_caps_and_ordering() {
        let w = q(&container(), &args(10)).unwrap();
        assert_eq!(w.end_ns(), now_ns());
        assert_eq!(w.start_ns(), now_ns() - 3_600 * S);

        let w = q(
            &container(),
            &LokiArgs {
                since: Some("2d"),
                until: Some("1d"),
                ..args(10)
            },
        )
        .unwrap();
        assert_eq!(w.start_ns(), now_ns() - 2 * 86_400 * S);
        assert_eq!(w.end_ns(), now_ns() - 86_400 * S);

        // An absolute until with no since: one hour before it.
        let w = q(
            &container(),
            &LokiArgs {
                until: Some("2023-11-14"),
                ..args(10)
            },
        )
        .unwrap();
        assert_eq!(w.end_ns(), 1_699_920_000 * S);
        assert_eq!(w.start_ns(), 1_699_920_000 * S - 3_600 * S);

        // Exactly the cap is allowed; beyond it is refused.
        assert!(
            q(
                &container(),
                &LokiArgs {
                    since: Some("7d"),
                    ..args(10)
                }
            )
            .is_ok()
        );
        for (since, until) in [
            (Some("7d1s"), None),
            (Some("8d"), None),
            (Some("0"), None),
            (Some("1h"), Some("2h")),
            (Some("1h"), Some("1h")),
            (Some("100000d"), Some("99999d")),
        ] {
            assert!(
                is_invalid(q(
                    &container(),
                    &LokiArgs {
                        since,
                        until,
                        ..args(10)
                    }
                )),
                "{since:?}..{until:?}"
            );
        }
        let mut narrow = cfg();
        narrow.loki_max_range_hours = 1;
        let a = LokiArgs {
            since: Some("61m"),
            ..args(1)
        };
        assert!(matches!(
            LokiQuery::parse(&narrow, &container(), &a, now()),
            Err(HlError::InvalidInput { .. })
        ));
    }

    #[test]
    fn at_places_the_window_relative_to_a_later_now() {
        let later = now() + Duration::from_secs(90);
        let later_ns = now_ns() + 90 * S;
        // Defaults and durations follow now.
        let w = q(&container(), &args(10)).unwrap().at(later).unwrap();
        assert_eq!((w.start_ns(), w.end_ns()), (later_ns - 3_600 * S, later_ns));
        // An instant stays put.
        let a = LokiArgs {
            since: Some("1699999000"),
            until: Some("10s"),
            ..args(10)
        };
        let w = q(&container(), &a).unwrap().at(later).unwrap();
        assert_eq!(w.start_ns(), 1_699_999_000 * S);
        assert_eq!(w.end_ns(), later_ns - 10 * S);
        // A window that the later now makes empty is refused: a duration
        // `since` moves past an instant `until`.
        let a = LokiArgs {
            since: Some("10s"),
            until: Some("1699999995"),
            ..args(10)
        };
        let base = q(&container(), &a).unwrap();
        assert!(matches!(base.at(later), Err(HlError::InvalidInput { .. })));
    }

    #[test]
    fn limit_is_clamped_to_log_tail_max() {
        assert_eq!(q(&container(), &args(0)).unwrap().limit(), 1);
        assert_eq!(q(&container(), &args(42)).unwrap().limit(), 42);
        assert_eq!(q(&container(), &args(u32::MAX)).unwrap().limit(), 500);
    }

    /// A raised `log_tail_max` cannot lift the limit above what Loki answers,
    /// with its probe line: the limit and the fetch stop at `MAX_FETCH_LIMIT`.
    #[test]
    fn limit_is_held_inside_lokis_entry_limit() {
        assert_eq!(GREP_FETCH_MAX, 4_999);
        assert_eq!(LOKI_MAX_ENTRIES, 5_000);
        let mut c = cfg();
        c.log_tail_max = 100_000;
        let a = |limit, grep| LokiArgs {
            grep,
            ..args(limit)
        };
        let plain = LokiQuery::parse(&c, &container(), &a(u32::MAX, None), now()).unwrap();
        assert_eq!(plain.limit(), MAX_FETCH_LIMIT);
        assert_eq!(plain.fetch_limit(), MAX_FETCH_LIMIT);
        let grep = LokiQuery::parse(&c, &container(), &a(u32::MAX, Some("x")), now()).unwrap();
        assert_eq!(grep.fetch_limit(), MAX_FETCH_LIMIT);
        // Below the ceiling nothing changes.
        let some = LokiQuery::parse(&c, &container(), &a(4_000, None), now()).unwrap();
        assert_eq!(some.limit(), 4_000);
    }

    #[test]
    fn rfc3339_has_nanoseconds() {
        assert_eq!(
            rfc3339_nanos(now_ns() + 5).unwrap(),
            "2023-11-14T22:13:20.000000005Z"
        );
    }

    // ── Configuration ────────────────────────────────────────────────────────

    fn token(vars: &[(&str, &str)]) -> std::result::Result<Option<LokiToken>, SetupError> {
        let vars: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        LokiToken::from_lookup(
            |k| vars.get(k).cloned(),
            |path| match path {
                "/run/secrets/loki" => Ok("file-token\n".to_string()),
                _ => Err(io::Error::from(io::ErrorKind::NotFound)),
            },
        )
    }

    fn section(url: &str) -> LokiSection {
        LokiSection::new(url).expect("valid")
    }

    fn enabled(r: std::result::Result<Setup, ConfigError>) -> Loki {
        match r {
            Ok(Setup::Enabled(l)) => l,
            Ok(Setup::Disabled) => panic!("disabled"),
            Err(e) => panic!("{e}"),
        }
    }

    /// The section is the URL, the environment the token; no section is
    /// disabled whatever the token says.
    #[test]
    fn settings_build_the_client() {
        let t = token(&[(TOKEN_VAR, "s3cret")]).unwrap();
        assert!(matches!(
            Loki::from_settings(&cfg(), None, t.as_ref()),
            Ok(Setup::Disabled)
        ));
        assert!(matches!(
            Loki::from_settings(&cfg(), None, None),
            Ok(Setup::Disabled)
        ));

        let l = enabled(Loki::from_settings(
            &cfg(),
            Some(&section("http://loki:3100/")),
            None,
        ));
        assert_eq!(l.endpoint, "http://loki:3100/loki/api/v1/query_range");
        assert!(l.auth.is_none());
        let l = enabled(Loki::from_settings(
            &cfg(),
            Some(&section("https://logs.example/loki-proxy")),
            None,
        ));
        assert_eq!(
            l.endpoint,
            "https://logs.example/loki-proxy/loki/api/v1/query_range"
        );

        let l = enabled(Loki::from_settings(
            &cfg(),
            Some(&section("http://loki:3100")),
            t.as_ref(),
        ));
        let auth = l.auth.as_ref().unwrap();
        assert_eq!(auth.to_str().unwrap(), "Bearer s3cret");
        assert!(auth.is_sensitive());
        assert!(!format!("{l:?}").contains("s3cret"));
        assert!(!format!("{t:?}").contains("s3cret"));
    }

    #[test]
    fn token_sources() {
        assert!(token(&[]).unwrap().is_none());
        assert!(token(&[(TOKEN_VAR, "  ")]).unwrap().is_none());
        let t = token(&[("LOKI_TOKEN_FILE", "/run/secrets/loki")])
            .unwrap()
            .unwrap();
        assert_eq!(t.0.to_str().unwrap(), "Bearer file-token");
        assert!(matches!(
            token(&[(TOKEN_VAR, "a"), ("LOKI_TOKEN_FILE", "/run/secrets/loki")]),
            Err(SetupError::Token(_))
        ));
        assert!(matches!(
            token(&[("LOKI_TOKEN_FILE", "/nope")]),
            Err(SetupError::Token(_))
        ));
        assert!(matches!(
            token(&[(TOKEN_VAR, "a\u{1}b")]),
            Err(SetupError::Config(ConfigError::Token(_)))
        ));
    }

    #[test]
    fn section_url_rules() {
        assert_eq!(section("http://loki:3100/").url(), "http://loki:3100");
        assert_eq!(section(" http://loki:3100 ").url(), "http://loki:3100");
        assert_eq!(section("http://loki:3100").host_port(), "loki:3100");
        assert_eq!(
            section("https://logs.example/x").host_port(),
            "logs.example"
        );
        for bad in [
            "",
            "  ",
            "loki:3100",
            "ftp://loki",
            "http://user:pw@loki:3100",
            "http://loki:3100/?org=1",
            "http://loki:3100/#f",
            "not a url",
        ] {
            match LokiSection::new(bad) {
                Err(e @ ConfigError::Url { .. }) => {
                    let m = e.to_string();
                    assert!(m.starts_with("loki.url "), "{m}");
                    assert!(!m.contains("pw") && !m.contains("org=1"), "{m}");
                }
                Err(e) => panic!("{bad}: {e}"),
                Ok(_) => panic!("{bad}: accepted"),
            }
        }
    }

    #[test]
    fn section_from_server_yaml() {
        let read = LokiSection::from_server_yaml;
        assert_eq!(
            read("loki:\n  url: http://loki:3100/\n").unwrap(),
            Some(section("http://loki:3100"))
        );
        // Absent, empty, comment-only: disabled.
        assert_eq!(read("").unwrap(), None);
        assert_eq!(read("# nothing\n").unwrap(), None);
        assert_eq!(read("default:\n  require_reason: true\n").unwrap(), None);
        // Every other key is the server's to validate, the CLI ignores it.
        assert_eq!(
            read(
                "default:\n  require_reason: true\nsomething_new: [1, 2]\n\
                 loki:\n  url: http://loki:3100\n"
            )
            .unwrap(),
            Some(section("http://loki:3100"))
        );
        // The section itself is strict.
        for bad in [
            "loki: {}\n",
            "loki:\n  url: http://loki:3100\n  token: x\n",
            "loki:\n  url: http://u:pw@loki:3100\n",
            "loki:\n  url: gopher://loki\n",
            "loki: http://u:pw@loki:3100\n",
            "loki:\n  url: [http://u:pw@loki:3100]\n",
            "loki:\n  url: ''\n",
        ] {
            let e = read(bad).expect_err(bad);
            assert!(matches!(e, SectionError::Yaml(_)), "{bad}: {e:?}");
            assert!(!e.to_string().contains("pw"), "{e}");
        }
    }

    // ── YAML characterization of the section reader ──────────────────────────

    #[test]
    fn section_null_or_empty_loki_is_disabled() {
        let read = LokiSection::from_server_yaml;
        for text in ["loki:\n", "loki: ~\n", "loki: null\n", "---\n", "{}\n"] {
            assert_eq!(read(text).unwrap(), None, "{text:?}");
        }
    }

    #[test]
    fn section_that_is_not_a_mapping_is_refused_by_rule_not_by_value() {
        let read = LokiSection::from_server_yaml;
        for (text, secret) in [
            ("loki: http://u:SECRETPW@loki:3100\n", "SECRETPW"),
            ("loki: SECRETPW\n", "SECRETPW"),
            ("loki: [SECRETPW]\n", "SECRETPW"),
            ("loki: 12345\n", "12345"),
            ("loki: true\n", "true"),
            ("loki: 'SECRETPW'\n", "SECRETPW"),
        ] {
            let e = read(text).expect_err(text);
            assert!(matches!(e, SectionError::Yaml(_)), "{text}: {e:?}");
            let m = e.to_string();
            assert!(m.contains("must be a mapping"), "{text}: {m}");
            assert!(!m.contains(secret), "{text}: {m}");
        }
    }

    #[test]
    fn section_names_an_unknown_or_missing_field_and_never_a_value() {
        let read = LokiSection::from_server_yaml;
        let e = read("loki:\n  url: http://loki:3100\n  tokn: SECRETPW\n").unwrap_err();
        let m = e.to_string();
        assert!(m.contains("unknown field"), "{m}");
        assert!(m.contains("tokn"), "{m}");
        assert!(!m.contains("SECRETPW") && !m.contains("loki:3100"), "{m}");

        let e = read("loki:\n  other: SECRETPW\n").unwrap_err();
        assert!(e.to_string().contains("unknown field"), "{e}");

        let e = read("loki: {}\n").unwrap_err();
        assert!(e.to_string().contains("missing field"), "{e}");
    }

    #[test]
    fn section_url_of_the_wrong_type_is_refused_without_echoing_a_value() {
        let read = LokiSection::from_server_yaml;
        for text in [
            "loki:\n  url: 12345\n",
            "loki:\n  url: true\n",
            "loki:\n  url: ~\n",
            "loki:\n  url:\n",
            "loki:\n  url: {a: SECRETPW}\n",
            "loki:\n  url: [SECRETPW]\n",
        ] {
            let e = read(text).expect_err(text);
            assert!(matches!(e, SectionError::Yaml(_)), "{text}: {e:?}");
            assert!(!e.to_string().contains("SECRETPW"), "{text}: {e}");
        }
    }

    #[test]
    fn section_url_is_read_from_every_scalar_style() {
        let read = LokiSection::from_server_yaml;
        for text in [
            "loki:\n  url: http://loki:3100\n",
            "loki:\n  url: 'http://loki:3100'\n",
            "loki:\n  url: \"http://loki:3100\"\n",
            "loki:\n  url: >-\n    http://loki:3100\n",
            "loki: {url: http://loki:3100}\n",
            "{\"loki\": {\"url\": \"http://loki:3100\"}}\n",
        ] {
            assert_eq!(
                read(text).unwrap(),
                Some(section("http://loki:3100")),
                "{text:?}"
            );
        }
    }

    #[test]
    fn section_text_that_is_not_a_mapping_at_the_root_is_refused() {
        let read = LokiSection::from_server_yaml;
        // characterized: a list or a scalar document is not a `LokiOnly`.
        // A syntax error is the duplicate-key pre-pass's refusal, a `Yaml` error too.
        for text in ["- a\n- b\n", "just a string\n", "42\n", "[\n"] {
            let e = read(text).expect_err(text);
            assert!(matches!(e, SectionError::Yaml(_)), "{text}: {e:?}");
        }
    }

    #[test]
    fn section_ignores_other_keys_of_any_type_and_tags() {
        let read = LokiSection::from_server_yaml;
        assert_eq!(
            read(
                "x: !custom 1\ny: 18446744073709551615\nz: 0x1F\nloki:\n  url: http://loki:3100\n"
            )
            .unwrap(),
            Some(section("http://loki:3100"))
        );
    }

    #[test]
    fn section_a_merge_key_is_refused() {
        // characterized: `<<` with an inline mapping holds no anchor or alias, so
        // it passes the guard.
        // characterized: server.yaml is read as a configuration file, where a merge
        // key is refused as such.
        let e =
            LokiSection::from_server_yaml("loki:\n  <<: {url: http://loki:3100}\n").unwrap_err();
        assert!(e.to_string().contains("merge key"), "{e}");
    }

    /// A repeated `loki:` key is refused as a duplicate, exactly as the
    /// server's `PolicyConfig::from_yaml` refuses it.
    #[test]
    fn section_refuses_a_duplicate_loki_key() {
        let e = LokiSection::from_server_yaml(
            "loki:\n  url: http://a:3100\nloki:\n  url: http://b:3100\n",
        )
        .expect_err("duplicate");
        // An identical repeated key is refused by the YAML parser itself, a key
        // repeated across scalar types by the duplicate-key pre-pass; either
        // way the file is refused, as the server refuses it.
        assert!(
            matches!(e, SectionError::DuplicateKey(_) | SectionError::Yaml(_)),
            "{e:?}"
        );
    }

    /// An anchor or alias anywhere in the file is refused as the server
    /// refuses it, before any other check.
    #[test]
    fn section_refuses_an_anchor_or_alias() {
        for text in [
            "loki: &a\n  url: http://loki:3100\n",
            "base: &b {url: http://loki:3100}\nloki: *b\n",
        ] {
            let e = LokiSection::from_server_yaml(text).expect_err(text);
            assert!(matches!(e, SectionError::Anchor(_)), "{text}: {e:?}");
        }
    }

    #[test]
    fn section_load_reads_the_file_or_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.yaml");
        assert_eq!(LokiSection::load(&path).unwrap(), None, "absent");
        std::fs::write(&path, "loki:\n  url: http://loki:3100\nother: 1\n").unwrap();
        assert_eq!(
            LokiSection::load(&path).unwrap(),
            Some(section("http://loki:3100"))
        );
        assert!(matches!(
            LokiSection::load(dir.path()),
            Err(SectionError::Io { .. })
        ));
    }

    #[test]
    fn the_url_variable_draws_a_warning_only_when_set() {
        assert!(ignored_url_var_warning(|_| None).is_none());
        assert!(ignored_url_var_warning(|_| Some(" ".into())).is_none());
        let w = ignored_url_var_warning(|v| (v == IGNORED_URL_VAR).then(|| "http://x".into()))
            .expect("warned");
        assert!(w.contains("LOKI_URL") && w.contains("loki.url"), "{w}");
        assert!(w.contains("server.yaml"), "{w}");
        assert!(!w.contains("http://x"), "{w}");
    }

    // ── Queries against the fake ─────────────────────────────────────────────

    fn window(limit: u32, direction: Direction) -> LokiQuery {
        LokiQuery::parse(
            &cfg(),
            &container(),
            &LokiArgs {
                since: Some("1h"),
                direction,
                ..args(limit)
            },
            now(),
        )
        .unwrap()
    }

    fn t(sec_ago: i128) -> i128 {
        now_ns() - sec_ago * S
    }

    #[tokio::test]
    async fn sends_the_query_and_bearer_token() {
        let fake = FakeLoki::start().await;
        fake.require_token(TOKEN);
        fake.push(&[("container", "jellyfin")], &[(t(10), "hello")]);
        let q = window(5, Direction::Newest);
        let out = fake.loki().query(&q).await.unwrap();
        assert_eq!(out.lines, ["hello"]);
        let reqs = fake.requests();
        assert_eq!(reqs.len(), 1);
        let r = &reqs[0];
        assert_eq!(r.authorization.as_deref(), Some("Bearer loki-test-token"));
        assert_eq!(r.params["query"], q.logql());
        assert_eq!(r.params["start"], q.start_ns().to_string());
        assert_eq!(r.params["end"], q.end_ns().to_string());
        // One more than the limit, to tell "exactly the limit" from "more".
        assert_eq!(q.limit(), 5);
        assert_eq!(r.params["limit"], "6");
        assert_eq!(r.params["direction"], "backward");

        // Without a token: no Authorization header at all.
        let err = fake.loki_with_token(None).query(&q).await.unwrap_err();
        assert!(fake.requests()[1].authorization.is_none());
        assert!(
            matches!(
                err,
                HlError::Loki {
                    kind: LokiErrorKind::Unauthorized,
                    status: Some(401),
                    ..
                }
            ),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn streams_merge_oldest_first_and_limit_keeps_the_newest() {
        let fake = FakeLoki::start().await;
        fake.push(
            &[("stream", "stdout")],
            &[(t(50), "out-50"), (t(30), "out-30"), (t(10), "out-10")],
        );
        fake.push(
            &[("stream", "stderr")],
            &[(t(40), "err-40"), (t(20), "err-20  \r\n"), (t(7200), "old")],
        );
        let loki = fake.loki();

        let all = loki.query(&window(100, Direction::Newest)).await.unwrap();
        assert_eq!(
            all.lines,
            ["out-50", "err-40", "out-30", "err-20  ", "out-10"]
        );
        assert!(!all.truncated);
        assert_eq!(all.timestamps.len(), 5);
        assert_eq!(all.timestamps[4], rfc3339_nanos(t(10)).unwrap());

        let newest = loki.query(&window(2, Direction::Newest)).await.unwrap();
        assert_eq!(newest.lines, ["err-20  ", "out-10"]);
        assert!(newest.truncated);

        let oldest = loki.query(&window(2, Direction::Oldest)).await.unwrap();
        assert_eq!(oldest.lines, ["out-50", "err-40"]);
        assert!(oldest.truncated);
        assert_eq!(fake.requests()[2].params["direction"], "forward");

        // Exactly the limit in the window: everything, not truncated.
        for d in [Direction::Newest, Direction::Oldest] {
            let exact = loki.query(&window(5, d)).await.unwrap();
            assert_eq!(exact.lines.len(), 5, "{d:?}");
            assert!(!exact.truncated, "{d:?}");
        }

        // One more than the limit: the line outside the direction's end goes.
        let newest = loki.query(&window(4, Direction::Newest)).await.unwrap();
        assert_eq!(newest.lines, ["err-40", "out-30", "err-20  ", "out-10"]);
        assert!(newest.truncated);
        let oldest = loki.query(&window(4, Direction::Oldest)).await.unwrap();
        assert_eq!(oldest.lines, ["out-50", "err-40", "out-30", "err-20  "]);
        assert!(oldest.truncated);
    }

    /// A `grep` read asks Loki for `GREP_FETCH_MAX` + 1 = the per-query entry
    /// limit, which the fake enforces as a default Loki does: it succeeds,
    /// and the match is made on the fetched lines.
    #[tokio::test]
    async fn grep_fetch_stays_inside_lokis_entry_limit() {
        let fake = FakeLoki::start().await;
        fake.push(
            &[("container", "jellyfin")],
            &[(t(30), "keep one"), (t(20), "skip"), (t(10), "keep two")],
        );
        let q = LokiQuery::parse(
            &cfg(),
            &container(),
            &LokiArgs {
                since: Some("1h"),
                grep: Some("keep"),
                ..args(10)
            },
            now(),
        )
        .unwrap();
        let fetched = fake.loki().query(&q).await.unwrap();
        assert_eq!(fake.requests()[0].params["limit"], "5000");
        let out = fetched.grep("keep", q.limit(), q.direction());
        assert_eq!(out.lines, ["keep one", "keep two"]);
        assert!(!out.truncated);
    }

    /// The fake answers a request above Loki's per-query limit as Loki does,
    /// so a client that exceeded it would fail here (the bug this guards).
    #[tokio::test]
    async fn fake_refuses_a_limit_above_lokis_entry_limit() {
        let fake = FakeLoki::start().await;
        let mut c = cfg();
        c.log_tail_max = LOKI_MAX_ENTRIES + 1;
        let query = |limit, grep| {
            LokiQuery::parse(
                &c,
                &container(),
                &LokiArgs {
                    since: Some("1h"),
                    grep,
                    ..args(limit)
                },
                now(),
            )
            .unwrap()
        };
        // Even with `log_tail_max` raised above the ceiling, the limit and
        // the fetch (with or without a grep) stay one under it.
        for q in [
            query(u32::MAX, None),
            query(u32::MAX, Some("x")),
            query(10, Some("x")),
        ] {
            assert!(q.fetch_limit() <= MAX_FETCH_LIMIT);
            fake.loki().query(&q).await.unwrap();
        }
        assert!(
            fake.requests()
                .iter()
                .all(|r| r.params["limit"].parse::<u32>().unwrap() <= LOKI_MAX_ENTRIES)
        );
        // The fake itself refuses one more, as a default Loki does.
        let resp = reqwest::Client::new()
            .get(format!("{}{QUERY_RANGE_PATH}", fake.base))
            .query(&[("query", "{job=\"docker\"}"), ("limit", "5001")])
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 400);
        let body = resp.text().await.unwrap();
        assert!(
            body.contains("max entries limit per query exceeded") && body.contains("(5001 > 5000)"),
            "{body}"
        );
    }

    /// A window holding more than `GREP_FETCH_MAX` lines is `truncated` with a
    /// `grep`: the match was made within the newest fetch cap only.
    #[tokio::test]
    async fn grep_over_a_window_larger_than_the_fetch_cap_is_truncated() {
        let fake = FakeLoki::start().await;
        let entries: Vec<(i128, String)> = (0..GREP_FETCH_MAX + 100)
            .map(|i| (now_ns() - i128::from(i) * 1_000_000, format!("line {i} x")))
            .collect();
        let borrowed: Vec<(i128, &str)> = entries.iter().map(|(t, l)| (*t, l.as_str())).collect();
        fake.push(&[("container", "jellyfin")], &borrowed);
        let q = LokiQuery::parse(
            &cfg(),
            &container(),
            &LokiArgs {
                since: Some("1h"),
                grep: Some("x"),
                ..args(10)
            },
            now(),
        )
        .unwrap();
        let fetched = fake.loki().query(&q).await.unwrap();
        assert_eq!(fetched.lines.len(), GREP_FETCH_MAX as usize);
        assert!(fetched.truncated);
        let out = fetched.grep("x", q.limit(), q.direction());
        assert_eq!(out.lines.len(), 10);
        assert!(out.truncated);
    }

    #[test]
    fn entries_with_structured_metadata_are_read() {
        let q = window(10, Direction::Oldest);
        let body = serde_json::json!({
            "status": "success",
            "data": {"resultType": "streams", "result": [
                {"stream": {}, "values": [
                    ["1", "plain"],
                    ["2", "with metadata", {"trace_id": "abc"}],
                    ["3", "two extras", {}, {"parsed": {"x": "y"}}],
                ]},
            ]},
        });
        let out = parse_response(body.to_string().as_bytes(), &q).unwrap();
        assert_eq!(out.lines, ["plain", "with metadata", "two extras"]);
        assert!(!out.truncated);

        for bad in [r#"[]"#, r#"["1"]"#, r#"[1, "x"]"#] {
            let body = format!(
                r#"{{"status":"success","data":{{"resultType":"streams","result":[{{"values":[{bad}]}}]}}}}"#
            );
            assert!(
                matches!(
                    parse_response(body.as_bytes(), &q),
                    Err(HlError::Loki {
                        kind: LokiErrorKind::BadResponse,
                        ..
                    })
                ),
                "{bad}"
            );
        }
    }

    #[tokio::test]
    async fn an_oversize_answer_is_a_bad_query() {
        let fake = FakeLoki::start().await;
        let q = window(5, Direction::Newest);
        let small = fake.loki().with_max_response_bytes(64);

        // A body over the cap: refused, with what to narrow.
        fake.set_reply(Reply::Body("x".repeat(65)));
        match small.query(&q).await.unwrap_err() {
            HlError::Loki {
                kind: LokiErrorKind::BadQuery,
                status: None,
                message,
                ..
            } => {
                assert!(message.contains("larger than 64 bytes"), "{message}");
                assert!(
                    message.contains("since/until, level or stream"),
                    "{message}"
                );
            }
            other => panic!("{other:?}"),
        }

        // Exactly the cap is read (and here, parsed).
        let body = r#"{"status":"success","data":{"resultType":"streams","result":[]}}"#;
        let exact = fake.loki().with_max_response_bytes(body.len());
        fake.set_reply(Reply::Body(body.into()));
        assert!(exact.query(&q).await.unwrap().lines.is_empty());

        // An error body over the cap still gives its (cut) message.
        fake.set_reply(Reply::Status(400, "e".repeat(100)));
        match small.query(&q).await.unwrap_err() {
            HlError::Loki {
                kind: LokiErrorKind::BadQuery,
                status: Some(400),
                message,
                ..
            } => assert_eq!(message, "e".repeat(64)),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn equal_timestamps_keep_each_streams_order() {
        let q = window(10, Direction::Newest);
        // Backward: Loki lists each stream newest first.
        let body = serde_json::json!({
            "status": "success",
            "data": {"resultType": "streams", "result": [
                {"stream": {}, "values": [["5", "a-second"], ["5", "a-first"], ["1", "a-old"]]},
                {"stream": {}, "values": [["3", "b"]]},
            ]},
        });
        let out = parse_response(body.to_string().as_bytes(), &q).unwrap();
        assert_eq!(out.lines, ["a-old", "b", "a-first", "a-second"]);
    }

    #[tokio::test]
    async fn every_error_maps_to_its_kind() {
        let fake = FakeLoki::start().await;
        let loki = fake.loki();
        let q = window(5, Direction::Newest);
        for (code, body, kind) in [
            (401, "no org id", LokiErrorKind::Unauthorized),
            (403, "forbidden", LokiErrorKind::Unauthorized),
            (404, "404 page not found", LokiErrorKind::NotFound),
            (
                429,
                "too many outstanding requests",
                LokiErrorKind::RateLimited,
            ),
            (400, "parse error at line 1, col 2", LokiErrorKind::BadQuery),
            (413, "too large", LokiErrorKind::BadQuery),
            (422, "unprocessable", LokiErrorKind::BadQuery),
            (500, "internal", LokiErrorKind::Server),
            (503, "unavailable", LokiErrorKind::Server),
            (302, "", LokiErrorKind::BadResponse),
        ] {
            fake.set_reply(Reply::Status(code, body.to_string()));
            let err = loki.query(&q).await.unwrap_err();
            match &err {
                HlError::Loki {
                    kind: k,
                    status,
                    message,
                    ..
                } => {
                    assert_eq!(*k, kind, "{code}");
                    assert_eq!(*status, Some(code));
                    assert_eq!(message, body);
                }
                other => panic!("{code}: {other:?}"),
            }
            let env = crate::error::envelope(&err);
            assert_eq!(env["error"], "loki");
            assert_eq!(env["kind"], kind.as_str());
            assert_eq!(env["status"], code);
            assert!(!env.to_string().contains(&fake.base), "{env}");
        }

        // A long message is cut to 512 bytes, on a character boundary.
        fake.set_reply(Reply::Status(400, "\u{e9}".repeat(400)));
        match loki.query(&q).await.unwrap_err() {
            HlError::Loki { message, .. } => {
                assert_eq!(message.len(), 512);
                assert!(message.chars().all(|c| c == '\u{e9}'));
            }
            other => panic!("{other:?}"),
        }
        // A JSON error body gives its message.
        fake.set_reply(Reply::Status(
            400,
            r#"{"status":"error","error":"bad selector"}"#.into(),
        ));
        assert!(matches!(
            loki.query(&q).await.unwrap_err(),
            HlError::Loki { message, .. } if message == "bad selector"
        ));

        for body in [
            "garbage",
            r#"{"status":"error","error":"boom"}"#,
            r#"{"status":"success"}"#,
            r#"{"status":"success","data":{"resultType":"matrix","result":[]}}"#,
            r#"{"status":"success","data":{"resultType":"streams","result":[{"values":[["x1","l"]]}]}}"#,
            r#"{"status":"success","data":{"resultType":"streams","result":[{"values":[["99999999999999999999999","l"]]}]}}"#,
        ] {
            fake.set_reply(Reply::Body(body.into()));
            let err = loki.query(&q).await.unwrap_err();
            assert!(
                matches!(
                    err,
                    HlError::Loki {
                        kind: LokiErrorKind::BadResponse,
                        status: None,
                        ..
                    }
                ),
                "{body}: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_timeout_is_unreachable() {
        let fake = FakeLoki::start().await;
        fake.set_reply(Reply::Delay(Duration::from_secs(10)));
        let loki = match Loki::from_parts(Some(fake.base.clone()), None, Duration::from_millis(200))
            .unwrap()
        {
            Setup::Enabled(l) => l,
            Setup::Disabled => panic!("disabled"),
        };
        let err = loki.query(&window(1, Direction::Newest)).await.unwrap_err();
        assert!(
            matches!(&err, HlError::Unreachable { node, .. } if node == UNREACHABLE_NODE),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn connect_refused_is_unreachable_without_the_url() {
        let refused = fake::refused_base();
        let base = refused.base();
        let err = fake::client(&base, Some("s3cret"))
            .query(&window(1, Direction::Newest))
            .await
            .unwrap_err();
        match &err {
            HlError::Unreachable { node, message, .. } => {
                assert_eq!(node, UNREACHABLE_NODE);
                assert!(!message.contains(&base), "{message}");
                assert!(!message.contains("s3cret"), "{message}");
            }
            other => panic!("{other:?}"),
        }
        let env = crate::error::envelope(&err).to_string();
        assert!(!env.contains(&base) && !env.contains("127.0.0.1"), "{env}");
    }
}
