// SPDX-License-Identifier: MIT OR Apache-2.0

//! Content streams: open, append, read-back, continuation handling, and release
//! (`stream.go` parity).

use std::collections::{HashMap, HashSet};
use std::io::{self, Read};
use std::sync::Mutex;

use sha2::{Digest as _, Sha256};

use crate::body::{BodyStateKind, PublicationLease};
use crate::canon;
use crate::error::{DamagedTailKind, Error, IoClass};
use crate::instant::{format_instant, parse_instant, Instant};
use crate::journal::{self, pin_node, State};
use crate::shape;
use crate::store::{
    create_stream_journal, hex_encode, map_jfile_err, read_file_verified, stream_dir, stream_hash,
    stream_journal_file, valid_digest, valid_stream_id, Pin, Store, StoreInner,
};
use crate::wire::{self, Kind, Member, Node, MAX_SAFE_INTEGER};

const MAX_JOURNAL_BYTES: i64 = 64 << 20;

/// A stream's revision policy, fixed when the stream is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    /// Each record has exactly one revision.
    SingleRevision,
    /// Records may be revised; each revision supersedes the previous one.
    Revisioned,
}

impl Mode {
    /// The contract spelling of the mode.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SingleRevision => "single_revision",
            Self::Revisioned => "revisioned",
        }
    }

    pub(crate) fn parse(s: &str) -> Option<Self> {
        match s {
            "single_revision" => Some(Self::SingleRevision),
            "revisioned" => Some(Self::Revisioned),
            _ => None,
        }
    }
}

/// Binds a continuation stream to a specific source stream cut.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Continues {
    /// Capability of the source (`contract: durable-record/v1`).
    pub capability: String,
    /// Source stream identifier.
    pub stream: String,
    /// Sequence number of the source cut.
    pub cut_seq: u64,
    /// JCS SHA-256 digest of the source journal through the cut.
    pub cut_digest: String,
}

/// Identifies a record revision in a continuation's source stream.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SourcePin {
    /// Capability of the source stream.
    pub capability: String,
    /// The source revision.
    pub pin: Pin,
}

/// A content write (append or revise) on a [`Stream`].
#[derive(Debug, Clone, Default)]
pub struct Write {
    /// Raw JSON of the `durable-record/v1` record document.
    pub record: Vec<u8>,
    /// The caller's idempotency key (1 to 256 code points).
    pub idempotency_key: String,
    /// Publication lease for the record's external body, if any.
    pub lease: Option<PublicationLease>,
    /// For a continuation write that re-records source content, the exact
    /// source revision.
    pub imported_from: Option<SourcePin>,
}

/// The contract outcome of a content write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WriteOutcome {
    /// A first revision was appended.
    Appended,
    /// A later revision was appended.
    Revised,
    /// The presented revision does not extend the current head.
    RevisionConflict,
    /// The idempotency key is live for a different operation.
    IdempotencyConflict,
    /// A revision above 1 names a record with no head.
    NoHead,
    /// A revision above 1 on a single-revision stream.
    ModeViolation,
    /// The record's external body is not available.
    BodyUnverified,
    /// The record is retired.
    RetiredRecord,
}

impl WriteOutcome {
    /// The contract spelling of the outcome.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Appended => "appended",
            Self::Revised => "revised",
            Self::RevisionConflict => "revision_conflict",
            Self::IdempotencyConflict => "idempotency_conflict",
            Self::NoHead => "no_head",
            Self::ModeViolation => "mode_violation",
            Self::BodyUnverified => "body_unverified",
            Self::RetiredRecord => "retired_record",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "appended" => Self::Appended,
            "revised" => Self::Revised,
            "revision_conflict" => Self::RevisionConflict,
            "idempotency_conflict" => Self::IdempotencyConflict,
            "no_head" => Self::NoHead,
            "mode_violation" => Self::ModeViolation,
            "body_unverified" => Self::BodyUnverified,
            "retired_record" => Self::RetiredRecord,
            _ => return None,
        })
    }
}

/// The `durable-record/v1` write receipt returned by [`Stream::append`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Receipt {
    /// Stream identifier.
    pub stream: String,
    /// The write's idempotency key.
    pub idempotency_key: String,
    /// Contract outcome.
    pub outcome: WriteOutcome,
    /// Journal sequence number of the accepted entry.
    pub seq: Option<u64>,
    /// The accepted revision.
    pub pin: Option<Pin>,
    /// Body verification status (`verified`) for a record with a body.
    pub body_status: Option<String>,
    /// The stream's declared failure model.
    pub failure_model: Option<String>,
    /// The current head, on a revision conflict.
    pub current: Option<Pin>,
}

/// The `durable-record/v1` reconciliation result.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Reconciliation {
    /// `found` or `unknown`.
    pub result: String,
    /// Why the result is `unknown` (`coverage_unprovable`).
    pub reason: Option<String>,
    /// Stream identifier.
    pub stream: String,
    /// The key looked up.
    pub idempotency_key: String,
    /// The caller's attempt instant.
    pub attempted_at: String,
    /// The stored receipt (canonical JSON), when found.
    pub receipt: Option<Vec<u8>>,
}

/// The closed vocabulary of retirement reasons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RetireReason {
    /// A newer record replaces this one.
    Superseded,
    /// The producer withdrew the record.
    Withdrawn,
    /// The retention policy ended the record.
    Retention,
    /// An operator retired the record.
    Operator,
}

impl RetireReason {
    /// The contract spelling of the reason.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Superseded => "superseded",
            Self::Withdrawn => "withdrawn",
            Self::Retention => "retention",
            Self::Operator => "operator",
        }
    }
}

/// The outcome of [`Stream::retire`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RetireOutcome {
    /// A retired entry was appended (or a keyed retirement was replayed).
    Retired,
    /// An unkeyed retirement found the record already retired.
    AlreadyRetired,
    /// An unkeyed retirement found no record with that id.
    NoRecord,
    /// A keyed retirement found no record with that id.
    TargetNotFound,
    /// The idempotency key is live for a different operation.
    IdempotencyConflict,
}

impl RetireOutcome {
    /// The contract spelling of the outcome.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Retired => "retired",
            Self::AlreadyRetired => "already_retired",
            Self::NoRecord => "no_record",
            Self::TargetNotFound => "target_not_found",
            Self::IdempotencyConflict => "idempotency_conflict",
        }
    }
}

/// The result of [`Stream::retire`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RetireResult {
    /// The outcome.
    pub outcome: RetireOutcome,
    /// Sequence number of the retired entry.
    pub seq: Option<u64>,
    /// Decision time of the retired entry.
    pub at: Option<String>,
    /// The `durable-record/v1` receipt (JSON) of a keyed retirement.
    pub receipt: Option<Vec<u8>>,
}

/// A tombstone or restore request on a [`Stream`].
#[derive(Debug, Clone, Default)]
pub struct ProtectionRequest {
    /// Raw JSON of the `durable-record/v1` protection request.
    pub raw: Vec<u8>,
}

/// The result of [`Stream::protect`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProtectionReceipt {
    /// `tombstoned`, `untombstoned` or `rejected`.
    pub outcome: String,
    /// Sequence number of the accepted entry.
    pub seq: Option<u64>,
    /// Decision time of the accepted entry.
    pub at: Option<String>,
    /// The refusal reason, when `outcome` is `rejected`.
    pub reason: Option<String>,
    /// The `durable-record/v1` receipt (JSON).
    pub raw: Vec<u8>,
}

/// The latest revision of a record on a stream.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HeadInfo {
    /// The head revision.
    pub pin: Pin,
    /// Whether the record is retired.
    pub retired: bool,
    /// For a continuation stream record imported from a source stream, the
    /// exact source revision.
    pub imported_from: Option<SourcePin>,
}

/// Redacted metadata of one record revision.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RevisionView {
    /// The revision.
    pub pin: Pin,
    /// The revision it supersedes.
    pub supersedes: Option<Pin>,
    /// The record's payload contract.
    pub payload_contract: String,
    /// Whether the record references an external body.
    pub has_body: bool,
    /// Whether the record is retired.
    pub retired: bool,
    /// Journal instant of the revision.
    pub at: String,
    /// For an imported continuation revision, the exact source revision.
    pub imported_from: Option<SourcePin>,
}

/// The purpose of a [`Stream::release`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsePurpose {
    /// Serve current content; retired records are excluded.
    Serve,
    /// Export content; retired records are included.
    Export,
    /// Reuse content.
    Reuse,
}

impl UsePurpose {
    fn as_str(self) -> &'static str {
        match self {
            Self::Serve => "serve",
            Self::Export => "export",
            Self::Reuse => "reuse",
        }
    }
}

/// Whether external body bytes are required and delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UseClosure {
    /// Deliver record and body frames; every referenced body is required.
    #[default]
    FullContent,
    /// Deliver record frames only.
    MetadataOnly,
}

impl UseClosure {
    fn as_str(self) -> &'static str {
        match self {
            Self::FullContent => "full_content",
            Self::MetadataOnly => "metadata_only",
        }
    }
}

/// A release request evaluated at the current cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UseRequest {
    /// Purpose of the release.
    pub purpose: UsePurpose,
    /// Exact revision pins to release, for any purpose. Every selected pin
    /// is evaluated: if one is not eligible (a held revision for any purpose,
    /// or a retired record's revision for [`UsePurpose::Serve`]), the whole
    /// release is refused with `protected_use` and no frame is delivered.
    ///
    /// An empty selection releases every eligible revision at the cut: for
    /// `Serve`, unretired and unheld revisions; for `Export` and `Reuse`,
    /// unheld revisions. Revisions not released are reported in
    /// [`ReleaseResult::omitted`].
    pub selection: Vec<Pin>,
    /// Body closure.
    pub closure: UseClosure,
}

/// Outcome of [`Stream::release`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReleaseOutcome {
    /// Every frame was delivered.
    Released,
    /// Delivery stopped between frames.
    Partial,
    /// A frame's delivery is uncertain.
    Uncertain,
    /// The release was refused.
    Refused,
}

/// Result of [`Stream::release`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReleaseResult {
    /// Outcome.
    pub outcome: ReleaseOutcome,
    /// Contract refusal reason when refused.
    pub refusal_reason: Option<String>,
    /// The cut the release was evaluated at.
    pub cut: u64,
    /// The released selection, in frame order.
    pub selection: Vec<Pin>,
    /// Frames delivered.
    pub frames_completed: usize,
    /// Index of the frame whose delivery is uncertain.
    pub frame_in_flight: Option<usize>,
    /// The pin of the last fully delivered frame.
    pub released_through_pin: Option<Pin>,
    /// Revisions not selected.
    pub omitted: Vec<Pin>,
    /// [`Error::SinkError`] when a sink callback returned an error. Delivery
    /// stopped there: the outcome is `Uncertain`, `frame_in_flight` names the
    /// failed frame, and the progress fields describe the frames delivered
    /// before it. The callback error's text is not disclosed.
    pub sink_error: Option<Error>,
}

/// Kind of a released frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FrameKind {
    /// Canonical record bytes.
    Record,
    /// External body bytes.
    Body,
}

/// Describes one frame delivered to a [`ReleaseSink`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FrameHeader {
    /// Frame index.
    pub index: usize,
    /// The revision the frame belongs to.
    pub pin: Pin,
    /// Frame kind.
    pub kind: FrameKind,
    /// Frame length in bytes.
    pub length: u64,
    /// `sha256:<hex>` of the frame bytes.
    pub digest: String,
}

/// Receives frames during [`Stream::release`] while the store lock is held.
/// The reader is revoked when `frame` returns; calling back into the store
/// from `frame` fails with [`Error::SinkReentered`].
pub trait ReleaseSink {
    /// Consumes one frame.
    fn frame(&mut self, header: &FrameHeader, reader: &mut FrameReader<'_>) -> Result<(), Error>;
}

/// Reader over one released frame; it hashes what it delivers.
pub struct FrameReader<'a> {
    data: &'a [u8],
    pos: usize,
    hasher: Sha256,
}

impl Read for FrameReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(self.data.len() - self.pos);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.hasher.update(&buf[..n]);
        self.pos += n;
        Ok(n)
    }
}

/// A handle to one content stream inside a [`Store`].
pub struct Stream<'s> {
    pub(crate) store: &'s Store,
    pub(crate) id: String,
    mode: Mode,
}

impl<'s> Stream<'s> {
    pub(crate) fn from_store(store: &'s Store, id: String, mode: Mode) -> Self {
        Self { store, id, mode }
    }
}

impl std::fmt::Debug for Stream<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stream")
            .field("id", &self.id)
            .field("mode", &self.mode)
            .finish()
    }
}

/// An owned handle to one content stream inside a [`Store`].
///
/// Unlike [`Stream`], `OwnedStream` holds a shared reference to the underlying
/// store (`Arc`) rather than borrowing [`Store`] by lifetime, so a caller can
/// hold both in one struct or drop [`Store`] while keeping `OwnedStream` open.
///
/// Advisory store locks are acquired per operation and released before each
/// operation returns; the confined root directory handle is released when the
/// last [`Store`] or `OwnedStream` handle drops. Calling [`Store::close`] marks
/// the shared store closed so subsequent operations on both [`Store`] and any
/// `OwnedStream` return [`Error::Closed`].
#[derive(Clone)]
pub struct OwnedStream {
    store: Store,
    id: String,
    mode: Mode,
}

impl std::fmt::Debug for OwnedStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnedStream")
            .field("id", &self.id)
            .field("mode", &self.mode)
            .finish()
    }
}

pub(crate) struct Replayed {
    pub(crate) st: State,
    pub(crate) jpath: String,
    pub(crate) sdir: String,
    pub(crate) raw: Vec<u8>,
    pub(crate) last_seq: i64,
    pub(crate) last_at: Option<Instant>,
    pub(crate) mode: Option<Mode>,
    pub(crate) continues: Option<Continues>,
    pub(crate) sealed: bool,
}

fn reject_reason(r: &wire::Reject) -> String {
    r.reason.to_owned()
}

fn valid_wire_string(s: &str, min: usize, max: usize) -> bool {
    let n = s.chars().count();
    n >= min && n <= max
}

pub(crate) fn valid_record_id(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'-'))
}

fn digest_hex(d: &str) -> &str {
    d.strip_prefix("sha256:").unwrap_or(d)
}

fn m(name: &str, value: Node) -> Member {
    Member {
        name: name.to_owned(),
        value,
    }
}

fn s(v: &str) -> Node {
    Node::string(v)
}

fn str_at<'a>(n: &'a Node, name: &str) -> &'a str {
    n.get(name).map_or("", |v| v.str_val.as_str())
}

fn int_at(n: &Node, name: &str) -> i64 {
    n.get(name).map_or(0, |v| v.int_val)
}

fn to_pin(p: &journal::Pin) -> Pin {
    Pin {
        stream: p.stream.clone(),
        record_id: p.record_id.clone(),
        revision: u64::try_from(p.revision).unwrap_or(0),
        digest: p.digest.clone(),
    }
}

fn pin_from_wire(n: Option<&Node>) -> Option<Pin> {
    let n = n?;
    Some(Pin {
        stream: str_at(n, "stream").to_owned(),
        record_id: str_at(n, "record_id").to_owned(),
        revision: u64::try_from(int_at(n, "revision")).ok()?,
        digest: str_at(n, "digest").to_owned(),
    })
}

fn receipt_from_node(n: &Node) -> Result<Receipt, Error> {
    let outcome = WriteOutcome::parse(str_at(n, "outcome"))
        .ok_or_else(|| Error::schema("write receipt outcome"))?;
    let opt = |k: &str| n.get(k).map(|v| v.str_val.clone());
    Ok(Receipt {
        stream: str_at(n, "stream").to_owned(),
        idempotency_key: str_at(n, "idempotency_key").to_owned(),
        outcome,
        seq: n.get("seq").and_then(|v| u64::try_from(v.int_val).ok()),
        pin: pin_from_wire(n.get("pin")),
        body_status: opt("body_status"),
        failure_model: opt("failure_model"),
        current: pin_from_wire(n.get("current")),
    })
}

fn pub_pin_node(p: &Pin) -> Node {
    Node::object(vec![
        m("stream", s(&p.stream)),
        m("record_id", s(&p.record_id)),
        m("revision", Node::uint(p.revision)),
        m("digest", s(&p.digest)),
    ])
}

fn receipt_to_node(r: &Receipt) -> Node {
    let mut f = vec![
        m("v", Node::int(1)),
        m("kind", s("receipt")),
        m("stream", s(&r.stream)),
        m("idempotency_key", s(&r.idempotency_key)),
        m("outcome", s(r.outcome.as_str())),
    ];
    if let Some(seq) = r.seq.filter(|v| *v != 0) {
        f.push(m("seq", Node::uint(seq)));
    }
    if let Some(p) = &r.pin {
        f.push(m("pin", pub_pin_node(p)));
    }
    if let Some(b) = r.body_status.as_deref().filter(|b| !b.is_empty()) {
        f.push(m("body_status", s(b)));
    }
    if let Some(fm) = r.failure_model.as_deref().filter(|b| !b.is_empty()) {
        f.push(m("failure_model", s(fm)));
    }
    if let Some(p) = &r.current {
        f.push(m("current", pub_pin_node(p)));
    }
    Node::object(f)
}

fn simple_receipt(stream: &str, key: &str, outcome: WriteOutcome) -> Receipt {
    Receipt {
        stream: stream.to_owned(),
        idempotency_key: key.to_owned(),
        outcome,
        seq: None,
        pin: None,
        body_status: None,
        failure_model: None,
        current: None,
    }
}

/// The decision time of journal entry `seq` (1-based).
fn entry_at(st: &State, seq: i64) -> String {
    usize::try_from(seq - 1)
        .ok()
        .and_then(|i| st.journal().get(i))
        .map(|e| str_at(e, "at").to_owned())
        .unwrap_or_default()
}

fn entry_head(seq: i64, stream: &str, typ: &str, at: &str) -> Vec<Member> {
    vec![
        m("v", Node::int(1)),
        m("seq", Node::int(seq)),
        m("group", Node::int(seq)),
        m("group_size", Node::int(1)),
        m("stream", s(stream)),
        m("type", s(typ)),
        m("at", s(at)),
    ]
}

/// Splits `raw` into entries up to the last complete atomic group, reporting
/// a torn final line or an incomplete final group as damage.
fn parse_stream_prefix(raw: &[u8]) -> Result<(Vec<Node>, Option<Error>), Error> {
    if raw.is_empty() {
        return Err(Error::journal_invalid("empty"));
    }
    if raw.contains(&b'\r') {
        return Err(Error::journal_invalid(wire::REASON_INGEST));
    }
    let mut nodes = Vec::new();
    let (mut offset, mut last_cut_seq, mut last_cut_off) = (0i64, 0u64, 0i64);
    let (mut group_start, mut group_size, mut open) = (0i64, 0i64, false);
    let total = i64::try_from(raw.len()).unwrap_or(i64::MAX);
    let damaged = |kind, seq, off: i64| Error::DamagedTail {
        kind,
        last_cut_seq: seq,
        last_cut_offset: off,
        damaged_bytes_count: total - off,
    };
    let mut rest = raw;
    while !rest.is_empty() {
        let Some(nl) = rest.iter().position(|&b| b == b'\n') else {
            return Ok((
                nodes,
                Some(damaged(
                    DamagedTailKind::TornLine,
                    last_cut_seq,
                    last_cut_off,
                )),
            ));
        };
        let line = &rest[..nl];
        rest = &rest[nl + 1..];
        let n = match wire::ingest(line, wire::KIND_JOURNAL_ENTRY) {
            Ok(n) => n,
            Err(_) if rest.is_empty() => {
                return Ok((
                    nodes,
                    Some(damaged(
                        DamagedTailKind::TornLine,
                        last_cut_seq,
                        last_cut_off,
                    )),
                ));
            }
            Err(r) => return Err(Error::journal_invalid(reject_reason(&r))),
        };
        let ints = ["seq", "group", "group_size"]
            .map(|k| n.get(k).filter(|v| v.is_int).map(|v| v.int_val));
        let [Some(seq), Some(grp), Some(sz)] = ints else {
            return Err(Error::journal_invalid(shape::REASON_SHAPE));
        };
        if !open || seq == grp {
            group_start = grp;
            group_size = sz;
            open = true;
        }
        nodes.push(n);
        offset += i64::try_from(nl + 1).unwrap_or(i64::MAX);
        if seq - group_start + 1 == group_size {
            last_cut_seq = u64::try_from(seq).unwrap_or(0);
            last_cut_off = offset;
            open = false;
        }
    }
    if open {
        return Ok((
            nodes,
            Some(damaged(
                DamagedTailKind::IncompleteGroup,
                last_cut_seq,
                last_cut_off,
            )),
        ));
    }
    Ok((nodes, None))
}

impl Store {
    /// Opens or creates the content stream `id` in `mode`. When `continues` is
    /// `Some`, binds the stream as a continuation of the named source cut. The
    /// designated body-removal stream is refused.
    pub fn open_stream(
        &self,
        id: &str,
        mode: Mode,
        continues: Option<Continues>,
    ) -> Result<Stream<'_>, Error> {
        self.open_stream_inner(id, mode, continues, true)
    }

    /// Opens or creates the content stream `id` in `mode`, returning an
    /// [`OwnedStream`] that keeps the store alive without borrowing `self`.
    pub fn open_stream_owned(
        &self,
        id: &str,
        mode: Mode,
        continues: Option<Continues>,
    ) -> Result<OwnedStream, Error> {
        self.open_stream_inner(id, mode, continues, true)
            .map(Stream::into_owned)
    }

    /// Opens an existing content stream `id` in `mode` without creating a
    /// stream directory, journal, or index files. Returns
    /// [`Error::StreamNotFound`] when the stream does not exist, serializes
    /// through the store's advisory lock, and refuses the designated
    /// body-removal stream with [`Error::Schema`].
    pub fn open_existing_stream(
        &self,
        id: &str,
        mode: Mode,
        continues: Option<Continues>,
    ) -> Result<Stream<'_>, Error> {
        self.open_stream_inner(id, mode, continues, false)
    }

    /// Opens an existing content stream `id` in `mode` without creating a
    /// stream directory, journal, or index files, returning an [`OwnedStream`].
    pub fn open_existing_stream_owned(
        &self,
        id: &str,
        mode: Mode,
        continues: Option<Continues>,
    ) -> Result<OwnedStream, Error> {
        self.open_stream_inner(id, mode, continues, false)
            .map(Stream::into_owned)
    }

    fn open_stream_inner(
        &self,
        id: &str,
        mode: Mode,
        continues: Option<Continues>,
        create: bool,
    ) -> Result<Stream<'_>, Error> {
        self.inner.check_reentry()?;
        if !valid_stream_id(id) {
            return Err(Error::schema("invalid stream id"));
        }
        if self.inner.closed.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(Error::Closed);
        }
        if id == self.inner.profile.runtime.body_removal_stream {
            return Err(Error::schema(format!(
                "{id} is the designated body-removal stream"
            )));
        }
        let cont_node = if let Some(c) = &continues {
            if c.capability != "contract: durable-record/v1" {
                return Err(Error::ContinuationUnsupported);
            }
            if !valid_stream_id(&c.stream)
                || c.cut_seq < 1
                || c.cut_seq > MAX_SAFE_INTEGER as u64
                || !valid_digest(&c.cut_digest)
            {
                return Err(Error::schema("invalid continues specification"));
            }
            if c.stream == id || c.stream == self.inner.profile.runtime.body_removal_stream {
                return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
            }
            Some(Node::object(vec![
                m("capability", s(&c.capability)),
                m("stream", s(&c.stream)),
                m("cut_seq", Node::uint(c.cut_seq)),
                m("cut_digest", s(&c.cut_digest)),
            ]))
        } else {
            None
        };
        self.inner.with_lock(|| {
            let sdir = stream_dir(id);
            if !self.inner.dir_exists(&sdir)? {
                if !create {
                    return Err(Error::StreamNotFound);
                }
                if let Some(c) = &continues {
                    self.inner.verify_continuation_source(id, c)?;
                }
                let now = format_instant(self.inner.clock.now());
                return create_stream_journal(
                    &self.inner.root,
                    self.inner.fso,
                    &self.inner.appender,
                    id,
                    mode.as_str(),
                    &self.inner.profile.runtime.failure_model,
                    &now,
                    cont_node,
                    false,
                );
            }
            let rep = self.inner.replay_stream_mode(id, create)?;
            if rep.mode != Some(mode) {
                return Err(Error::schema("stream mode mismatch"));
            }
            if rep.continues != continues {
                return Err(Error::schema("stream continuation mismatch"));
            }
            Ok(())
        })?;
        Ok(Stream {
            store: self,
            id: id.to_owned(),
            mode,
        })
    }
}

impl StoreInner {
    pub(crate) fn verify_continuation_source(
        &self,
        dst_id: &str,
        c: &Continues,
    ) -> Result<(), Error> {
        if !self.dir_exists(&stream_dir(&c.stream))? {
            return Err(Error::ContinuationUnsupported);
        }
        let mut st = State::new(&self.window_node())
            .map_err(|_| Error::journal_invalid(journal::REASON_CONTINUATION))?;
        st.set_profile(&self.profile_node);
        let cont_node = Node::object(vec![
            m("capability", s(&c.capability)),
            m("stream", s(&c.stream)),
            m("cut_seq", Node::uint(c.cut_seq)),
            m("cut_digest", s(&c.cut_digest)),
        ]);
        let mut seen = HashSet::new();
        seen.insert(stream_hash(dst_id));
        if !self.attach_continuation_chain(&mut st, &cont_node, &seen) {
            return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
        }
        let cut_i64 = i64::try_from(c.cut_seq)
            .map_err(|_| Error::journal_invalid(journal::REASON_CONTINUATION))?;
        let got_dig = st
            .source_cut_digest_at(cut_i64)
            .map_err(|_| Error::journal_invalid(journal::REASON_CONTINUATION))?;
        if got_dig != c.cut_digest {
            return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
        }
        Ok(())
    }

    /// Reads and validates a content stream's journal under the store lock.
    pub(crate) fn replay_stream(&self, id: &str) -> Result<Replayed, Error> {
        self.replay_stream_mode(id, !self.no_index_sync)
    }

    pub(crate) fn replay_stream_mode(
        &self,
        id: &str,
        sync_indexes: bool,
    ) -> Result<Replayed, Error> {
        let sdir = stream_dir(id);
        if self.exists(&format!("{sdir}/SEALED"))? {
            return Err(Error::StreamSealed);
        }
        if self.exists(&format!("{sdir}/reclaimed.json"))? {
            if self
                .verify_reclaimed_predecessor_dir(id, &HashSet::new())
                .is_none()
            {
                return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
            }
            return Err(Error::StreamSealed);
        }
        let jpath = stream_journal_file(id);
        let raw = match read_file_verified(&self.root, &jpath, self.fso, MAX_JOURNAL_BYTES) {
            Ok(b) => b,
            Err(Error::Io {
                class: IoClass::NotFound,
                ..
            }) => {
                if self.dir_exists(&sdir)? {
                    return Err(Error::store_invalid("stream journal missing"));
                }
                return Err(Error::Io {
                    op: "read",
                    class: IoClass::NotFound,
                    indeterminate: false,
                });
            }
            Err(e) => return Err(e),
        };
        let (nodes, damage) = parse_stream_prefix(&raw)?;
        if let Some(d) = damage {
            return Err(d);
        }
        let mut st = State::new(&self.window_node())
            .map_err(|r| Error::journal_invalid(reject_reason(&r)))?;
        st.set_profile(&self.profile_node);
        let mut mode = None;
        let mut continues = None;
        let mut last_at = None;
        for (i, node) in nodes.into_iter().enumerate() {
            shape::validate("v1/journal-entry.schema.json", &node)
                .map_err(|_| Error::journal_invalid(shape::REASON_SHAPE))?;
            if i == 0 {
                mode = node.get("mode").and_then(|v| Mode::parse(&v.str_val));
                if let Some(cn) = node.get("continues").filter(|n| n.kind == Kind::Object) {
                    let mut seen = HashSet::new();
                    seen.insert(stream_hash(id));
                    if !self.attach_continuation_chain(&mut st, cn, &seen) {
                        return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
                    }
                    let cut_seq = cn
                        .get("cut_seq")
                        .filter(|v| v.is_int)
                        .and_then(|v| u64::try_from(v.int_val).ok())
                        .unwrap_or(0);
                    continues = Some(Continues {
                        capability: str_at(cn, "capability").to_owned(),
                        stream: str_at(cn, "stream").to_owned(),
                        cut_seq,
                        cut_digest: str_at(cn, "cut_digest").to_owned(),
                    });
                }
            }
            if let Some(a) = node.get("at").filter(|a| a.kind == Kind::String) {
                last_at = parse_instant(&a.str_val).ok();
            }
            st.ingest(node)
                .map_err(|r| Error::journal_invalid(reject_reason(&r)))?;
        }
        journal::check_journal(st.journal())
            .map_err(|r| Error::journal_invalid(reject_reason(&r)))?;
        if st.stream() != id {
            return Err(Error::journal_invalid("stream_mismatch"));
        }
        let last_seq = i64::try_from(st.len()).unwrap_or(i64::MAX);
        let mut sealed = false;
        if self.exists(&format!("{sdir}/stream-seal.json"))? {
            if !self.verify_sealed_stream_state(id, &st, last_seq, &HashSet::new()) {
                return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
            }
            sealed = true;
        }
        if sync_indexes {
            self.sync_stream_indexes(&sdir, &st, &raw)?;
        }
        Ok(Replayed {
            last_seq,
            st,
            jpath,
            sdir,
            raw,
            last_at,
            mode,
            continues,
            sealed,
        })
    }

    pub(crate) fn append_line_no_index_sync(
        &self,
        rep: &mut Replayed,
        line: &[u8],
    ) -> Result<(), Error> {
        let raw_entry = line.strip_suffix(b"\n").unwrap_or(line);
        let ingested = wire::ingest(raw_entry, wire::KIND_JOURNAL_ENTRY)
            .map_err(|r| Error::schema(format!("entry wire invalid: {}", r.reason)))?;
        shape::validate("v1/journal-entry.schema.json", &ingested)
            .map_err(|_| Error::schema("entry shape invalid"))?;
        self.appender
            .append(&self.root, &rep.jpath, rep.raw.len() as u64, line, false)
            .map_err(map_jfile_err)?;
        rep.raw.extend_from_slice(line);
        rep.last_seq = i64::try_from(rep.st.len()).unwrap_or(i64::MAX);
        Ok(())
    }

    pub(crate) fn append_line(&self, rep: &mut Replayed, line: &[u8]) -> Result<(), Error> {
        self.append_line_no_index_sync(rep, line)?;
        self.sync_stream_indexes(&rep.sdir, &rep.st, &rep.raw)
            .map_err(|e| match e {
                Error::Io { op, class, .. } => Error::Io {
                    op,
                    class,
                    indeterminate: true,
                },
                _ => Error::Io {
                    op: "index",
                    class: IoClass::Other,
                    indeterminate: true,
                },
            })
    }

    fn now_micros(&self) -> Instant {
        self.clock.now()
    }
}

impl Stream<'_> {
    /// Converts this borrowed stream handle into an [`OwnedStream`] by cloning
    /// the shared store reference.
    pub fn into_owned(self) -> OwnedStream {
        OwnedStream {
            store: self.store.clone(),
            id: self.id,
            mode: self.mode,
        }
    }

    /// The stream's identifier.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The stream's revision mode.
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Writes a content record (appended or revised).
    pub fn append(&self, w: &Write) -> Result<Receipt, Error> {
        if !valid_wire_string(&w.idempotency_key, 1, 256) {
            return Err(Error::schema("idempotency key invalid"));
        }
        let rec = wire::ingest(&w.record, "record")
            .map_err(|r| Error::schema(format!("record ingest: {}", r.reason)))?;
        shape::validate("v1/record.schema.json", &rec)
            .map_err(|_| Error::schema("record shape"))?;
        if str_at(&rec, "stream") != self.id {
            return Err(Error::schema("record stream mismatch"));
        }
        let rid = str_at(&rec, "record_id").to_owned();
        let rev = int_at(&rec, "revision");
        if rev > 1
            && rec
                .get("supersedes")
                .is_none_or(|sup| int_at(sup, "revision") != rev - 1)
        {
            return Err(Error::schema("supersedes_revision"));
        }
        let rec_digest =
            canon::digest(&wire::encode(&rec)).map_err(|_| Error::schema("record digest"))?;
        let key = w.idempotency_key.as_str();
        let store = &*self.store.inner;
        let out = store.with_lock(|| {
            let mut rep = store.replay_stream(&self.id)?;
            if rep.sealed {
                return Err(Error::StreamSealed);
            }
            if rep.last_seq >= MAX_SAFE_INTEGER {
                return Err(Error::schema("stream seq exhausted"));
            }
            let now = store.now_micros();
            if rep.last_at.is_some_and(|la| now < la) {
                return Err(Error::ClockRegression);
            }
            let at = format_instant(now);
            let seq = rep.last_seq + 1;

            if let Some(live) = rep.st.live_key(key, now) {
                if live.kind != "content" || live.value != rec_digest {
                    return Ok(simple_receipt(
                        &self.id,
                        key,
                        WriteOutcome::IdempotencyConflict,
                    ));
                }
                let mut f = entry_head(seq, &self.id, "deduplicated", &at);
                f.push(m("record_id", s(&rid)));
                f.push(m("idempotency_key", s(key)));
                let entry = Node::object(f);
                rep.st
                    .ingest(entry.clone())
                    .map_err(|r| Error::journal_invalid(reject_reason(&r)))?;
                let mut line = wire::encode(&entry);
                line.push(b'\n');
                store.append_line(&mut rep, &line)?;
                return receipt_from_node(&live.receipt);
            }

            let body = rec.get("body");
            let body_hex = body.map(|b| digest_hex(str_at(b, "digest")).to_owned());
            if let (Some(b), Some(h)) = (body, &body_hex) {
                let desig = store.read_designated_state()?;
                let bst = store.eval_body_state(&desig, h, int_at(b, "length"))?;
                if bst.kind != BodyStateKind::Available {
                    return Ok(simple_receipt(&self.id, key, WriteOutcome::BodyUnverified));
                }
                if let Some(lease) = &w.lease {
                    if lease.digest != str_at(b, "digest")
                        || lease.id.is_empty()
                        || now >= lease.expires_at
                    {
                        return Err(Error::schema("invalid or expired publication lease"));
                    }
                }
            }
            if rep.st.is_retired(&rid) {
                return Ok(simple_receipt(&self.id, key, WriteOutcome::RetiredRecord));
            }
            if let Some(cont) = &rep.continues {
                let mut seen = HashSet::new();
                seen.insert(stream_hash(&self.id));
                let Some(src_retired) = store.source_retired_record_ids(&cont.stream, &seen) else {
                    return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
                };
                if src_retired.contains(&rid) {
                    return Ok(simple_receipt(&self.id, key, WriteOutcome::RetiredRecord));
                }
            }
            let head = rep.st.head_pin(&rid);
            if rev > 1 && rep.mode == Some(Mode::SingleRevision) {
                return Ok(simple_receipt(&self.id, key, WriteOutcome::ModeViolation));
            }
            if rev > 1 && head.is_none() {
                return Ok(simple_receipt(&self.id, key, WriteOutcome::NoHead));
            }
            let conflict = match (&head, rev) {
                (Some(_), 1) => true,
                (None, _) => false,
                (Some(h), _) => {
                    h.revision != rev - 1
                        || rec.get("supersedes").map(|sup| str_at(sup, "digest"))
                            != Some(h.digest.as_str())
                }
            };
            if conflict {
                let h = head.expect("conflict implies a head");
                let mut f = entry_head(seq, &self.id, "conflicted", &at);
                f.push(m("record_id", s(&rid)));
                f.push(m("reason", s("revision_conflict")));
                f.push(m(
                    "presented",
                    Node::object(vec![
                        m("revision", Node::int(rev)),
                        m("digest", s(&rec_digest)),
                    ]),
                ));
                f.push(m(
                    "current",
                    Node::object(vec![
                        m("revision", Node::int(h.revision)),
                        m("digest", s(&h.digest)),
                    ]),
                ));
                let entry = Node::object(f);
                rep.st
                    .ingest(entry.clone())
                    .map_err(|r| Error::journal_invalid(reject_reason(&r)))?;
                let mut line = wire::encode(&entry);
                line.push(b'\n');
                store.append_line(&mut rep, &line)?;
                let mut out = simple_receipt(&self.id, key, WriteOutcome::RevisionConflict);
                out.current = Some(to_pin(&h));
                return Ok(out);
            }

            let typ = if rev > 1 { "revised" } else { "appended" };
            let mut f = entry_head(seq, &self.id, typ, &at);
            f.push(m("record", rec.clone()));
            f.push(m("digest", s(&rec_digest)));
            f.push(m("idempotency_key", s(key)));
            if body.is_some() {
                f.push(m("body_status", s("verified")));
            }
            if let Some(imp) = &w.imported_from {
                f.push(m(
                    "imported_from",
                    Node::object(vec![
                        m("capability", s(&imp.capability)),
                        m("pin", pub_pin_node(&imp.pin)),
                    ]),
                ));
            }
            let entry = Node::object(f);
            shape::validate("v1/journal-entry.schema.json", &entry)
                .map_err(|_| Error::schema("journal entry shape"))?;
            rep.st
                .ingest(entry.clone())
                .map_err(|r| Error::schema(reject_reason(&r)))?;
            let mut line = wire::encode(&entry);
            line.push(b'\n');
            store.append_line(&mut rep, &line)?;
            if let (Some(h), Some(lease)) = (&body_hex, &w.lease) {
                let _ = store.consume_lease(h, lease);
            }
            let live = rep
                .st
                .live_key(key, now)
                .ok_or_else(|| Error::journal_invalid("missing_accepted_receipt"))?;
            receipt_from_node(&live.receipt)
        })?;
        let n = receipt_to_node(&out);
        let checked = wire::ingest(&wire::encode(&n), "write_receipt")
            .map_err(|_| Error::schema("write receipt wire invalid"))?;
        shape::validate("v1/write-receipt.schema.json", &checked)
            .map_err(|_| Error::schema("write receipt shape invalid"))?;
        Ok(out)
    }

    /// Looks up `key` in the stream's idempotency window for an attempt at
    /// `attempted_at`, returning `found` or `unknown`.
    pub fn reconcile(&self, key: &str, attempted_at: Instant) -> Result<Reconciliation, Error> {
        if !valid_wire_string(key, 1, 256) {
            return Err(Error::schema("idempotency key invalid"));
        }
        let att = format_instant(attempted_at);
        parse_instant(&att)?;
        let store = &*self.store.inner;
        let node = store.with_lock(|| {
            let rep = store.replay_stream(&self.id)?;
            let now = store.now_micros();
            if rep.last_at.is_some_and(|la| now < la) {
                return Err(Error::ClockRegression);
            }
            let n = rep
                .st
                .reconcile(key, &format_instant(now), &att)
                .map_err(|r| Error::schema(reject_reason(&r)))?;
            shape::validate("v1/write-receipt.schema.json", &n)
                .map_err(|_| Error::schema("reconciliation shape invalid"))?;
            Ok(n)
        })?;
        let receipt = match node.get("receipt") {
            Some(r) => Some(canon::canonicalize(&wire::encode(r))?),
            None => None,
        };
        Ok(Reconciliation {
            result: str_at(&node, "result").to_owned(),
            reason: node.get("reason").map(|v| v.str_val.clone()),
            stream: str_at(&node, "stream").to_owned(),
            idempotency_key: str_at(&node, "idempotency_key").to_owned(),
            attempted_at: str_at(&node, "attempted_at").to_owned(),
            receipt,
        })
    }

    /// Withdraws `record_id` from ordinary head resolution without removing
    /// retained history. With an idempotency `key`, the retirement shares
    /// the stream's idempotency window and returns a `durable-record/v1`
    /// receipt; the key lookup precedes the target check. An empty key is
    /// the same as no key.
    pub fn retire(
        &self,
        record_id: &str,
        reason: RetireReason,
        key: Option<&str>,
    ) -> Result<RetireResult, Error> {
        if !valid_record_id(record_id) {
            return Err(Error::schema("invalid record_id"));
        }
        let key = key.filter(|k| !k.is_empty());
        if let Some(k) = key {
            if !valid_wire_string(k, 1, 256) {
                return Err(Error::schema("idempotency key invalid"));
            }
        }
        let store = &*self.store.inner;
        store.with_lock(|| {
            let mut rep = store.replay_stream(&self.id)?;
            if rep.sealed {
                return Err(Error::StreamSealed);
            }
            if rep.last_seq >= MAX_SAFE_INTEGER {
                return Err(Error::schema("stream seq exhausted"));
            }
            let now = store.now_micros();
            if rep.last_at.is_some_and(|la| now < la) {
                return Err(Error::ClockRegression);
            }
            let at = format_instant(now);

            if let Some(k) = key {
                let req = Node::object(vec![
                    m("stream", s(&self.id)),
                    m("record_id", s(record_id)),
                    m("reason", s(reason.as_str())),
                    m("idempotency_key", s(k)),
                ]);
                let prev_len = rep.st.len();
                let rc = rep
                    .st
                    .retire(&req, &at)
                    .map_err(|r| Error::schema(reject_reason(&r)))?;
                let rc_bytes = wire::encode(&rc);
                match str_at(&rc, "outcome") {
                    "retired" => {}
                    o => {
                        let outcome = if o == journal::REASON_IDEMPOTENCY_CONFLICT {
                            RetireOutcome::IdempotencyConflict
                        } else {
                            RetireOutcome::TargetNotFound
                        };
                        return Ok(RetireResult {
                            outcome,
                            seq: None,
                            at: None,
                            receipt: Some(rc_bytes),
                        });
                    }
                }
                if rep.st.len() > prev_len {
                    let mut line = wire::encode(&rep.st.journal()[prev_len]);
                    line.push(b'\n');
                    store.append_line(&mut rep, &line)?;
                }
                return Ok(RetireResult {
                    outcome: RetireOutcome::Retired,
                    seq: u64::try_from(int_at(&rc, "seq")).ok(),
                    at: Some(entry_at(&rep.st, int_at(&rc, "seq"))),
                    receipt: Some(rc_bytes),
                });
            }

            if rep.st.head_pin(record_id).is_none() {
                return Ok(RetireResult {
                    outcome: RetireOutcome::NoRecord,
                    seq: None,
                    at: None,
                    receipt: None,
                });
            }
            if let Some((seq, at)) = rep.st.first_retired(record_id) {
                return Ok(RetireResult {
                    outcome: RetireOutcome::AlreadyRetired,
                    seq: u64::try_from(seq).ok(),
                    at: Some(at),
                    receipt: None,
                });
            }
            let seq = rep.last_seq + 1;
            let mut f = entry_head(seq, &self.id, "retired", &at);
            f.push(m("record_id", s(record_id)));
            f.push(m("reason", s(reason.as_str())));
            let entry = Node::object(f);
            shape::validate("v1/journal-entry.schema.json", &entry)
                .map_err(|_| Error::schema("retired entry shape"))?;
            rep.st
                .ingest(entry.clone())
                .map_err(|r| Error::journal_invalid(reject_reason(&r)))?;
            let mut line = wire::encode(&entry);
            line.push(b'\n');
            store.append_line(&mut rep, &line)?;
            Ok(RetireResult {
                outcome: RetireOutcome::Retired,
                seq: u64::try_from(seq).ok(),
                at: Some(at),
                receipt: None,
            })
        })
    }

    /// Applies or restores a protection hold (a tombstone or restore
    /// request). A refused request returns outcome `rejected` with the
    /// refusal reason; it appends nothing.
    pub fn protect(&self, req: &ProtectionRequest) -> Result<ProtectionReceipt, Error> {
        let rn = wire::ingest(&req.raw, "protection_request").map_err(|r| {
            Error::schema(format!("protection request ingest: {}", reject_reason(&r)))
        })?;
        shape::validate("v1/protection-request.schema.json", &rn)
            .map_err(|_| Error::schema("protection request shape"))?;
        if str_at(&rn, "stream") != self.id {
            return Err(Error::schema("protection request stream mismatch"));
        }
        let store = &*self.store.inner;
        store.with_lock(|| {
            let mut rep = store.replay_stream(&self.id)?;
            if rep.sealed {
                return Err(Error::StreamSealed);
            }
            if rep.last_seq >= MAX_SAFE_INTEGER {
                return Err(Error::schema("stream seq exhausted"));
            }
            let now = store.now_micros();
            if rep.last_at.is_some_and(|la| now < la) {
                return Err(Error::ClockRegression);
            }
            let at = format_instant(now);
            let prev_len = rep.st.len();
            let rc = rep
                .st
                .request(&rn, &at)
                .map_err(|r| Error::schema(reject_reason(&r)))?;
            let raw = wire::encode(&rc);
            let outcome = str_at(&rc, "outcome").to_owned();
            if outcome != "tombstoned" && outcome != "untombstoned" {
                return Ok(ProtectionReceipt {
                    outcome: "rejected".to_owned(),
                    seq: None,
                    at: None,
                    reason: Some(outcome),
                    raw,
                });
            }
            if rep.st.len() > prev_len {
                let mut line = wire::encode(&rep.st.journal()[prev_len]);
                line.push(b'\n');
                store.append_line(&mut rep, &line)?;
            }
            let seq = int_at(&rc, "seq");
            Ok(ProtectionReceipt {
                outcome,
                seq: u64::try_from(seq).ok(),
                at: Some(entry_at(&rep.st, seq)),
                reason: None,
                raw,
            })
        })
    }

    /// The head revision and retirement status of `record_id`, if any.
    pub fn head(&self, record_id: &str) -> Result<Option<HeadInfo>, Error> {
        if !valid_record_id(record_id) {
            return Err(Error::schema("invalid record_id"));
        }
        let store = &*self.store.inner;
        store.with_lock(|| {
            let rep = store.replay_stream(&self.id)?;
            let Some(hp) = rep.st.head_pin(record_id) else {
                return Ok(None);
            };
            let imported_from = rep.st.imported_from_for_pin(&hp).map(|b| SourcePin {
                capability: b.source_capability,
                pin: to_pin(&b.source_pin),
            });
            let src_retired = if let Some(cont) = &rep.continues {
                let mut seen = HashSet::new();
                seen.insert(stream_hash(&self.id));
                let Some(sr) = store.source_retired_record_ids(&cont.stream, &seen) else {
                    return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
                };
                sr.contains(record_id)
            } else {
                false
            };
            Ok(Some(HeadInfo {
                pin: to_pin(&hp),
                retired: rep.st.is_retired(record_id) || src_retired,
                imported_from,
            }))
        })
    }

    /// The accepted revisions of `record_id`, in journal order.
    pub fn revisions(&self, record_id: &str) -> Result<Vec<RevisionView>, Error> {
        if !valid_record_id(record_id) {
            return Err(Error::schema("invalid record_id"));
        }
        let store = &*self.store.inner;
        store.with_lock(|| {
            let rep = store.replay_stream(&self.id)?;
            let src_retired = if let Some(cont) = &rep.continues {
                let mut seen = HashSet::new();
                seen.insert(stream_hash(&self.id));
                let Some(sr) = store.source_retired_record_ids(&cont.stream, &seen) else {
                    return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
                };
                sr.contains(record_id)
            } else {
                false
            };
            let retired = rep.st.is_retired(record_id) || src_retired;
            let mut out = Vec::new();
            for e in rep.st.journal() {
                if !matches!(str_at(e, "type"), "appended" | "revised") {
                    continue;
                }
                let Some(rec) = e.get("record") else { continue };
                if str_at(rec, "record_id") != record_id {
                    continue;
                }
                let supersedes = rec
                    .get("supersedes")
                    .filter(|v| v.kind == Kind::Object)
                    .map(|sup| Pin {
                        stream: self.id.clone(),
                        record_id: record_id.to_owned(),
                        revision: u64::try_from(int_at(sup, "revision")).unwrap_or(0),
                        digest: str_at(sup, "digest").to_owned(),
                    });
                let imported_from = e
                    .get("imported_from")
                    .and_then(|imp| Some((str_at(imp, "capability"), imp.get("pin")?)))
                    .map(|(cap, p)| SourcePin {
                        capability: cap.to_owned(),
                        pin: Pin {
                            stream: str_at(p, "stream").to_owned(),
                            record_id: str_at(p, "record_id").to_owned(),
                            revision: u64::try_from(int_at(p, "revision")).unwrap_or(0),
                            digest: str_at(p, "digest").to_owned(),
                        },
                    });
                out.push(RevisionView {
                    pin: Pin {
                        stream: self.id.clone(),
                        record_id: record_id.to_owned(),
                        revision: u64::try_from(int_at(rec, "revision")).unwrap_or(0),
                        digest: str_at(e, "digest").to_owned(),
                    },
                    supersedes,
                    payload_contract: str_at(rec, "payload_contract").to_owned(),
                    has_body: rec.get("body").is_some(),
                    retired,
                    at: str_at(e, "at").to_owned(),
                    imported_from,
                });
            }
            Ok(out)
        })
    }

    /// Evaluates `req` at the current cut while holding the store lock and
    /// delivers eligible frames to `sink` (record frames, each followed by
    /// its body frame under full-content closure). With no sink, it only
    /// evaluates. A sink callback error is reported in
    /// [`ReleaseResult::sink_error`], together with the delivery progress.
    pub fn release(
        &self,
        req: &UseRequest,
        sink: Option<&mut dyn ReleaseSink>,
    ) -> Result<ReleaseResult, Error> {
        self.release_with_meta(req, sink).map(|(res, _)| res)
    }

    /// [`Stream::release`], also returning the facts
    /// [`Stream::read_served`] needs that are not part of the release result.
    fn release_with_meta(
        &self,
        req: &UseRequest,
        sink: Option<&mut dyn ReleaseSink>,
    ) -> Result<(ReleaseResult, ReleaseMeta), Error> {
        let meta = std::cell::Cell::new(ReleaseMeta::default());
        let store = &*self.store.inner;
        let refused = |reason: &str, cut: u64| ReleaseResult {
            outcome: ReleaseOutcome::Refused,
            refusal_reason: Some(reason.to_owned()),
            cut,
            selection: Vec::new(),
            frames_completed: 0,
            frame_in_flight: None,
            released_through_pin: None,
            omitted: Vec::new(),
            sink_error: None,
        };
        let res = store.with_lock(|| {
            let desig = match req.closure {
                UseClosure::FullContent => Some(store.read_designated_state()?),
                UseClosure::MetadataOnly => None,
            };
            let rep = match store.replay_stream(&self.id) {
                Ok(r) => r,
                Err(Error::StreamSealed | Error::JournalInvalid { .. }) => {
                    meta.set(ReleaseMeta {
                        no_cut: true,
                        frames: 0,
                    });
                    return Ok(refused(journal::REASON_PROTECTION_UNAVAILABLE, 0));
                }
                Err(e) => return Err(e),
            };
            let cut = u64::try_from(rep.last_seq).unwrap_or(0);
            let records = rep.st.records();
            if let Some(cont) = &rep.continues {
                let mut seen = HashSet::new();
                seen.insert(stream_hash(&self.id));
                let Some(src_retired) = store.source_retired_record_ids(&cont.stream, &seen) else {
                    return Ok(refused(journal::REASON_PROTECTION_UNAVAILABLE, cut));
                };
                for pk in records.keys() {
                    if src_retired.contains(&pk.record_id) && !rep.st.is_retired(&pk.record_id) {
                        return Ok(refused(journal::REASON_RESTRICTIONS_PENDING, cut));
                    }
                }
            }
            let mut all: Vec<&journal::Pin> = records.keys().collect();
            all.sort_by(|a, b| {
                a.record_id
                    .cmp(&b.record_id)
                    .then(a.revision.cmp(&b.revision))
            });

            let sel: Vec<journal::Pin> = if req.selection.is_empty() {
                all.iter()
                    .filter(|p| {
                        !(req.purpose == UsePurpose::Serve && rep.st.is_retired(&p.record_id))
                    })
                    .filter(|p| matches!(rep.st.blocked(p), Ok(false)))
                    .map(|p| (*p).clone())
                    .collect()
            } else {
                req.selection
                    .iter()
                    .map(|p| journal::Pin {
                        stream: p.stream.clone(),
                        record_id: p.record_id.clone(),
                        revision: i64::try_from(p.revision).unwrap_or(i64::MAX),
                        digest: p.digest.clone(),
                    })
                    .collect()
            };
            let sel_set: HashSet<&journal::Pin> = sel.iter().collect();
            let omitted: Vec<&journal::Pin> = all
                .iter()
                .copied()
                .filter(|p| !sel_set.contains(p))
                .collect();

            let cut_node = Node::int(rep.last_seq);
            let use_step = |closure: &str, body_nodes: Vec<Node>| {
                let mut fields = vec![
                    m("stream", s(&self.id)),
                    m("purpose", s(req.purpose.as_str())),
                    m("protection_state", s("verified")),
                    m("protection_cut", cut_node.clone()),
                    m("current_cut", cut_node.clone()),
                    m("inherited_block", Node::boolean(rep.st.has_ancestor_hold())),
                    m("selection", Node::array(sel.iter().map(pin_node).collect())),
                    m(
                        "omitted",
                        Node::array(omitted.iter().map(|p| pin_node(p)).collect()),
                    ),
                    m("closure", s(closure)),
                    m("bodies", Node::array(body_nodes)),
                ];
                if rep.continues.is_some() {
                    if let Ok(src_dig) = rep.st.source_manifest_digest() {
                        if !src_dig.is_empty() {
                            fields.push(m("source_state_digest", s(&src_dig)));
                        }
                    }
                }
                Node::object(fields)
            };
            // The refusal, if any, of a use step.
            let refusal = |step: &Node| -> Option<ReleaseResult> {
                match rep.st.use_request(step) {
                    Err(r) => Some(refused(r.reason, cut)),
                    Ok(o) if str_at(&o, "outcome") == "refused" => {
                        Some(refused(str_at(&o, "reason"), cut))
                    }
                    Ok(_) => None,
                }
            };

            let mut body_nodes = Vec::new();
            let mut body_by_pin: HashMap<&journal::Pin, (String, Vec<u8>)> = HashMap::new();
            if let Some(desig) = &desig {
                // The use step decides protection, retirement and selection
                // before it looks at bodies, so evaluating it without bodies
                // first gives the same refusal without reading any body.
                if let Some(r) = refusal(&use_step(UseClosure::MetadataOnly.as_str(), Vec::new())) {
                    return Ok(r);
                }
                // Each distinct body is read once, and that read serves both
                // the state check and delivery.
                let mut loaded: HashMap<(String, i64), Option<Vec<u8>>> = HashMap::new();
                for p in &sel {
                    let Some(b) = records.get(p).and_then(|r| r.get("body")) else {
                        continue;
                    };
                    let dig = str_at(b, "digest").to_owned();
                    let key = (dig.clone(), int_at(b, "length"));
                    if !loaded.contains_key(&key) {
                        let bytes = match store.load_body(desig, digest_hex(&dig), key.1) {
                            Ok((_, Some(bytes))) => {
                                body_nodes.push(Node::object(vec![
                                    m("digest", s(&dig)),
                                    m("hex", s(&hex_encode(&bytes))),
                                ]));
                                Some(bytes)
                            }
                            _ => None,
                        };
                        loaded.insert(key.clone(), bytes);
                    }
                    if let Some(Some(bytes)) = loaded.get(&key) {
                        body_by_pin.insert(p, (dig, bytes.clone()));
                    }
                }
            }

            if let Some(r) = refusal(&use_step(req.closure.as_str(), body_nodes)) {
                return Ok(r);
            }

            let mut frames: Vec<(FrameHeader, Vec<u8>)> = Vec::new();
            let mut selection = Vec::new();
            for p in &sel {
                let rec = &records[p];
                let bytes = canon::canonicalize(&wire::encode(rec))?;
                let pin = to_pin(p);
                selection.push(pin.clone());
                frames.push((
                    FrameHeader {
                        index: frames.len(),
                        pin: pin.clone(),
                        kind: FrameKind::Record,
                        length: bytes.len() as u64,
                        digest: p.digest.clone(),
                    },
                    bytes,
                ));
                if let Some((dig, bytes)) = body_by_pin.get(p) {
                    frames.push((
                        FrameHeader {
                            index: frames.len(),
                            pin,
                            kind: FrameKind::Body,
                            length: bytes.len() as u64,
                            digest: dig.clone(),
                        },
                        bytes.clone(),
                    ));
                }
            }
            let mut res = ReleaseResult {
                outcome: ReleaseOutcome::Released,
                refusal_reason: None,
                cut,
                selection,
                frames_completed: 0,
                frame_in_flight: None,
                released_through_pin: None,
                omitted: omitted.iter().map(|p| to_pin(p)).collect(),
                sink_error: None,
            };
            meta.set(ReleaseMeta {
                no_cut: false,
                frames: frames.len(),
            });
            let Some(sink) = sink else {
                return Ok(res);
            };
            for (i, (header, data)) in frames.iter().enumerate() {
                let mut reader = FrameReader {
                    data,
                    pos: 0,
                    hasher: Sha256::new(),
                };
                let cb = {
                    let _g = ReleaseGuard::enter(store);
                    sink.frame(header, &mut reader)
                };
                let got = format!("sha256:{}", hex_encode(&reader.hasher.finalize()));
                if cb.is_err() || reader.pos as u64 != header.length || got != header.digest {
                    res.outcome = ReleaseOutcome::Uncertain;
                    res.frame_in_flight = Some(i);
                    if cb.is_err() {
                        res.sink_error = Some(Error::SinkError);
                    }
                    return Ok(res);
                }
                res.frames_completed += 1;
                res.released_through_pin = Some(header.pin.clone());
            }
            Ok(res)
        })?;
        Ok((res, meta.get()))
    }

    /// Reads one revision through the serving path: [`Stream::release`] with
    /// [`UsePurpose::Serve`] and a selection of exactly `pin`, evaluated at the
    /// current cut under the store lock with the same hold and retirement
    /// checks. It delivers at most that revision's frames to `sink` and never
    /// falls back to another revision of the record.
    ///
    /// Unlike `release` it reports no omitted revisions, and every
    /// member-level denial, including a pin that names no revision, is the
    /// single outcome [`ServedReadOutcome::NotServed`]. Stream-wide refusals
    /// that do not depend on the pin are [`ServedReadOutcome::Refused`] with
    /// their reason. A malformed pin is [`Error::Schema`] before the store is
    /// read. With no sink, it only evaluates the decision.
    pub fn read_served(
        &self,
        pin: &Pin,
        closure: UseClosure,
        sink: Option<&mut dyn ReleaseSink>,
    ) -> Result<ServedRead, Error> {
        if !valid_stream_id(&pin.stream)
            || !valid_record_id(&pin.record_id)
            || pin.revision < 1
            || pin.revision > MAX_SAFE_INTEGER as u64
            || !valid_digest(&pin.digest)
        {
            return Err(Error::schema("invalid pin"));
        }
        let delivered = sink.is_some();
        let req = UseRequest {
            purpose: UsePurpose::Serve,
            selection: vec![pin.clone()],
            closure,
        };
        let (res, meta) = self.release_with_meta(&req, sink)?;
        let mut out = ServedRead {
            outcome: ServedReadOutcome::Served,
            reason: None,
            cut: Some(res.cut),
            frames: 0,
            delivery: None,
            frames_completed: 0,
            frame_in_flight: None,
            sink_error: None,
        };
        if res.outcome == ReleaseOutcome::Refused {
            let reason = res.refusal_reason.unwrap_or_default();
            match reason.as_str() {
                journal::REASON_PROTECTION_UNAVAILABLE | journal::REASON_RESTRICTIONS_PENDING => {
                    out.outcome = ServedReadOutcome::Refused;
                    out.reason = Some(reason);
                    if meta.no_cut {
                        out.cut = None;
                    }
                }
                // Each describes the selected revision; they share one
                // outward outcome.
                journal::REASON_PROTECTED_USE
                | journal::REASON_TARGET_NOT_FOUND
                | journal::REASON_BODY_CLOSURE => {
                    out.outcome = ServedReadOutcome::NotServed;
                }
                other => {
                    return Err(Error::schema(format!("unexpected serve refusal {other}")));
                }
            }
            return Ok(out);
        }
        out.frames = meta.frames;
        if delivered {
            out.delivery = Some(res.outcome);
            out.frames_completed = res.frames_completed;
            out.frame_in_flight = res.frame_in_flight;
            out.sink_error = res.sink_error;
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct ReleaseMeta {
    /// The refusal came before a cut could be established.
    no_cut: bool,
    /// Frames the decision covers.
    frames: usize,
}

/// Outcome of [`Stream::read_served`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServedReadOutcome {
    /// The revision is served at the cut; delivery progress is in
    /// [`ServedRead::delivery`] and the frame counters.
    Served,
    /// The revision is not served at the cut. The same outcome covers a held
    /// or retired revision, a revision whose body cannot be delivered under
    /// full-content closure, a pin that names no revision on the stream and
    /// a pin whose digest does not match. No frame is delivered.
    NotServed,
    /// The stream cannot be evaluated, independent of the pin.
    /// [`ServedRead::reason`] names why. No frame is delivered.
    Refused,
}

/// Result of [`Stream::read_served`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServedRead {
    /// Outcome.
    pub outcome: ServedReadOutcome,
    /// `protection_unavailable` or `restrictions_pending`, only when refused.
    pub reason: Option<String>,
    /// The decision cut; `None` when no trustworthy cut could be established
    /// because the stream could not be replayed.
    pub cut: Option<u64>,
    /// Frames the served decision covers: the record frame, plus the body
    /// frame under full-content closure when the revision has a body. Zero
    /// unless served.
    pub frames: usize,
    /// `None` when nothing was attempted (not served, or no sink). Otherwise
    /// `Released` when every frame was delivered or `Uncertain` when a
    /// frame's delivery is uncertain.
    pub delivery: Option<ReleaseOutcome>,
    /// Frames delivered.
    pub frames_completed: usize,
    /// Index of the frame whose delivery is uncertain.
    pub frame_in_flight: Option<usize>,
    /// [`Error::SinkError`] when a sink callback returned an error; the
    /// callback error's text is not disclosed.
    pub sink_error: Option<Error>,
}

/// Marks the current thread as inside a release sink callback, so a
/// re-entrant store call fails with [`Error::SinkReentered`].
pub(crate) struct ReleaseGuard<'a> {
    slot: &'a Mutex<Option<std::thread::ThreadId>>,
}

impl<'a> ReleaseGuard<'a> {
    fn enter(store: &'a StoreInner) -> Self {
        *store
            .release_thread
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(std::thread::current().id());
        Self {
            slot: &store.release_thread,
        }
    }
}

impl Drop for ReleaseGuard<'_> {
    fn drop(&mut self) {
        *self.slot.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

impl OwnedStream {
    /// Borrows this owned handle as a [`Stream`].
    pub fn as_stream(&self) -> Stream<'_> {
        Stream {
            store: &self.store,
            id: self.id.clone(),
            mode: self.mode,
        }
    }

    /// The stream's identifier.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The stream's revision mode.
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Appends or revises one record under `w.idempotency_key`.
    pub fn append(&self, w: &Write) -> Result<Receipt, Error> {
        self.as_stream().append(w)
    }

    /// Looks up `key` in the stream's idempotency window without modifying the journal.
    pub fn reconcile(&self, key: &str, attempted_at: Instant) -> Result<Reconciliation, Error> {
        self.as_stream().reconcile(key, attempted_at)
    }

    /// Retires `record_id` on this stream.
    pub fn retire(
        &self,
        record_id: &str,
        reason: RetireReason,
        key: Option<&str>,
    ) -> Result<RetireResult, Error> {
        self.as_stream().retire(record_id, reason, key)
    }

    /// Evaluates and records a tombstoning or restoration request.
    pub fn protect(&self, req: &ProtectionRequest) -> Result<ProtectionReceipt, Error> {
        self.as_stream().protect(req)
    }

    /// Returns the latest revision of `record_id` on this stream, if any.
    pub fn head(&self, record_id: &str) -> Result<Option<HeadInfo>, Error> {
        self.as_stream().head(record_id)
    }

    /// Lists every revision of `record_id` on this stream in revision order.
    pub fn revisions(&self, record_id: &str) -> Result<Vec<RevisionView>, Error> {
        self.as_stream().revisions(record_id)
    }

    /// Evaluates `req` at the stream's current cut and streams eligible frames to `sink`.
    pub fn release(
        &self,
        req: &UseRequest,
        sink: Option<&mut dyn ReleaseSink>,
    ) -> Result<ReleaseResult, Error> {
        self.as_stream().release(req, sink)
    }

    /// Reads one exact `pin` through the serving path.
    pub fn read_served(
        &self,
        pin: &Pin,
        closure: UseClosure,
        sink: Option<&mut dyn ReleaseSink>,
    ) -> Result<ServedRead, Error> {
        self.as_stream().read_served(pin, closure, sink)
    }
}
