// SPDX-License-Identifier: MIT OR Apache-2.0

//! Continuation restriction review, detached stream seals, compaction,
//! predecessor reclamation, source-pin resolution, and storage usage
//! (`compaction.go` parity).

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use crate::body::{
    digest_hex, provenance_node, valid_authorization, valid_provenance, valid_wire_string,
    Authorization, BodyStateKind, Provenance, DIR_BODY_SHA256,
};
use crate::canon;
use crate::error::Error;
use crate::fsroot::{FsRootError, Root};
use crate::index::{hmac_sha256, sha256_hex_prefixed};
use crate::instant::{format_instant, parse_instant};
use crate::journal::{
    self, verify_manifest_preimage_has_holds, BodyKey, SealedCutInfo, SealedSourceSummary,
};
use crate::shape;
use crate::store::{
    create_stream_journal, fill_random, hex_encode, read_file_verified, stream_dir, stream_hash,
    valid_digest, valid_stream_id, Pin, Store, StoreInner, DIR_STREAMS, FILE_DIAG_KEY, KEY_LEN,
};
use crate::stream::{valid_record_id, Continues, Mode, OwnedStream, Replayed, Stream};
use crate::wire::{self, Kind, Member, Node, MAX_SAFE_INTEGER};

const MAX_JOURNAL_BYTES: i64 = 64 << 20;

/// Summarizes the current restriction-review state of a [`Stream`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ContinuationState {
    /// Whether this stream was opened with a `continues` binding.
    pub is_continuation: bool,
    /// The continuation binding, if this stream is a continuation.
    pub continues: Option<Continues>,
    /// Whether restriction review is still required before use/sealing.
    pub review_pending: bool,
    /// Effective restriction manifest digest of the source stream.
    pub source_state_digest: Option<String>,
    /// Applied restriction manifest digest of this stream.
    pub destination_applied_state_digest: String,
    /// Current cut sequence number of this stream.
    pub destination_cut_seq: u64,
    /// Whether the source stream carries a detached seal file.
    pub source_sealed: bool,
    /// Canonical JCS SHA-256 digest of the source's `stream-seal.json`.
    pub source_seal_digest: Option<String>,
    /// Sequence number of the latest `restrictions_reviewed` entry, if any.
    pub last_review_seq: Option<u64>,
    /// Decision instant of the latest `restrictions_reviewed` entry, if any.
    pub last_review_at: Option<String>,
}

/// Inputs required to record a `durable-record/v1` `restrictions_reviewed`
/// entry on a continuation stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestrictionReview {
    /// Source cut sequence number being reviewed.
    pub source_cut_seq: u64,
    /// Source cut digest at `source_cut_seq`.
    pub source_cut_digest: String,
    /// Source effective restriction manifest digest at `source_cut_seq`.
    pub source_state_digest: String,
    /// Destination cut sequence number this review binds to.
    pub destination_cut_seq: u64,
    /// Destination applied restriction manifest digest at `destination_cut_seq`.
    pub destination_applied_state_digest: String,
    /// Reviewer provenance.
    pub reviewer: Provenance,
    /// External authorization artifact reference.
    pub authorization: Authorization,
    /// Optional operator review note (`1..=1024` scalar values when non-empty).
    pub note: String,
}

/// Outcome of [`Stream::establish_restrictions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RestrictionReviewOutcome {
    /// A new `restrictions_reviewed` entry was appended (`"completed"`).
    Completed,
    /// An identical review was already current (`"already_completed"`).
    AlreadyCompleted,
}

impl RestrictionReviewOutcome {
    /// Contract spelling of this outcome.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::AlreadyCompleted => "already_completed",
        }
    }
}

/// Result returned by [`Stream::establish_restrictions`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RestrictionReviewResult {
    /// Review outcome.
    pub outcome: RestrictionReviewOutcome,
    /// Journal sequence number of the `restrictions_reviewed` entry.
    pub seq: u64,
    /// Journal instant of the `restrictions_reviewed` entry.
    pub at: String,
}

/// One entry in a [`StreamSeal`]'s `ancestor_seals` array.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct AncestorSealRef {
    /// Store identifier that issued the ancestor seal.
    pub store: String,
    /// Contract capability (`"contract: durable-record/v1"`).
    pub capability: String,
    /// Ancestor stream identifier.
    pub stream: String,
    /// Sealed cut sequence number of the ancestor stream.
    pub cut_seq: u64,
    /// Canonical JCS SHA-256 digest of the ancestor seal document.
    pub seal_digest: String,
}

/// Trust profile bound in a [`StreamSeal`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct SealTrustProfile {
    /// Profile identifier (`"recordprims-fs"`).
    pub id: String,
    /// Profile version (`"v2"`).
    pub version: String,
}

/// A detached `durable-record/v1` `stream-seal.schema.json` document.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StreamSeal {
    /// Schema version (`1`).
    pub v: i64,
    /// Store identifier.
    pub store: String,
    /// Contract capability (`"contract: durable-record/v1"`).
    pub capability: String,
    /// Sealed stream identifier.
    pub stream: String,
    /// Sealed cut sequence number.
    pub cut_seq: u64,
    /// JCS SHA-256 cut digest through `cut_seq`.
    pub cut_digest: String,
    /// Effective restriction manifest digest at `cut_seq`.
    pub effective_restriction_manifest_digest: String,
    /// Transitive ancestor seal references in canonical JCS order.
    pub ancestor_seals: Vec<AncestorSealRef>,
    /// Trust profile bound in the seal.
    pub trust_profile: SealTrustProfile,
    /// Seal instant (RFC 3339 microsecond UTC).
    pub sealed_at: String,
    /// Sealer provenance.
    pub provenance: Provenance,
    /// Seal authorization.
    pub authorization: Authorization,
    /// Canonical JCS SHA-256 digest of the seal document.
    pub seal_digest: String,
    /// Canonical JCS bytes of the seal document (without trailing newline).
    pub raw: Vec<u8>,
}

/// Outcome of [`Store::seal_stream`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SealOutcome {
    /// A new detached `stream-seal.json` was written (`"sealed"`).
    Sealed,
    /// The stream was already sealed (`"already_sealed"`).
    AlreadySealed,
    /// Sealing was refused (`"refused"`).
    Refused,
}

impl SealOutcome {
    /// Contract spelling of this outcome.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sealed => "sealed",
            Self::AlreadySealed => "already_sealed",
            Self::Refused => "refused",
        }
    }
}

/// Reason why [`Store::seal_stream`] refused to seal a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SealRefusalReason {
    /// Stream or ancestor carries an active protection hold (`"source_held"`).
    SourceHeld,
    /// Stream or continuation ancestor has pending restriction review (`"restrictions_pending"`).
    RestrictionsPending,
    /// Caller declared pending obligations (`"obligation_pending"`).
    ObligationPending,
}

impl SealRefusalReason {
    /// Contract spelling of this refusal reason.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SourceHeld => "source_held",
            Self::RestrictionsPending => "restrictions_pending",
            Self::ObligationPending => "obligation_pending",
        }
    }
}

/// Request parameters for [`Store::seal_stream`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealStreamRequest {
    /// Stream identifier to seal.
    pub stream: String,
    /// Operator provenance.
    pub provenance: Provenance,
    /// Seal authorization.
    pub authorization: Authorization,
    /// Non-empty list refuses sealing with [`SealRefusalReason::ObligationPending`].
    pub pending_obligations: Vec<String>,
}

/// Result returned by [`Store::seal_stream`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SealStreamResult {
    /// Outcome.
    pub outcome: SealOutcome,
    /// Refusal reason when `outcome == SealOutcome::Refused`.
    pub refusal_reason: Option<SealRefusalReason>,
    /// Verified detached seal when sealed or already sealed.
    pub seal: Option<StreamSeal>,
}

/// Outcome of [`Store::seal_and_compact_stream`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CompactionOutcome {
    /// Compaction completed (`"compacted"`).
    Compacted,
    /// Compaction had already completed identically (`"already_compacted"`).
    AlreadyCompacted,
    /// Compaction was refused before committing (`"refused"`).
    Refused,
}

impl CompactionOutcome {
    /// Contract spelling of this outcome.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compacted => "compacted",
            Self::AlreadyCompacted => "already_compacted",
            Self::Refused => "refused",
        }
    }
}

/// Reason why [`Store::seal_and_compact_stream`] refused compaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CompactionRefusalReason {
    /// Source stream or ancestor carries an active hold (`"source_held"`).
    SourceHeld,
    /// Restriction review is pending (`"restrictions_pending"`).
    RestrictionsPending,
    /// An unretired source record was omitted without `allow_drop_unretired` (`"unretired_record_dropped"`).
    UnretiredRecordDropped,
    /// An unretired source external body reference was not preserved or is unavailable (`"external_body_unpreserved"`).
    ExternalBodyUnpreserved,
    /// Caller declared pending obligations (`"obligation_pending"`).
    ObligationPending,
    /// Predecessor reclamation refused because predecessor is not sealed (`"source_not_sealed"`).
    SourceNotSealed,
    /// Predecessor reclamation refused because an external body is still referenced (`"external_body_referenced"`).
    ExternalBodyReferenced,
}

impl CompactionRefusalReason {
    /// Contract spelling of this refusal reason.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SourceHeld => "source_held",
            Self::RestrictionsPending => "restrictions_pending",
            Self::UnretiredRecordDropped => "unretired_record_dropped",
            Self::ExternalBodyUnpreserved => "external_body_unpreserved",
            Self::ObligationPending => "obligation_pending",
            Self::SourceNotSealed => "source_not_sealed",
            Self::ExternalBodyReferenced => "external_body_referenced",
        }
    }
}

/// One retained record to import into the continuation stream during
/// [`Store::seal_and_compact_stream`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactedRecord {
    /// Raw JSON of the `durable-record/v1` record document targeting the destination stream.
    pub record: Vec<u8>,
    /// Exact revision pin in the source stream.
    pub source_pin: Pin,
    /// Caller's idempotency key (`1..=256` scalar values).
    pub idempotency_key: String,
}

/// Durable step boundary in [`Store::seal_and_compact_stream`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CompactionFaultPhase {
    /// After the source stream's `stream-seal.json` is written (`"after_source_seal"`).
    AfterSourceSeal,
    /// After the destination continuation stream is created (`"after_destination_open"`).
    AfterDestinationOpen,
    /// After all compacted records have been appended (`"after_record_imports"`).
    AfterRecordImports,
    /// After `restrictions_reviewed` is committed and indexes synced (`"after_restriction_review"`).
    AfterRestrictionReview,
}

impl CompactionFaultPhase {
    /// Wire name of this fault phase.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AfterSourceSeal => "after_source_seal",
            Self::AfterDestinationOpen => "after_destination_open",
            Self::AfterRecordImports => "after_record_imports",
            Self::AfterRestrictionReview => "after_restriction_review",
        }
    }
}

/// Optional callback invoked at durable step boundaries during
/// [`Store::seal_and_compact_stream`]. Returning `Err(_)` aborts at that
/// boundary and wraps the error in [`Error::CompactionIncomplete`].
pub type CompactionFaultHook = Arc<dyn Fn(CompactionFaultPhase) -> Result<(), Error> + Send + Sync>;

/// Request parameters for [`Store::seal_and_compact_stream`].
#[derive(Clone)]
pub struct CompactionRequest {
    /// Source stream to seal and compact.
    pub source_stream: String,
    /// Destination continuation stream to create or resume.
    pub destination_stream: String,
    /// Revision policy for `destination_stream`.
    pub mode: Mode,
    /// Retained records to import with `imported_from` provenance.
    pub records: Vec<CompactedRecord>,
    /// Whether unretired source records may be omitted from `records`.
    pub allow_drop_unretired: bool,
    /// Non-empty list refuses compaction with [`CompactionRefusalReason::ObligationPending`].
    pub pending_obligations: Vec<String>,
    /// Reviewer/operator provenance.
    pub reviewer: Provenance,
    /// External authorization artifact reference.
    pub authorization: Authorization,
    /// Optional review note (`1..=1024` scalar values when non-empty).
    pub note: String,
    /// Whether to reclaim the sealed predecessor journal after review.
    pub reclaim_predecessor: bool,
    /// Optional cold-archive directory path when `reclaim_predecessor` is true.
    pub archive_dir: String,
    /// Optional fault injection hook for crash-resume testing.
    pub fault_hook: Option<CompactionFaultHook>,
}

impl std::fmt::Debug for CompactionRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompactionRequest")
            .field("source_stream", &self.source_stream)
            .field("destination_stream", &self.destination_stream)
            .field("mode", &self.mode)
            .field("records", &self.records)
            .field("allow_drop_unretired", &self.allow_drop_unretired)
            .field("pending_obligations", &self.pending_obligations)
            .field("reviewer", &self.reviewer)
            .field("authorization", &self.authorization)
            .field("note", &self.note)
            .field("reclaim_predecessor", &self.reclaim_predecessor)
            .field("archive_dir", &self.archive_dir)
            .field("fault_hook", &self.fault_hook.is_some())
            .finish()
    }
}

/// Pairs a historical source pin with its imported destination pin.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ImportedPinMapping {
    /// Historical source pin.
    pub source_pin: Pin,
    /// Imported destination pin.
    pub destination_pin: Pin,
}

/// Result returned by [`Store::seal_and_compact_stream`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CompactionResult {
    /// Compaction outcome.
    pub outcome: CompactionOutcome,
    /// Refusal reason when `outcome == CompactionOutcome::Refused`.
    pub refusal_reason: Option<CompactionRefusalReason>,
    /// Detached seal of the source stream.
    pub seal: Option<StreamSeal>,
    /// Continuation binding written on the destination stream.
    pub continues: Option<Continues>,
    /// Imported pin mappings produced or verified during compaction.
    pub imported_pins: Vec<ImportedPinMapping>,
    /// Sequence number of the destination's `restrictions_reviewed` entry.
    pub review_seq: Option<u64>,
    /// Predecessor reclamation result when `reclaim_predecessor` was requested.
    pub reclaimed: Option<ReclaimResult>,
}

/// Outcome of [`Store::reclaim_sealed_ancestor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ReclaimOutcome {
    /// Predecessor journal and indexes were reclaimed (`"reclaimed"`).
    Reclaimed,
    /// Predecessor was already reclaimed for the same successor (`"already_reclaimed"`).
    AlreadyReclaimed,
    /// Reclamation was refused (`"refused"`).
    Refused,
}

impl ReclaimOutcome {
    /// Contract spelling of this outcome.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reclaimed => "reclaimed",
            Self::AlreadyReclaimed => "already_reclaimed",
            Self::Refused => "refused",
        }
    }
}

/// Reason why [`Store::reclaim_sealed_ancestor`] refused reclamation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ReclaimRefusalReason {
    /// Predecessor stream is not sealed (`"source_not_sealed"`).
    SourceNotSealed,
    /// Predecessor stream or ancestor carries an active hold (`"source_held"`).
    SourceHeld,
    /// Successor stream does not have a current review covering the sealed cut (`"restrictions_pending"`).
    RestrictionsPending,
    /// An unretired external body on predecessor is not referenced by successor (`"external_body_referenced"`).
    ExternalBodyReferenced,
    /// Caller declared pending obligations (`"obligation_pending"`).
    ObligationPending,
}

impl ReclaimRefusalReason {
    /// Contract spelling of this refusal reason.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SourceNotSealed => "source_not_sealed",
            Self::SourceHeld => "source_held",
            Self::RestrictionsPending => "restrictions_pending",
            Self::ExternalBodyReferenced => "external_body_referenced",
            Self::ObligationPending => "obligation_pending",
        }
    }
}

/// Request parameters for [`Store::reclaim_sealed_ancestor`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReclaimRequest {
    /// Sealed predecessor stream to reclaim.
    pub predecessor_stream: String,
    /// Verified continuation successor stream covering the sealed cut.
    pub successor_stream: String,
    /// Optional cold-archive directory path to write durable copies before unlinking.
    pub archive_dir: String,
    /// Non-empty list refuses reclamation with [`ReclaimRefusalReason::ObligationPending`].
    pub pending_obligations: Vec<String>,
}

/// Result returned by [`Store::reclaim_sealed_ancestor`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReclaimResult {
    /// Outcome.
    pub outcome: ReclaimOutcome,
    /// Refusal reason when `outcome == ReclaimOutcome::Refused`.
    pub refusal_reason: Option<ReclaimRefusalReason>,
    /// Predecessor stream identifier.
    pub predecessor_stream: String,
    /// Successor stream identifier.
    pub successor_stream: String,
    /// Canonical JCS SHA-256 digest of the predecessor's detached seal.
    pub seal_digest: Option<String>,
    /// Journal bytes reclaimed.
    pub reclaimed_journal_bytes: i64,
    /// Derived index bytes reclaimed.
    pub reclaimed_index_bytes: i64,
    /// Path to archived journal copy, if `archive_dir` was provided.
    pub archived_journal_path: Option<String>,
    /// Path to archived seal copy, if `archive_dir` was provided.
    pub archived_seal_path: Option<String>,
}

/// Logical vs. physical byte accounting for one stream.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct StreamStorageUsage {
    /// Stream identifier.
    pub stream: String,
    /// Whether the stream is sealed.
    pub sealed: bool,
    /// Whether the stream's journal has been reclaimed.
    pub reclaimed: bool,
    /// Bytes occupied by `journal.ndjson`.
    pub logical_journal_bytes: i64,
    /// Bytes occupied by `heads.idx`, `keys.idx`, and `records.idx`.
    pub derived_index_bytes: i64,
    /// Bytes occupied by `stream-seal.json`, `reclaimed.json`, and `SEALED`.
    pub seal_metadata_bytes: i64,
    /// Bytes occupied by temporary `.tmp-*` index-rewrite files.
    pub temp_rewrite_bytes: i64,
    /// Largest single derived index file size in bytes.
    pub max_single_index_rewrite_bytes: i64,
    /// Total physical bytes allocated across all files in the stream directory.
    pub physical_allocated_bytes: i64,
}

/// Logical vs. physical byte accounting across a [`Store`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct StoreStorageUsage {
    /// Total journal bytes across all streams.
    pub logical_journal_bytes: i64,
    /// Total journal bytes across unsealed streams.
    pub active_logical_journal_bytes: i64,
    /// Total journal bytes across sealed streams.
    pub sealed_logical_journal_bytes: i64,
    /// Total derived index bytes across all streams.
    pub derived_index_bytes: i64,
    /// Total seal and reclamation metadata bytes across all streams.
    pub seal_metadata_bytes: i64,
    /// Total external body bytes under `bodies/sha256`.
    pub body_bytes: i64,
    /// Total temporary index-rewrite file bytes across all streams.
    pub temp_rewrite_bytes: i64,
    /// Largest single derived index file size across all streams.
    pub max_single_index_rewrite_bytes: i64,
    /// Total physical bytes allocated across streams and bodies.
    pub physical_allocated_bytes: i64,
    /// Per-stream breakdown.
    pub streams: Vec<StreamStorageUsage>,
}

#[derive(Debug, Clone)]
pub(crate) struct ReclaimedPredecessorDoc {
    pub(crate) v: i64,
    pub(crate) predecessor_stream: String,
    pub(crate) successor_stream: String,
    pub(crate) continues_stream: String,
    pub(crate) cut_seq: u64,
    pub(crate) cut_digest: String,
    pub(crate) seal_digest: String,
    pub(crate) effective_restriction_manifest_digest: String,
    pub(crate) manifest: Node,
    pub(crate) has_ancestor_hold: bool,
    pub(crate) known_pins: Vec<Pin>,
    pub(crate) known_pin_seqs: Vec<u64>,
    pub(crate) historical_cuts: Vec<SealedCutInfo>,
    pub(crate) imported_bindings: Vec<ImportedPinMapping>,
    pub(crate) unretired_bodies: Vec<BodyKey>,
    pub(crate) reclaimed_journal_bytes: i64,
    pub(crate) reclaimed_index_bytes: i64,
    pub(crate) archived_journal_path: String,
    pub(crate) archived_seal_path: String,
    pub(crate) reclaimed_at: String,
    pub(crate) mac: String,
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

fn i64_of(v: &Node) -> Option<i64> {
    if v.kind != Kind::Number {
        return None;
    }
    if v.is_int {
        return Some(v.int_val);
    }
    v.token.parse::<i64>().ok()
}

fn u64_of(v: &Node) -> Option<u64> {
    if v.kind != Kind::Number {
        return None;
    }
    if v.is_int {
        return u64::try_from(v.int_val).ok();
    }
    v.token.parse::<u64>().ok()
}

fn u64_at(n: &Node, name: &str) -> Option<u64> {
    u64_of(n.get(name)?)
}

fn i64_at_opt(n: &Node, name: &str) -> Option<i64> {
    i64_of(n.get(name)?)
}

fn pub_pin_node(p: &Pin) -> Node {
    Node::object(vec![
        m("stream", s(&p.stream)),
        m("record_id", s(&p.record_id)),
        m("revision", Node::uint(p.revision)),
        m("digest", s(&p.digest)),
    ])
}

fn parse_pub_pin(n: &Node) -> Option<Pin> {
    if n.kind != Kind::Object {
        return None;
    }
    let stream = n
        .get("stream")
        .filter(|v| v.kind == Kind::String)?
        .str_val
        .clone();
    let record_id = n
        .get("record_id")
        .filter(|v| v.kind == Kind::String)?
        .str_val
        .clone();
    let revision = u64_at(n, "revision")?;
    let digest = n
        .get("digest")
        .filter(|v| v.kind == Kind::String)?
        .str_val
        .clone();
    Some(Pin {
        stream,
        record_id,
        revision,
        digest,
    })
}

fn parse_provenance(n: &Node) -> Option<Provenance> {
    if n.kind != Kind::Object {
        return None;
    }
    Some(Provenance {
        actor_kind: n
            .get("actor_kind")
            .filter(|v| v.kind == Kind::String)?
            .str_val
            .clone(),
        actor: n
            .get("actor")
            .filter(|v| v.kind == Kind::String)?
            .str_val
            .clone(),
        supervisor: n
            .get("supervisor")
            .filter(|v| v.kind == Kind::String)
            .map(|v| v.str_val.clone())
            .unwrap_or_default(),
        model: n
            .get("model")
            .filter(|v| v.kind == Kind::String)
            .map(|v| v.str_val.clone())
            .unwrap_or_default(),
        tool: n
            .get("tool")
            .filter(|v| v.kind == Kind::String)
            .map(|v| v.str_val.clone())
            .unwrap_or_default(),
    })
}

fn parse_authorization(n: &Node) -> Option<Authorization> {
    if n.kind != Kind::Object {
        return None;
    }
    Some(Authorization {
        r#ref: n
            .get("ref")
            .filter(|v| v.kind == Kind::String)?
            .str_val
            .clone(),
        digest: n
            .get("digest")
            .filter(|v| v.kind == Kind::String)?
            .str_val
            .clone(),
    })
}

fn default_seal_trust_profile_node() -> Node {
    Node::object(vec![m("id", s("recordprims-fs")), m("version", s("v2"))])
}

/// Constant-time byte-slice equality (matches `hmac.Equal` in Go).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Encodes `ReclaimedPredecessorDoc` into a `wire::Node` matching Go's
/// `reclaimedPredecessorDoc` JSON tags and `omitempty` rules exactly (including
/// `"Digest"` / `"Length"` on `unretired_bodies` from `journal.BodyKey`).
fn reclaimed_doc_to_node(doc: &ReclaimedPredecessorDoc, include_mac: bool) -> Node {
    let mut fields = vec![
        m("v", Node::int(doc.v)),
        m("predecessor_stream", s(&doc.predecessor_stream)),
        m("successor_stream", s(&doc.successor_stream)),
    ];
    if !doc.continues_stream.is_empty() {
        fields.push(m("continues_stream", s(&doc.continues_stream)));
    }
    fields.push(m("cut_seq", Node::uint(doc.cut_seq)));
    fields.push(m("cut_digest", s(&doc.cut_digest)));
    fields.push(m("seal_digest", s(&doc.seal_digest)));
    fields.push(m(
        "effective_restriction_manifest_digest",
        s(&doc.effective_restriction_manifest_digest),
    ));
    fields.push(m("manifest", doc.manifest.clone()));
    fields.push(m("has_ancestor_hold", Node::boolean(doc.has_ancestor_hold)));
    fields.push(m(
        "known_pins",
        Node::array(doc.known_pins.iter().map(pub_pin_node).collect()),
    ));
    if !doc.known_pin_seqs.is_empty() {
        fields.push(m(
            "known_pin_seqs",
            Node::array(doc.known_pin_seqs.iter().map(|&q| Node::uint(q)).collect()),
        ));
    }
    if !doc.historical_cuts.is_empty() {
        fields.push(m(
            "historical_cuts",
            Node::array(
                doc.historical_cuts
                    .iter()
                    .map(|hc| {
                        Node::object(vec![
                            m("cut_seq", Node::int(hc.cut_seq)),
                            m("cut_digest", s(&hc.cut_digest)),
                            m("manifest_digest", s(&hc.manifest_digest)),
                        ])
                    })
                    .collect(),
            ),
        ));
    }
    if !doc.imported_bindings.is_empty() {
        fields.push(m(
            "imported_bindings",
            Node::array(
                doc.imported_bindings
                    .iter()
                    .map(|b| {
                        Node::object(vec![
                            m("source_pin", pub_pin_node(&b.source_pin)),
                            m("destination_pin", pub_pin_node(&b.destination_pin)),
                        ])
                    })
                    .collect(),
            ),
        ));
    }
    if !doc.unretired_bodies.is_empty() {
        fields.push(m(
            "unretired_bodies",
            Node::array(
                doc.unretired_bodies
                    .iter()
                    .map(|bk| {
                        Node::object(vec![
                            m("Digest", s(&bk.digest)),
                            m("Length", Node::int(bk.length)),
                        ])
                    })
                    .collect(),
            ),
        ));
    }
    fields.push(m(
        "reclaimed_journal_bytes",
        Node::int(doc.reclaimed_journal_bytes),
    ));
    fields.push(m(
        "reclaimed_index_bytes",
        Node::int(doc.reclaimed_index_bytes),
    ));
    if !doc.archived_journal_path.is_empty() {
        fields.push(m("archived_journal_path", s(&doc.archived_journal_path)));
    }
    if !doc.archived_seal_path.is_empty() {
        fields.push(m("archived_seal_path", s(&doc.archived_seal_path)));
    }
    fields.push(m("reclaimed_at", s(&doc.reclaimed_at)));
    if include_mac && !doc.mac.is_empty() {
        fields.push(m("mac", s(&doc.mac)));
    }
    Node::object(fields)
}

fn parse_reclaimed_doc(raw: &[u8]) -> Option<ReclaimedPredecessorDoc> {
    let node = wire::parse_json(raw).ok()?;
    if node.kind != Kind::Object {
        return None;
    }
    let v = i64_at_opt(&node, "v")?;
    let predecessor_stream = node
        .get("predecessor_stream")
        .filter(|x| x.kind == Kind::String)?
        .str_val
        .clone();
    let successor_stream = node
        .get("successor_stream")
        .filter(|x| x.kind == Kind::String)?
        .str_val
        .clone();
    let continues_stream = match node.get("continues_stream") {
        None => String::new(),
        Some(x) if x.kind == Kind::String => x.str_val.clone(),
        Some(_) => return None,
    };
    let cut_seq = u64_at(&node, "cut_seq")?;
    let cut_digest = node
        .get("cut_digest")
        .filter(|x| x.kind == Kind::String)?
        .str_val
        .clone();
    let seal_digest = node
        .get("seal_digest")
        .filter(|x| x.kind == Kind::String)?
        .str_val
        .clone();
    let effective_restriction_manifest_digest = node
        .get("effective_restriction_manifest_digest")
        .filter(|x| x.kind == Kind::String)?
        .str_val
        .clone();
    let manifest = node.get("manifest")?.clone();
    let has_ancestor_hold = match node.get("has_ancestor_hold") {
        None => false,
        Some(x) if x.kind == Kind::Bool => x.bool_val,
        Some(_) => return None,
    };
    let mut known_pins = Vec::new();
    if let Some(kp) = node.get("known_pins") {
        if kp.kind != Kind::Array {
            return None;
        }
        for el in &kp.elems {
            known_pins.push(parse_pub_pin(el)?);
        }
    }
    let mut known_pin_seqs = Vec::new();
    if let Some(ks) = node.get("known_pin_seqs") {
        if ks.kind != Kind::Array {
            return None;
        }
        for el in &ks.elems {
            known_pin_seqs.push(u64_of(el)?);
        }
    }
    let mut historical_cuts = Vec::new();
    if let Some(hcs) = node.get("historical_cuts") {
        if hcs.kind != Kind::Array {
            return None;
        }
        for el in &hcs.elems {
            if el.kind != Kind::Object {
                return None;
            }
            let cs = i64_at_opt(el, "cut_seq")?;
            let cd = el
                .get("cut_digest")
                .filter(|x| x.kind == Kind::String)?
                .str_val
                .clone();
            let md = el
                .get("manifest_digest")
                .filter(|x| x.kind == Kind::String)?
                .str_val
                .clone();
            historical_cuts.push(SealedCutInfo {
                cut_seq: cs,
                cut_digest: cd,
                manifest_digest: md,
            });
        }
    }
    let mut imported_bindings = Vec::new();
    if let Some(ibs) = node.get("imported_bindings") {
        if ibs.kind != Kind::Array {
            return None;
        }
        for el in &ibs.elems {
            if el.kind != Kind::Object {
                return None;
            }
            let sp = parse_pub_pin(el.get("source_pin")?)?;
            let dp = parse_pub_pin(el.get("destination_pin")?)?;
            imported_bindings.push(ImportedPinMapping {
                source_pin: sp,
                destination_pin: dp,
            });
        }
    }
    let mut unretired_bodies = Vec::new();
    if let Some(ubs) = node.get("unretired_bodies") {
        if ubs.kind != Kind::Array {
            return None;
        }
        for el in &ubs.elems {
            if el.kind != Kind::Object {
                return None;
            }
            let dig = el
                .get("Digest")
                .filter(|x| x.kind == Kind::String)?
                .str_val
                .clone();
            let len = i64_at_opt(el, "Length")?;
            unretired_bodies.push(BodyKey {
                digest: dig,
                length: len,
            });
        }
    }
    let reclaimed_journal_bytes = match node.get("reclaimed_journal_bytes") {
        None => 0,
        Some(x) => i64_of(x)?,
    };
    let reclaimed_index_bytes = match node.get("reclaimed_index_bytes") {
        None => 0,
        Some(x) => i64_of(x)?,
    };
    let archived_journal_path = match node.get("archived_journal_path") {
        None => String::new(),
        Some(x) if x.kind == Kind::String => x.str_val.clone(),
        Some(_) => return None,
    };
    let archived_seal_path = match node.get("archived_seal_path") {
        None => String::new(),
        Some(x) if x.kind == Kind::String => x.str_val.clone(),
        Some(_) => return None,
    };
    let reclaimed_at = node
        .get("reclaimed_at")
        .filter(|x| x.kind == Kind::String)?
        .str_val
        .clone();
    let mac = match node.get("mac") {
        None => String::new(),
        Some(x) if x.kind == Kind::String => x.str_val.clone(),
        Some(_) => return None,
    };
    Some(ReclaimedPredecessorDoc {
        v,
        predecessor_stream,
        successor_stream,
        continues_stream,
        cut_seq,
        cut_digest,
        seal_digest,
        effective_restriction_manifest_digest,
        manifest,
        has_ancestor_hold,
        known_pins,
        known_pin_seqs,
        historical_cuts,
        imported_bindings,
        unretired_bodies,
        reclaimed_journal_bytes,
        reclaimed_index_bytes,
        archived_journal_path,
        archived_seal_path,
        reclaimed_at,
        mac,
    })
}

/// Canonical JCS bytes + trailing LF (matching Go's `canonicalJSON`).
fn canonical_json_line(node: &Node) -> Result<Vec<u8>, Error> {
    let mut out = canon::canonicalize(&wire::encode(node))?;
    out.push(b'\n');
    Ok(out)
}

fn compute_reclaimed_mac(diag_key: &[u8], doc: &ReclaimedPredecessorDoc) -> Result<String, Error> {
    let node = reclaimed_doc_to_node(doc, false);
    let canon_bytes = canonical_json_line(&node)?;
    let sum = hmac_sha256(
        diag_key,
        &[b"recordprims/reclaimed_predecessor/v1\n", &canon_bytes],
    );
    Ok(format!("hmac-sha256:{}", hex_encode(&sum)))
}

fn write_archive_file_durable(
    arch_root: &Root,
    name: &str,
    data: &[u8],
    fso: crate::fsroot::Options,
) -> Result<(), Error> {
    match arch_root.stat_verified(name, false, fso) {
        Ok(_) => {}
        Err(e) if e.is_not_found() => {}
        Err(FsRootError::Io(_, ioe)) => return Err(Error::io("stat", &ioe, false)),
        Err(_) => return Err(Error::store_invalid("invalid archive target")),
    }
    let mut rbuf = [0u8; 8];
    fill_random(&mut rbuf)?;
    let tmp = format!(".tmp-{name}-{}", hex_encode(&rbuf));
    let mut f = arch_root
        .create_exclusive(&tmp, 0o600, fso)
        .map_err(|e| e.into_store_error("create", false))?;
    if let Err(e) = f.write_all(data) {
        drop(f);
        let _ = arch_root.remove(&tmp, fso);
        return Err(Error::io("write", &e, false));
    }
    if let Err(e) = f.sync_all() {
        drop(f);
        let _ = arch_root.remove(&tmp, fso);
        return Err(Error::io("fsync", &e, false));
    }
    drop(f);
    if let Err(e) = arch_root.rename(&tmp, name, fso) {
        let _ = arch_root.remove(&tmp, fso);
        return Err(e.into_store_error("rename", false));
    }
    arch_root
        .sync_dir(".", fso)
        .map_err(|e| e.into_store_error("fsync_dir", false))
}

fn seal_refusal_to_compaction(r: SealRefusalReason) -> CompactionRefusalReason {
    match r {
        SealRefusalReason::SourceHeld => CompactionRefusalReason::SourceHeld,
        SealRefusalReason::RestrictionsPending => CompactionRefusalReason::RestrictionsPending,
        SealRefusalReason::ObligationPending => CompactionRefusalReason::ObligationPending,
    }
}

fn reclaim_refusal_to_compaction(r: ReclaimRefusalReason) -> CompactionRefusalReason {
    match r {
        ReclaimRefusalReason::SourceNotSealed => CompactionRefusalReason::SourceNotSealed,
        ReclaimRefusalReason::SourceHeld => CompactionRefusalReason::SourceHeld,
        ReclaimRefusalReason::RestrictionsPending => CompactionRefusalReason::RestrictionsPending,
        ReclaimRefusalReason::ExternalBodyReferenced => {
            CompactionRefusalReason::ExternalBodyReferenced
        }
        ReclaimRefusalReason::ObligationPending => CompactionRefusalReason::ObligationPending,
    }
}

impl Stream<'_> {
    /// Returns the current restriction-review state of this stream under the
    /// store lock.
    pub fn continuation_state(&self) -> Result<ContinuationState, Error> {
        let store = &*self.store.inner;
        store.with_lock(|| {
            let rep = store.replay_stream(&self.id)?;
            let app_dig = rep
                .st
                .applied_restriction_manifest_digest()
                .map_err(|r| Error::journal_invalid(r.reason))?;
            let destination_cut_seq = u64::try_from(rep.last_seq).unwrap_or(0);
            let Some(cont) = rep.continues else {
                return Ok(ContinuationState {
                    is_continuation: false,
                    continues: None,
                    review_pending: false,
                    source_state_digest: None,
                    destination_applied_state_digest: app_dig,
                    destination_cut_seq,
                    source_sealed: false,
                    source_seal_digest: None,
                    last_review_seq: None,
                    last_review_at: None,
                });
            };
            let src_dig = rep
                .st
                .source_manifest_digest()
                .map_err(|r| Error::journal_invalid(r.reason))?;
            let (last_review_seq, last_review_at) = match rep.st.review_node() {
                Some(rn) => (
                    u64_at(&rn, "seq"),
                    rn.get("at")
                        .filter(|v| v.kind == Kind::String)
                        .map(|v| v.str_val.clone()),
                ),
                None => (None, None),
            };
            let src_seal_path = format!("{}/stream-seal.json", stream_dir(&cont.stream));
            let mut source_sealed = false;
            let mut source_seal_digest = None;
            if store.exists(&src_seal_path).unwrap_or(false) {
                if let Ok(raw_seal) =
                    read_file_verified(&store.root, &src_seal_path, store.fso, MAX_JOURNAL_BYTES)
                {
                    if let Ok(seal_dig) = canon::digest(&raw_seal) {
                        source_sealed = true;
                        source_seal_digest = Some(seal_dig);
                    }
                }
            }
            Ok(ContinuationState {
                is_continuation: true,
                continues: Some(cont),
                review_pending: rep.st.review_pending(),
                source_state_digest: Some(src_dig),
                destination_applied_state_digest: app_dig,
                destination_cut_seq,
                source_sealed,
                source_seal_digest,
                last_review_seq,
                last_review_at,
            })
        })
    }

    /// Records a `restrictions_reviewed` entry on a continuation stream after
    /// verifying that the caller-supplied source and destination digests match
    /// the current replayed state under the store lock.
    pub fn establish_restrictions(
        &self,
        rev: &RestrictionReview,
    ) -> Result<RestrictionReviewResult, Error> {
        if !valid_provenance(&rev.reviewer) {
            return Err(Error::schema("invalid reviewer provenance"));
        }
        if !valid_authorization(Some(&rev.authorization)) {
            return Err(Error::schema("invalid authorization"));
        }
        if !rev.note.is_empty() && !valid_wire_string(&rev.note, 1, 1024) {
            return Err(Error::schema("invalid review note"));
        }
        if rev.source_cut_seq < 1
            || rev.source_cut_seq > MAX_SAFE_INTEGER as u64
            || !valid_digest(&rev.source_cut_digest)
            || !valid_digest(&rev.source_state_digest)
            || rev.destination_cut_seq < 1
            || rev.destination_cut_seq > MAX_SAFE_INTEGER as u64
            || !valid_digest(&rev.destination_applied_state_digest)
        {
            return Err(Error::schema("invalid restriction review digests or cuts"));
        }
        let store = &*self.store.inner;
        store.with_lock(|| {
            let mut rep = store.replay_stream(&self.id)?;
            if rep.sealed {
                return Err(Error::StreamSealed);
            }
            store.establish_restrictions_locked(&mut rep, rev, true)
        })
    }

    /// Resolves a pin from this stream or any sealed/reclaimed ancestor in its
    /// continuation chain to its corresponding imported pin on this stream.
    pub fn resolve_source_pin(&self, source_pin: &Pin) -> Result<Option<Pin>, Error> {
        if !valid_stream_id(&source_pin.stream)
            || !valid_record_id(&source_pin.record_id)
            || source_pin.revision < 1
            || source_pin.revision > MAX_SAFE_INTEGER as u64
            || !valid_digest(&source_pin.digest)
        {
            return Err(Error::schema("invalid source pin"));
        }
        let store = &*self.store.inner;
        store.with_lock(|| {
            let rep = store.replay_stream(&self.id)?;
            if source_pin.stream == self.id {
                let pk = journal::Pin {
                    stream: source_pin.stream.clone(),
                    record_id: source_pin.record_id.clone(),
                    revision: i64::try_from(source_pin.revision).unwrap_or(i64::MAX),
                    digest: source_pin.digest.clone(),
                };
                if rep.st.records().contains_key(&pk) {
                    return Ok(Some(source_pin.clone()));
                }
                return Ok(None);
            }
            let direct: Vec<ImportedPinMapping> = rep
                .st
                .imported_pin_bindings()
                .into_iter()
                .map(|b| ImportedPinMapping {
                    source_pin: Pin {
                        stream: b.source_pin.stream,
                        record_id: b.source_pin.record_id,
                        revision: u64::try_from(b.source_pin.revision).unwrap_or(0),
                        digest: b.source_pin.digest,
                    },
                    destination_pin: Pin {
                        stream: b.destination_pin.stream,
                        record_id: b.destination_pin.record_id,
                        revision: u64::try_from(b.destination_pin.revision).unwrap_or(0),
                        digest: b.destination_pin.digest,
                    },
                })
                .collect();
            for dm in &direct {
                if &dm.source_pin == source_pin {
                    return Ok(Some(dm.destination_pin.clone()));
                }
            }
            if let Some(cont) = &rep.continues {
                let mut seen = HashSet::new();
                seen.insert(stream_hash(&self.id));
                let anc_mappings = store.collect_reclaimed_or_live_pin_mappings(&cont.stream, seen);
                for am in &anc_mappings {
                    if &am.source_pin == source_pin {
                        for dm in &direct {
                            if dm.source_pin == am.destination_pin {
                                return Ok(Some(dm.destination_pin.clone()));
                            }
                        }
                    }
                }
            }
            Ok(None)
        })
    }

    /// Reports logical vs. physical byte accounting for this stream.
    pub fn storage_usage(&self) -> Result<StreamStorageUsage, Error> {
        let store = &*self.store.inner;
        store.with_lock(|| store.stream_storage_usage_locked(&stream_hash(&self.id), &self.id))
    }
}

impl OwnedStream {
    /// Returns the current restriction-review state of this stream under the
    /// store lock.
    pub fn continuation_state(&self) -> Result<ContinuationState, Error> {
        self.as_stream().continuation_state()
    }

    /// Records a `restrictions_reviewed` entry on a continuation stream.
    pub fn establish_restrictions(
        &self,
        rev: &RestrictionReview,
    ) -> Result<RestrictionReviewResult, Error> {
        self.as_stream().establish_restrictions(rev)
    }

    /// Resolves a pin from this stream or any sealed/reclaimed ancestor in its
    /// continuation chain to its corresponding imported pin on this stream.
    pub fn resolve_source_pin(&self, source_pin: &Pin) -> Result<Option<Pin>, Error> {
        self.as_stream().resolve_source_pin(source_pin)
    }

    /// Reports logical vs. physical byte accounting for this stream.
    pub fn storage_usage(&self) -> Result<StreamStorageUsage, Error> {
        self.as_stream().storage_usage()
    }
}

impl Store {
    /// Creates and persists a detached `durable-record/v1` `stream-seal.json`
    /// for `req.stream` at its current cut, fencing any subsequent writes.
    pub fn seal_stream(&self, req: &SealStreamRequest) -> Result<SealStreamResult, Error> {
        if !valid_stream_id(&req.stream) {
            return Err(Error::schema("invalid stream id"));
        }
        if req.stream == self.inner.profile.runtime.body_removal_stream {
            return Err(Error::schema("cannot seal designated body-removal stream"));
        }
        if !valid_provenance(&req.provenance) {
            return Err(Error::schema("invalid seal provenance"));
        }
        if !valid_authorization(Some(&req.authorization)) {
            return Err(Error::schema("invalid seal authorization"));
        }
        self.inner.with_lock(|| self.inner.seal_stream_locked(req))
    }

    /// Reads and verifies the detached `stream-seal.json` for `stream_id`
    /// against the stream's journal (or its verified reclaimed-predecessor
    /// summary after [`Store::reclaim_sealed_ancestor`]).
    pub fn verify_stream_seal(&self, stream_id: &str) -> Result<Option<StreamSeal>, Error> {
        if !valid_stream_id(stream_id) {
            return Err(Error::schema("invalid stream id"));
        }
        self.inner.with_lock(|| {
            let sdir = stream_dir(stream_id);
            if !self.inner.exists(&format!("{sdir}/stream-seal.json"))? {
                return Ok(None);
            }
            if self.inner.exists(&format!("{sdir}/reclaimed.json"))? {
                if self
                    .inner
                    .verify_reclaimed_predecessor_dir(stream_id, &HashSet::new())
                    .is_none()
                {
                    return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
                }
            } else {
                let rep = self.inner.replay_stream(stream_id)?;
                if !rep.sealed {
                    return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
                }
            }
            let Some(seal) = self.inner.load_and_verify_seal_doc(stream_id) else {
                return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
            };
            Ok(Some(seal))
        })
    }

    /// Seals `req.source_stream`, opens or resumes `req.destination_stream`
    /// bound to the sealed cut, imports `req.records` with `imported_from`
    /// provenance (syncing derived indexes once at the end of the import
    /// batch), commits `restrictions_reviewed`, and optionally reclaims the
    /// sealed predecessor journal.
    pub fn seal_and_compact_stream(
        &self,
        req: &CompactionRequest,
    ) -> Result<CompactionResult, Error> {
        if !valid_stream_id(&req.source_stream) || !valid_stream_id(&req.destination_stream) {
            return Err(Error::schema("invalid stream id"));
        }
        if req.source_stream == req.destination_stream
            || req.source_stream == self.inner.profile.runtime.body_removal_stream
            || req.destination_stream == self.inner.profile.runtime.body_removal_stream
        {
            return Err(Error::schema("invalid source or destination stream"));
        }
        if !valid_provenance(&req.reviewer) {
            return Err(Error::schema("invalid reviewer provenance"));
        }
        if !valid_authorization(Some(&req.authorization)) {
            return Err(Error::schema("invalid authorization"));
        }
        if !req.note.is_empty() && !valid_wire_string(&req.note, 1, 1024) {
            return Err(Error::schema("invalid review note"));
        }

        struct PreparedImport {
            rec_node: Node,
            rec_digest: String,
            rid: String,
            rev: i64,
            has_body: bool,
            body_hex: String,
            body_len: i64,
            body_dig: String,
            source_pin: Pin,
            key: String,
        }

        let mut prepared = Vec::with_capacity(req.records.len());
        let mut seen_keys = HashSet::with_capacity(req.records.len());
        let mut seen_src_pins = HashSet::with_capacity(req.records.len());
        let mut seen_dst_id_revs = HashSet::with_capacity(req.records.len());

        for cr in &req.records {
            if !valid_wire_string(&cr.idempotency_key, 1, 256)
                || !seen_keys.insert(cr.idempotency_key.clone())
            {
                return Err(Error::schema(
                    "invalid or duplicate compaction idempotency key",
                ));
            }
            if cr.source_pin.stream != req.source_stream
                || !valid_record_id(&cr.source_pin.record_id)
                || cr.source_pin.revision < 1
                || cr.source_pin.revision > MAX_SAFE_INTEGER as u64
                || !valid_digest(&cr.source_pin.digest)
                || !seen_src_pins.insert(cr.source_pin.clone())
            {
                return Err(Error::schema("invalid or duplicate compaction source pin"));
            }
            let rn = wire::ingest(&cr.record, wire::KIND_RECORD)
                .map_err(|r| Error::schema(format!("record ingest: {}", r.reason)))?;
            shape::validate("v1/record.schema.json", &rn)
                .map_err(|_| Error::schema("record shape"))?;
            if str_at(&rn, "stream") != req.destination_stream
                || str_at(&rn, "record_id") != cr.source_pin.record_id
            {
                return Err(Error::schema(
                    "compacted record stream or record_id mismatch",
                ));
            }
            let rev = int_at(&rn, "revision");
            if rev > 1
                && rn
                    .get("supersedes")
                    .is_none_or(|sup| int_at(sup, "revision") != rev - 1)
            {
                return Err(Error::schema("supersedes_revision"));
            }
            let rid = str_at(&rn, "record_id").to_owned();
            if !seen_dst_id_revs.insert((rid.clone(), rev)) {
                return Err(Error::schema("duplicate destination record revision"));
            }
            let dig =
                canon::digest(&wire::encode(&rn)).map_err(|_| Error::schema("record digest"))?;
            let (has_body, body_dig, body_len, body_hex) = match rn.get("body") {
                Some(b) => {
                    let bd = str_at(b, "digest").to_owned();
                    let bl = int_at(b, "length");
                    let bh = digest_hex(&bd).to_owned();
                    (true, bd, bl, bh)
                }
                None => (false, String::new(), 0, String::new()),
            };
            prepared.push(PreparedImport {
                rec_node: rn,
                rec_digest: dig,
                rid,
                rev,
                has_body,
                body_hex,
                body_len,
                body_dig,
                source_pin: cr.source_pin.clone(),
                key: cr.idempotency_key.clone(),
            });
        }

        let mut progressed_phase: &'static str = "";
        let store = &*self.inner;
        let locked = store.with_lock(|| {
            if !req.pending_obligations.is_empty() {
                return Ok(CompactionResult {
                    outcome: CompactionOutcome::Refused,
                    refusal_reason: Some(CompactionRefusalReason::ObligationPending),
                    seal: None,
                    continues: None,
                    imported_pins: Vec::new(),
                    review_seq: None,
                    reclaimed: None,
                });
            }

            let src_dir = stream_dir(&req.source_stream);
            let src_reclaimed = store.exists(&format!("{src_dir}/reclaimed.json"))?;

            let Some(src_retired) =
                store.source_retired_record_ids(&req.source_stream, &HashSet::new())
            else {
                return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
            };
            for pi in &prepared {
                if src_retired.contains(&pi.rid) {
                    return Err(Error::schema("unimported_retired_record_id"));
                }
            }

            let seal = if !src_reclaimed {
                let src_rep = store.replay_stream(&req.source_stream)?;
                if !src_rep.st.active_holds().is_empty() || src_rep.st.has_ancestor_hold() {
                    return Ok(CompactionResult {
                        outcome: CompactionOutcome::Refused,
                        refusal_reason: Some(CompactionRefusalReason::SourceHeld),
                        seal: None,
                        continues: None,
                        imported_pins: Vec::new(),
                        review_seq: None,
                        reclaimed: None,
                    });
                }
                if src_rep.st.review_pending() {
                    return Ok(CompactionResult {
                        outcome: CompactionOutcome::Refused,
                        refusal_reason: Some(CompactionRefusalReason::RestrictionsPending),
                        seal: None,
                        continues: None,
                        imported_pins: Vec::new(),
                        review_seq: None,
                        reclaimed: None,
                    });
                }

                let src_records = src_rep.st.records();
                let mut imported_record_ids = HashSet::with_capacity(prepared.len());
                let mut preserved_bodies = HashSet::new();
                for pi in &prepared {
                    let spk = journal::Pin {
                        stream: pi.source_pin.stream.clone(),
                        record_id: pi.source_pin.record_id.clone(),
                        revision: i64::try_from(pi.source_pin.revision).unwrap_or(i64::MAX),
                        digest: pi.source_pin.digest.clone(),
                    };
                    if !src_records.contains_key(&spk) {
                        return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
                    }
                    imported_record_ids.insert(pi.rid.as_str());
                    if pi.has_body {
                        preserved_bodies.insert(BodyKey {
                            digest: pi.body_dig.clone(),
                            length: pi.body_len,
                        });
                    }
                }
                if !req.allow_drop_unretired {
                    let mut seen_rid = HashSet::new();
                    for pk in src_records.keys() {
                        if !seen_rid.insert(pk.record_id.as_str()) {
                            continue;
                        }
                        if !src_rep.st.is_retired(&pk.record_id)
                            && !imported_record_ids.contains(pk.record_id.as_str())
                        {
                            return Ok(CompactionResult {
                                outcome: CompactionOutcome::Refused,
                                refusal_reason: Some(
                                    CompactionRefusalReason::UnretiredRecordDropped,
                                ),
                                seal: None,
                                continues: None,
                                imported_pins: Vec::new(),
                                review_seq: None,
                                reclaimed: None,
                            });
                        }
                    }
                }
                for (pk, rec_node) in src_records {
                    if src_rep.st.is_retired(&pk.record_id) {
                        continue;
                    }
                    if let Some(b_node) = rec_node.get("body") {
                        let bk = BodyKey {
                            digest: str_at(b_node, "digest").to_owned(),
                            length: int_at(b_node, "length"),
                        };
                        if !preserved_bodies.contains(&bk) {
                            return Ok(CompactionResult {
                                outcome: CompactionOutcome::Refused,
                                refusal_reason: Some(
                                    CompactionRefusalReason::ExternalBodyUnpreserved,
                                ),
                                seal: None,
                                continues: None,
                                imported_pins: Vec::new(),
                                review_seq: None,
                                reclaimed: None,
                            });
                        }
                    }
                }

                let seal_res = store.seal_stream_locked(&SealStreamRequest {
                    stream: req.source_stream.clone(),
                    provenance: req.reviewer.clone(),
                    authorization: req.authorization.clone(),
                    pending_obligations: Vec::new(),
                })?;
                if seal_res.outcome == SealOutcome::Refused {
                    return Ok(CompactionResult {
                        outcome: CompactionOutcome::Refused,
                        refusal_reason: seal_res.refusal_reason.map(seal_refusal_to_compaction),
                        seal: None,
                        continues: None,
                        imported_pins: Vec::new(),
                        review_seq: None,
                        reclaimed: None,
                    });
                }
                if seal_res.outcome == SealOutcome::Sealed {
                    progressed_phase = "sealing_source";
                }
                seal_res
                    .seal
                    .ok_or_else(|| Error::journal_invalid(journal::REASON_CONTINUATION))?
            } else {
                store
                    .load_and_verify_seal_doc(&req.source_stream)
                    .ok_or_else(|| Error::journal_invalid(journal::REASON_CONTINUATION))?
            };

            if let Some(hook) = &req.fault_hook {
                if let Err(ferr) = hook(CompactionFaultPhase::AfterSourceSeal) {
                    progressed_phase = "sealing_source";
                    return Err(ferr);
                }
            }

            let cont_spec = Continues {
                capability: "contract: durable-record/v1".to_owned(),
                stream: req.source_stream.clone(),
                cut_seq: seal.cut_seq,
                cut_digest: seal.cut_digest.clone(),
            };

            let dst_dir = stream_dir(&req.destination_stream);
            if !store.dir_exists(&dst_dir)? {
                store.verify_continuation_source(&req.destination_stream, &cont_spec)?;
                let cont_node = Node::object(vec![
                    m("capability", s(&cont_spec.capability)),
                    m("stream", s(&cont_spec.stream)),
                    m("cut_seq", Node::uint(cont_spec.cut_seq)),
                    m("cut_digest", s(&cont_spec.cut_digest)),
                ]);
                let now = format_instant(store.clock.now());
                create_stream_journal(
                    &store.root,
                    store.fso,
                    &store.appender,
                    &req.destination_stream,
                    req.mode.as_str(),
                    &store.profile.runtime.failure_model,
                    &now,
                    Some(cont_node),
                    false,
                )?;
                progressed_phase = "opening_destination";
            }

            if let Some(hook) = &req.fault_hook {
                if let Err(ferr) = hook(CompactionFaultPhase::AfterDestinationOpen) {
                    progressed_phase = "opening_destination";
                    return Err(ferr);
                }
            }

            let mut dst_rep = store.replay_stream(&req.destination_stream)?;
            if dst_rep.mode != Some(req.mode) || dst_rep.continues.as_ref() != Some(&cont_spec) {
                return Err(Error::schema("destination stream continuation mismatch"));
            }

            let prepared_dst_pins: HashSet<journal::Pin> = prepared
                .iter()
                .map(|pi| journal::Pin {
                    stream: req.destination_stream.clone(),
                    record_id: pi.rid.clone(),
                    revision: pi.rev,
                    digest: pi.rec_digest.clone(),
                })
                .collect();
            for epk in dst_rep.st.records().keys() {
                if !prepared_dst_pins.contains(epk) {
                    return Err(Error::schema(
                        "existing destination stream contains records not in compaction request",
                    ));
                }
            }

            let mut imported_mappings = Vec::with_capacity(prepared.len());
            let mut desig = None;
            let mut any_appended = false;

            for pi in &prepared {
                let dst_pin_key = journal::Pin {
                    stream: req.destination_stream.clone(),
                    record_id: pi.rid.clone(),
                    revision: pi.rev,
                    digest: pi.rec_digest.clone(),
                };
                if dst_rep.st.records().contains_key(&dst_pin_key) {
                    let want_src_pin = journal::Pin {
                        stream: pi.source_pin.stream.clone(),
                        record_id: pi.source_pin.record_id.clone(),
                        revision: i64::try_from(pi.source_pin.revision).unwrap_or(i64::MAX),
                        digest: pi.source_pin.digest.clone(),
                    };
                    let imp_src = dst_rep.st.imported_from_for_pin(&dst_pin_key);
                    if imp_src.is_none_or(|b| {
                        b.source_capability != "contract: durable-record/v1"
                            || b.source_pin != want_src_pin
                    }) {
                        return Err(Error::schema(
                            "existing destination record missing matching imported_from provenance",
                        ));
                    }
                    imported_mappings.push(ImportedPinMapping {
                        source_pin: pi.source_pin.clone(),
                        destination_pin: Pin {
                            stream: req.destination_stream.clone(),
                            record_id: pi.rid.clone(),
                            revision: u64::try_from(pi.rev).unwrap_or(0),
                            digest: pi.rec_digest.clone(),
                        },
                    });
                    continue;
                }
                if dst_rep.sealed {
                    return Err(Error::StreamSealed);
                }
                if pi.has_body {
                    if desig.is_none() {
                        desig = Some(store.read_designated_state()?);
                    }
                    let bst = store.eval_body_state(
                        desig.as_ref().expect("designated state loaded"),
                        &pi.body_hex,
                        pi.body_len,
                    )?;
                    if bst.kind != BodyStateKind::Available {
                        return Ok(CompactionResult {
                            outcome: CompactionOutcome::Refused,
                            refusal_reason: Some(CompactionRefusalReason::ExternalBodyUnpreserved),
                            seal: None,
                            continues: None,
                            imported_pins: Vec::new(),
                            review_seq: None,
                            reclaimed: None,
                        });
                    }
                }
                let now = store.clock.now();
                if dst_rep.last_at.is_some_and(|la| now < la) {
                    return Err(Error::ClockRegression);
                }
                let at_str = format_instant(now);
                let seq = dst_rep.last_seq + 1;
                let entry_type = if pi.rev > 1 { "revised" } else { "appended" };
                let mut fields = vec![
                    m("v", Node::int(1)),
                    m("seq", Node::int(seq)),
                    m("group", Node::int(seq)),
                    m("group_size", Node::int(1)),
                    m("stream", s(&req.destination_stream)),
                    m("type", s(entry_type)),
                    m("at", s(&at_str)),
                    m("record", pi.rec_node.clone()),
                    m("digest", s(&pi.rec_digest)),
                    m("idempotency_key", s(&pi.key)),
                ];
                if pi.has_body {
                    fields.push(m("body_status", s("verified")));
                }
                fields.push(m(
                    "imported_from",
                    Node::object(vec![
                        m("capability", s("contract: durable-record/v1")),
                        m("pin", pub_pin_node(&pi.source_pin)),
                    ]),
                ));
                let entry = Node::object(fields);
                shape::validate("v1/journal-entry.schema.json", &entry)
                    .map_err(|_| Error::schema("imported entry shape"))?;
                dst_rep
                    .st
                    .ingest(entry.clone())
                    .map_err(|r| Error::schema(r.reason))?;
                let mut line = wire::encode(&entry);
                line.push(b'\n');
                store.append_line_no_index_sync(&mut dst_rep, &line)?;
                dst_rep.last_at = Some(now);
                any_appended = true;
                progressed_phase = "importing_records";
                imported_mappings.push(ImportedPinMapping {
                    source_pin: pi.source_pin.clone(),
                    destination_pin: Pin {
                        stream: req.destination_stream.clone(),
                        record_id: pi.rid.clone(),
                        revision: u64::try_from(pi.rev).unwrap_or(0),
                        digest: pi.rec_digest.clone(),
                    },
                });
            }

            if let Some(hook) = &req.fault_hook {
                if let Err(ferr) = hook(CompactionFaultPhase::AfterRecordImports) {
                    progressed_phase = "importing_records";
                    return Err(ferr);
                }
            }

            let app_dig = dst_rep
                .st
                .applied_restriction_manifest_digest()
                .map_err(|r| Error::journal_invalid(r.reason))?;
            let rev_res = if !dst_rep.st.review_pending() && dst_rep.st.review_node().is_some() {
                let rn = dst_rep.st.review_node().expect("review node present");
                RestrictionReviewResult {
                    outcome: RestrictionReviewOutcome::AlreadyCompleted,
                    seq: u64_at(&rn, "seq").unwrap_or(0),
                    at: str_at(&rn, "at").to_owned(),
                }
            } else {
                let dst_cut_seq = u64::try_from(dst_rep.last_seq).unwrap_or(0);
                let r = store.establish_restrictions_locked(
                    &mut dst_rep,
                    &RestrictionReview {
                        source_cut_seq: seal.cut_seq,
                        source_cut_digest: seal.cut_digest.clone(),
                        source_state_digest: seal.effective_restriction_manifest_digest.clone(),
                        destination_cut_seq: dst_cut_seq,
                        destination_applied_state_digest: app_dig,
                        reviewer: req.reviewer.clone(),
                        authorization: req.authorization.clone(),
                        note: req.note.clone(),
                    },
                    false,
                )?;
                if r.outcome == RestrictionReviewOutcome::Completed {
                    any_appended = true;
                    progressed_phase = "reviewing_restrictions";
                }
                r
            };
            if any_appended {
                store.sync_stream_indexes(&dst_rep.sdir, &dst_rep.st, &dst_rep.raw)?;
            }

            if let Some(hook) = &req.fault_hook {
                if let Err(ferr) = hook(CompactionFaultPhase::AfterRestrictionReview) {
                    progressed_phase = "reviewing_restrictions";
                    return Err(ferr);
                }
            }

            let outcome = if !any_appended
                && rev_res.outcome == RestrictionReviewOutcome::AlreadyCompleted
                && (!req.reclaim_predecessor || src_reclaimed)
            {
                CompactionOutcome::AlreadyCompacted
            } else {
                CompactionOutcome::Compacted
            };

            let reclaimed = if req.reclaim_predecessor {
                let rr = match store.reclaim_sealed_ancestor_locked(&ReclaimRequest {
                    predecessor_stream: req.source_stream.clone(),
                    successor_stream: req.destination_stream.clone(),
                    archive_dir: req.archive_dir.clone(),
                    pending_obligations: Vec::new(),
                }) {
                    Ok(rr) => rr,
                    Err(e) => {
                        progressed_phase = "reclaiming_predecessor";
                        return Err(e);
                    }
                };
                if rr.outcome == ReclaimOutcome::Refused {
                    return Ok(CompactionResult {
                        outcome: CompactionOutcome::Refused,
                        refusal_reason: rr.refusal_reason.map(reclaim_refusal_to_compaction),
                        seal: None,
                        continues: None,
                        imported_pins: Vec::new(),
                        review_seq: None,
                        reclaimed: None,
                    });
                }
                Some(rr)
            } else {
                None
            };

            Ok(CompactionResult {
                outcome,
                refusal_reason: None,
                seal: Some(seal),
                continues: Some(cont_spec),
                imported_pins: imported_mappings,
                review_seq: Some(rev_res.seq),
                reclaimed,
            })
        });

        match locked {
            Ok(res) => Ok(res),
            Err(err) => {
                if !progressed_phase.is_empty() {
                    return Err(Error::CompactionIncomplete {
                        phase: progressed_phase.to_owned(),
                        cause: Box::new(err),
                    });
                }
                Err(err)
            }
        }
    }

    /// Reclaims the raw journal and derived index files of a sealed predecessor
    /// stream after verifying its detached `stream-seal.json`, zero active or
    /// inherited holds, and a current `restrictions_reviewed` entry on
    /// `req.successor_stream` covering the sealed cut.
    pub fn reclaim_sealed_ancestor(&self, req: &ReclaimRequest) -> Result<ReclaimResult, Error> {
        if !valid_stream_id(&req.predecessor_stream) || !valid_stream_id(&req.successor_stream) {
            return Err(Error::schema("invalid stream id"));
        }
        if req.predecessor_stream == req.successor_stream
            || req.predecessor_stream == self.inner.profile.runtime.body_removal_stream
            || req.successor_stream == self.inner.profile.runtime.body_removal_stream
        {
            return Err(Error::schema("invalid predecessor or successor stream"));
        }
        self.inner
            .with_lock(|| self.inner.reclaim_sealed_ancestor_locked(req))
    }

    /// Reports logical vs. physical byte accounting across the entire store.
    pub fn storage_usage(&self) -> Result<StoreStorageUsage, Error> {
        let store = &*self.inner;
        store.with_lock(|| {
            let streams = store
                .root
                .read_dir_names(DIR_STREAMS, store.fso)
                .map_err(|e| e.into_store_error("read", false))?;
            let mut out = StoreStorageUsage::default();
            for sh in streams {
                let u = store.stream_storage_usage_locked(&sh, "")?;
                out.logical_journal_bytes += u.logical_journal_bytes;
                if u.sealed {
                    out.sealed_logical_journal_bytes += u.logical_journal_bytes;
                } else {
                    out.active_logical_journal_bytes += u.logical_journal_bytes;
                }
                out.derived_index_bytes += u.derived_index_bytes;
                out.seal_metadata_bytes += u.seal_metadata_bytes;
                out.temp_rewrite_bytes += u.temp_rewrite_bytes;
                if u.max_single_index_rewrite_bytes > out.max_single_index_rewrite_bytes {
                    out.max_single_index_rewrite_bytes = u.max_single_index_rewrite_bytes;
                }
                out.physical_allocated_bytes += u.physical_allocated_bytes;
                out.streams.push(u);
            }
            if let Ok(shard_dirs) = store.root.read_dir_names(DIR_BODY_SHA256, store.fso) {
                let max_body = store
                    .max_body_length
                    .load(std::sync::atomic::Ordering::SeqCst);
                for shard in shard_dirs {
                    let shard_path = format!("{DIR_BODY_SHA256}/{shard}");
                    if let Ok(body_names) = store.root.read_dir_names(&shard_path, store.fso) {
                        for bn in body_names {
                            if let Ok(b) = read_file_verified(
                                &store.root,
                                &format!("{shard_path}/{bn}"),
                                store.fso,
                                max_body,
                            ) {
                                let sz = b.len() as i64;
                                out.body_bytes += sz;
                                out.physical_allocated_bytes += sz;
                            }
                        }
                    }
                }
            }
            Ok(out)
        })
    }
}

impl StoreInner {
    pub(crate) fn source_retired_record_ids(
        &self,
        stream_id: &str,
        seen: &HashSet<String>,
    ) -> Option<HashSet<String>> {
        let sh = stream_hash(stream_id);
        if seen.contains(&sh) || seen.len() > 16 {
            return None;
        }
        let mut next_seen = seen.clone();
        next_seen.insert(sh.clone());
        let mut out = HashSet::new();
        let sdir = stream_dir(stream_id);
        match self.exists(&format!("{sdir}/reclaimed.json")) {
            Err(_) => return None,
            Ok(true) => {
                let (doc, _) = self.load_and_verify_reclaimed_doc(stream_id, &next_seen)?;
                if let Some(ret_arr) = doc.manifest.get("retired") {
                    if ret_arr.kind == Kind::Array {
                        for el in &ret_arr.elems {
                            if el.kind == Kind::Object {
                                if let Some(rid) = el.get("record_id") {
                                    if rid.kind == Kind::String {
                                        out.insert(rid.str_val.clone());
                                    }
                                }
                            }
                        }
                    }
                }
                if !doc.continues_stream.is_empty() {
                    let up = self.source_retired_record_ids(&doc.continues_stream, &next_seen)?;
                    out.extend(up);
                }
                return Some(out);
            }
            Ok(false) => {}
        }
        let (src_st, _) = self.replay_source_stream_dir(&sh, &next_seen)?;
        for pk in src_st.records().keys() {
            if src_st.is_retired(&pk.record_id) {
                out.insert(pk.record_id.clone());
            }
        }
        if let Some(cn) = src_st.continues_node() {
            let up = self.source_retired_record_ids(str_at(&cn, "stream"), &next_seen)?;
            out.extend(up);
        }
        Some(out)
    }

    fn establish_restrictions_locked(
        &self,
        rep: &mut Replayed,
        rev: &RestrictionReview,
        sync_idx: bool,
    ) -> Result<RestrictionReviewResult, Error> {
        let Some(cont) = rep.continues.clone() else {
            return Err(Error::schema("stream is not a continuation"));
        };
        let mut seen = HashSet::new();
        seen.insert(stream_hash(rep.st.stream()));
        let Some(src_retired) = self.source_retired_record_ids(&cont.stream, &seen) else {
            return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
        };
        for pk in rep.st.records().keys() {
            if src_retired.contains(&pk.record_id) && !rep.st.is_retired(&pk.record_id) {
                return Err(Error::schema(format!(
                    "unimported_retired_record_id: {}",
                    pk.record_id
                )));
            }
        }

        if let Some(rev_node) = rep.st.review_node() {
            if !rep.st.review_pending() {
                if let Some(src_node) = rev_node.get("source") {
                    if u64_at(src_node, "cut_seq") == Some(rev.source_cut_seq)
                        && str_at(src_node, "cut_digest") == rev.source_cut_digest
                        && str_at(&rev_node, "source_state_digest") == rev.source_state_digest
                        && u64_at(&rev_node, "destination_cut_seq") == Some(rev.destination_cut_seq)
                        && str_at(&rev_node, "destination_applied_state_digest")
                            == rev.destination_applied_state_digest
                    {
                        return Ok(RestrictionReviewResult {
                            outcome: RestrictionReviewOutcome::AlreadyCompleted,
                            seq: u64_at(&rev_node, "seq").unwrap_or(0),
                            at: str_at(&rev_node, "at").to_owned(),
                        });
                    }
                }
            }
        }

        if u64::try_from(rep.last_seq).ok() != Some(rev.destination_cut_seq) {
            return Err(Error::StaleReview);
        }
        let src_cut_i64 = i64::try_from(rev.source_cut_seq).map_err(|_| Error::StaleReview)?;
        match rep.st.source_manifest_digest_at(src_cut_i64) {
            Ok(d) if d == rev.source_state_digest => {}
            _ => return Err(Error::StaleReview),
        }
        match rep.st.source_cut_digest_at(src_cut_i64) {
            Ok(d) if d == rev.source_cut_digest => {}
            _ => return Err(Error::StaleReview),
        }
        match rep.st.applied_restriction_manifest_digest() {
            Ok(d) if d == rev.destination_applied_state_digest => {}
            _ => return Err(Error::StaleReview),
        }

        if rep.last_seq >= MAX_SAFE_INTEGER {
            return Err(Error::schema("stream seq exhausted"));
        }
        let now = self.clock.now();
        if rep.last_at.is_some_and(|la| now < la) {
            return Err(Error::ClockRegression);
        }
        let at_str = format_instant(now);
        let seq = rep.last_seq + 1;

        let fields = vec![
            m("v", Node::int(1)),
            m("seq", Node::int(seq)),
            m("group", Node::int(seq)),
            m("group_size", Node::int(1)),
            m("stream", s(rep.st.stream())),
            m("type", s("restrictions_reviewed")),
            m("at", s(&at_str)),
            m(
                "source",
                Node::object(vec![
                    m("capability", s(&cont.capability)),
                    m("stream", s(&cont.stream)),
                    m("cut_seq", Node::uint(rev.source_cut_seq)),
                    m("cut_digest", s(&rev.source_cut_digest)),
                ]),
            ),
            m("source_state_digest", s(&rev.source_state_digest)),
            m("destination_cut_seq", Node::uint(rev.destination_cut_seq)),
            m(
                "destination_applied_state_digest",
                s(&rev.destination_applied_state_digest),
            ),
            m("provenance", provenance_node(&rev.reviewer)),
            m(
                "authorization",
                Node::object(vec![
                    m("ref", s(&rev.authorization.r#ref)),
                    m("digest", s(&rev.authorization.digest)),
                ]),
            ),
        ];
        let entry = Node::object(fields);
        shape::validate("v1/journal-entry.schema.json", &entry)
            .map_err(|_| Error::schema("restrictions_reviewed entry shape"))?;
        rep.st
            .ingest(entry.clone())
            .map_err(|r| Error::schema(r.reason))?;
        let mut line = wire::encode(&entry);
        line.push(b'\n');
        if sync_idx {
            self.append_line(rep, &line)?;
        } else {
            self.append_line_no_index_sync(rep, &line)?;
        }
        rep.last_at = Some(now);
        Ok(RestrictionReviewResult {
            outcome: RestrictionReviewOutcome::Completed,
            seq: u64::try_from(seq).unwrap_or(0),
            at: at_str,
        })
    }

    fn seal_stream_locked(&self, req: &SealStreamRequest) -> Result<SealStreamResult, Error> {
        if !req.pending_obligations.is_empty() {
            return Ok(SealStreamResult {
                outcome: SealOutcome::Refused,
                refusal_reason: Some(SealRefusalReason::ObligationPending),
                seal: None,
            });
        }
        let sdir = stream_dir(&req.stream);
        if self.exists(&format!("{sdir}/reclaimed.json"))? {
            if self
                .verify_reclaimed_predecessor_dir(&req.stream, &HashSet::new())
                .is_none()
            {
                return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
            }
            let Some(seal) = self.load_and_verify_seal_doc(&req.stream) else {
                return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
            };
            return Ok(SealStreamResult {
                outcome: SealOutcome::AlreadySealed,
                refusal_reason: None,
                seal: Some(seal),
            });
        }

        let mut rep = self.replay_stream(&req.stream)?;
        if rep.sealed {
            let Some(seal) = self.load_and_verify_seal_doc(&req.stream) else {
                return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
            };
            return Ok(SealStreamResult {
                outcome: SealOutcome::AlreadySealed,
                refusal_reason: None,
                seal: Some(seal),
            });
        }
        if !rep.st.active_holds().is_empty() || rep.st.has_ancestor_hold() {
            return Ok(SealStreamResult {
                outcome: SealOutcome::Refused,
                refusal_reason: Some(SealRefusalReason::SourceHeld),
                seal: None,
            });
        }
        if rep.st.review_pending() {
            return Ok(SealStreamResult {
                outcome: SealOutcome::Refused,
                refusal_reason: Some(SealRefusalReason::RestrictionsPending),
                seal: None,
            });
        }

        let (anc_refs, anc_nodes) = if let Some(cont) = &rep.continues {
            let mut seen = HashSet::new();
            seen.insert(stream_hash(&req.stream));
            let Some((refs, nodes)) = self.collect_ancestor_seals(&cont.stream, &mut seen) else {
                return Ok(SealStreamResult {
                    outcome: SealOutcome::Refused,
                    refusal_reason: Some(SealRefusalReason::RestrictionsPending),
                    seal: None,
                });
            };
            (refs, nodes)
        } else {
            (Vec::new(), Vec::new())
        };

        let cut_dig = rep
            .st
            .cut_digest(rep.last_seq)
            .map_err(|r| Error::journal_invalid(r.reason))?;
        let eff_dig = rep
            .st
            .effective_restriction_manifest_digest()
            .map_err(|r| Error::journal_invalid(r.reason))?;
        let now = self.clock.now();
        if rep.last_at.is_some_and(|la| now < la) {
            return Err(Error::ClockRegression);
        }
        let sealed_at = format_instant(now);
        let seal_node = Node::object(vec![
            m("v", Node::int(1)),
            m("store", s(&self.meta.store_id)),
            m("capability", s("contract: durable-record/v1")),
            m("stream", s(&req.stream)),
            m("cut_seq", Node::int(rep.last_seq)),
            m("cut_digest", s(&cut_dig)),
            m("effective_restriction_manifest_digest", s(&eff_dig)),
            m("ancestor_seals", Node::array(anc_nodes)),
            m("trust_profile", default_seal_trust_profile_node()),
            m("sealed_at", s(&sealed_at)),
            m("provenance", provenance_node(&req.provenance)),
            m(
                "authorization",
                Node::object(vec![
                    m("ref", s(&req.authorization.r#ref)),
                    m("digest", s(&req.authorization.digest)),
                ]),
            ),
        ]);
        shape::validate("v1/stream-seal.schema.json", &seal_node)
            .map_err(|_| Error::schema("stream seal shape"))?;
        let canon_seal = canon::canonicalize(&wire::encode(&seal_node))
            .map_err(|_| Error::schema("canonicalize stream seal"))?;
        let seal_dig = sha256_hex_prefixed(&canon_seal);
        let mut seal_data = canon_seal.clone();
        seal_data.push(b'\n');
        self.write_index_file_atomic(&sdir, "stream-seal.json", &seal_data)?;
        if !self.verify_sealed_stream_state(&req.stream, &rep.st, rep.last_seq, &HashSet::new()) {
            let _ = self
                .root
                .remove(&format!("{sdir}/stream-seal.json"), self.fso);
            return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
        }
        rep.sealed = true;
        Ok(SealStreamResult {
            outcome: SealOutcome::Sealed,
            refusal_reason: None,
            seal: Some(StreamSeal {
                v: 1,
                store: self.meta.store_id.clone(),
                capability: "contract: durable-record/v1".to_owned(),
                stream: req.stream.clone(),
                cut_seq: u64::try_from(rep.last_seq).unwrap_or(0),
                cut_digest: cut_dig,
                effective_restriction_manifest_digest: eff_dig,
                ancestor_seals: anc_refs,
                trust_profile: SealTrustProfile {
                    id: "recordprims-fs".to_owned(),
                    version: "v2".to_owned(),
                },
                sealed_at,
                provenance: req.provenance.clone(),
                authorization: req.authorization.clone(),
                seal_digest: seal_dig,
                raw: canon_seal,
            }),
        })
    }

    pub(crate) fn load_and_verify_seal_doc(&self, stream_id: &str) -> Option<StreamSeal> {
        let sdir = stream_dir(stream_id);
        let raw = read_file_verified(
            &self.root,
            &format!("{sdir}/stream-seal.json"),
            self.fso,
            MAX_JOURNAL_BYTES,
        )
        .ok()?;
        let trimmed = raw.strip_suffix(b"\n").unwrap_or(&raw);
        let node = wire::ingest(trimmed, wire::KIND_STREAM_SEAL).ok()?;
        shape::validate("v1/stream-seal.schema.json", &node).ok()?;
        if str_at(&node, "store") != self.meta.store_id
            || str_at(&node, "capability") != "contract: durable-record/v1"
            || str_at(&node, "stream") != stream_id
        {
            return None;
        }
        let tp = node.get("trust_profile")?;
        if str_at(tp, "id") != "recordprims-fs" || str_at(tp, "version") != "v2" {
            return None;
        }
        parse_instant(str_at(&node, "sealed_at")).ok()?;
        let canon_bytes = canon::canonicalize(trimmed).ok()?;

        let mut ancestor_seals = Vec::new();
        if let Some(anc) = node.get("ancestor_seals") {
            if anc.kind != Kind::Array {
                return None;
            }
            for el in &anc.elems {
                ancestor_seals.push(AncestorSealRef {
                    store: str_at(el, "store").to_owned(),
                    capability: str_at(el, "capability").to_owned(),
                    stream: str_at(el, "stream").to_owned(),
                    cut_seq: u64_at(el, "cut_seq")?,
                    seal_digest: str_at(el, "seal_digest").to_owned(),
                });
            }
        }
        let provenance = parse_provenance(node.get("provenance")?)?;
        let authorization = parse_authorization(node.get("authorization")?)?;
        let seal_digest = sha256_hex_prefixed(&canon_bytes);
        Some(StreamSeal {
            v: int_at(&node, "v"),
            store: str_at(&node, "store").to_owned(),
            capability: str_at(&node, "capability").to_owned(),
            stream: str_at(&node, "stream").to_owned(),
            cut_seq: u64_at(&node, "cut_seq")?,
            cut_digest: str_at(&node, "cut_digest").to_owned(),
            effective_restriction_manifest_digest: str_at(
                &node,
                "effective_restriction_manifest_digest",
            )
            .to_owned(),
            ancestor_seals,
            trust_profile: SealTrustProfile {
                id: str_at(tp, "id").to_owned(),
                version: str_at(tp, "version").to_owned(),
            },
            sealed_at: str_at(&node, "sealed_at").to_owned(),
            provenance,
            authorization,
            seal_digest,
            raw: canon_bytes,
        })
    }

    fn collect_ancestor_seals(
        &self,
        src_stream: &str,
        seen: &mut HashSet<String>,
    ) -> Option<(Vec<AncestorSealRef>, Vec<Node>)> {
        let mut by_stream: HashMap<String, AncestorSealRef> = HashMap::new();
        let mut cur = src_stream.to_owned();
        while !cur.is_empty() {
            let sh = stream_hash(&cur);
            if seen.contains(&sh) || seen.len() > 16 {
                return None;
            }
            seen.insert(sh.clone());
            let seal = self.load_and_verify_seal_doc(&cur)?;
            let sdir = stream_dir(&cur);
            match self.exists(&format!("{sdir}/reclaimed.json")) {
                Err(_) => return None,
                Ok(true) => {
                    self.verify_reclaimed_predecessor_dir(&cur, seen)?;
                    by_stream.insert(
                        cur.clone(),
                        AncestorSealRef {
                            store: seal.store,
                            capability: seal.capability,
                            stream: seal.stream,
                            cut_seq: seal.cut_seq,
                            seal_digest: seal.seal_digest,
                        },
                    );
                    for ar in seal.ancestor_seals {
                        by_stream.insert(ar.stream.clone(), ar);
                    }
                    break;
                }
                Ok(false) => {}
            }
            let (st, sealed_final) = self.replay_source_stream_dir(&sh, seen)?;
            if !sealed_final {
                return None;
            }
            by_stream.insert(
                cur.clone(),
                AncestorSealRef {
                    store: seal.store,
                    capability: seal.capability,
                    stream: seal.stream,
                    cut_seq: seal.cut_seq,
                    seal_digest: seal.seal_digest,
                },
            );
            for ar in seal.ancestor_seals {
                by_stream.insert(ar.stream.clone(), ar);
            }
            if let Some(cn) = st.continues_node() {
                cur = str_at(&cn, "stream").to_owned();
            } else {
                cur.clear();
            }
        }

        let mut pairs: Vec<(String, AncestorSealRef, Node)> = Vec::with_capacity(by_stream.len());
        for r in by_stream.into_values() {
            let n = Node::object(vec![
                m("store", s(&r.store)),
                m("capability", s(&r.capability)),
                m("stream", s(&r.stream)),
                m("cut_seq", Node::uint(r.cut_seq)),
                m("seal_digest", s(&r.seal_digest)),
            ]);
            let jcs = canon::canonicalize(&wire::encode(&n)).ok()?;
            let jcs_str = String::from_utf8(jcs).ok()?;
            pairs.push((jcs_str, r, n));
        }
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        let mut refs = Vec::with_capacity(pairs.len());
        let mut nodes = Vec::with_capacity(pairs.len());
        for (_, r, n) in pairs {
            refs.push(r);
            nodes.push(n);
        }
        Some((refs, nodes))
    }

    pub(crate) fn verify_sealed_stream_state(
        &self,
        stream_id: &str,
        st: &journal::State,
        last_seq: i64,
        seen: &HashSet<String>,
    ) -> bool {
        if seen.len() > 16 {
            return false;
        }
        let mut next_seen = seen.clone();
        next_seen.insert(stream_hash(stream_id));
        let sdir = stream_dir(stream_id);
        let Ok(raw_seal) = read_file_verified(
            &self.root,
            &format!("{sdir}/stream-seal.json"),
            self.fso,
            MAX_JOURNAL_BYTES,
        ) else {
            return false;
        };
        let trimmed = raw_seal.strip_suffix(b"\n").unwrap_or(&raw_seal);
        let Ok(seal_node) = wire::ingest(trimmed, wire::KIND_STREAM_SEAL) else {
            return false;
        };
        if shape::validate("v1/stream-seal.schema.json", &seal_node).is_err() {
            return false;
        }
        if str_at(&seal_node, "store") != self.meta.store_id
            || str_at(&seal_node, "capability") != "contract: durable-record/v1"
            || str_at(&seal_node, "stream") != stream_id
        {
            return false;
        }
        if int_at(&seal_node, "cut_seq") != last_seq {
            return false;
        }
        let Ok((m_doc, eff_dig)) = st.effective_restriction_manifest() else {
            return false;
        };
        if eff_dig != str_at(&seal_node, "effective_restriction_manifest_digest") {
            return false;
        }
        let Ok(cut_dig) = st.cut_digest(last_seq) else {
            return false;
        };
        if cut_dig != str_at(&seal_node, "cut_digest") {
            return false;
        }

        let anc_seq = seal_node.get("ancestor_seals");
        let mut anc_ctx_nodes = Vec::new();
        if st.continues_node().is_none() {
            if anc_seq.is_none_or(|a| a.kind != Kind::Array || !a.elems.is_empty()) {
                return false;
            }
        } else {
            let Some(anc_arr) = anc_seq.filter(|a| a.kind == Kind::Array && !a.elems.is_empty())
            else {
                return false;
            };
            for el in &anc_arr.elems {
                let anc_stream = str_at(el, "stream");
                let anc_store = str_at(el, "store");
                let anc_cap = str_at(el, "capability");
                let Some(anc_cut_seq) = u64_at(el, "cut_seq") else {
                    return false;
                };
                let anc_seal_dig = str_at(el, "seal_digest");
                if anc_store != self.meta.store_id || anc_cap != "contract: durable-record/v1" {
                    return false;
                }
                let anc_hash = stream_hash(anc_stream);
                if next_seen.contains(&anc_hash) {
                    return false;
                }
                let Some(anc_seal) = self.load_and_verify_seal_doc(anc_stream) else {
                    return false;
                };
                if anc_seal.cut_seq != anc_cut_seq || anc_seal.seal_digest != anc_seal_dig {
                    return false;
                }
                let Ok(anc_seal_node) = wire::ingest(&anc_seal.raw, wire::KIND_STREAM_SEAL) else {
                    return false;
                };
                let mut anc_seen = next_seen.clone();
                anc_seen.insert(anc_hash.clone());
                let anc_dir = stream_dir(anc_stream);
                let anc_manifest = match self.exists(&format!("{anc_dir}/reclaimed.json")) {
                    Err(_) => return false,
                    Ok(true) => {
                        let Some((rec_doc, _)) =
                            self.load_and_verify_reclaimed_doc(anc_stream, &anc_seen)
                        else {
                            return false;
                        };
                        rec_doc.manifest
                    }
                    Ok(false) => {
                        let Some((anc_st, anc_sealed)) =
                            self.replay_source_stream_dir(&anc_hash, &anc_seen)
                        else {
                            return false;
                        };
                        if !anc_sealed {
                            return false;
                        }
                        let Ok((m_node, _)) = anc_st.effective_restriction_manifest() else {
                            return false;
                        };
                        m_node
                    }
                };
                anc_ctx_nodes.push(Node::object(vec![
                    m("seal", anc_seal_node),
                    m("closer_authenticated", Node::boolean(true)),
                    m("source_write_fenced", Node::boolean(true)),
                    m("expected_store", s(&self.meta.store_id)),
                    m("accepted_trust_profile", default_seal_trust_profile_node()),
                    m("manifest", anc_manifest),
                ]));
            }
        }

        let step_node = Node::object(vec![
            m("seal", seal_node),
            m("closer_authenticated", Node::boolean(true)),
            m("source_write_fenced", Node::boolean(true)),
            m("expected_store", s(&self.meta.store_id)),
            m("accepted_trust_profile", default_seal_trust_profile_node()),
            m("manifest", m_doc),
            m("journal", Node::array(st.journal().to_vec())),
            m("ancestor_seal_contexts", Node::array(anc_ctx_nodes)),
        ]);
        let Ok(out_node) = st.verify_seal_step(&step_node) else {
            return false;
        };
        str_at(&out_node, "outcome") == "seal_verified"
            && out_node
                .get("final")
                .is_some_and(|v| v.kind == Kind::Bool && v.bool_val)
    }

    pub(crate) fn load_and_verify_reclaimed_doc(
        &self,
        stream_id: &str,
        seen: &HashSet<String>,
    ) -> Option<(ReclaimedPredecessorDoc, SealedSourceSummary)> {
        let sh = stream_hash(stream_id);
        if seen.len() > 16 {
            return None;
        }
        let mut next_seen = seen.clone();
        next_seen.insert(sh);
        let sdir = stream_dir(stream_id);
        let diag_key =
            read_file_verified(&self.root, FILE_DIAG_KEY, self.fso, KEY_LEN as i64).ok()?;
        let seal = self.load_and_verify_seal_doc(stream_id)?;
        let raw_rec = read_file_verified(
            &self.root,
            &format!("{sdir}/reclaimed.json"),
            self.fso,
            MAX_JOURNAL_BYTES,
        )
        .ok()?;
        let doc = parse_reclaimed_doc(&raw_rec)?;
        if doc.v != 1
            || doc.predecessor_stream != stream_id
            || !valid_stream_id(&doc.successor_stream)
            || doc.successor_stream == stream_id
            || doc.cut_seq != seal.cut_seq
            || doc.cut_digest != seal.cut_digest
            || doc.seal_digest != seal.seal_digest
            || doc.effective_restriction_manifest_digest
                != seal.effective_restriction_manifest_digest
            || doc.mac.is_empty()
        {
            return None;
        }
        let want_mac = compute_reclaimed_mac(&diag_key, &doc).ok()?;
        if !ct_eq(doc.mac.as_bytes(), want_mac.as_bytes()) {
            return None;
        }
        let has_holds = verify_manifest_preimage_has_holds(
            &doc.manifest,
            &seal.effective_restriction_manifest_digest,
        )
        .ok()?;
        if has_holds || doc.has_ancestor_hold {
            return None;
        }
        if doc.continues_stream.is_empty() && !seal.ancestor_seals.is_empty() {
            return None;
        }
        let mut anc_streams: HashSet<&str> = HashSet::with_capacity(seal.ancestor_seals.len());
        let mut upstream_of: HashMap<String, String> =
            HashMap::with_capacity(seal.ancestor_seals.len());
        for ar in &seal.ancestor_seals {
            if ar.store != self.meta.store_id || ar.capability != "contract: durable-record/v1" {
                return None;
            }
            if !anc_streams.insert(ar.stream.as_str()) {
                return None;
            }
            let ar_hash = stream_hash(&ar.stream);
            if next_seen.contains(&ar_hash) {
                return None;
            }
            let anc_seal = self.load_and_verify_seal_doc(&ar.stream)?;
            if anc_seal.cut_seq != ar.cut_seq || anc_seal.seal_digest != ar.seal_digest {
                return None;
            }
            let anc_dir = stream_dir(&ar.stream);
            let mut anc_seen = next_seen.clone();
            anc_seen.insert(ar_hash.clone());
            match self.exists(&format!("{anc_dir}/reclaimed.json")) {
                Err(_) => return None,
                Ok(true) => {
                    let (anc_doc, _) = self.load_and_verify_reclaimed_doc(&ar.stream, &anc_seen)?;
                    if !anc_doc.continues_stream.is_empty() {
                        upstream_of.insert(ar.stream.clone(), anc_doc.continues_stream);
                    }
                }
                Ok(false) => {
                    let (anc_st, anc_sealed) =
                        self.replay_source_stream_dir(&ar_hash, &anc_seen)?;
                    if !anc_sealed {
                        return None;
                    }
                    if let Some(cn) = anc_st.continues_node() {
                        upstream_of.insert(ar.stream.clone(), str_at(&cn, "stream").to_owned());
                    }
                }
            }
        }
        if !doc.continues_stream.is_empty() {
            let mut reachable = HashSet::with_capacity(seal.ancestor_seals.len());
            let mut cur = doc.continues_stream.clone();
            while !cur.is_empty() {
                if !anc_streams.contains(cur.as_str()) || !reachable.insert(cur.clone()) {
                    return None;
                }
                cur = upstream_of.get(&cur).cloned().unwrap_or_default();
            }
            if reachable.len() != seal.ancestor_seals.len() {
                return None;
            }
        }
        if !doc.known_pin_seqs.is_empty() && doc.known_pin_seqs.len() != doc.known_pins.len() {
            return None;
        }
        let mut known_pins = HashSet::with_capacity(doc.known_pins.len());
        let mut known_pin_seq = HashMap::with_capacity(doc.known_pin_seqs.len());
        for (i, p) in doc.known_pins.iter().enumerate() {
            let jp = journal::Pin {
                stream: p.stream.clone(),
                record_id: p.record_id.clone(),
                revision: i64::try_from(p.revision).ok()?,
                digest: p.digest.clone(),
            };
            if let Some(&q) = doc.known_pin_seqs.get(i) {
                known_pin_seq.insert(jp.clone(), i64::try_from(q).ok()?);
            }
            known_pins.insert(jp);
        }
        let summary = SealedSourceSummary {
            capability: "contract: durable-record/v1".to_owned(),
            stream: stream_id.to_owned(),
            cut_seq: i64::try_from(doc.cut_seq).ok()?,
            cut_digest: doc.cut_digest.clone(),
            effective_restriction_manifest_digest: doc
                .effective_restriction_manifest_digest
                .clone(),
            known_pins,
            known_pin_seq,
            historical_cuts: doc.historical_cuts.clone(),
            has_ancestor_hold: has_holds || doc.has_ancestor_hold,
        };
        Some((doc, summary))
    }

    pub(crate) fn verify_reclaimed_predecessor_dir(
        &self,
        stream_id: &str,
        seen: &HashSet<String>,
    ) -> Option<SealedSourceSummary> {
        self.load_and_verify_reclaimed_doc(stream_id, seen)
            .map(|(_, s)| s)
    }

    pub(crate) fn check_reclaimed_stream_dir_for_removal(
        &self,
        sh: &str,
        target: &BodyKey,
        seen: &HashSet<String>,
    ) -> Option<(bool, bool)> {
        if seen.contains(sh) || seen.len() > 16 {
            return None;
        }
        let mut next_seen = seen.clone();
        next_seen.insert(sh.to_owned());
        let sdir = format!("{DIR_STREAMS}/{sh}");
        let raw_seal = read_file_verified(
            &self.root,
            &format!("{sdir}/stream-seal.json"),
            self.fso,
            MAX_JOURNAL_BYTES,
        )
        .ok()?;
        let partial = wire::parse_json(&raw_seal).ok()?;
        let stream_name = partial
            .get("stream")
            .filter(|v| v.kind == Kind::String)?
            .str_val
            .as_str();
        if stream_hash(stream_name) != sh {
            return None;
        }
        let (doc, summary) = self.load_and_verify_reclaimed_doc(stream_name, &HashSet::new())?;
        if summary.has_ancestor_hold {
            return Some((true, false));
        }
        let refd = doc.unretired_bodies.contains(target);
        let succ_hash = stream_hash(&doc.successor_stream);
        let succ_dir = format!("{DIR_STREAMS}/{succ_hash}");
        match self.exists(&format!("{succ_dir}/reclaimed.json")) {
            Err(_) => return None,
            Ok(true) => {
                let (succ_held, succ_refd) =
                    self.check_reclaimed_stream_dir_for_removal(&succ_hash, target, &next_seen)?;
                return Some((succ_held, refd || succ_refd));
            }
            Ok(false) => {}
        }
        let succ_st = self.replay_sharing_stream_dir(&succ_hash)?;
        if succ_st.stream() != doc.successor_stream {
            return None;
        }
        let cn = succ_st.continues_node()?;
        let cut_seq = u64_at(&cn, "cut_seq")?;
        if str_at(&cn, "stream") != stream_name || cut_seq > doc.cut_seq {
            return None;
        }
        Some((false, refd))
    }

    fn reclaim_sealed_ancestor_locked(&self, req: &ReclaimRequest) -> Result<ReclaimResult, Error> {
        let refused = |reason: ReclaimRefusalReason| ReclaimResult {
            outcome: ReclaimOutcome::Refused,
            refusal_reason: Some(reason),
            predecessor_stream: req.predecessor_stream.clone(),
            successor_stream: req.successor_stream.clone(),
            seal_digest: None,
            reclaimed_journal_bytes: 0,
            reclaimed_index_bytes: 0,
            archived_journal_path: None,
            archived_seal_path: None,
        };
        if !req.pending_obligations.is_empty() {
            return Ok(refused(ReclaimRefusalReason::ObligationPending));
        }
        let pred_dir = stream_dir(&req.predecessor_stream);
        if !self.exists(&format!("{pred_dir}/stream-seal.json"))? {
            return Ok(refused(ReclaimRefusalReason::SourceNotSealed));
        }
        if self.exists(&format!("{pred_dir}/reclaimed.json"))? {
            let Some((doc, _)) =
                self.load_and_verify_reclaimed_doc(&req.predecessor_stream, &HashSet::new())
            else {
                return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
            };
            if doc.successor_stream != req.successor_stream {
                return Ok(refused(ReclaimRefusalReason::RestrictionsPending));
            }
            for fname in ["journal.ndjson", "heads.idx", "keys.idx", "records.idx"] {
                let _ = self.root.remove(&format!("{pred_dir}/{fname}"), self.fso);
            }
            self.clean_stale_index_temps(&pred_dir);
            return Ok(ReclaimResult {
                outcome: ReclaimOutcome::AlreadyReclaimed,
                refusal_reason: None,
                predecessor_stream: req.predecessor_stream.clone(),
                successor_stream: doc.successor_stream,
                seal_digest: Some(doc.seal_digest),
                reclaimed_journal_bytes: doc.reclaimed_journal_bytes,
                reclaimed_index_bytes: doc.reclaimed_index_bytes,
                archived_journal_path: (!doc.archived_journal_path.is_empty())
                    .then_some(doc.archived_journal_path),
                archived_seal_path: (!doc.archived_seal_path.is_empty())
                    .then_some(doc.archived_seal_path),
            });
        }

        let pred_rep = self.replay_stream(&req.predecessor_stream)?;
        if !pred_rep.sealed {
            return Ok(refused(ReclaimRefusalReason::SourceNotSealed));
        }
        if !pred_rep.st.active_holds().is_empty() || pred_rep.st.has_ancestor_hold() {
            return Ok(refused(ReclaimRefusalReason::SourceHeld));
        }
        let Some(seal) = self.load_and_verify_seal_doc(&req.predecessor_stream) else {
            return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
        };

        if !self.dir_exists(&stream_dir(&req.successor_stream))? {
            return Ok(refused(ReclaimRefusalReason::RestrictionsPending));
        }
        let succ_rep = self.replay_stream(&req.successor_stream)?;
        let rev_covers_seal = succ_rep.st.review_node().is_some_and(|rn| {
            rn.get("source").is_some_and(|src| {
                u64_at(src, "cut_seq") == Some(seal.cut_seq)
                    && str_at(src, "cut_digest") == seal.cut_digest
            })
        });
        if succ_rep
            .continues
            .as_ref()
            .is_none_or(|c| c.stream != req.predecessor_stream || c.cut_seq > seal.cut_seq)
            || !rev_covers_seal
            || succ_rep.st.review_pending()
        {
            return Ok(refused(ReclaimRefusalReason::RestrictionsPending));
        }

        let mut unretired_body_set = HashSet::new();
        for (pk, rec_node) in pred_rep.st.records() {
            if pred_rep.st.is_retired(&pk.record_id) {
                continue;
            }
            if let Some(b_node) = rec_node.get("body") {
                let bk = BodyKey {
                    digest: str_at(b_node, "digest").to_owned(),
                    length: int_at(b_node, "length"),
                };
                if !succ_rep.st.body_referenced(&bk) {
                    return Ok(refused(ReclaimRefusalReason::ExternalBodyReferenced));
                }
                unretired_body_set.insert(bk);
            }
        }
        let mut unretired_bodies: Vec<BodyKey> = unretired_body_set.into_iter().collect();
        unretired_bodies.sort_by(|a, b| a.digest.cmp(&b.digest).then(a.length.cmp(&b.length)));

        let reclaimed_journal_bytes = pred_rep.raw.len() as i64;
        let mut reclaimed_index_bytes = 0i64;
        for idx_name in ["heads.idx", "keys.idx", "records.idx"] {
            if let Ok(b) = read_file_verified(
                &self.root,
                &format!("{pred_dir}/{idx_name}"),
                self.fso,
                MAX_JOURNAL_BYTES,
            ) {
                reclaimed_index_bytes += b.len() as i64;
            }
        }

        let mut archived_journal_path = String::new();
        let mut archived_seal_path = String::new();
        if !req.archive_dir.is_empty() {
            let archive_path = Path::new(&req.archive_dir);
            let map_arch_open_err = |e: FsRootError| match e {
                FsRootError::Symlink
                | FsRootError::ParentSymlink
                | FsRootError::LeafVanished
                | FsRootError::NotRegular
                | FsRootError::NotDir
                | FsRootError::MultipleLink
                | FsRootError::Owner
                | FsRootError::Perm
                | FsRootError::FsType
                | FsRootError::Path => Error::store_invalid("invalid archive directory"),
                FsRootError::Io(_, ioe) => Error::io("open", &ioe, false),
            };
            let arch_root = match Root::open(archive_path, self.fso) {
                Ok(r) => r,
                Err(e) if e.is_not_found() => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::DirBuilderExt;
                        std::fs::DirBuilder::new()
                            .mode(0o700)
                            .create(archive_path)
                            .map_err(|me| Error::io("mkdir", &me, false))?;
                    }
                    #[cfg(not(unix))]
                    {
                        std::fs::create_dir(archive_path)
                            .map_err(|me| Error::io("mkdir", &me, false))?;
                    }
                    Root::open(archive_path, self.fso).map_err(map_arch_open_err)?
                }
                Err(e) => return Err(map_arch_open_err(e)),
            };
            let sh = stream_hash(&req.predecessor_stream);
            let aj_name = format!("{sh}-journal.ndjson");
            let as_name = format!("{sh}-stream-seal.json");
            write_archive_file_durable(&arch_root, &aj_name, &pred_rep.raw, self.fso)?;
            let raw_seal = read_file_verified(
                &self.root,
                &format!("{pred_dir}/stream-seal.json"),
                self.fso,
                MAX_JOURNAL_BYTES,
            )?;
            write_archive_file_durable(&arch_root, &as_name, &raw_seal, self.fso)?;
            archived_journal_path = archive_path.join(&aj_name).to_string_lossy().into_owned();
            archived_seal_path = archive_path.join(&as_name).to_string_lossy().into_owned();
        }

        let Ok((m_doc, eff_dig)) = pred_rep.st.effective_restriction_manifest() else {
            return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
        };
        if eff_dig != seal.effective_restriction_manifest_digest {
            return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
        }

        let mut known_pins: Vec<Pin> = pred_rep
            .st
            .records()
            .keys()
            .map(|pk| Pin {
                stream: pk.stream.clone(),
                record_id: pk.record_id.clone(),
                revision: u64::try_from(pk.revision).unwrap_or(0),
                digest: pk.digest.clone(),
            })
            .collect();
        known_pins.sort_by(|a, b| {
            a.record_id
                .cmp(&b.record_id)
                .then(a.revision.cmp(&b.revision))
                .then(a.digest.cmp(&b.digest))
        });
        let pin_seq_map = pred_rep.st.pin_seqs();
        let known_pin_seqs: Vec<u64> = known_pins
            .iter()
            .map(|p| {
                let jp = journal::Pin {
                    stream: p.stream.clone(),
                    record_id: p.record_id.clone(),
                    revision: i64::try_from(p.revision).unwrap_or(i64::MAX),
                    digest: p.digest.clone(),
                };
                pin_seq_map
                    .get(&jp)
                    .and_then(|&q| u64::try_from(q).ok())
                    .unwrap_or(0)
            })
            .collect();

        let mut historical_cuts = Vec::new();
        let cut_limit = i64::try_from(seal.cut_seq).unwrap_or(i64::MAX);
        for seq in 1..cut_limit {
            if let (Ok(cdig), Ok(mdig)) = (
                pred_rep.st.cut_digest(seq),
                pred_rep.st.manifest_digest_at(seq),
            ) {
                historical_cuts.push(SealedCutInfo {
                    cut_seq: seq,
                    cut_digest: cdig,
                    manifest_digest: mdig,
                });
            }
        }

        let mut imp_bindings: Vec<ImportedPinMapping> = pred_rep
            .st
            .imported_pin_bindings()
            .into_iter()
            .map(|b| ImportedPinMapping {
                source_pin: Pin {
                    stream: b.source_pin.stream,
                    record_id: b.source_pin.record_id,
                    revision: u64::try_from(b.source_pin.revision).unwrap_or(0),
                    digest: b.source_pin.digest,
                },
                destination_pin: Pin {
                    stream: b.destination_pin.stream,
                    record_id: b.destination_pin.record_id,
                    revision: u64::try_from(b.destination_pin.revision).unwrap_or(0),
                    digest: b.destination_pin.digest,
                },
            })
            .collect();
        if let Some(cont) = &pred_rep.continues {
            let mut seen = HashSet::new();
            seen.insert(stream_hash(&req.predecessor_stream));
            let pred_anc_bindings = self.collect_reclaimed_or_live_pin_mappings(&cont.stream, seen);
            let snapshot = imp_bindings.clone();
            for ab in &pred_anc_bindings {
                for cur_b in &snapshot {
                    if ab.destination_pin == cur_b.source_pin {
                        imp_bindings.push(ImportedPinMapping {
                            source_pin: ab.source_pin.clone(),
                            destination_pin: cur_b.destination_pin.clone(),
                        });
                    }
                }
            }
        }

        let diag_key = read_file_verified(&self.root, FILE_DIAG_KEY, self.fso, KEY_LEN as i64)?;
        let continues_stream = pred_rep
            .continues
            .as_ref()
            .map(|c| c.stream.clone())
            .unwrap_or_default();
        let mut doc = ReclaimedPredecessorDoc {
            v: 1,
            predecessor_stream: req.predecessor_stream.clone(),
            successor_stream: req.successor_stream.clone(),
            continues_stream,
            cut_seq: seal.cut_seq,
            cut_digest: seal.cut_digest.clone(),
            seal_digest: seal.seal_digest.clone(),
            effective_restriction_manifest_digest: seal
                .effective_restriction_manifest_digest
                .clone(),
            manifest: m_doc,
            has_ancestor_hold: false,
            known_pins,
            known_pin_seqs,
            historical_cuts,
            imported_bindings: imp_bindings,
            unretired_bodies,
            reclaimed_journal_bytes,
            reclaimed_index_bytes,
            archived_journal_path: archived_journal_path.clone(),
            archived_seal_path: archived_seal_path.clone(),
            reclaimed_at: format_instant(self.clock.now()),
            mac: String::new(),
        };
        doc.mac = compute_reclaimed_mac(&diag_key, &doc)?;
        let doc_bytes = canonical_json_line(&reclaimed_doc_to_node(&doc, true))?;
        self.write_index_file_atomic(&pred_dir, "reclaimed.json", &doc_bytes)?;

        for fname in ["journal.ndjson", "heads.idx", "keys.idx", "records.idx"] {
            if let Err(e) = self.root.remove(&format!("{pred_dir}/{fname}"), self.fso) {
                if !e.is_not_found() {
                    return Err(Error::CompactionIncomplete {
                        phase: "reclaiming_predecessor".to_owned(),
                        cause: Box::new(e.into_store_error("unlink", true)),
                    });
                }
            }
        }
        self.clean_stale_index_temps(&pred_dir);
        if let Err(e) = self.root.sync_dir(&pred_dir, self.fso) {
            return Err(Error::CompactionIncomplete {
                phase: "reclaiming_predecessor".to_owned(),
                cause: Box::new(e.into_store_error("fsync_dir", true)),
            });
        }

        Ok(ReclaimResult {
            outcome: ReclaimOutcome::Reclaimed,
            refusal_reason: None,
            predecessor_stream: req.predecessor_stream.clone(),
            successor_stream: req.successor_stream.clone(),
            seal_digest: Some(seal.seal_digest),
            reclaimed_journal_bytes,
            reclaimed_index_bytes,
            archived_journal_path: (!archived_journal_path.is_empty())
                .then_some(archived_journal_path),
            archived_seal_path: (!archived_seal_path.is_empty()).then_some(archived_seal_path),
        })
    }

    fn collect_reclaimed_or_live_pin_mappings(
        &self,
        stream_id: &str,
        mut seen: HashSet<String>,
    ) -> Vec<ImportedPinMapping> {
        let sh = stream_hash(stream_id);
        if seen.contains(&sh) || seen.len() > 16 {
            return Vec::new();
        }
        seen.insert(sh.clone());
        let sdir = stream_dir(stream_id);
        if self
            .exists(&format!("{sdir}/reclaimed.json"))
            .unwrap_or(false)
        {
            let Some((doc, _)) = self.load_and_verify_reclaimed_doc(stream_id, &seen) else {
                return Vec::new();
            };
            return doc.imported_bindings;
        }
        let Some((st, _)) = self.replay_source_stream_dir(&sh, &seen) else {
            return Vec::new();
        };
        let mut out: Vec<ImportedPinMapping> = st
            .imported_pin_bindings()
            .into_iter()
            .map(|b| ImportedPinMapping {
                source_pin: Pin {
                    stream: b.source_pin.stream,
                    record_id: b.source_pin.record_id,
                    revision: u64::try_from(b.source_pin.revision).unwrap_or(0),
                    digest: b.source_pin.digest,
                },
                destination_pin: Pin {
                    stream: b.destination_pin.stream,
                    record_id: b.destination_pin.record_id,
                    revision: u64::try_from(b.destination_pin.revision).unwrap_or(0),
                    digest: b.destination_pin.digest,
                },
            })
            .collect();
        if let Some(cn) = st.continues_node() {
            let anc = self.collect_reclaimed_or_live_pin_mappings(str_at(&cn, "stream"), seen);
            let snapshot = out.clone();
            for ab in &anc {
                for cb in &snapshot {
                    if ab.destination_pin == cb.source_pin {
                        out.push(ImportedPinMapping {
                            source_pin: ab.source_pin.clone(),
                            destination_pin: cb.destination_pin.clone(),
                        });
                    }
                }
            }
        }
        out
    }

    fn stream_storage_usage_locked(
        &self,
        sh: &str,
        known_stream_id: &str,
    ) -> Result<StreamStorageUsage, Error> {
        let sdir = format!("{DIR_STREAMS}/{sh}");
        let names = self
            .root
            .read_dir_names(&sdir, self.fso)
            .map_err(|e| e.into_store_error("read", false))?;
        let mut u = StreamStorageUsage {
            stream: known_stream_id.to_owned(),
            ..StreamStorageUsage::default()
        };
        for n in names {
            let p = format!("{sdir}/{n}");
            if n == "journal.ndjson" {
                let raw = read_file_verified(&self.root, &p, self.fso, MAX_JOURNAL_BYTES)?;
                let sz = raw.len() as i64;
                u.logical_journal_bytes += sz;
                u.physical_allocated_bytes += sz;
                if u.stream.is_empty() {
                    if let Some(nl) = raw.iter().position(|&b| b == b'\n') {
                        if let Ok(hdr) = wire::parse_json(&raw[..nl]) {
                            let s_name = str_at(&hdr, "stream");
                            if !s_name.is_empty() {
                                u.stream = s_name.to_owned();
                            }
                        }
                    }
                }
            } else if matches!(n.as_str(), "heads.idx" | "keys.idx" | "records.idx") {
                let raw = read_file_verified(&self.root, &p, self.fso, MAX_JOURNAL_BYTES)?;
                let sz = raw.len() as i64;
                u.derived_index_bytes += sz;
                u.physical_allocated_bytes += sz;
                if sz > u.max_single_index_rewrite_bytes {
                    u.max_single_index_rewrite_bytes = sz;
                }
            } else if matches!(n.as_str(), "stream-seal.json" | "reclaimed.json" | "SEALED") {
                let raw = read_file_verified(&self.root, &p, self.fso, MAX_JOURNAL_BYTES)?;
                let sz = raw.len() as i64;
                u.seal_metadata_bytes += sz;
                u.physical_allocated_bytes += sz;
                if matches!(n.as_str(), "stream-seal.json" | "SEALED") {
                    u.sealed = true;
                }
                if n == "reclaimed.json" {
                    u.reclaimed = true;
                    u.sealed = true;
                    if u.stream.is_empty() {
                        if let Ok(doc) = wire::parse_json(&raw) {
                            let pred = str_at(&doc, "predecessor_stream");
                            if !pred.is_empty() {
                                u.stream = pred.to_owned();
                            }
                        }
                    }
                }
            } else if n.starts_with(".tmp-") {
                if let Ok(raw) = read_file_verified(&self.root, &p, self.fso, MAX_JOURNAL_BYTES) {
                    let sz = raw.len() as i64;
                    u.temp_rewrite_bytes += sz;
                    u.physical_allocated_bytes += sz;
                }
            }
        }
        Ok(u)
    }
}
