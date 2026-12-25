// SPDX-License-Identifier: MIT OR Apache-2.0

//! Stateless bounded pull cursor (`ReadPage`) and total 12-kind journal-entry
//! metadata projection (`PageEntryKind`), matching `cursor.go` in the pure-Go
//! tree.

use std::fmt;
use std::sync::atomic::Ordering;

use crate::canon;
use crate::error::Error;
use crate::journal;
use crate::prefix::{validate_stream_prefix, PrefixOutcome, PrefixVerification, StreamPrefix};
use crate::store::{Pin, StoreInner};
use crate::stream::{OwnedStream, Replayed, Stream};
use crate::wire::{self, Kind, Node};

/// Default `max_groups` applied by [`Stream::read_page`] when `limits.max_groups == 0`.
pub const DEFAULT_PAGE_MAX_GROUPS: u64 = 64;
/// Default `max_entries` applied by [`Stream::read_page`] when `limits.max_entries == 0`.
pub const DEFAULT_PAGE_MAX_ENTRIES: u64 = 1024;
/// Default `max_bytes` (`1 MiB`) applied by [`Stream::read_page`] when `limits.max_bytes == 0`.
pub const DEFAULT_PAGE_MAX_BYTES: u64 = 1 << 20;

/// Maximum permitted `max_groups` on [`PageLimits`] (values above fail with [`Error::Schema`]).
pub const MAX_PAGE_GROUPS_CEILING: u64 = 1 << 20;
/// Maximum permitted `max_entries` on [`PageLimits`] (values above fail with [`Error::Schema`]).
pub const MAX_PAGE_ENTRIES_CEILING: u64 = 1 << 20;
/// Maximum permitted `max_bytes` (`64 MiB`, matching the single-journal size cap) on [`PageLimits`].
pub const MAX_PAGE_BYTES_CEILING: u64 = 64 << 20;

const DURABLE_RECORD_V1_CAPABILITY: &str = "contract: durable-record/v1";

/// Per-call projection budgets for [`Stream::read_page`],
/// [`OwnedStream::read_page`], [`crate::ReadOnlyStream::read_page`], and
/// [`crate::OwnedReadOnlyStream::read_page`].
///
/// Each zero field defaults independently to [`DEFAULT_PAGE_MAX_GROUPS`] (`64`),
/// [`DEFAULT_PAGE_MAX_ENTRIES`] (`1024`), or [`DEFAULT_PAGE_MAX_BYTES`]
/// (`1 MiB`); there is no unlimited mode. Any field exceeding
/// [`MAX_PAGE_GROUPS_CEILING`], [`MAX_PAGE_ENTRIES_CEILING`], or
/// [`MAX_PAGE_BYTES_CEILING`] is refused with [`Error::Schema`].
///
/// `PageLimits` bounds only the returned [`Page`] projection, not the internal
/// memory or I/O of the call: every `read_page` call replays and validates the
/// full stream journal from the first entry. Individual page split boundaries
/// are not a cross-version stability contract; only `(after, through]` sequence
/// coverage and whole-group atomicity are normative.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct PageLimits {
    /// Maximum complete atomic groups returned in one page (`0` selects [`DEFAULT_PAGE_MAX_GROUPS`]).
    pub max_groups: u64,
    /// Maximum journal entries returned across all groups in one page (`0` selects [`DEFAULT_PAGE_MAX_ENTRIES`]).
    pub max_entries: u64,
    /// Maximum sum of RFC 8785 JCS canonical journal-entry byte lengths across one page (`0` selects [`DEFAULT_PAGE_MAX_BYTES`]).
    pub max_bytes: u64,
}

impl PageLimits {
    /// Construct default limits (`0` in each field, resolving independently to
    /// [`DEFAULT_PAGE_MAX_GROUPS`], [`DEFAULT_PAGE_MAX_ENTRIES`], and
    /// [`DEFAULT_PAGE_MAX_BYTES`]).
    pub const fn new() -> Self {
        Self {
            max_groups: 0,
            max_entries: 0,
            max_bytes: 0,
        }
    }

    /// Set `max_groups` (`0` selects [`DEFAULT_PAGE_MAX_GROUPS`]).
    pub const fn with_max_groups(mut self, max_groups: u64) -> Self {
        self.max_groups = max_groups;
        self
    }

    /// Set `max_entries` (`0` selects [`DEFAULT_PAGE_MAX_ENTRIES`]).
    pub const fn with_max_entries(mut self, max_entries: u64) -> Self {
        self.max_entries = max_entries;
        self
    }

    /// Set `max_bytes` (`0` selects [`DEFAULT_PAGE_MAX_BYTES`]).
    pub const fn with_max_bytes(mut self, max_bytes: u64) -> Self {
        self.max_bytes = max_bytes;
        self
    }
}

pub(crate) fn resolve_page_limits(mut lim: PageLimits) -> Result<PageLimits, Error> {
    if lim.max_groups == 0 {
        lim.max_groups = DEFAULT_PAGE_MAX_GROUPS;
    }
    if lim.max_entries == 0 {
        lim.max_entries = DEFAULT_PAGE_MAX_ENTRIES;
    }
    if lim.max_bytes == 0 {
        lim.max_bytes = DEFAULT_PAGE_MAX_BYTES;
    }
    if lim.max_groups > MAX_PAGE_GROUPS_CEILING {
        return Err(Error::schema("page max_groups exceeds ceiling"));
    }
    if lim.max_entries > MAX_PAGE_ENTRIES_CEILING {
        return Err(Error::schema("page max_entries exceeds ceiling"));
    }
    if lim.max_bytes > MAX_PAGE_BYTES_CEILING {
        return Err(Error::schema("page max_bytes exceeds ceiling"));
    }
    Ok(lim)
}

/// Identifies which cursor bound failed prefix verification during `read_page`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PrefixBound {
    /// The `after` lower-bound cursor failed verification (`"after"`).
    After,
    /// The `through` upper-bound prefix failed verification (`"through"`).
    Through,
}

impl PrefixBound {
    /// Stable wire spelling (`"after"` or `"through"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::After => "after",
            Self::Through => "through",
        }
    }
}

impl fmt::Display for PrefixBound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Closed classification of a `durable-record/v1` journal entry in a [`Page`]
/// projection, matching the pinned `journal-entry.schema.json` `type` enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PageEntryKind {
    /// Stream opening entry at `seq == 1` (`"stream_opened"`).
    StreamOpened,
    /// Initial revision append (`"appended"`); [`PageEntry::pin`] is populated.
    Appended,
    /// Subsequent revision append (`"revised"`); [`PageEntry::pin`] is populated.
    Revised,
    /// Idempotent duplicate recorded in journal (`"deduplicated"`).
    Deduplicated,
    /// Compare-and-swap revision conflict recorded in journal (`"conflicted"`).
    Conflicted,
    /// Record retirement (`"retired"`).
    Retired,
    /// Protection hold applied (`"tombstoned"`).
    Tombstoned,
    /// Protection hold restored (`"untombstoned"`).
    Untombstoned,
    /// Continuation restriction review (`"restrictions_reviewed"`).
    RestrictionsReviewed,
    /// Body lifecycle publication (`"body_published"`; unreachable on content streams).
    BodyPublished,
    /// Body lifecycle removal start (`"body_removal_started"`; unreachable on content streams).
    BodyRemovalStarted,
    /// Body lifecycle removal completion (`"body_removed"`; unreachable on content streams).
    BodyRemoved,
}

impl PageEntryKind {
    #[cfg(test)]
    pub(crate) const ALL: [Self; 12] = [
        Self::StreamOpened,
        Self::Appended,
        Self::Revised,
        Self::Deduplicated,
        Self::Conflicted,
        Self::Retired,
        Self::Tombstoned,
        Self::Untombstoned,
        Self::RestrictionsReviewed,
        Self::BodyPublished,
        Self::BodyRemovalStarted,
        Self::BodyRemoved,
    ];

    /// Contract `type` spelling of this journal entry kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StreamOpened => "stream_opened",
            Self::Appended => "appended",
            Self::Revised => "revised",
            Self::Deduplicated => "deduplicated",
            Self::Conflicted => "conflicted",
            Self::Retired => "retired",
            Self::Tombstoned => "tombstoned",
            Self::Untombstoned => "untombstoned",
            Self::RestrictionsReviewed => "restrictions_reviewed",
            Self::BodyPublished => "body_published",
            Self::BodyRemovalStarted => "body_removal_started",
            Self::BodyRemoved => "body_removed",
        }
    }

    pub(crate) fn parse(s: &str) -> Result<Self, Error> {
        match s {
            "stream_opened" => Ok(Self::StreamOpened),
            "appended" => Ok(Self::Appended),
            "revised" => Ok(Self::Revised),
            "deduplicated" => Ok(Self::Deduplicated),
            "conflicted" => Ok(Self::Conflicted),
            "retired" => Ok(Self::Retired),
            "tombstoned" => Ok(Self::Tombstoned),
            "untombstoned" => Ok(Self::Untombstoned),
            "restrictions_reviewed" => Ok(Self::RestrictionsReviewed),
            "body_published" => Ok(Self::BodyPublished),
            "body_removal_started" => Ok(Self::BodyRemovalStarted),
            "body_removed" => Ok(Self::BodyRemoved),
            _ => Err(Error::journal_invalid(journal::REASON_OPERATION_TYPE)),
        }
    }
}

impl fmt::Display for PageEntryKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Trusted store-reader metadata projection of one journal entry inside a [`PageGroup`].
///
/// `pin` is populated only when `kind` is [`PageEntryKind::Appended`] or
/// [`PageEntryKind::Revised`]. Inline payloads, labels, idempotency keys,
/// retirement or conflict record IDs, protection requests, authorization,
/// provenance, and external body bytes are excluded; consumers must read
/// eligible record content through `release` or `read_served` (never passing an
/// empty `selection` derived from a control-only or empty page).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PageEntry {
    /// Journal sequence number (`>= 1`).
    pub seq: u64,
    /// Closed journal-entry kind.
    pub kind: PageEntryKind,
    /// Store acceptance instant (canonical RFC 3339 UTC).
    pub at: String,
    /// Exact revision pin when `kind` is `Appended` or `Revised`; `None` otherwise.
    pub pin: Option<Pin>,
}

/// One complete atomic journal group within a [`Page`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PageGroup {
    /// Sequence number of the first entry in this atomic group.
    pub group_seq: u64,
    /// Number of entries in this atomic group (`>= 1`).
    pub group_size: u64,
    /// Final sequence number of this atomic group (`group_seq + group_size - 1`).
    pub end_seq: u64,
    /// Sum of RFC 8785 JCS canonical byte lengths of the journal entries in
    /// `entries` (excluding NDJSON `\n` delimiters, array separators, and
    /// external body bytes).
    pub canonical_bytes: u64,
    /// Projected metadata entries in ascending sequence order.
    pub entries: Vec<PageEntry>,
}

/// A bounded, whole-group slice of committed journal metadata covering a prefix
/// of `(after, through]` in ascending sequence order.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Page {
    /// Validated upper bound of this traversal (echoed when supplied, or
    /// captured from the stream's live tip when `through` was `None`).
    pub through: StreamPrefix,
    /// Validated [`StreamPrefix`] at the end of the last complete group
    /// included in `groups` (or equal to `through` when `after == Some(&through)`).
    pub next_after: StreamPrefix,
    /// `true` iff `next_after.cut_seq == through.cut_seq`.
    pub at_bound: bool,
    /// Effective non-zero limits applied to this call.
    pub applied_limits: PageLimits,
    /// Whole atomic journal groups delivered in this page.
    pub groups: Vec<PageGroup>,
}

fn journal_group_fields(n: &Node) -> Option<(u64, u64, u64)> {
    if n.kind != Kind::Object {
        return None;
    }
    let seq = n
        .get("seq")
        .filter(|v| v.is_int && v.int_val >= 1)
        .and_then(|v| u64::try_from(v.int_val).ok())?;
    let grp = n
        .get("group")
        .filter(|v| v.is_int && v.int_val >= 1)
        .and_then(|v| u64::try_from(v.int_val).ok())?;
    let size = n
        .get("group_size")
        .filter(|v| v.is_int && v.int_val >= 1)
        .and_then(|v| u64::try_from(v.int_val).ok())?;
    Some((seq, grp, size))
}

fn project_page_entry(
    stream_id: &str,
    e: &Node,
    expected_seq: u64,
) -> Result<(PageEntry, u64), Error> {
    let Some(typ_str) = e
        .get("type")
        .filter(|v| v.kind == Kind::String)
        .map(|v| v.str_val.as_str())
    else {
        return Err(Error::journal_invalid(crate::shape::REASON_SHAPE));
    };
    let kind = PageEntryKind::parse(typ_str)?;
    let Some(at_str) = e
        .get("at")
        .filter(|v| v.kind == Kind::String && !v.str_val.is_empty())
        .map(|v| v.str_val.as_str())
    else {
        return Err(Error::journal_invalid(crate::shape::REASON_SHAPE));
    };

    let canon_bytes = canon::canonicalize(&wire::encode(e))
        .map_err(|_| Error::journal_invalid(wire::REASON_INGEST))?;
    let canon_len = canon_bytes.len() as u64;

    let pin = if matches!(kind, PageEntryKind::Appended | PageEntryKind::Revised) {
        let Some(rec) = e.get("record").filter(|v| v.kind == Kind::Object) else {
            return Err(Error::journal_invalid(crate::shape::REASON_SHAPE));
        };
        let Some(dig) = e
            .get("digest")
            .filter(|v| v.kind == Kind::String)
            .map(|v| v.str_val.as_str())
        else {
            return Err(Error::journal_invalid(crate::shape::REASON_SHAPE));
        };
        let Some(rid) = rec
            .get("record_id")
            .filter(|v| v.kind == Kind::String)
            .map(|v| v.str_val.as_str())
        else {
            return Err(Error::journal_invalid(crate::shape::REASON_SHAPE));
        };
        let Some(rev) = rec
            .get("revision")
            .filter(|v| v.is_int && v.int_val >= 1)
            .and_then(|v| u64::try_from(v.int_val).ok())
        else {
            return Err(Error::journal_invalid(crate::shape::REASON_SHAPE));
        };
        Some(Pin {
            stream: stream_id.to_owned(),
            record_id: rid.to_owned(),
            revision: rev,
            digest: dig.to_owned(),
        })
    } else {
        None
    };

    Ok((
        PageEntry {
            seq: expected_seq,
            kind,
            at: at_str.to_owned(),
            pin,
        },
        canon_len,
    ))
}

impl StoreInner {
    pub(crate) fn build_page_from_replayed(
        &self,
        stream_id: &str,
        rep: &Replayed,
        after: Option<&StreamPrefix>,
        through: Option<&StreamPrefix>,
        applied: PageLimits,
    ) -> Result<Page, Error> {
        if let Some(a) = after {
            let v_after = self.evaluate_recomputed_prefix(stream_id, rep, a)?;
            if !matches!(
                v_after.outcome,
                PrefixOutcome::Exact | PrefixOutcome::Extended
            ) {
                return Err(Error::PrefixMismatch {
                    bound: PrefixBound::After,
                    verification: Box::new(v_after),
                });
            }
        }

        let effective_through = if let Some(t) = through {
            let v_through = self.evaluate_recomputed_prefix(stream_id, rep, t)?;
            if !matches!(
                v_through.outcome,
                PrefixOutcome::Exact | PrefixOutcome::Extended
            ) {
                return Err(Error::PrefixMismatch {
                    bound: PrefixBound::Through,
                    verification: Box::new(v_through),
                });
            }
            t.clone()
        } else {
            self.tip_prefix_from_replayed(stream_id, rep)?
        };

        let start_seq = if let Some(a) = after {
            if a.cut_seq == effective_through.cut_seq {
                return Ok(Page {
                    through: effective_through.clone(),
                    next_after: effective_through,
                    at_bound: true,
                    applied_limits: applied,
                    groups: Vec::new(),
                });
            }
            a.cut_seq + 1
        } else {
            1
        };

        let end_seq = effective_through.cut_seq;
        let entries = rep.st.journal();
        if end_seq > entries.len() as u64 {
            return Err(Error::journal_invalid(journal::REASON_GROUP));
        }

        let mut groups: Vec<PageGroup> = Vec::new();
        let mut total_entries: u64 = 0;
        let mut total_bytes: u64 = 0;
        let mut last_end_seq: u64 = 0;

        let mut seq = start_seq;
        while seq <= end_seq {
            let first = &entries[(seq - 1) as usize];
            let Some((f_seq, f_grp, f_size)) = journal_group_fields(first) else {
                return Err(Error::journal_invalid(journal::REASON_GROUP));
            };
            if f_seq != seq || f_grp != seq || f_size < 1 || seq + f_size - 1 > end_seq {
                return Err(Error::journal_invalid(journal::REASON_GROUP));
            }

            let mut group_entries = Vec::with_capacity(f_size as usize);
            let mut group_bytes: u64 = 0;
            for k in 0..f_size {
                let e_seq = seq + k;
                let e = &entries[(e_seq - 1) as usize];
                let Some((got_seq, got_grp, got_size)) = journal_group_fields(e) else {
                    return Err(Error::journal_invalid(journal::REASON_GROUP));
                };
                if got_seq != e_seq || got_grp != seq || got_size != f_size {
                    return Err(Error::journal_invalid(journal::REASON_GROUP));
                }
                let (pe, canon_len) = project_page_entry(stream_id, e, e_seq)?;
                group_bytes += canon_len;
                group_entries.push(pe);
            }

            let grp = PageGroup {
                group_seq: seq,
                group_size: f_size,
                end_seq: seq + f_size - 1,
                canonical_bytes: group_bytes,
                entries: group_entries,
            };

            let exceeds = (groups.len() as u64) + 1 > applied.max_groups
                || total_entries + grp.group_size > applied.max_entries
                || total_bytes + grp.canonical_bytes > applied.max_bytes;
            if exceeds {
                if groups.is_empty() {
                    return Err(Error::PageLimitExceeded {
                        group_seq: grp.group_seq,
                        group_entries: grp.group_size,
                        group_canonical_bytes: grp.canonical_bytes,
                        applied_limits: applied,
                    });
                }
                break;
            }

            total_entries += grp.group_size;
            total_bytes += grp.canonical_bytes;
            last_end_seq = grp.end_seq;
            seq = grp.end_seq + 1;
            groups.push(grp);
        }

        let at_bound = last_end_seq == effective_through.cut_seq;
        let next_after = if at_bound {
            effective_through.clone()
        } else {
            let last_end_i64 = i64::try_from(last_end_seq)
                .map_err(|_| Error::journal_invalid(journal::REASON_GROUP))?;
            let dig = rep
                .st
                .cut_digest(last_end_i64)
                .map_err(|r| Error::journal_invalid(r.reason))?;
            StreamPrefix {
                store: self.meta.store_id.clone(),
                capability: DURABLE_RECORD_V1_CAPABILITY.to_owned(),
                stream: stream_id.to_owned(),
                cut_seq: last_end_seq,
                cut_digest: dig,
            }
        };

        Ok(Page {
            through: effective_through,
            next_after,
            at_bound,
            applied_limits: applied,
            groups,
        })
    }
}

impl<'s> Stream<'s> {
    /// Reads a bounded sequence of complete atomic journal groups over
    /// `(after, through]` in ascending journal sequence order without modifying
    /// any store or index bytes.
    ///
    /// When `after` is `None`, traversal starts before `seq == 1` (emitting the
    /// `seq == 1` `stream_opened` group first). When `through` is `None`,
    /// captures the stream's live [`Stream::current_prefix`] in the same locked
    /// view, returns it as [`Page::through`], and bounds this page to it; pass
    /// `Some(&page.through)` on subsequent calls to finish a multi-page
    /// traversal against that fixed upper bound.
    ///
    /// `read_page` is a trusted store-reader metadata projection isolated from
    /// `release` and `read_served`. On a writable `Stream` or [`OwnedStream`],
    /// each call holds the exclusive store lock for a full journal replay and
    /// releases it before returning; cross-process tailers should open the
    /// store with [`crate::open_read_only`] (shared lock) or
    /// [`crate::open_snapshot`] (quiescent copy).
    pub fn read_page(
        &self,
        after: Option<&StreamPrefix>,
        through: Option<&StreamPrefix>,
        limits: PageLimits,
    ) -> Result<Page, Error> {
        let store = &*self.store.inner;
        store.check_reentry()?;
        let applied = resolve_page_limits(limits)?;
        if let Some(a) = after {
            validate_stream_prefix(a)?;
        }
        if let Some(t) = through {
            validate_stream_prefix(t)?;
        }
        if let (Some(a), Some(t)) = (after, through) {
            if a.cut_seq > t.cut_seq {
                return Err(Error::schema(
                    "read page after cut_seq exceeds through cut_seq",
                ));
            }
        }
        if store.closed.load(Ordering::SeqCst) {
            return Err(Error::Closed);
        }
        store.with_lock_no_create(|| {
            let rep = store.replay_stream_mode(&self.id, false)?;
            store.build_page_from_replayed(&self.id, &rep, after, through, applied)
        })
    }
}

impl OwnedStream {
    /// Reads a bounded sequence of complete atomic journal groups over
    /// `(after, through]` in ascending journal sequence order without modifying
    /// any store or index bytes.
    pub fn read_page(
        &self,
        after: Option<&StreamPrefix>,
        through: Option<&StreamPrefix>,
        limits: PageLimits,
    ) -> Result<Page, Error> {
        self.as_stream().read_page(after, through, limits)
    }
}

#[allow(dead_code)]
fn _assert_prefix_verification_send_sync() {
    fn check<T: Send + Sync>() {}
    check::<PrefixVerification>();
    check::<Page>();
}
