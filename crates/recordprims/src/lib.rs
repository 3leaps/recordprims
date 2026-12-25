// SPDX-License-Identifier: MIT OR Apache-2.0

//! Durable record store implementing the `durable-record/v1` contract.
//!
//! This crate is the Rust twin of the pure-Go implementation at the repository
//! root (`github.com/3leaps/recordprims`). Both trees operate over the same
//! `recordprims-fs/v2` on-disk layout and are gated against the same
//! conformance and differential test suites.

mod body;
mod canon;
mod compaction;
mod cursor;
mod error;
mod fsroot;
mod index;
mod instant;
mod jfile;
mod journal;
mod lock;
mod prefix;
mod readonly;
mod shape;
mod store;
mod stream;
mod sys;
#[doc(hidden)]
pub mod wire;

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme_doctests {}

#[cfg(test)]
mod conformance;
#[cfg(test)]
mod cursor_tests;
#[cfg(test)]
mod open_or_init_tests;
#[cfg(test)]
mod prefix_tests;
#[cfg(test)]
mod tests;

pub use body::{
    Authorization, Provenance, PublicationLease, RemoveBodyOutcome, RemoveBodyReason,
    RemoveBodyRequest, RemoveBodyResult, DEFAULT_PENDING_BODY_TTL,
};
pub use compaction::{
    AncestorSealRef, CompactedRecord, CompactionFaultHook, CompactionFaultPhase, CompactionOutcome,
    CompactionRefusalReason, CompactionRequest, CompactionResult, ContinuationState,
    ImportedPinMapping, ReclaimOutcome, ReclaimRefusalReason, ReclaimRequest, ReclaimResult,
    RestrictionReview, RestrictionReviewOutcome, RestrictionReviewResult, SealOutcome,
    SealRefusalReason, SealStreamRequest, SealStreamResult, SealTrustProfile, StoreStorageUsage,
    StreamSeal, StreamStorageUsage,
};
pub use cursor::{
    Page, PageEntry, PageEntryKind, PageGroup, PageLimits, PrefixBound, DEFAULT_PAGE_MAX_BYTES,
    DEFAULT_PAGE_MAX_ENTRIES, DEFAULT_PAGE_MAX_GROUPS, MAX_PAGE_BYTES_CEILING,
    MAX_PAGE_ENTRIES_CEILING, MAX_PAGE_GROUPS_CEILING,
};
pub use error::{
    is_indeterminate, DamagedTailKind, Error, ErrorCode, IoClass,
    STORE_INVALID_BODY_REMOVAL_STREAM_MISMATCH, STORE_INVALID_DIR_NOT_EMPTY,
    STORE_INVALID_IDEMPOTENCY_WINDOW_MISMATCH, STORE_INVALID_INCOMPLETE_INIT,
};
pub use fsroot::Options as FsOptions;
pub use instant::{
    format_instant, normalize_producer_instant, parse_instant, producer_instant, Clock, Instant,
    SystemClock,
};
#[doc(hidden)]
pub use lock::FileLock;
pub use prefix::{
    PrefixBasis, PrefixOutcome, PrefixVerification, StreamPrefix, STREAM_PREFIX_VERSION,
};
pub use readonly::{
    open_read_only, open_snapshot, OwnedReadOnlyStream, ReadOnlyOptions, ReadOnlyStore,
    ReadOnlyStream, SnapshotOptions, StreamInfo,
};
pub use store::{
    init, open, open_existing, open_or_init, BodyRef, InitOptions, OpenOptions, OpenOrInitOptions,
    Pin, Profile, ProfileBuild, ProfileDeletion, ProfileRuntime, Store,
    DEFAULT_BODY_REMOVAL_STREAM, DEFAULT_IDEMPOTENCY_WINDOW,
};
pub use stream::{
    Continues, FrameHeader, FrameKind, FrameReader, HeadInfo, Mode, OwnedStream, ProtectionReceipt,
    ProtectionRequest, Receipt, Reconciliation, ReleaseOutcome, ReleaseResult, ReleaseSink,
    RetireOutcome, RetireReason, RetireResult, RevisionView, ServedRead, ServedReadOutcome,
    SourcePin, Stream, UseClosure, UsePurpose, UseRequest, Write, WriteOutcome,
};
