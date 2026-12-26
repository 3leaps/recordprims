// SPDX-License-Identifier: MIT OR Apache-2.0

//! Read-only store handles (`open_read_only`, `open_snapshot`), read-only
//! stream handles (`ReadOnlyStream`, `OwnedReadOnlyStream`), and stream
//! enumeration (`list_streams`) (`readonly.go` parity).

use std::collections::HashSet;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::body::DEFAULT_PENDING_BODY_TTL;
use crate::compaction::{ContinuationState, StoreStorageUsage, StreamSeal, StreamStorageUsage};
use crate::error::Error;
use crate::fsroot::{self, FsRootError, Root};
use crate::instant::{Clock, Instant, SystemClock};
use crate::jfile::Appender;
use crate::journal;
use crate::shape;
use crate::store::{
    acquire_store_lock_shared, load_store_metadata, stream_dir, stream_hash, valid_stream_id, Pin,
    Profile, Store, StoreInner, StoreLockMode, DIR_STREAMS,
};
use crate::stream::{
    Continues, HeadInfo, Mode, Reconciliation, ReleaseResult, ReleaseSink, RevisionView,
    ServedRead, Stream, UseClosure, UseRequest,
};
use crate::wire::{self, Kind, MAX_LINE_BYTES, MAX_SAFE_INTEGER};

const MAX_JOURNAL_BYTES: i64 = 64 << 20;

/// Options for [`open_read_only`].
#[derive(Clone, Default)]
pub struct ReadOnlyOptions {
    /// Maximum time to wait for a shared store lock (Unix `LOCK_SH`; Windows
    /// shared `LockFileEx`) when a writer holds an exclusive lock
    /// (`Duration::ZERO` fails fast with [`Error::Locked`]).
    pub lock_timeout: Duration,
    /// Optional clock override (`None` uses [`SystemClock`]), used for
    /// time-dependent reads such as [`ReadOnlyStream::reconcile`].
    pub clock: Option<Arc<dyn Clock>>,
    /// Filesystem allowlist options.
    pub fs: fsroot::Options,
}

/// Options for [`open_snapshot`].
#[derive(Clone, Default)]
pub struct SnapshotOptions {
    /// Optional clock override (`None` uses [`SystemClock`]), used for
    /// time-dependent reads such as [`ReadOnlyStream::reconcile`].
    pub clock: Option<Arc<dyn Clock>>,
    /// Filesystem allowlist options.
    pub fs: fsroot::Options,
}

/// Summary metadata for one content stream discovered by [`Store::list_streams`]
/// or [`ReadOnlyStore::list_streams`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StreamInfo {
    /// Stream identifier.
    pub id: String,
    /// Stream revision mode (`None` when `reclaimed` is `true`).
    pub mode: Option<Mode>,
    /// Continuation binding from `seq=1` (`None` for non-continuations or reclaimed streams).
    pub continues: Option<Continues>,
    /// Whether the stream carries a verified detached seal.
    pub sealed: bool,
    /// Whether the stream's journal has been reclaimed into `reclaimed.json`.
    pub reclaimed: bool,
}

/// Read-only handle to a verified `recordprims-fs/v2` store directory.
///
/// Operations on `ReadOnlyStore` never create or modify any file, directory, or
/// derived index inside the store root. Handles returned by [`open_read_only`]
/// acquire a shared store lock (Unix `LOCK_SH`; Windows shared `LockFileEx`) on
/// the existing store lock file during open-time metadata validation and for
/// the duration of each logical read call; handles returned by [`open_snapshot`]
/// perform no OS locking and are strictly for offline or frozen copies.
///
/// Cloning a `ReadOnlyStore` shares the underlying verified directory handle
/// (`Arc`); calling [`ReadOnlyStore::close`] marks the shared handle closed so
/// subsequent operations on any clone or [`OwnedReadOnlyStream`] return
/// [`Error::Closed`].
#[derive(Clone)]
pub struct ReadOnlyStore {
    inner: Store,
}

impl std::fmt::Debug for ReadOnlyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadOnlyStore")
            .field("store_id", &self.store_id())
            .finish()
    }
}

/// Borrowed read-only handle to one existing content stream inside a [`ReadOnlyStore`].
pub struct ReadOnlyStream<'s> {
    store: &'s ReadOnlyStore,
    id: String,
    mode: Mode,
}

impl std::fmt::Debug for ReadOnlyStream<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadOnlyStream")
            .field("id", &self.id)
            .field("mode", &self.mode)
            .finish()
    }
}

/// Owned read-only handle to one existing content stream inside a [`ReadOnlyStore`].
///
/// Unlike [`ReadOnlyStream`], `OwnedReadOnlyStream` holds a shared reference to
/// the underlying store (`Arc`) rather than borrowing [`ReadOnlyStore`] by
/// lifetime. Calling [`ReadOnlyStore::close`] marks the shared store closed so
/// subsequent operations on any `OwnedReadOnlyStream` return [`Error::Closed`].
#[derive(Clone)]
pub struct OwnedReadOnlyStream {
    store: ReadOnlyStore,
    id: String,
    mode: Mode,
}

impl std::fmt::Debug for OwnedReadOnlyStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnedReadOnlyStream")
            .field("id", &self.id)
            .field("mode", &self.mode)
            .finish()
    }
}

/// Open an existing `recordprims-fs/v2` store for concurrent read-only access
/// under shared store locking (Unix `LOCK_SH`; Windows shared `LockFileEx`).
///
/// Acquires a shared lock on the existing store `lock` file before validating
/// `STORE`, `profile.json`, `attempt.key`, and `diag.key`, and releases the
/// lock before returning. Never creates the `lock` file, never rewrites derived
/// indexes, and never falls back to lockless access: if `lock` is absent,
/// returns determinate [`Error::Io`] with `op: "lock"` and
/// `class: IoClass::NotFound`.
///
/// Consistency is per logical read call: successive calls on the returned
/// [`ReadOnlyStore`] or [`ReadOnlyStream`] may observe different cuts as
/// concurrent writers commit between calls.
pub fn open_read_only(
    dir: impl AsRef<Path>,
    opts: ReadOnlyOptions,
) -> Result<ReadOnlyStore, Error> {
    let fso = opts.fs;
    let clock: Arc<dyn Clock> = opts.clock.unwrap_or_else(|| Arc::new(SystemClock));
    let root = Root::open(dir.as_ref(), fso).map_err(FsRootError::into_open_root_error)?;
    let loaded = acquire_store_lock_shared(&root, fso, opts.lock_timeout, || {
        load_store_metadata(&root, fso)
    })?;
    Ok(ReadOnlyStore {
        inner: Store {
            inner: Arc::new(StoreInner {
                root,
                fso,
                appender: Appender::new(fso),
                lock_mode: StoreLockMode::Shared,
                no_index_sync: true,
                initialized_by_open: false,
                meta: loaded.meta,
                profile: loaded.profile,
                profile_node: loaded.profile_node,
                attempt_key: loaded.attempt_key,
                diag_key: loaded.diag_key,
                lock_timeout: opts.lock_timeout,
                pending_body_ttl: DEFAULT_PENDING_BODY_TTL,
                max_body_length: AtomicI64::new(MAX_SAFE_INTEGER),
                clock,
                mu: Mutex::new(()),
                closed: AtomicBool::new(false),
                body_dirs_ready: AtomicBool::new(false),
                release_thread: Mutex::new(None),
                #[cfg(test)]
                hook: Mutex::new(None),
            }),
        },
    })
}

/// Open an offline or frozen copy of a `recordprims-fs/v2` store for lockless
/// read-only inspection.
///
/// Enforces full confined-root verification (ownership, permissions, no
/// symlinks or hardlinks, filesystem allowlist) and validates `STORE`,
/// `profile.json`, `attempt.key`, and `diag.key` without requiring or locking
/// the store `lock` file. Never writes to the store.
///
/// Callers must ensure no writer is mutating the target directory concurrently.
/// If a stream journal inside a crash-consistent snapshot carries a torn final
/// line or incomplete atomic group, reads fail closed with
/// [`Error::DamagedTail`] rather than serving a prefix.
pub fn open_snapshot(dir: impl AsRef<Path>, opts: SnapshotOptions) -> Result<ReadOnlyStore, Error> {
    let fso = opts.fs;
    let clock: Arc<dyn Clock> = opts.clock.unwrap_or_else(|| Arc::new(SystemClock));
    let root = Root::open(dir.as_ref(), fso).map_err(FsRootError::into_open_root_error)?;
    let loaded = load_store_metadata(&root, fso)?;
    Ok(ReadOnlyStore {
        inner: Store {
            inner: Arc::new(StoreInner {
                root,
                fso,
                appender: Appender::new(fso),
                lock_mode: StoreLockMode::Snapshot,
                no_index_sync: true,
                initialized_by_open: false,
                meta: loaded.meta,
                profile: loaded.profile,
                profile_node: loaded.profile_node,
                attempt_key: loaded.attempt_key,
                diag_key: loaded.diag_key,
                lock_timeout: Duration::ZERO,
                pending_body_ttl: DEFAULT_PENDING_BODY_TTL,
                max_body_length: AtomicI64::new(MAX_SAFE_INTEGER),
                clock,
                mu: Mutex::new(()),
                closed: AtomicBool::new(false),
                body_dirs_ready: AtomicBool::new(false),
                release_thread: Mutex::new(None),
                #[cfg(test)]
                hook: Mutex::new(None),
            }),
        },
    })
}

impl ReadOnlyStore {
    /// Store's unique 128-bit identifier (32 lowercase hex characters).
    pub fn store_id(&self) -> &str {
        self.inner.store_id()
    }

    /// Store's configured idempotency window.
    pub fn idempotency_window(&self) -> Duration {
        self.inner.idempotency_window()
    }

    /// Store's verified stratum profile.
    pub fn profile(&self) -> Profile {
        self.inner.profile()
    }

    /// Close the read-only store handle. Subsequent operations on this handle,
    /// any clone, or any [`OwnedReadOnlyStream`] return [`Error::Closed`].
    pub fn close(&self) -> Result<(), Error> {
        self.inner.close()
    }

    /// Discover every content stream in the store (excluding the designated
    /// body-removal stream) sorted in bytewise UTF-8 order by stream ID.
    ///
    /// Fails closed on the entire call if discovery detects a quarantine marker
    /// (`SEALED`), a stray entry under `streams/`, a missing or invalid `seq=1`
    /// `stream_opened` header, a hash mismatch, an invalid `stream-seal.json`
    /// or `reclaimed.json` document, or a failed replay on a detached-sealed
    /// stream. For live unsealed streams, discovery inspects only the `seq=1`
    /// header; verifying the rest of a live journal (such as detecting a torn
    /// tail) requires opening the stream. Healthy streams remain directly
    /// accessible by ID through [`ReadOnlyStore::open_existing_stream`]. Errors
    /// never disclose host paths or internal stream directory digests.
    pub fn list_streams(&self) -> Result<Vec<StreamInfo>, Error> {
        self.inner.list_streams()
    }

    /// Read and verify the detached `stream-seal.json` for `stream_id` without
    /// modifying the store.
    pub fn verify_stream_seal(&self, stream_id: &str) -> Result<Option<StreamSeal>, Error> {
        self.inner.verify_stream_seal(stream_id)
    }

    /// Verify `expected` against the named stream on this read-only store
    /// without modifying the store, supporting live, detached-sealed, and
    /// reclaimed streams.
    pub fn verify_stream_prefix(
        &self,
        expected: &crate::StreamPrefix,
    ) -> Result<crate::PrefixVerification, Error> {
        self.inner.verify_stream_prefix(expected)
    }

    /// Return logical vs. physical byte accounting across the store.
    pub fn storage_usage(&self) -> Result<StoreStorageUsage, Error> {
        self.inner.storage_usage()
    }

    /// Open an existing content stream `id` without creating or modifying any
    /// file, inferring the stream's [`Mode`] from `seq=1`. Returns
    /// [`Error::StreamNotFound`] when no stream with `id` exists and refuses
    /// the designated body-removal stream with [`Error::Schema`].
    pub fn open_existing_stream(&self, id: &str) -> Result<ReadOnlyStream<'_>, Error> {
        let store = &*self.inner.inner;
        store.check_reentry()?;
        if !valid_stream_id(id) {
            return Err(Error::schema("invalid stream id"));
        }
        if store.closed.load(Ordering::SeqCst) {
            return Err(Error::Closed);
        }
        if id == store.profile.runtime.body_removal_stream {
            return Err(Error::schema(format!(
                "{id} is the designated body-removal stream"
            )));
        }
        let mode = store.with_lock(|| {
            let sdir = stream_dir(id);
            if !store.dir_exists(&sdir)? {
                return Err(Error::StreamNotFound);
            }
            let rep = store.replay_stream_mode(id, false)?;
            rep.mode
                .ok_or_else(|| Error::journal_invalid(shape::REASON_SHAPE))
        })?;
        Ok(ReadOnlyStream {
            store: self,
            id: id.to_owned(),
            mode,
        })
    }

    /// Open an existing content stream `id` without creating or modifying any
    /// file, returning an [`OwnedReadOnlyStream`] that keeps the store alive
    /// without borrowing `self`.
    pub fn open_existing_stream_owned(&self, id: &str) -> Result<OwnedReadOnlyStream, Error> {
        self.open_existing_stream(id)
            .map(ReadOnlyStream::into_owned)
    }
}

impl<'s> ReadOnlyStream<'s> {
    fn as_internal_stream(&self) -> Stream<'_> {
        Stream::from_store(&self.store.inner, self.id.clone(), self.mode)
    }

    /// Convert this borrowed handle into an [`OwnedReadOnlyStream`].
    pub fn into_owned(self) -> OwnedReadOnlyStream {
        OwnedReadOnlyStream {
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

    /// The head revision and retirement status of `record_id`, if any.
    pub fn head(&self, record_id: &str) -> Result<Option<HeadInfo>, Error> {
        self.as_internal_stream().head(record_id)
    }

    /// The accepted revisions of `record_id`, in journal order.
    pub fn revisions(&self, record_id: &str) -> Result<Vec<RevisionView>, Error> {
        self.as_internal_stream().revisions(record_id)
    }

    /// Look up `key` in the stream's idempotency window without modifying the journal.
    pub fn reconcile(&self, key: &str, attempted_at: Instant) -> Result<Reconciliation, Error> {
        self.as_internal_stream().reconcile(key, attempted_at)
    }

    /// Evaluate `req` at the current cut while holding the store's read lock
    /// (or in-process mutex for snapshot handles) and stream eligible frames
    /// to `sink`.
    pub fn release(
        &self,
        req: &UseRequest,
        sink: Option<&mut dyn ReleaseSink>,
    ) -> Result<ReleaseResult, Error> {
        self.as_internal_stream().release(req, sink)
    }

    /// Read one exact revision `pin` through the serving path.
    pub fn read_served(
        &self,
        pin: &Pin,
        closure: UseClosure,
        sink: Option<&mut dyn ReleaseSink>,
    ) -> Result<ServedRead, Error> {
        self.as_internal_stream().read_served(pin, closure, sink)
    }

    /// Summarize the continuation and restriction-review state of this stream.
    pub fn continuation_state(&self) -> Result<ContinuationState, Error> {
        self.as_internal_stream().continuation_state()
    }

    /// Resolve a pin from this stream or any sealed/reclaimed ancestor in its
    /// continuation chain to its corresponding imported pin on this stream.
    pub fn resolve_source_pin(&self, source_pin: &Pin) -> Result<Option<Pin>, Error> {
        self.as_internal_stream().resolve_source_pin(source_pin)
    }

    /// Return logical vs. physical byte accounting for this stream.
    pub fn storage_usage(&self) -> Result<StreamStorageUsage, Error> {
        self.as_internal_stream().storage_usage()
    }

    /// Return the stream's validated current tip prefix without modifying the store.
    pub fn current_prefix(&self) -> Result<crate::StreamPrefix, Error> {
        self.as_internal_stream().current_prefix()
    }

    /// Verify `expected` against this stream in a single validated read view
    /// without modifying the store.
    pub fn verify_prefix(
        &self,
        expected: &crate::StreamPrefix,
    ) -> Result<crate::PrefixVerification, Error> {
        self.as_internal_stream().verify_prefix(expected)
    }

    /// Read a bounded sequence of complete atomic journal groups over
    /// `(after, through]` in ascending journal sequence order under the store's
    /// shared lock (or locklessly on [`open_snapshot`] handles) without
    /// modifying the store.
    pub fn read_page(
        &self,
        after: Option<&crate::StreamPrefix>,
        through: Option<&crate::StreamPrefix>,
        limits: crate::PageLimits,
    ) -> Result<crate::Page, Error> {
        self.as_internal_stream().read_page(after, through, limits)
    }
}

impl OwnedReadOnlyStream {
    /// Borrow this owned handle as a [`ReadOnlyStream`].
    pub fn as_stream(&self) -> ReadOnlyStream<'_> {
        ReadOnlyStream {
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

    /// The head revision and retirement status of `record_id`, if any.
    pub fn head(&self, record_id: &str) -> Result<Option<HeadInfo>, Error> {
        self.as_stream().head(record_id)
    }

    /// The accepted revisions of `record_id`, in journal order.
    pub fn revisions(&self, record_id: &str) -> Result<Vec<RevisionView>, Error> {
        self.as_stream().revisions(record_id)
    }

    /// Look up `key` in the stream's idempotency window without modifying the journal.
    pub fn reconcile(&self, key: &str, attempted_at: Instant) -> Result<Reconciliation, Error> {
        self.as_stream().reconcile(key, attempted_at)
    }

    /// Evaluate `req` at the current cut and stream eligible frames to `sink`.
    pub fn release(
        &self,
        req: &UseRequest,
        sink: Option<&mut dyn ReleaseSink>,
    ) -> Result<ReleaseResult, Error> {
        self.as_stream().release(req, sink)
    }

    /// Read one exact revision `pin` through the serving path.
    pub fn read_served(
        &self,
        pin: &Pin,
        closure: UseClosure,
        sink: Option<&mut dyn ReleaseSink>,
    ) -> Result<ServedRead, Error> {
        self.as_stream().read_served(pin, closure, sink)
    }

    /// Summarize the continuation and restriction-review state of this stream.
    pub fn continuation_state(&self) -> Result<ContinuationState, Error> {
        self.as_stream().continuation_state()
    }

    /// Resolve a pin from this stream or any sealed/reclaimed ancestor in its
    /// continuation chain to its corresponding imported pin on this stream.
    pub fn resolve_source_pin(&self, source_pin: &Pin) -> Result<Option<Pin>, Error> {
        self.as_stream().resolve_source_pin(source_pin)
    }

    /// Return logical vs. physical byte accounting for this stream.
    pub fn storage_usage(&self) -> Result<StreamStorageUsage, Error> {
        self.as_stream().storage_usage()
    }

    /// Return the stream's validated current tip prefix without modifying the store.
    pub fn current_prefix(&self) -> Result<crate::StreamPrefix, Error> {
        self.as_stream().current_prefix()
    }

    /// Verify `expected` against this stream in a single validated read view
    /// without modifying the store.
    pub fn verify_prefix(
        &self,
        expected: &crate::StreamPrefix,
    ) -> Result<crate::PrefixVerification, Error> {
        self.as_stream().verify_prefix(expected)
    }

    /// Read a bounded sequence of complete atomic journal groups over
    /// `(after, through]` in ascending journal sequence order under the store's
    /// shared lock (or locklessly on [`open_snapshot`] handles) without
    /// modifying the store.
    pub fn read_page(
        &self,
        after: Option<&crate::StreamPrefix>,
        through: Option<&crate::StreamPrefix>,
        limits: crate::PageLimits,
    ) -> Result<crate::Page, Error> {
        self.as_stream().read_page(after, through, limits)
    }
}

impl Store {
    /// Discover every content stream in the store (excluding the designated
    /// body-removal stream) sorted in bytewise UTF-8 order by stream ID.
    ///
    /// Fails closed on the entire call if discovery detects a quarantine marker
    /// (`SEALED`), a stray entry under `streams/`, a missing or invalid `seq=1`
    /// `stream_opened` header, a hash mismatch, an invalid `stream-seal.json`
    /// or `reclaimed.json` document, or a failed replay on a detached-sealed
    /// stream. For live unsealed streams, discovery inspects only the `seq=1`
    /// header; verifying the rest of a live journal (such as detecting a torn
    /// tail) requires opening the stream. Healthy streams remain directly
    /// accessible by ID through [`Store::open_existing_stream`]. Errors never
    /// disclose host paths or internal stream directory digests.
    pub fn list_streams(&self) -> Result<Vec<StreamInfo>, Error> {
        self.inner.with_lock(|| self.inner.list_streams_locked())
    }
}

impl StoreInner {
    pub(crate) fn list_streams_locked(&self) -> Result<Vec<StreamInfo>, Error> {
        let entries = self
            .root
            .read_dir_names(DIR_STREAMS, self.fso)
            .map_err(|e| e.into_store_error("read", false))?;
        let body_hash = stream_hash(&self.profile.runtime.body_removal_stream);
        let mut out = Vec::with_capacity(entries.len());

        for sh in entries {
            if sh == body_hash {
                continue;
            }
            let sdir = format!("{DIR_STREAMS}/{sh}");
            if !self.dir_exists(&sdir)? {
                return Err(Error::store_invalid("stream directory missing"));
            }

            // Step A: SEALED quarantine marker always fails closed first.
            if self.regular_file_exists_verified(&format!("{sdir}/SEALED"))? {
                return Err(Error::StreamSealed);
            }

            // Step B: reclaimed.json takes strict precedence over any leftover
            // journal.ndjson (crash-overlap during reclamation). Never fall
            // back to journal.ndjson when reclaimed.json is present.
            if self.regular_file_exists_verified(&format!("{sdir}/reclaimed.json"))? {
                let info = self.inspect_reclaimed_stream_dir(&sdir, &sh)?;
                out.push(info);
                continue;
            }

            // Step C: Live or live-sealed stream.
            let has_seal =
                self.regular_file_exists_verified(&format!("{sdir}/stream-seal.json"))?;
            let mut info =
                self.inspect_live_stream_header(&format!("{sdir}/journal.ndjson"), &sh)?;
            if has_seal {
                let rep = self.replay_stream_mode(&info.id, false)?;
                if !rep.sealed {
                    return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
                }
                info.mode = rep.mode;
                info.continues = rep.continues;
                info.sealed = true;
            }
            out.push(info);
        }

        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    fn regular_file_exists_verified(&self, rel: &str) -> Result<bool, Error> {
        match self.root.stat_verified(rel, false, self.fso) {
            Ok(_) => Ok(true),
            Err(e) if e.is_not_found() => Ok(false),
            Err(e) => Err(e.into_store_error("stat", false)),
        }
    }

    fn inspect_reclaimed_stream_dir(&self, sdir: &str, sh: &str) -> Result<StreamInfo, Error> {
        let seal_path = format!("{sdir}/stream-seal.json");
        let (mut f, size) = match self.root.open_verified(&seal_path, self.fso) {
            Ok(pair) => pair,
            Err(e) if e.is_structural() => return Err(e.into_store_error("read", false)),
            Err(_) => return Err(Error::journal_invalid(journal::REASON_CONTINUATION)),
        };
        if (size as i64) > MAX_JOURNAL_BYTES {
            return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
        }
        let mut raw_seal = Vec::with_capacity(size as usize);
        if (&mut f)
            .take((MAX_JOURNAL_BYTES as u64) + 1)
            .read_to_end(&mut raw_seal)
            .is_err()
            || (raw_seal.len() as i64) > MAX_JOURNAL_BYTES
        {
            return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
        }
        let trimmed = raw_seal.strip_suffix(b"\n").unwrap_or(&raw_seal);
        let seal_node = wire::ingest(trimmed, wire::KIND_STREAM_SEAL)
            .map_err(|_| Error::journal_invalid(journal::REASON_CONTINUATION))?;
        shape::validate("v1/stream-seal.schema.json", &seal_node)
            .map_err(|_| Error::journal_invalid(journal::REASON_CONTINUATION))?;
        let id = seal_node
            .get("stream")
            .filter(|n| n.kind == Kind::String)
            .map(|n| n.str_val.as_str())
            .unwrap_or("");
        if !valid_stream_id(id)
            || stream_hash(id) != sh
            || id == self.profile.runtime.body_removal_stream
        {
            return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
        }
        if self
            .load_and_verify_reclaimed_doc(id, &HashSet::new())
            .is_none()
        {
            return Err(Error::journal_invalid(journal::REASON_CONTINUATION));
        }
        Ok(StreamInfo {
            id: id.to_owned(),
            mode: None,
            continues: None,
            sealed: true,
            reclaimed: true,
        })
    }

    fn inspect_live_stream_header(
        &self,
        jpath: &str,
        expected_hash: &str,
    ) -> Result<StreamInfo, Error> {
        let (mut f, _) = match self.root.open_verified(jpath, self.fso) {
            Ok(pair) => pair,
            Err(e) if e.is_not_found() => {
                return Err(Error::store_invalid("stream journal missing"));
            }
            Err(e) => return Err(e.into_store_error("read", false)),
        };

        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut found_nl = false;
        loop {
            match f.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let slice = &chunk[..n];
                    if let Some(nl) = slice.iter().position(|&b| b == b'\n') {
                        buf.extend_from_slice(&slice[..nl]);
                        found_nl = true;
                        break;
                    }
                    buf.extend_from_slice(slice);
                    if buf.len() > MAX_LINE_BYTES {
                        if buf.contains(&b'\r') {
                            return Err(Error::journal_invalid(wire::REASON_INGEST));
                        }
                        return Err(Error::journal_invalid(wire::REASON_LOCAL_LIMIT));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(Error::io("read", &e, false)),
            }
        }
        if !found_nl {
            if buf.is_empty() {
                return Err(Error::journal_invalid(journal::REASON_EMPTY));
            }
            return Err(Error::journal_invalid(wire::REASON_INGEST));
        }
        if buf.contains(&b'\r') {
            return Err(Error::journal_invalid(wire::REASON_INGEST));
        }
        if buf.len() > MAX_LINE_BYTES {
            return Err(Error::journal_invalid(wire::REASON_LOCAL_LIMIT));
        }

        let node = wire::ingest(&buf, wire::KIND_JOURNAL_ENTRY)
            .map_err(|r| Error::journal_invalid(r.reason))?;
        shape::validate("v1/journal-entry.schema.json", &node)
            .map_err(|_| Error::journal_invalid(shape::REASON_SHAPE))?;

        let seq = node
            .get("seq")
            .filter(|v| v.is_int)
            .map(|v| v.int_val)
            .ok_or_else(|| Error::journal_invalid(shape::REASON_SHAPE))?;
        let grp = node
            .get("group")
            .filter(|v| v.is_int)
            .map(|v| v.int_val)
            .ok_or_else(|| Error::journal_invalid(shape::REASON_SHAPE))?;
        let sz = node
            .get("group_size")
            .filter(|v| v.is_int)
            .map(|v| v.int_val)
            .ok_or_else(|| Error::journal_invalid(shape::REASON_SHAPE))?;
        if seq != 1 {
            return Err(Error::journal_invalid(journal::REASON_SEQ_GAP));
        }
        if grp != 1 || sz != 1 {
            return Err(Error::journal_invalid(journal::REASON_GROUP));
        }
        let typ = node
            .get("type")
            .filter(|v| v.kind == Kind::String)
            .map(|v| v.str_val.as_str())
            .unwrap_or("");
        if typ != "stream_opened" {
            return Err(Error::journal_invalid(
                journal::REASON_STREAM_OPENED_POSITION,
            ));
        }
        let id = node
            .get("stream")
            .filter(|v| v.kind == Kind::String)
            .map(|v| v.str_val.as_str())
            .filter(|s| valid_stream_id(s))
            .ok_or_else(|| Error::journal_invalid(shape::REASON_SHAPE))?;
        if stream_hash(id) != expected_hash {
            return Err(Error::journal_invalid(journal::REASON_STREAM_MISMATCH));
        }
        let mode = node
            .get("mode")
            .filter(|v| v.kind == Kind::String)
            .and_then(|v| Mode::parse(&v.str_val))
            .ok_or_else(|| Error::journal_invalid(shape::REASON_SHAPE))?;
        let continues = node
            .get("continues")
            .filter(|v| v.kind == Kind::Object)
            .map(|cn| {
                let cut_seq = cn
                    .get("cut_seq")
                    .filter(|v| v.is_int && v.int_val >= 1)
                    .and_then(|v| u64::try_from(v.int_val).ok())
                    .unwrap_or(0);
                Continues {
                    capability: cn
                        .get("capability")
                        .map_or_else(String::new, |v| v.str_val.clone()),
                    stream: cn
                        .get("stream")
                        .map_or_else(String::new, |v| v.str_val.clone()),
                    cut_seq,
                    cut_digest: cn
                        .get("cut_digest")
                        .map_or_else(String::new, |v| v.str_val.clone()),
                }
            });
        Ok(StreamInfo {
            id: id.to_owned(),
            mode: Some(mode),
            continues,
            sealed: false,
            reclaimed: false,
        })
    }
}
