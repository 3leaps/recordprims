package recordprims

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/3leaps/recordprims/internal/fsroot"
	"github.com/3leaps/recordprims/internal/journal"
	"github.com/3leaps/recordprims/internal/shape"
	"github.com/3leaps/recordprims/internal/wire"
)

// ReadOnlyOptions configure OpenReadOnly.
type ReadOnlyOptions struct {
	// LockTimeout bounds how long OpenReadOnly and each logical read call wait
	// for a shared store lock (Unix LOCK_SH; Windows shared LockFileEx) when a
	// writer holds an exclusive lock. Zero fails fast with ErrLocked.
	LockTimeout time.Duration
	// Clock supplies evaluation times (for example for ReadOnlyStream.Reconcile);
	// nil uses the system clock.
	Clock Clock
	// FS configures local filesystem admission checks on the store root.
	FS FSOptions

	fs fsroot.Options
}

// SnapshotOptions configure OpenSnapshot.
type SnapshotOptions struct {
	// Clock supplies evaluation times (for example for ReadOnlyStream.Reconcile);
	// nil uses the system clock.
	Clock Clock
	// FS configures local filesystem admission checks on the store root.
	FS FSOptions

	fs fsroot.Options
}

// StreamInfo summarizes one content stream discovered by ListStreams.
type StreamInfo struct {
	ID        string     `json:"id"`
	Mode      Mode       `json:"mode,omitempty"`
	Continues *Continues `json:"continues,omitempty"`
	Sealed    bool       `json:"sealed"`
	Reclaimed bool       `json:"reclaimed"`
}

// ReadOnlyStore is a read-only handle to a verified recordprims-fs/v2 store.
//
// Operations on ReadOnlyStore never create or modify any file, directory, or
// derived index inside the store root. Handles returned by OpenReadOnly
// acquire a shared store lock (Unix LOCK_SH; Windows shared LockFileEx) on the
// existing store lock file during open-time metadata validation and for the
// duration of each logical read call; handles returned by OpenSnapshot perform
// no OS locking and are strictly for offline or frozen copies.
type ReadOnlyStore struct {
	s *Store
}

// ReadOnlyStream is a read-only handle to one existing content stream inside a
// ReadOnlyStore.
type ReadOnlyStream struct {
	st *Stream
}

// OpenReadOnly opens an existing store for concurrent read-only access under
// shared store locking (Unix LOCK_SH; Windows shared LockFileEx).
//
// OpenReadOnly acquires a shared lock on the existing store lock file before
// validating STORE, profile.json, attempt.key, and diag.key, and releases the
// lock before returning. It never creates the lock file, never rewrites
// derived indexes, and never falls back to lockless access: if the lock file
// is absent, it returns a determinate *IOError with Op "lock" and Class
// "not_found".
//
// Consistency is per logical read call: successive calls on the returned
// ReadOnlyStore or ReadOnlyStream may observe different cuts as concurrent
// writers commit between calls.
func OpenReadOnly(dir string, opts ReadOnlyOptions) (*ReadOnlyStore, error) {
	fso := resolveFSOptions(opts.FS, opts.fs)
	root, err := fsroot.Open(dir, fso)
	if err != nil {
		return nil, mapOpenErr(err)
	}
	clock := opts.Clock
	if clock == nil {
		clock = systemClock{}
	}
	s := &Store{
		root: root,
		dir:  dir,
		opts: OpenOptions{
			LockTimeout:    opts.LockTimeout,
			Clock:          clock,
			PendingBodyTTL: DefaultPendingBodyTTL,
			FS:             opts.FS,
			fs:             opts.fs,
		},
		fso:         fso,
		lockMode:    lockModeShared,
		noIndexSync: true,
	}
	rel, err := s.acquireStoreLockShared()
	if err != nil {
		root.Close()
		return nil, err
	}
	loadErr := s.load()
	rel()
	if loadErr != nil {
		root.Close()
		return nil, loadErr
	}
	return &ReadOnlyStore{s: s}, nil
}

// OpenSnapshot opens an offline or frozen copy of a store for lockless
// read-only inspection.
//
// OpenSnapshot enforces full confined-root verification (ownership,
// permissions, no symlinks or hardlinks, filesystem allowlist) and validates
// STORE, profile.json, attempt.key, and diag.key, without requiring or locking
// the store lock file. It never writes to the store.
//
// Callers must ensure no writer is mutating the target directory concurrently.
// If a stream journal inside a crash-consistent snapshot carries a torn final
// line or incomplete atomic group, reads fail closed with *ErrDamagedTail
// rather than serving a prefix.
func OpenSnapshot(dir string, opts SnapshotOptions) (*ReadOnlyStore, error) {
	fso := resolveFSOptions(opts.FS, opts.fs)
	root, err := fsroot.Open(dir, fso)
	if err != nil {
		return nil, mapOpenErr(err)
	}
	clock := opts.Clock
	if clock == nil {
		clock = systemClock{}
	}
	s := &Store{
		root: root,
		dir:  dir,
		opts: OpenOptions{
			Clock:          clock,
			PendingBodyTTL: DefaultPendingBodyTTL,
			FS:             opts.FS,
			fs:             opts.fs,
		},
		fso:         fso,
		lockMode:    lockModeSnapshot,
		noIndexSync: true,
	}
	if err := s.load(); err != nil {
		root.Close()
		return nil, err
	}
	return &ReadOnlyStore{s: s}, nil
}

// Close releases the read-only store handle.
func (r *ReadOnlyStore) Close() error { return r.s.Close() }

// StoreID returns the store's random identifier.
func (r *ReadOnlyStore) StoreID() string { return r.s.StoreID() }

// Profile returns a copy of the store's declared stratum profile.
func (r *ReadOnlyStore) Profile() Profile { return r.s.Profile() }

// IdempotencyWindow returns the store's fixed key window.
func (r *ReadOnlyStore) IdempotencyWindow() time.Duration { return r.s.IdempotencyWindow() }

// ListStreams discovers every content stream in the store (excluding the
// designated body-removal stream) sorted in bytewise UTF-8 order by stream ID.
//
// ListStreams fails closed on the entire call if discovery detects a
// quarantine marker (SEALED), a stray entry under streams/, a missing or
// invalid seq=1 stream_opened header, a hash mismatch, an invalid
// stream-seal.json or reclaimed.json document, or a failed replay on a
// detached-sealed stream. For live unsealed streams, discovery inspects only
// the seq=1 header; verifying the rest of a live journal (such as detecting a
// torn tail) requires opening the stream. Healthy streams remain directly
// accessible by ID through OpenExistingStream. Errors never disclose host
// paths or internal stream directory digests.
func (r *ReadOnlyStore) ListStreams() ([]StreamInfo, error) { return r.s.ListStreams() }

// VerifyStreamSeal reads and verifies the detached stream-seal.json for
// streamID without modifying the store.
func (r *ReadOnlyStore) VerifyStreamSeal(streamID string) (StreamSeal, bool, error) {
	return r.s.VerifyStreamSeal(streamID)
}

// VerifyStreamPrefix verifies expected against the named stream on r without
// modifying the store, supporting live, detached-sealed, and reclaimed streams.
func (r *ReadOnlyStore) VerifyStreamPrefix(ctx context.Context, expected StreamPrefix) (PrefixVerification, error) {
	return r.s.VerifyStreamPrefix(ctx, expected)
}

// StorageUsage returns logical vs. physical byte accounting across the store.
func (r *ReadOnlyStore) StorageUsage() (StoreStorageUsage, error) { return r.s.StorageUsage() }

// OpenExistingStream opens an existing content stream on r without creating or
// modifying any file, inferring the stream's Mode from seq=1. It returns
// ErrStreamNotFound when no stream with id exists and refuses the designated
// body-removal stream with ErrSchema.
func (r *ReadOnlyStore) OpenExistingStream(id string) (*ReadOnlyStream, error) {
	if err := r.s.checkReentry(); err != nil {
		return nil, err
	}
	if !reStream.MatchString(id) {
		return nil, fmt.Errorf("%w: invalid stream id", ErrSchema)
	}
	if r.s.isClosed() {
		return nil, ErrClosed
	}
	if id == r.s.profile.Runtime.BodyRemovalStream {
		return nil, fmt.Errorf("%w: %s is the designated body-removal stream", ErrSchema, id)
	}
	var mode Mode
	err := r.s.withLock(func() error {
		sdir := streamDir(id)
		exists, err := r.s.dirExists(sdir)
		if err != nil {
			return err
		}
		if !exists {
			return ErrStreamNotFound
		}
		rep, err := r.s.replayStreamMode(id, false)
		if err != nil {
			return err
		}
		if rep.mode != ModeSingleRevision && rep.mode != ModeRevisioned {
			return &ErrJournalInvalid{Reason: journal.ReasonShape}
		}
		mode = rep.mode
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &ReadOnlyStream{st: &Stream{store: r.s, id: id, mode: mode}}, nil
}

// ID returns the stream's identifier.
func (rs *ReadOnlyStream) ID() string { return rs.st.ID() }

// Mode returns the stream's revision mode.
func (rs *ReadOnlyStream) Mode() Mode { return rs.st.Mode() }

// Head returns the latest revision and retirement status of recordID on rs.
func (rs *ReadOnlyStream) Head(recordID string) (HeadInfo, bool, error) { return rs.st.Head(recordID) }

// Revisions returns the accepted revisions of recordID on rs in ascending
// revision order.
func (rs *ReadOnlyStream) Revisions(recordID string) ([]RevisionView, error) {
	return rs.st.Revisions(recordID)
}

// Reconcile looks up key in the stream's idempotency window at attemptedAt.
func (rs *ReadOnlyStream) Reconcile(key string, attemptedAt time.Time) (Reconciliation, error) {
	return rs.st.Reconcile(key, attemptedAt)
}

// Release evaluates a use request at the current cut while holding the store's
// read lock (or in-process mutex for snapshot handles) and streams eligible
// frames to sink.
func (rs *ReadOnlyStream) Release(ctx context.Context, req UseRequest, sink ReleaseSink) (ReleaseResult, error) {
	return rs.st.Release(ctx, req, sink)
}

// ReadServed reads one exact revision pin through the serving path.
func (rs *ReadOnlyStream) ReadServed(ctx context.Context, pin Pin, closure UseClosure, sink ReleaseSink) (ServedRead, error) {
	return rs.st.ReadServed(ctx, pin, closure, sink)
}

// ContinuationState summarizes the continuation and restriction-review state of rs.
func (rs *ReadOnlyStream) ContinuationState() (ContinuationState, error) {
	return rs.st.ContinuationState()
}

// ResolveSourcePin resolves a pin from rs or any sealed/reclaimed ancestor in
// rs's continuation chain to its corresponding imported pin on rs.
func (rs *ReadOnlyStream) ResolveSourcePin(sourcePin Pin) (Pin, bool, error) {
	return rs.st.ResolveSourcePin(sourcePin)
}

// StorageUsage returns logical vs. physical byte accounting for rs.
func (rs *ReadOnlyStream) StorageUsage() (StreamStorageUsage, error) {
	return rs.st.StorageUsage()
}

// CurrentPrefix returns the stream's validated current tip prefix without
// modifying the store.
func (rs *ReadOnlyStream) CurrentPrefix(ctx context.Context) (StreamPrefix, error) {
	return rs.st.CurrentPrefix(ctx)
}

// VerifyPrefix verifies expected against rs in a single validated read view
// without modifying the store.
func (rs *ReadOnlyStream) VerifyPrefix(ctx context.Context, expected StreamPrefix) (PrefixVerification, error) {
	return rs.st.VerifyPrefix(ctx, expected)
}

// ReadPage reads a bounded sequence of complete atomic journal groups from rs
// over (after, through] in ascending journal sequence order under the store's
// shared lock (or locklessly on OpenSnapshot handles) without modifying the
// store.
func (rs *ReadOnlyStream) ReadPage(ctx context.Context, after, through *StreamPrefix, limits PageLimits) (Page, error) {
	return rs.st.ReadPage(ctx, after, through, limits)
}

// ListStreams discovers every content stream in the store (excluding the
// designated body-removal stream) sorted in bytewise UTF-8 order by stream ID.
//
// ListStreams fails closed on the entire call if discovery detects a
// quarantine marker (SEALED), a stray entry under streams/, a missing or
// invalid seq=1 stream_opened header, a hash mismatch, an invalid
// stream-seal.json or reclaimed.json document, or a failed replay on a
// detached-sealed stream. For live unsealed streams, discovery inspects only
// the seq=1 header; verifying the rest of a live journal (such as detecting a
// torn tail) requires opening the stream. Healthy streams remain directly
// accessible by ID through OpenExistingStream. Errors never disclose host
// paths or internal stream directory digests.
func (s *Store) ListStreams() ([]StreamInfo, error) {
	var out []StreamInfo
	err := s.withLock(func() error {
		items, err := s.listStreamsLocked()
		if err != nil {
			return err
		}
		out = items
		return nil
	})
	return out, err
}

func (s *Store) listStreamsLocked() ([]StreamInfo, error) {
	entries, err := s.root.ReadDirNames(dirStreams, s.fso)
	if err != nil {
		return nil, ioErr("read", err, false)
	}
	bodyHash := streamHash(s.profile.Runtime.BodyRemovalStream)
	out := make([]StreamInfo, 0, len(entries))
	for _, sh := range entries {
		if sh == bodyHash {
			continue
		}
		sdir := dirStreams + "/" + sh
		isDir, err := s.dirExists(sdir)
		if err != nil {
			return nil, err
		}
		if !isDir {
			return nil, fmt.Errorf("%w: stream directory missing", ErrStoreInvalid)
		}

		// Step A: SEALED quarantine marker always fails closed first.
		if sealedMarker, err := s.regularFileExistsVerified(sdir + "/SEALED"); err != nil {
			return nil, err
		} else if sealedMarker {
			return nil, ErrStreamSealed
		}

		// Step B: reclaimed.json takes strict precedence over any leftover
		// journal.ndjson (crash-overlap during reclamation). Never fall back
		// to journal.ndjson when reclaimed.json is present.
		if reclaimed, err := s.regularFileExistsVerified(sdir + "/reclaimed.json"); err != nil {
			return nil, err
		} else if reclaimed {
			info, err := s.inspectReclaimedStreamDir(sdir, sh)
			if err != nil {
				return nil, err
			}
			out = append(out, info)
			continue
		}

		// Step C: Live or live-sealed stream.
		hasSeal, err := s.regularFileExistsVerified(sdir + "/stream-seal.json")
		if err != nil {
			return nil, err
		}
		info, err := s.inspectLiveStreamHeader(sdir+"/journal.ndjson", sh)
		if err != nil {
			return nil, err
		}
		if hasSeal {
			rep, err := s.replayStreamMode(info.ID, false)
			if err != nil {
				return nil, err
			}
			if !rep.sealed {
				return nil, &ErrJournalInvalid{Reason: journal.ReasonContinuation}
			}
			info.Mode = rep.mode
			info.Continues = rep.continues
			info.Sealed = true
		}
		out = append(out, info)
	}
	slices.SortFunc(out, func(a, b StreamInfo) int {
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

func (s *Store) regularFileExistsVerified(name string) (bool, error) {
	fi, err := s.root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, ioErr("stat", err, false)
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return false, ioErr("stat", fsroot.ErrSymlink, false)
	}
	if !fi.Mode().IsRegular() {
		return false, ioErr("stat", fsroot.ErrSpecialFile, false)
	}
	f, err := s.root.OpenRead(name, s.fso)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, ioErr("stat", err, false)
	}
	_ = f.Close()
	return true, nil
}

func (s *Store) inspectReclaimedStreamDir(sdir, sh string) (StreamInfo, error) {
	rawSeal, err := readFileVerified(s.root, sdir+"/stream-seal.json", s.fso, maxJournalBytes)
	if err != nil {
		if r := refusalReason(err); r != "" {
			return StreamInfo{}, &refusedError{reason: r}
		}
		return StreamInfo{}, &ErrJournalInvalid{Reason: journal.ReasonContinuation}
	}
	trimmed := bytes.TrimSuffix(rawSeal, []byte{'\n'})
	sealNode, err := wire.Ingest(trimmed, wire.KindStreamSeal)
	if err != nil {
		return StreamInfo{}, &ErrJournalInvalid{Reason: journal.ReasonContinuation}
	}
	if err := shape.Validate("v1/stream-seal.schema.json", sealNode); err != nil {
		return StreamInfo{}, &ErrJournalInvalid{Reason: journal.ReasonContinuation}
	}
	id := sealNode.Get("stream").Str
	if !reStream.MatchString(id) || streamHash(id) != sh || id == s.profile.Runtime.BodyRemovalStream {
		return StreamInfo{}, &ErrJournalInvalid{Reason: journal.ReasonContinuation}
	}
	if _, _, ok := s.loadAndVerifyReclaimedDoc(id, map[string]bool{}); !ok {
		return StreamInfo{}, &ErrJournalInvalid{Reason: journal.ReasonContinuation}
	}
	return StreamInfo{
		ID:        id,
		Sealed:    true,
		Reclaimed: true,
	}, nil
}

func (s *Store) inspectLiveStreamHeader(jpath, expectedHash string) (StreamInfo, error) {
	f, err := s.root.OpenRead(jpath, s.fso)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return StreamInfo{}, fmt.Errorf("%w: stream journal missing", ErrStoreInvalid)
		}
		return StreamInfo{}, ioErr("read", err, false)
	}
	defer f.Close()

	var buf []byte
	var chunk [4096]byte
	foundNL := false
	for {
		n, rerr := f.Read(chunk[:])
		if n > 0 {
			if nl := bytes.IndexByte(chunk[:n], '\n'); nl >= 0 {
				buf = append(buf, chunk[:nl]...)
				foundNL = true
				break
			}
			buf = append(buf, chunk[:n]...)
			if len(buf) > wire.MaxLineBytes {
				if bytes.IndexByte(buf, '\r') >= 0 {
					return StreamInfo{}, &ErrJournalInvalid{Reason: wire.ReasonIngest}
				}
				return StreamInfo{}, &ErrJournalInvalid{Reason: wire.ReasonLocalLimit}
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			return StreamInfo{}, ioErr("read", rerr, false)
		}
	}
	if !foundNL {
		if len(buf) == 0 {
			return StreamInfo{}, &ErrJournalInvalid{Reason: journal.ReasonEmpty}
		}
		return StreamInfo{}, &ErrJournalInvalid{Reason: wire.ReasonIngest}
	}
	if bytes.IndexByte(buf, '\r') >= 0 {
		return StreamInfo{}, &ErrJournalInvalid{Reason: wire.ReasonIngest}
	}
	if len(buf) > wire.MaxLineBytes {
		return StreamInfo{}, &ErrJournalInvalid{Reason: wire.ReasonLocalLimit}
	}

	node, err := wire.Ingest(buf, wire.KindJournalEntry)
	if err != nil {
		return StreamInfo{}, &ErrJournalInvalid{Reason: rejectReason(err)}
	}
	if err := shape.Validate("v1/journal-entry.schema.json", node); err != nil {
		return StreamInfo{}, &ErrJournalInvalid{Reason: journal.ReasonShape}
	}
	seqNode, grpNode, szNode := node.Get("seq"), node.Get("group"), node.Get("group_size")
	if seqNode == nil || !seqNode.IsInt || grpNode == nil || !grpNode.IsInt || szNode == nil || !szNode.IsInt {
		return StreamInfo{}, &ErrJournalInvalid{Reason: journal.ReasonShape}
	}
	if seqNode.Int != 1 {
		return StreamInfo{}, &ErrJournalInvalid{Reason: journal.ReasonSeqGap}
	}
	if grpNode.Int != 1 || szNode.Int != 1 {
		return StreamInfo{}, &ErrJournalInvalid{Reason: journal.ReasonGroup}
	}
	typNode := node.Get("type")
	if typNode == nil || typNode.Kind != wire.String || typNode.Str != "stream_opened" {
		return StreamInfo{}, &ErrJournalInvalid{Reason: journal.ReasonStreamOpenedPosition}
	}
	streamNode := node.Get("stream")
	if streamNode == nil || streamNode.Kind != wire.String || !reStream.MatchString(streamNode.Str) {
		return StreamInfo{}, &ErrJournalInvalid{Reason: journal.ReasonShape}
	}
	id := streamNode.Str
	if streamHash(id) != expectedHash {
		return StreamInfo{}, &ErrJournalInvalid{Reason: journal.ReasonStreamMismatch}
	}
	modeNode := node.Get("mode")
	if modeNode == nil || modeNode.Kind != wire.String {
		return StreamInfo{}, &ErrJournalInvalid{Reason: journal.ReasonShape}
	}
	mode := Mode(modeNode.Str)
	if mode != ModeSingleRevision && mode != ModeRevisioned {
		return StreamInfo{}, &ErrJournalInvalid{Reason: journal.ReasonShape}
	}
	var cont *Continues
	if cn := node.Get("continues"); cn != nil && cn.Kind == wire.Object {
		cSeq := cn.Get("cut_seq")
		var cutSeqU uint64
		if cSeq != nil && cSeq.IsInt && cSeq.Int >= 1 {
			cutSeqU = uint64(cSeq.Int)
		}
		cont = &Continues{
			Capability: cn.Get("capability").Str,
			Stream:     cn.Get("stream").Str,
			CutSeq:     cutSeqU,
			CutDigest:  cn.Get("cut_digest").Str,
		}
	}
	return StreamInfo{
		ID:        id,
		Mode:      mode,
		Continues: cont,
	}, nil
}
