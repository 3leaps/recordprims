package recordprims

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/3leaps/recordprims/internal/lock"
	"github.com/3leaps/recordprims/internal/wire"
)

type roCallbackSink struct {
	onFrame func(h FrameHeader, data []byte) error
}

func (s *roCallbackSink) Frame(_ context.Context, h FrameHeader, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if s.onFrame != nil {
		return s.onFrame(h, b)
	}
	return nil
}

func testRecordJSON(stream, id string, rev int, payload string, body *BodyRef) json.RawMessage {
	m := map[string]any{
		"v":                1,
		"stream":           stream,
		"record_id":        id,
		"revision":         rev,
		"payload_contract": "contract: test/v1",
		"provenance":       map[string]any{"actor_kind": "process", "actor": "ro-test"},
		"classification":   map[string]any{"retention": "standard", "sensitivity": "0-public"},
	}
	if body != nil {
		m["body"] = map[string]any{
			"digest":     body.Digest,
			"length":     body.Length,
			"media_type": body.MediaType,
		}
	} else {
		m["payload"] = map[string]any{"v": payload}
	}
	b, _ := json.Marshal(m)
	return b
}

func testOpProv() Provenance {
	return Provenance{ActorKind: "human", Actor: "ops-ro-test", Tool: "test"}
}

func testOpAuth() Authorization {
	return Authorization{Ref: "ticket-ro-1", Digest: "sha256:" + strings.Repeat("a", 64)}
}

func copyDirRecursive(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d os.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := dst
		if rel != "." {
			target = filepath.Join(dst, rel)
		}
		if d.IsDir() {
			if err := os.MkdirAll(target, 0o700); err != nil {
				return err
			}
			return os.Chmod(target, 0o700)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o600)
	})
	if err != nil {
		t.Fatalf("copyDirRecursive: %v", err)
	}
}

func TestOpenReadOnlyAndSnapshotFullSurface(t *testing.T) {
	dir := newStoreDir(t)
	// Use a deterministic historical timestamp far from wall clock to prove
	// injected Clock works on OpenReadOnly and OpenSnapshot (e.g. Reconcile).
	clk := &fixedClock{t: time.Date(2025, 6, 15, 10, 0, 0, 0, time.UTC)}
	if err := Init(dir, InitOptions{Clock: clk, fs: testFS}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	rw, err := Open(dir, OpenOptions{Clock: clk, fs: testFS})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer rw.Close()

	// Empty store lists zero content streams (excludes designated body-removal stream).
	emptyList, err := rw.ListStreams()
	if err != nil {
		t.Fatalf("ListStreams(empty): %v", err)
	}
	if len(emptyList) != 0 {
		t.Fatalf("want 0 streams, got %+v", emptyList)
	}

	ctx := context.Background()
	bodyBytes := []byte("hello read-only body")
	bref, lease, err := rw.PutBody(ctx, bytes.NewReader(bodyBytes), "text/plain")
	if err != nil {
		t.Fatalf("PutBody: %v", err)
	}

	// Create 3 streams in non-sorted order:
	// - z.live (single_revision, unsealed)
	// - a.sealed (revisioned, sealed, NOT reclaimed)
	// - m.pred -> m.succ (compacted + reclaimed predecessor)
	zSt, err := rw.OpenStream("z.live", ModeSingleRevision)
	if err != nil {
		t.Fatalf("OpenStream z.live: %v", err)
	}
	clk.t = clk.t.Add(time.Second)
	zRec, err := zSt.Append(ctx, Write{
		Record:         testRecordJSON("z.live", "r-z", 1, "", &bref),
		IdempotencyKey: "k-z-1",
		Lease:          &lease,
	})
	if err != nil || zRec.Outcome != OutcomeAppended {
		t.Fatalf("append z.live: %+v %v", zRec, err)
	}

	aSt, err := rw.OpenStream("a.sealed", ModeRevisioned)
	if err != nil {
		t.Fatalf("OpenStream a.sealed: %v", err)
	}
	clk.t = clk.t.Add(time.Second)
	aRec, err := aSt.Append(ctx, Write{
		Record:         testRecordJSON("a.sealed", "r-a", 1, "v1", nil),
		IdempotencyKey: "k-a-1",
	})
	if err != nil || aRec.Outcome != OutcomeAppended {
		t.Fatalf("append a.sealed: %+v %v", aRec, err)
	}
	clk.t = clk.t.Add(time.Second)
	if sealRes, err := rw.SealStream(ctx, SealStreamRequest{
		Stream:        "a.sealed",
		Provenance:    testOpProv(),
		Authorization: testOpAuth(),
	}); err != nil || sealRes.Outcome != SealOutcomeSealed {
		t.Fatalf("SealStream a.sealed: %+v %v", sealRes, err)
	}

	predSt, err := rw.OpenStream("m.pred", ModeRevisioned)
	if err != nil {
		t.Fatalf("OpenStream m.pred: %v", err)
	}
	clk.t = clk.t.Add(time.Second)
	pRec, err := predSt.Append(ctx, Write{
		Record:         testRecordJSON("m.pred", "r-m", 1, "orig", nil),
		IdempotencyKey: "k-m-1",
	})
	if err != nil || pRec.Outcome != OutcomeAppended {
		t.Fatalf("append m.pred: %+v %v", pRec, err)
	}
	clk.t = clk.t.Add(time.Second)
	compRes, err := rw.SealAndCompactStream(ctx, CompactionRequest{
		SourceStream:       "m.pred",
		DestinationStream:  "m.succ",
		Mode:               ModeRevisioned,
		Records:            []CompactedRecord{{Record: testRecordJSON("m.succ", "r-m", 1, "orig", nil), SourcePin: *pRec.Pin, IdempotencyKey: "k-imp-1"}},
		Reviewer:           testOpProv(),
		Authorization:      testOpAuth(),
		ReclaimPredecessor: true,
	})
	if err != nil || compRes.Outcome != CompactionOutcomeCompacted {
		t.Fatalf("SealAndCompactStream: %+v %v", compRes, err)
	}

	verifyRO := func(t *testing.T, ro *ReadOnlyStore) {
		t.Helper()
		if ro.StoreID() != rw.StoreID() {
			t.Fatalf("StoreID mismatch: %q vs %q", ro.StoreID(), rw.StoreID())
		}
		if ro.IdempotencyWindow() != rw.IdempotencyWindow() {
			t.Fatalf("IdempotencyWindow mismatch")
		}
		if ro.Profile().Runtime.Stratum != "journal-files" {
			t.Fatalf("Profile mismatch: %+v", ro.Profile())
		}
		// Mutating slices on a returned Profile must not affect subsequent calls.
		p1 := ro.Profile()
		p1.Capabilities[0] = "mutated"
		p1.Build.CompiledStrata[0] = "mutated"
		p1.Build.CompiledCapabilities[0] = "mutated"
		p1.Runtime.EnabledCapabilities[0] = "mutated"
		p2 := ro.Profile()
		if p2.Capabilities[0] == "mutated" ||
			p2.Build.CompiledStrata[0] == "mutated" ||
			p2.Build.CompiledCapabilities[0] == "mutated" ||
			p2.Runtime.EnabledCapabilities[0] == "mutated" {
			t.Fatalf("ReadOnlyStore.Profile returned shared slice backing array: %+v", p2)
		}

		list, err := ro.ListStreams()
		if err != nil {
			t.Fatalf("ListStreams: %v", err)
		}
		if len(list) != 4 {
			t.Fatalf("want 4 streams, got %d: %+v", len(list), list)
		}
		wantIDs := []string{"a.sealed", "m.pred", "m.succ", "z.live"}
		for i, want := range wantIDs {
			if list[i].ID != want {
				t.Fatalf("list[%d].ID = %q, want %q", i, list[i].ID, want)
			}
		}
		// a.sealed: live-sealed
		if list[0].Mode != ModeRevisioned || !list[0].Sealed || list[0].Reclaimed || list[0].Continues != nil {
			t.Fatalf("a.sealed info unexpected: %+v", list[0])
		}
		// m.pred: reclaimed
		if list[1].Mode != "" || !list[1].Sealed || !list[1].Reclaimed || list[1].Continues != nil {
			t.Fatalf("m.pred info unexpected: %+v", list[1])
		}
		// m.succ: unsealed continuation
		if list[2].Mode != ModeRevisioned || list[2].Sealed || list[2].Reclaimed || list[2].Continues == nil || list[2].Continues.Stream != "m.pred" {
			t.Fatalf("m.succ info unexpected: %+v", list[2])
		}
		// z.live: unsealed single_revision
		if list[3].Mode != ModeSingleRevision || list[3].Sealed || list[3].Reclaimed || list[3].Continues != nil {
			t.Fatalf("z.live info unexpected: %+v", list[3])
		}

		// OpenExistingStream error cases
		if _, err := ro.OpenExistingStream("no.such.stream"); !errors.Is(err, ErrStreamNotFound) {
			t.Fatalf("absent stream: want ErrStreamNotFound, got %v", err)
		}
		if _, err := ro.OpenExistingStream(DefaultBodyRemovalStream); !errors.Is(err, ErrSchema) {
			t.Fatalf("body removal stream: want ErrSchema, got %v", err)
		}
		if _, err := ro.OpenExistingStream("m.pred"); !errors.Is(err, ErrStreamSealed) {
			t.Fatalf("reclaimed stream: want ErrStreamSealed, got %v", err)
		}

		// OpenExistingStream infers Mode on unsealed and live-sealed streams.
		roZ, err := ro.OpenExistingStream("z.live")
		if err != nil || roZ.ID() != "z.live" || roZ.Mode() != ModeSingleRevision {
			t.Fatalf("OpenExistingStream z.live: %+v %v", roZ, err)
		}
		roA, err := ro.OpenExistingStream("a.sealed")
		if err != nil || roA.Mode() != ModeRevisioned {
			t.Fatalf("OpenExistingStream a.sealed: %+v %v", roA, err)
		}
		roSucc, err := ro.OpenExistingStream("m.succ")
		if err != nil || roSucc.Mode() != ModeRevisioned {
			t.Fatalf("OpenExistingStream m.succ: %+v %v", roSucc, err)
		}

		// Head, Revisions, Reconcile
		hi, found, err := roZ.Head("r-z")
		if err != nil || !found || hi.Pin != *zRec.Pin {
			t.Fatalf("Head z.live: %+v %v %v", hi, found, err)
		}
		revs, err := roZ.Revisions("r-z")
		if err != nil || len(revs) != 1 || !revs[0].HasBody {
			t.Fatalf("Revisions z.live: %+v %v", revs, err)
		}
		rec, err := roZ.Reconcile("k-z-1", clk.t)
		if err != nil || rec.Result != "found" {
			t.Fatalf("Reconcile z.live: %+v %v", rec, err)
		}

		// Release (full_content with body) + ReadServed
		var frames []FrameHeader
		var gotBody []byte
		relRes, err := roZ.Release(ctx, UseRequest{Purpose: PurposeServe, Closure: ClosureFullContent}, &roCallbackSink{
			onFrame: func(h FrameHeader, data []byte) error {
				frames = append(frames, h)
				if h.Kind == FrameKindBody {
					gotBody = append([]byte(nil), data...)
				}
				return nil
			},
		})
		if err != nil || relRes.Outcome != ReleaseReleased || len(frames) != 2 || !bytes.Equal(gotBody, bodyBytes) {
			t.Fatalf("Release z.live: res=%+v frames=%d err=%v", relRes, len(frames), err)
		}
		sr, err := roZ.ReadServed(ctx, *zRec.Pin, ClosureMetadataOnly, nil)
		if err != nil || sr.Outcome != ServedReadServed || sr.Frames != 1 {
			t.Fatalf("ReadServed z.live: %+v %v", sr, err)
		}

		// VerifyStreamSeal, ContinuationState, ResolveSourcePin, StorageUsage
		seal, sFound, err := ro.VerifyStreamSeal("a.sealed")
		if err != nil || !sFound || seal.Stream != "a.sealed" {
			t.Fatalf("VerifyStreamSeal a.sealed: %+v %v %v", seal, sFound, err)
		}
		cs, err := roSucc.ContinuationState()
		if err != nil || !cs.IsContinuation || cs.ReviewPending {
			t.Fatalf("ContinuationState m.succ: %+v %v", cs, err)
		}
		resPin, rFound, err := roSucc.ResolveSourcePin(*pRec.Pin)
		if err != nil || !rFound || resPin.Stream != "m.succ" {
			t.Fatalf("ResolveSourcePin m.succ: %+v %v %v", resPin, rFound, err)
		}
		su, err := roA.StorageUsage()
		if err != nil || !su.Sealed || su.LogicalJournalBytes == 0 {
			t.Fatalf("Stream StorageUsage a.sealed: %+v %v", su, err)
		}
		stu, err := ro.StorageUsage()
		if err != nil || stu.BodyBytes != int64(len(bodyBytes)) {
			t.Fatalf("Store StorageUsage: %+v %v", stu, err)
		}

		// Close fences subsequent reads.
		if err := ro.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if _, err := ro.ListStreams(); !errors.Is(err, ErrClosed) {
			t.Fatalf("ListStreams after Close: want ErrClosed, got %v", err)
		}
		if _, _, err := roZ.Head("r-z"); !errors.Is(err, ErrClosed) {
			t.Fatalf("Head after Close: want ErrClosed, got %v", err)
		}
	}

	t.Run("OpenReadOnly", func(t *testing.T) {
		ro, err := OpenReadOnly(dir, ReadOnlyOptions{Clock: clk, fs: testFS})
		if err != nil {
			t.Fatalf("OpenReadOnly: %v", err)
		}
		verifyRO(t, ro)
	})

	t.Run("OpenSnapshotWithoutLock", func(t *testing.T) {
		snapDir := newStoreDir(t)
		copyDirRecursive(t, dir, snapDir)
		if err := os.Remove(filepath.Join(snapDir, fileLock)); err != nil {
			t.Fatalf("remove lock in snapshot: %v", err)
		}
		snap, err := OpenSnapshot(snapDir, SnapshotOptions{Clock: clk, fs: testFS})
		if err != nil {
			t.Fatalf("OpenSnapshot: %v", err)
		}
		verifyRO(t, snap)
		if _, err := os.Stat(filepath.Join(snapDir, fileLock)); !os.IsNotExist(err) {
			t.Fatalf("OpenSnapshot must not create lock file: %v", err)
		}
	})
}

func TestOpenReadOnlyMissingLockRefusesWithoutFallback(t *testing.T) {
	dir := initStore(t)
	lockPath := filepath.Join(dir, fileLock)
	if err := os.Remove(lockPath); err != nil {
		t.Fatalf("remove lock: %v", err)
	}
	_, err := OpenReadOnly(dir, ReadOnlyOptions{fs: testFS})
	if err == nil {
		t.Fatal("OpenReadOnly succeeded without lock file")
	}
	var ioe *IOError
	if !errors.As(err, &ioe) {
		t.Fatalf("want *IOError, got %T: %v", err, err)
	}
	if ioe.Op != "lock" || ioe.Class != "not_found" || IsIndeterminate(err) {
		t.Fatalf("want determinate IOError{Op:lock, Class:not_found}, got %+v (indet=%v)", ioe, IsIndeterminate(err))
	}
	if _, serr := os.Stat(lockPath); !os.IsNotExist(serr) {
		t.Fatalf("OpenReadOnly must not create missing lock file: %v", serr)
	}
	// OpenSnapshot succeeds on the exact same lockless store.
	snap, err := OpenSnapshot(dir, SnapshotOptions{fs: testFS})
	if err != nil {
		t.Fatalf("OpenSnapshot on lockless store: %v", err)
	}
	snap.Close()
}

func TestOpenReadOnlySharedLockContentionAndDeliveryScope(t *testing.T) {
	dir := initStore(t)
	rw := openStore(t, dir)
	st, err := rw.OpenStream("obs.lock", ModeSingleRevision)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Append(context.Background(), Write{
		Record:         testRecordJSON("obs.lock", "r-1", 1, "hello", nil),
		IdempotencyKey: "k-1",
	}); err != nil {
		t.Fatal(err)
	}

	lockPath := filepath.Join(dir, fileLock)

	// 1. Open-time LOCK_SH contention: holding LOCK_EX blocks OpenReadOnly with ErrLocked.
	relEx, err := lock.Acquire(lockPath, 0)
	if err != nil {
		t.Fatalf("external LOCK_EX: %v", err)
	}
	if _, err := OpenReadOnly(dir, ReadOnlyOptions{LockTimeout: 0, fs: testFS}); !errors.Is(err, ErrLocked) {
		relEx()
		t.Fatalf("OpenReadOnly under LOCK_EX: want ErrLocked, got %v", err)
	}
	// Timed OpenReadOnly succeeds once LOCK_EX releases.
	go func() {
		time.Sleep(80 * time.Millisecond)
		relEx()
	}()
	ro, err := OpenReadOnly(dir, ReadOnlyOptions{LockTimeout: 3 * time.Second, fs: testFS})
	if err != nil {
		t.Fatalf("timed OpenReadOnly after LOCK_EX release: %v", err)
	}
	defer ro.Close()

	// 2. Concurrent external LOCK_SH allows OpenReadOnly reads in parallel.
	rf, err := os.OpenFile(lockPath, os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	relSh, err := lock.AcquireFileShared(rf, 0)
	if err != nil {
		rf.Close()
		t.Fatalf("external LOCK_SH: %v", err)
	}
	roSt, err := ro.OpenExistingStream("obs.lock")
	if err != nil {
		relSh()
		rf.Close()
		t.Fatalf("OpenExistingStream under external LOCK_SH: %v", err)
	}
	if _, found, err := roSt.Head("r-1"); err != nil || !found {
		relSh()
		rf.Close()
		t.Fatalf("Head under external LOCK_SH: found=%v err=%v", found, err)
	}
	relSh()
	rf.Close()

	// 3. Operation-time LOCK_SH is held across the entire ReleaseSink callback:
	//    while inside Frame(), a writer fails fast with ErrLocked while a second
	//    ReadOnlyStore succeeds concurrently.
	ro2, err := OpenReadOnly(dir, ReadOnlyOptions{fs: testFS})
	if err != nil {
		t.Fatal(err)
	}
	defer ro2.Close()

	inFrameChecked := false
	res, err := roSt.Release(context.Background(), UseRequest{
		Purpose: PurposeServe,
		Closure: ClosureMetadataOnly,
	}, &roCallbackSink{
		onFrame: func(_ FrameHeader, _ []byte) error {
			inFrameChecked = true
			// Exclusive writer must see ErrLocked while Release holds LOCK_SH.
			if _, werr := lock.Acquire(lockPath, 0); !errors.Is(werr, lock.ErrLocked) {
				t.Errorf("exclusive lock acquired during active ReadOnlyStream.Release: %v", werr)
			}
			// Second read-only handle succeeds concurrently on another goroutine / handle.
			list, lerr := ro2.ListStreams()
			if lerr != nil || len(list) != 1 {
				t.Errorf("concurrent ro2.ListStreams during Release: %+v %v", list, lerr)
			}
			return nil
		},
	})
	if err != nil || res.Outcome != ReleaseReleased || !inFrameChecked {
		t.Fatalf("Release under LOCK_SH: res=%+v checked=%v err=%v", res, inFrameChecked, err)
	}

	// 4. After Release returns, LOCK_SH is released so a writer acquires LOCK_EX immediately.
	relAfter, err := lock.Acquire(lockPath, 0)
	if err != nil {
		t.Fatalf("LOCK_EX after Release returned: %v", err)
	}
	relAfter()
}

func TestReadOnlyZeroWriteAndArchivalPermissions(t *testing.T) {
	dir := initStore(t)
	rw := openStore(t, dir)
	st, err := rw.OpenStream("obs.zero", ModeSingleRevision)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Append(context.Background(), Write{
		Record:         testRecordJSON("obs.zero", "r-1", 1, "ok", nil),
		IdempotencyKey: "k-1",
	}); err != nil {
		t.Fatal(err)
	}
	rw.Close()

	// Remove derived indexes and plant a stale .tmp- file to verify zero-write.
	sdir := filepath.Join(dir, dirStreams, streamHash("obs.zero"))
	for _, idx := range []string{"heads.idx", "keys.idx", "records.idx"} {
		_ = os.Remove(filepath.Join(sdir, idx))
	}
	staleTmp := filepath.Join(sdir, ".tmp-stale-test")
	if err := os.WriteFile(staleTmp, []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}

	if runtime.GOOS != "windows" {
		// Lock down the entire store tree to archival read-only modes (0500 dirs, 0400 files).
		var dirs []string
		err := filepath.WalkDir(dir, func(p string, d os.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			if d.IsDir() {
				dirs = append(dirs, p)
				return nil
			}
			return os.Chmod(p, 0o400)
		})
		if err != nil {
			t.Fatalf("chmod files 0400: %v", err)
		}
		for i := len(dirs) - 1; i >= 0; i-- {
			if err := os.Chmod(dirs[i], 0o500); err != nil {
				t.Fatalf("chmod dir 0500: %v", err)
			}
		}
		t.Cleanup(func() {
			for _, d := range dirs {
				_ = os.Chmod(d, 0o700)
			}
			_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, _ error) error {
				if !d.IsDir() {
					_ = os.Chmod(p, 0o600)
				}
				return nil
			})
		})
	}

	ro, err := OpenReadOnly(dir, ReadOnlyOptions{fs: testFS})
	if err != nil {
		t.Fatalf("OpenReadOnly on archival perms: %v", err)
	}
	defer ro.Close()
	if list, err := ro.ListStreams(); err != nil || len(list) != 1 {
		t.Fatalf("ListStreams on archival perms: %+v %v", list, err)
	}
	rs, err := ro.OpenExistingStream("obs.zero")
	if err != nil {
		t.Fatalf("OpenExistingStream on archival perms: %v", err)
	}
	if _, found, err := rs.Head("r-1"); err != nil || !found {
		t.Fatalf("Head on archival perms: found=%v err=%v", found, err)
	}
	if _, err := rs.Release(context.Background(), UseRequest{Purpose: PurposeServe, Closure: ClosureMetadataOnly}, nil); err != nil {
		t.Fatalf("Release on archival perms: %v", err)
	}

	// Verify zero files were created or removed.
	for _, idx := range []string{"heads.idx", "keys.idx", "records.idx"} {
		if _, err := os.Stat(filepath.Join(sdir, idx)); !os.IsNotExist(err) {
			t.Fatalf("ReadOnlyStore must not recreate %s: %v", idx, err)
		}
	}
	if data, err := os.ReadFile(staleTmp); err != nil || string(data) != "keep-me" {
		t.Fatalf("ReadOnlyStore must not touch stale temp file: %q %v", data, err)
	}
}

func TestOpenSnapshotDamagedTailOptionB1(t *testing.T) {
	dir := initStore(t)
	rw := openStore(t, dir)
	st, err := rw.OpenStream("obs.torn", ModeSingleRevision)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Append(context.Background(), Write{
		Record:         testRecordJSON("obs.torn", "r-1", 1, "good", nil),
		IdempotencyKey: "k-1",
	}); err != nil {
		t.Fatal(err)
	}
	rw.Close()

	// Append a torn trailing line (no newline) simulating a crash-consistent snapshot.
	jpath := filepath.Join(dir, dirStreams, streamHash("obs.torn"), "journal.ndjson")
	f, err := os.OpenFile(jpath, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"v":1,"seq":3,"partial":true`); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()

	// OpenSnapshot validates root metadata only, so open succeeds; opening/reading
	// the torn stream fails closed with *ErrDamagedTail (Option B1).
	snap, err := OpenSnapshot(dir, SnapshotOptions{fs: testFS})
	if err != nil {
		t.Fatalf("OpenSnapshot: %v", err)
	}
	defer snap.Close()
	_, err = snap.OpenExistingStream("obs.torn")
	var dt *ErrDamagedTail
	if !errors.As(err, &dt) || dt.Kind != DamagedTornLine || dt.LastCutSeq != 2 {
		t.Fatalf("want *ErrDamagedTail(torn_line, cut=2), got %T: %v", err, err)
	}
}

func TestReadOnlySinkReentryRefused(t *testing.T) {
	dir := initStore(t)
	rw := openStore(t, dir)
	st, err := rw.OpenStream("obs.re", ModeSingleRevision)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Append(context.Background(), Write{
		Record:         testRecordJSON("obs.re", "r-1", 1, "re", nil),
		IdempotencyKey: "k-1",
	}); err != nil {
		t.Fatal(err)
	}
	rw.Close()

	for _, tc := range []struct {
		name string
		open func() (*ReadOnlyStore, error)
	}{
		{"OpenReadOnly", func() (*ReadOnlyStore, error) { return OpenReadOnly(dir, ReadOnlyOptions{fs: testFS}) }},
		{"OpenSnapshot", func() (*ReadOnlyStore, error) { return OpenSnapshot(dir, SnapshotOptions{fs: testFS}) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ro, err := tc.open()
			if err != nil {
				t.Fatal(err)
			}
			defer ro.Close()
			rs, err := ro.OpenExistingStream("obs.re")
			if err != nil {
				t.Fatal(err)
			}
			res, err := rs.Release(context.Background(), UseRequest{
				Purpose: PurposeServe,
				Closure: ClosureMetadataOnly,
			}, &roCallbackSink{
				onFrame: func(_ FrameHeader, _ []byte) error {
					if _, _, herr := rs.Head("r-1"); !errors.Is(herr, ErrSinkReentered) {
						t.Errorf("reentrant Head: want ErrSinkReentered, got %v", herr)
					}
					if _, lerr := ro.ListStreams(); !errors.Is(lerr, ErrSinkReentered) {
						t.Errorf("reentrant ListStreams: want ErrSinkReentered, got %v", lerr)
					}
					if cerr := ro.Close(); !errors.Is(cerr, ErrSinkReentered) {
						t.Errorf("reentrant Close: want ErrSinkReentered, got %v", cerr)
					}
					return nil
				},
			})
			if err != nil || res.Outcome != ReleaseReleased {
				t.Fatalf("Release: %+v %v", res, err)
			}
		})
	}
}

func TestListStreamsFailClosedAndSanitizedErrors(t *testing.T) {
	assertSanitized := func(t *testing.T, err error, dir, sh string) {
		t.Helper()
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		msg := err.Error()
		if strings.Contains(msg, dir) {
			t.Fatalf("error leaked store path: %q", msg)
		}
		if sh != "" && strings.Contains(msg, sh) {
			t.Fatalf("error leaked stream digest %q: %q", sh, msg)
		}
	}

	t.Run("BytewiseSortOrder", func(t *testing.T) {
		dir := initStore(t)
		rw := openStore(t, dir)
		for _, sid := range []string{"b.0", "a.2", "a.10", "a.1"} {
			if _, err := rw.OpenStream(sid, ModeSingleRevision); err != nil {
				t.Fatal(err)
			}
		}
		got, err := rw.ListStreams()
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"a.1", "a.10", "a.2", "b.0"}
		if len(got) != len(want) {
			t.Fatalf("got %d streams, want %d", len(got), len(want))
		}
		for i := range want {
			if got[i].ID != want[i] {
				t.Fatalf("got[%d]=%q, want %q", i, got[i].ID, want[i])
			}
		}
	})

	t.Run("SealedQuarantineFailsClosed", func(t *testing.T) {
		dir := initStore(t)
		rw := openStore(t, dir)
		if _, err := rw.OpenStream("s.ok", ModeSingleRevision); err != nil {
			t.Fatal(err)
		}
		if _, err := rw.OpenStream("s.quarantined", ModeSingleRevision); err != nil {
			t.Fatal(err)
		}
		sh := streamHash("s.quarantined")
		if err := os.WriteFile(filepath.Join(dir, dirStreams, sh, "SEALED"), []byte("quarantined\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := rw.ListStreams()
		assertSanitized(t, err, dir, sh)
		if !errors.Is(err, ErrStreamSealed) {
			t.Fatalf("want ErrStreamSealed, got %v", err)
		}
	})

	t.Run("CrashOverlapReclaimedPrecedence", func(t *testing.T) {
		dir := newStoreDir(t)
		clk := &fixedClock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
		if err := Init(dir, InitOptions{Clock: clk, fs: testFS}); err != nil {
			t.Fatal(err)
		}
		rw, err := Open(dir, OpenOptions{Clock: clk, fs: testFS})
		if err != nil {
			t.Fatal(err)
		}
		defer rw.Close()
		ctx := context.Background()
		pred, err := rw.OpenStream("s.pred", ModeRevisioned)
		if err != nil {
			t.Fatal(err)
		}
		clk.t = clk.t.Add(time.Second)
		rc, err := pred.Append(ctx, Write{Record: testRecordJSON("s.pred", "r-1", 1, "x", nil), IdempotencyKey: "k-1"})
		if err != nil {
			t.Fatal(err)
		}
		// Keep a copy of pred's valid journal before reclamation to simulate crash overlap.
		predSH := streamHash("s.pred")
		predDir := filepath.Join(dir, dirStreams, predSH)
		savedJournal, err := os.ReadFile(filepath.Join(predDir, "journal.ndjson"))
		if err != nil {
			t.Fatal(err)
		}
		clk.t = clk.t.Add(time.Second)
		if compRes, err := rw.SealAndCompactStream(ctx, CompactionRequest{
			SourceStream:       "s.pred",
			DestinationStream:  "s.succ",
			Mode:               ModeRevisioned,
			Records:            []CompactedRecord{{Record: testRecordJSON("s.succ", "r-1", 1, "x", nil), SourcePin: *rc.Pin, IdempotencyKey: "k-imp"}},
			Reviewer:           testOpProv(),
			Authorization:      testOpAuth(),
			ReclaimPredecessor: true,
		}); err != nil || compRes.Outcome != CompactionOutcomeCompacted {
			t.Fatalf("compact: %+v %v", compRes, err)
		}

		// Plant leftover journal.ndjson alongside valid reclaimed.json -> must report Reclaimed:true.
		if err := os.WriteFile(filepath.Join(predDir, "journal.ndjson"), savedJournal, 0o600); err != nil {
			t.Fatal(err)
		}
		list, err := rw.ListStreams()
		if err != nil || len(list) != 2 {
			t.Fatalf("valid crash-overlap ListStreams: %+v %v", list, err)
		}
		if list[0].ID != "s.pred" || !list[0].Reclaimed || !list[0].Sealed || list[0].Mode != "" {
			t.Fatalf("crash-overlap reclaimed stream must take precedence: %+v", list[0])
		}

		// Tamper reclaimed.json while valid leftover journal.ndjson is still present ->
		// MUST fail closed with ErrJournalInvalid(continuation), NEVER fall back to journal.ndjson!
		if err := os.WriteFile(filepath.Join(predDir, "reclaimed.json"), []byte(`{"v":1,"mac":"bad"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = rw.ListStreams()
		assertSanitized(t, err, dir, predSH)
		var ji *ErrJournalInvalid
		if !errors.As(err, &ji) || ji.Reason != "continuation" {
			t.Fatalf("tampered reclaimed.json with leftover journal: want ErrJournalInvalid(continuation), got %v", err)
		}
	})

	t.Run("HashMismatchAndFramingRefusals", func(t *testing.T) {
		dir := initStore(t)
		rw := openStore(t, dir)
		if _, err := rw.OpenStream("s.real", ModeSingleRevision); err != nil {
			t.Fatal(err)
		}
		realSH := streamHash("s.real")
		realJournal, err := os.ReadFile(filepath.Join(dir, dirStreams, realSH, "journal.ndjson"))
		if err != nil {
			t.Fatal(err)
		}

		// 1. Wrong directory digest (copied journal under mismatched hash dir)
		fakeSH := strings.Repeat("b", 32)
		fakeDir := filepath.Join(dir, dirStreams, fakeSH)
		if err := os.Mkdir(fakeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(fakeDir, "journal.ndjson"), realJournal, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = rw.ListStreams()
		assertSanitized(t, err, dir, fakeSH)
		var ji *ErrJournalInvalid
		if !errors.As(err, &ji) || ji.Reason != "stream_mismatch" {
			t.Fatalf("hash mismatch: want ErrJournalInvalid(stream_mismatch), got %v", err)
		}

		// 2. CRLF line ending refused as ingest
		crlf := bytes.ReplaceAll(realJournal, []byte("\n"), []byte("\r\n"))
		if err := os.WriteFile(filepath.Join(fakeDir, "journal.ndjson"), crlf, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = rw.ListStreams()
		assertSanitized(t, err, dir, fakeSH)
		if !errors.As(err, &ji) || ji.Reason != "ingest" {
			t.Fatalf("CRLF: want ErrJournalInvalid(ingest), got %v", err)
		}

		// 3. Missing trailing LF refused as ingest
		noLF := bytes.TrimSuffix(realJournal, []byte("\n"))
		if err := os.WriteFile(filepath.Join(fakeDir, "journal.ndjson"), noLF, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = rw.ListStreams()
		assertSanitized(t, err, dir, fakeSH)
		if !errors.As(err, &ji) || ji.Reason != "ingest" {
			t.Fatalf("missing LF: want ErrJournalInvalid(ingest), got %v", err)
		}

		// 4. Empty journal refused as empty
		if err := os.WriteFile(filepath.Join(fakeDir, "journal.ndjson"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = rw.ListStreams()
		assertSanitized(t, err, dir, fakeSH)
		if !errors.As(err, &ji) || ji.Reason != "empty" {
			t.Fatalf("empty journal: want ErrJournalInvalid(empty), got %v", err)
		}

		// 5. Line 1 exceeding 16 MiB (wire.MaxLineBytes) refused as local_limit
		oversize := make([]byte, wire.MaxLineBytes+2)
		for i := 0; i < len(oversize)-1; i++ {
			oversize[i] = 'a'
		}
		oversize[len(oversize)-1] = '\n'
		if err := os.WriteFile(filepath.Join(fakeDir, "journal.ndjson"), oversize, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = rw.ListStreams()
		assertSanitized(t, err, dir, fakeSH)
		if !errors.As(err, &ji) || ji.Reason != wire.ReasonLocalLimit {
			t.Fatalf("oversize line 1: want ErrJournalInvalid(local_limit), got %v", err)
		}

		// 6. Directory and permissive marker files refused as ErrStoreInvalid (Go/Rust Unix+Windows parity)
		sealedDir := filepath.Join(fakeDir, "SEALED")
		if err := os.Mkdir(sealedDir, 0o700); err != nil {
			t.Fatal(err)
		}
		_, err = rw.ListStreams()
		assertSanitized(t, err, dir, fakeSH)
		if !errors.Is(err, ErrStoreInvalid) {
			t.Fatalf("directory SEALED marker: want ErrStoreInvalid, got %v", err)
		}
		_ = os.Remove(sealedDir)
		if runtime.GOOS != "windows" {
			sealedPath := filepath.Join(fakeDir, "SEALED")
			if err := os.WriteFile(sealedPath, []byte("x\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			_ = os.Chmod(sealedPath, 0o644)
			_, err = rw.ListStreams()
			assertSanitized(t, err, dir, fakeSH)
			if !errors.Is(err, ErrStoreInvalid) {
				t.Fatalf("0644 SEALED marker: want ErrStoreInvalid, got %v", err)
			}
			_ = os.Remove(sealedPath)
		}

		// 7. Stray non-directory entry under streams/ refused as ErrStoreInvalid
		_ = os.RemoveAll(fakeDir)
		strayName := strings.Repeat("c", 32)
		if err := os.WriteFile(filepath.Join(dir, dirStreams, strayName), []byte("stray"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = rw.ListStreams()
		assertSanitized(t, err, dir, strayName)
		if !errors.Is(err, ErrStoreInvalid) {
			t.Fatalf("stray file in streams/: want ErrStoreInvalid, got %v", err)
		}
	})

	t.Run("TamperedLiveSealFailsClosed", func(t *testing.T) {
		dir := newStoreDir(t)
		clk := &fixedClock{t: time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)}
		if err := Init(dir, InitOptions{Clock: clk, fs: testFS}); err != nil {
			t.Fatal(err)
		}
		rw, err := Open(dir, OpenOptions{Clock: clk, fs: testFS})
		if err != nil {
			t.Fatal(err)
		}
		defer rw.Close()
		if _, err := rw.OpenStream("s.live", ModeSingleRevision); err != nil {
			t.Fatal(err)
		}
		clk.t = clk.t.Add(time.Second)
		if res, err := rw.SealStream(context.Background(), SealStreamRequest{
			Stream:        "s.live",
			Provenance:    testOpProv(),
			Authorization: testOpAuth(),
		}); err != nil || res.Outcome != SealOutcomeSealed {
			t.Fatalf("SealStream: %+v %v", res, err)
		}
		sh := streamHash("s.live")
		if err := os.WriteFile(filepath.Join(dir, dirStreams, sh, "stream-seal.json"), []byte(`{"bad":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = rw.ListStreams()
		assertSanitized(t, err, dir, sh)
		var ji *ErrJournalInvalid
		if !errors.As(err, &ji) || ji.Reason != "continuation" {
			t.Fatalf("tampered live seal: want ErrJournalInvalid(continuation), got %v", err)
		}
	})

	t.Run("HealthyStreamRemainsAccessibleByIDWhenAnotherStreamIsCorruptOrSealed", func(t *testing.T) {
		ctx := context.Background()
		dir := newStoreDir(t)
		clk := &fixedClock{t: time.Date(2026, 12, 22, 14, 0, 0, 0, time.UTC)}
		if err := Init(dir, InitOptions{Clock: clk, fs: testFS}); err != nil {
			t.Fatal(err)
		}
		rw, err := Open(dir, OpenOptions{Clock: clk, fs: testFS})
		if err != nil {
			t.Fatal(err)
		}
		defer rw.Close()

		goodSt, err := rw.OpenStream("s.good", ModeSingleRevision)
		if err != nil {
			t.Fatal(err)
		}
		clk.t = clk.t.Add(time.Second)
		r1, err := goodSt.Append(ctx, Write{
			Record:         testRecordJSON("s.good", "rec-1", 1, "ok", nil),
			IdempotencyKey: "k-good-1",
		})
		if err != nil || r1.Outcome != OutcomeAppended {
			t.Fatalf("seed s.good: %+v %v", r1, err)
		}
		if _, err := rw.OpenStream("s.bad", ModeSingleRevision); err != nil {
			t.Fatal(err)
		}

		// Case 1: corrupt journal on s.bad fails ListStreams closed, while s.good still opens/reads/writes by ID.
		badJournal := filepath.Join(dir, dirStreams, streamHash("s.bad"), "journal.ndjson")
		savedBad, err := os.ReadFile(badJournal)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(badJournal, []byte("not-json\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := rw.ListStreams(); err == nil {
			t.Fatal("ListStreams should fail closed with corrupt s.bad")
		}
		ro, err := OpenReadOnly(dir, ReadOnlyOptions{Clock: clk, fs: testFS})
		if err != nil {
			t.Fatal(err)
		}
		defer ro.Close()
		if _, err := ro.ListStreams(); err == nil {
			t.Fatal("ReadOnlyStore.ListStreams should fail closed with corrupt s.bad")
		}
		roGood, err := ro.OpenExistingStream("s.good")
		if err != nil {
			t.Fatalf("ReadOnlyStore.OpenExistingStream(s.good) failed while s.bad corrupt: %v", err)
		}
		head, ok, err := roGood.Head("rec-1")
		if err != nil || !ok || head.Pin != *r1.Pin {
			t.Fatalf("RO Head(s.good): ok=%v head=%+v err=%v", ok, head, err)
		}
		rwGood, err := rw.OpenExistingStream("s.good", ModeSingleRevision)
		if err != nil {
			t.Fatalf("Store.OpenExistingStream(s.good) failed while s.bad corrupt: %v", err)
		}
		clk.t = clk.t.Add(time.Second)
		r2, err := rwGood.Append(ctx, Write{
			Record:         testRecordJSON("s.good", "rec-2", 1, "still-ok", nil),
			IdempotencyKey: "k-good-2",
		})
		if err != nil || r2.Outcome != OutcomeAppended {
			t.Fatalf("append s.good while s.bad corrupt: %+v %v", r2, err)
		}

		// Case 2: quarantine SEALED marker on s.bad fails ListStreams with ErrStreamSealed, while s.good stays accessible by ID.
		if err := os.WriteFile(badJournal, savedBad, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, dirStreams, streamHash("s.bad"), "SEALED"), []byte("quarantine\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := rw.ListStreams(); !errors.Is(err, ErrStreamSealed) {
			t.Fatalf("ListStreams with SEALED s.bad: got %v, want ErrStreamSealed", err)
		}
		roGood2, err := ro.OpenExistingStream("s.good")
		if err != nil {
			t.Fatalf("ReadOnlyStore.OpenExistingStream(s.good) failed while s.bad SEALED: %v", err)
		}
		head2, ok, err := roGood2.Head("rec-2")
		if err != nil || !ok || head2.Pin != *r2.Pin {
			t.Fatalf("RO Head(s.good) rec-2: ok=%v head=%+v err=%v", ok, head2, err)
		}
	})
}
