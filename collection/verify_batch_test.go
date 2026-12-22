package collection

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/3leaps/recordprims"
)

func copyStoreForSnapshot(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	if err := os.Chmod(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if rel == "." || rel == "lock" {
			return nil
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.Mkdir(target, 0o700)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, raw, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

func assertReportsMatchIgnoringCutCounts(t *testing.T, label string, got, want Report) {
	t.Helper()
	if got.Outcome != want.Outcome || got.Reason != want.Reason || got.Bodies != want.Bodies || got.Closure != want.Closure {
		t.Fatalf("%s header mismatch:\n  got:  %+v\n  want: %+v", label, got, want)
	}
	if len(got.Members) != len(want.Members) {
		t.Fatalf("%s member count %d != %d", label, len(got.Members), len(want.Members))
	}
	for i := range want.Members {
		gm, wm := got.Members[i], want.Members[i]
		if gm.Index != wm.Index || gm.Pin != wm.Pin || gm.Outcome != wm.Outcome {
			t.Fatalf("%s member %d mismatch:\n  got:  %+v\n  want: %+v", label, i, gm, wm)
		}
		if (gm.Cut == nil) != (wm.Cut == nil) {
			t.Fatalf("%s member %d cut nilness mismatch: got=%v want=%v", label, i, gm.Cut, wm.Cut)
		}
	}
	if len(got.Cuts) != len(want.Cuts) {
		t.Fatalf("%s cut stream list length mismatch:\n  got:  %+v\n  want: %+v", label, got.Cuts, want.Cuts)
	}
	for i := range want.Cuts {
		if got.Cuts[i].Stream != want.Cuts[i].Stream {
			t.Fatalf("%s cut stream %d order mismatch: got=%q want=%q", label, i, got.Cuts[i].Stream, want.Cuts[i].Stream)
		}
	}
}

func assertReportOpaque(t *testing.T, label string, rep Report, pins []recordprims.Pin, secret string) {
	t.Helper()
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ToLower(string(raw))
	for _, p := range pins {
		text = strings.ReplaceAll(text, strings.ToLower(p.RecordID), "")
		text = strings.ReplaceAll(text, strings.ToLower(p.Stream), "")
		text = strings.ReplaceAll(text, p.Digest, "")
	}
	forbidden := []string{
		strings.ToLower(secret),
		"held", "hold", "retire", "absent", "missing", "tombstone", "protect",
		"mismatch", "unresolved", "restricted", "body_", "omitted",
		"target_not_found", "protected_use", "body_closure",
		"protection_unavailable", "restrictions_pending",
	}
	for _, word := range forbidden {
		if strings.Contains(text, word) {
			t.Errorf("%s: report leaked %q: %s", label, word, raw)
		}
	}
}

func streamHashHex(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:16])
}

// TestVerifyPerPinBatchAndReadOnlyParity exercises one fixture table across
// per-pin Verify, batched Verify, VerifyReadOnly(OpenReadOnly), and
// VerifyReadOnly(OpenSnapshot), asserting report parity, opacity, no-cut
// preservation, duplicate pins, continuation streams, and mid-batch cancellation.
func TestVerifyPerPinBatchAndReadOnlyParity(t *testing.T) {
	ts := newTestStore(t)
	const secret = "opaque-marker-9b4c"

	items := ts.stream("items")
	other := ts.stream("other")
	quarantined := ts.stream("quarantined")
	srcStream := ts.stream("src-stream")

	a := ts.record(items, "a", `{"s":"`+secret+`","n":1}`)
	b := ts.record(items, "b", `{"s":"`+secret+`","n":2}`)
	held := ts.record(items, "held", `{"s":"`+secret+`"}`)
	retired := ts.record(items, "retired", `{"s":"`+secret+`"}`)
	bodyGone := ts.bodyRecord(items, "body-gone", []byte(secret+"-body"))
	o1 := ts.record(other, "o1", `{"n":10}`)
	o2 := ts.record(other, "o2", `{"n":20}`)
	q1 := ts.record(quarantined, "q1", `{"s":"`+secret+`"}`)
	q2 := ts.record(quarantined, "q2", `{"s":"`+secret+`"}`)

	// Continuation stream with reviewed/clean source (normal serving).
	srcRec := ts.record(srcStream, "s1", `{"n":100}`)
	sealRes, err := ts.s.SealStream(bg, recordprims.SealStreamRequest{
		Stream:        "src-stream",
		Provenance:    recordprims.Provenance{ActorKind: "process", Actor: "test"},
		Authorization: recordprims.Authorization{Ref: "auth-1", Digest: sha([]byte("auth-1"))},
	})
	if err != nil || sealRes.Outcome != recordprims.SealOutcomeSealed {
		t.Fatalf("SealStream: %+v %v", sealRes, err)
	}
	contSpec := recordprims.Continues{
		Capability: "contract: durable-record/v1",
		Stream:     "src-stream",
		CutSeq:     sealRes.Seal.CutSeq,
		CutDigest:  sealRes.Seal.CutDigest,
	}
	// Continuation stream with completed EstablishRestrictions (normal serving).
	contOK, err := ts.s.OpenStream("cont-ok", recordprims.ModeRevisioned, recordprims.WithContinues(contSpec))
	if err != nil {
		t.Fatal(err)
	}
	c1 := ts.record(contOK, "c1", `{"n":201}`)
	c2 := ts.record(contOK, "c2", `{"n":202}`)
	csOK, err := contOK.ContinuationState()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := contOK.EstablishRestrictions(bg, recordprims.RestrictionReview{
		SourceCutSeq:                  contSpec.CutSeq,
		SourceCutDigest:               contSpec.CutDigest,
		SourceStateDigest:             csOK.SourceStateDigest,
		DestinationCutSeq:             csOK.DestinationCutSeq,
		DestinationAppliedStateDigest: csOK.DestinationAppliedStateDigest,
		Reviewer:                      recordprims.Provenance{ActorKind: "process", Actor: "test"},
		Authorization:                 recordprims.Authorization{Ref: "auth-ok", Digest: sha([]byte("auth-ok"))},
	}); err != nil {
		t.Fatalf("EstablishRestrictions(cont-ok): %v", err)
	}
	_ = srcRec

	// Unreviewed continuation stream (no EstablishRestrictions) -> restrictions_pending with non-nil cut.
	contPending, err := ts.s.OpenStream("cont-pending", recordprims.ModeRevisioned, recordprims.WithContinues(contSpec))
	if err != nil {
		t.Fatal(err)
	}
	cp1 := ts.record(contPending, "cp1", `{"n":301}`)
	cp2 := ts.record(contPending, "cp2", `{"n":302}`)

	ts.hold(items, held)
	ts.retire(items, "retired")
	if err := os.Remove(ts.bodyPath([]byte(secret + "-body"))); err != nil {
		t.Fatal(err)
	}

	// Open read-only and offline snapshot handles (and pre-open "quarantined"
	// handles) BEFORE writing the quarantine SEALED marker so Release/ReadServed
	// exercises the in-call protection_unavailable + noCut (Cut == nil) path.
	fso := recordprims.FSOptions{AllowOverlay: true, AllowTmpfs: true}
	ro, err := recordprims.OpenReadOnly(ts.dir, recordprims.ReadOnlyOptions{FS: fso})
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	roQuarantined, err := ro.OpenExistingStream("quarantined")
	if err != nil {
		t.Fatal(err)
	}
	snapDir := copyStoreForSnapshot(t, ts.dir)
	snap, err := recordprims.OpenSnapshot(snapDir, recordprims.SnapshotOptions{FS: fso})
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	snapQuarantined, err := snap.OpenExistingStream("quarantined")
	if err != nil {
		t.Fatal(err)
	}

	// Quarantine "quarantined" on both the live store and the snapshot copy ->
	// protection_unavailable with noCut (Cut == nil) on Release/ReadServed.
	for _, rootDir := range []string{ts.dir, snapDir} {
		qSealed := filepath.Join(rootDir, "streams", streamHashHex("quarantined"), "SEALED")
		if err := os.WriteFile(qSealed, []byte("quarantine\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	wrongDigest := a
	wrongDigest.Digest = b.Digest
	absentStream := a
	absentStream.Stream = "no-such-stream"

	// Custom openers supplying pre-opened handles for continuation/quarantined fixtures.
	rwWithCont := func(id string) (*recordprims.Stream, error) {
		switch id {
		case "cont-ok":
			return contOK, nil
		case "cont-pending":
			return contPending, nil
		case "quarantined":
			return quarantined, nil
		default:
			return ts.open(id)
		}
	}
	roOpener := func(id string) (*recordprims.ReadOnlyStream, error) {
		if id == "quarantined" {
			return roQuarantined, nil
		}
		return ExistingReadOnlyStreams(ro)(id)
	}
	snapOpener := func(id string) (*recordprims.ReadOnlyStream, error) {
		if id == "quarantined" {
			return snapQuarantined, nil
		}
		return ExistingReadOnlyStreams(snap)(id)
	}

	type fixture struct {
		name       string
		col        Collection
		bodies     bool
		checkOpac  bool
		contOpenRW bool
	}

	dupAllServed, err := NewList([]recordprims.Pin{a, o1, b, a, o2, b}, true)
	if err != nil {
		t.Fatal(err)
	}
	dupMixed, err := NewList([]recordprims.Pin{a, held, a, retired, wrongDigest, b}, true)
	if err != nil {
		t.Fatal(err)
	}

	fixtures := []fixture{
		{
			name:   "all_served_multi_stream",
			col:    mustList(t, a, o1, b, o2),
			bodies: false,
		},
		{
			name:      "mixed_denials_metadata",
			col:       mustList(t, a, held, retired, wrongDigest, absentStream, b),
			bodies:    false,
			checkOpac: true,
		},
		{
			name:      "mixed_denials_bodies",
			col:       mustList(t, a, bodyGone, held, retired, absentStream, b),
			bodies:    true,
			checkOpac: true,
		},
		{
			name:   "body_gone_metadata_only_serves",
			col:    mustList(t, a, bodyGone, b),
			bodies: false,
		},
		{
			name:       "stream_wide_no_cut_protection_unavailable",
			col:        mustList(t, q1, q2),
			bodies:     false,
			checkOpac:  true,
			contOpenRW: true,
		},
		{
			name:       "stream_wide_restrictions_pending",
			col:        mustList(t, cp1, cp2),
			bodies:     false,
			checkOpac:  true,
			contOpenRW: true,
		},
		{
			name:   "duplicate_pins_all_served",
			col:    dupAllServed,
			bodies: false,
		},
		{
			name:      "duplicate_pins_mixed_denials",
			col:       dupMixed,
			bodies:    false,
			checkOpac: true,
		},
		{
			name:       "continuation_stream_served",
			col:        mustList(t, c1, c2),
			bodies:     false,
			contOpenRW: true,
		},
	}

	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			rwOpener := ts.open
			if fx.contOpenRW {
				rwOpener = rwWithCont
			}
			wantPerPin, err := verifyPerPin(bg, servedOpener(rwOpener), fx.col, fx.bodies)
			if err != nil {
				t.Fatalf("verifyPerPin: %v", err)
			}
			gotBatch, err := Verify(bg, rwOpener, fx.col, VerifyOptions{Bodies: fx.bodies})
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			gotRO, err := VerifyReadOnly(bg, roOpener, fx.col, VerifyOptions{Bodies: fx.bodies})
			if err != nil {
				t.Fatalf("VerifyReadOnly(RO): %v", err)
			}
			gotSnap, err := VerifyReadOnly(bg, snapOpener, fx.col, VerifyOptions{Bodies: fx.bodies})
			if err != nil {
				t.Fatalf("VerifyReadOnly(Snapshot): %v", err)
			}

			assertReportsMatchIgnoringCutCounts(t, "Verify vs perPin", gotBatch, wantPerPin)
			assertReportsMatchIgnoringCutCounts(t, "VerifyReadOnly(RO) vs perPin", gotRO, wantPerPin)
			assertReportsMatchIgnoringCutCounts(t, "VerifyReadOnly(Snap) vs perPin", gotSnap, wantPerPin)

			if fx.name == "stream_wide_no_cut_protection_unavailable" {
				for _, rep := range []Report{wantPerPin, gotBatch, gotRO, gotSnap} {
					if rep.Outcome != ReportRefuse || rep.Reason != OutcomeNotServed || len(rep.Cuts) != 0 {
						t.Fatalf("no-cut refusal must report no cuts: %+v", rep)
					}
					for i, m := range rep.Members {
						if m.Outcome != OutcomeNotServed || m.Cut != nil {
							t.Fatalf("no-cut member %d must have Cut==nil: %+v", i, m)
						}
					}
				}
			}
			if fx.name == "duplicate_pins_all_served" {
				// Batched metadata verification produces 1 actual cut per stream,
				// fanned out in original member order across repeated pins.
				if len(gotBatch.Cuts) != 2 || len(gotBatch.Cuts[0].Cuts) != 1 || len(gotBatch.Cuts[1].Cuts) != 1 {
					t.Fatalf("dupAllServed batched cuts: %+v", gotBatch.Cuts)
				}
				if *gotBatch.Members[0].Cut != *gotBatch.Members[3].Cut || *gotBatch.Members[2].Cut != *gotBatch.Members[5].Cut {
					t.Fatalf("dupAllServed repeated pins should share batch cut: %+v", gotBatch.Members)
				}
			}
			if fx.checkOpac {
				pins := make([]recordprims.Pin, len(fx.col.Members))
				for i, m := range fx.col.Members {
					pins[i] = m.Pin
				}
				assertReportOpaque(t, "Verify", gotBatch, pins, secret)
				assertReportOpaque(t, "VerifyReadOnly(RO)", gotRO, pins, secret)
				assertReportOpaque(t, "VerifyReadOnly(Snap)", gotSnap, pins, secret)
			}
		})
	}

	// Opener parity distinction: ExistingStreams (writable *Store) does not
	// supply continuation settings, so continuation-stream members report
	// OutcomeNotServed with Cut==nil; ExistingReadOnlyStreams opens them directly.
	t.Run("continuation_existing_streams_vs_readonly_streams", func(t *testing.T) {
		col := mustList(t, c1, c2)
		repRW, err := Verify(bg, ExistingStreams(ts.s), col, VerifyOptions{})
		if err != nil {
			t.Fatalf("Verify(ExistingStreams): %v", err)
		}
		if repRW.Outcome != ReportRefuse || repRW.Reason != OutcomeNotServed || len(repRW.Cuts) != 0 {
			t.Fatalf("ExistingStreams on continuation: got %+v, want not_served with no cuts", repRW)
		}
		repRO, err := VerifyReadOnly(bg, ExistingReadOnlyStreams(ro), col, VerifyOptions{})
		if err != nil {
			t.Fatalf("VerifyReadOnly(ExistingReadOnlyStreams): %v", err)
		}
		if repRO.Outcome != ReportOK || len(repRO.Cuts) != 1 || len(repRO.Cuts[0].Cuts) != 1 {
			t.Fatalf("ExistingReadOnlyStreams on continuation: got %+v, want ReportOK with 1 batch cut", repRO)
		}
	})

	// Context cancellation mid-batch stops cleanly and leaves undelivered members OutcomeIncomplete.
	t.Run("cancel_mid_batch", func(t *testing.T) {
		col := mustList(t, a, b, o1, o2)
		ctx, cancel := context.WithCancel(bg)
		defer cancel()
		t.Cleanup(func() { testHookFrame = nil })
		testHookFrame = func(h recordprims.FrameHeader) {
			if h.Pin == a {
				cancel()
			}
		}
		rep, err := Verify(ctx, ts.open, col, VerifyOptions{})
		testHookFrame = nil
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("want context.Canceled, got %v", err)
		}
		if rep.Outcome != ReportIncomplete {
			t.Fatalf("want ReportIncomplete, got %+v", rep)
		}
		// Stream "other" was never started after cancellation.
		if rep.Members[2].Outcome != OutcomeIncomplete || rep.Members[2].Cut != nil ||
			rep.Members[3].Outcome != OutcomeIncomplete || rep.Members[3].Cut != nil {
			t.Fatalf("unstarted stream members should stay incomplete with nil cut: %+v", rep.Members)
		}
	})
}

// TestVerifyFallbackCutChangesAreNotManufactured proves that when a batch
// refuses and falls back to per-pin ReadServed, concurrent appends between
// fallback reads produce distinct actual per-read cuts rather than one
// manufactured cut.
func TestVerifyFallbackCutChangesAreNotManufactured(t *testing.T) {
	ts := newTestStore(t)
	items := ts.stream("items")
	a := ts.record(items, "a", `{"n":1}`)
	b := ts.record(items, "b", `{"n":2}`)
	held := ts.record(items, "held", `{"n":3}`)
	ts.hold(items, held)

	appended := false
	t.Cleanup(func() { testHookAfterFallbackRead = nil })
	testHookAfterFallbackRead = func(stream string, idx int) {
		if stream == "items" && idx == 0 && !appended {
			appended = true
			ts.record(items, "concurrent-bump", `{"n":99}`)
		}
	}

	rep, err := Verify(bg, ts.open, mustList(t, a, b, held), VerifyOptions{})
	testHookAfterFallbackRead = nil
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !appended {
		t.Fatal("concurrent append hook did not fire")
	}
	if rep.Outcome != ReportRefuse || rep.Reason != OutcomeNotServed {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if len(rep.Cuts) != 1 || len(rep.Cuts[0].Cuts) != 3 {
		t.Fatalf("want 3 actual per-read cuts on fallback, got %+v", rep.Cuts)
	}
	if rep.Members[0].Cut == nil || rep.Members[1].Cut == nil || rep.Members[2].Cut == nil {
		t.Fatalf("expected non-nil cuts: %+v", rep.Members)
	}
	if *rep.Members[1].Cut <= *rep.Members[0].Cut {
		t.Fatalf("expected cut to advance between fallback reads: cut0=%d cut1=%d", *rep.Members[0].Cut, *rep.Members[1].Cut)
	}
	if *rep.Members[0].Cut != rep.Cuts[0].Cuts[0] || *rep.Members[1].Cut != rep.Cuts[0].Cuts[1] || *rep.Members[2].Cut != rep.Cuts[0].Cuts[2] {
		t.Fatalf("member cuts disagree with Cuts vector: %+v", rep)
	}
}

type fakeBatchReader struct {
	releaseFn     func(ctx context.Context, req recordprims.UseRequest, sink recordprims.ReleaseSink) (recordprims.ReleaseResult, error)
	readServedFn  func(ctx context.Context, pin recordprims.Pin, closure recordprims.UseClosure, sink recordprims.ReleaseSink) (recordprims.ServedRead, error)
	readServedCnt int
	releaseCnt    int
}

func (f *fakeBatchReader) Release(ctx context.Context, req recordprims.UseRequest, sink recordprims.ReleaseSink) (recordprims.ReleaseResult, error) {
	f.releaseCnt++
	return f.releaseFn(ctx, req, sink)
}

func (f *fakeBatchReader) ReadServed(ctx context.Context, pin recordprims.Pin, closure recordprims.UseClosure, sink recordprims.ReleaseSink) (recordprims.ServedRead, error) {
	f.readServedCnt++
	return f.readServedFn(ctx, pin, closure, sink)
}

// TestVerifyBatchPartialUncertainAndUnexpectedRefusal verifies delivery and
// refusal guardrails on the batched Release path:
//  1. ReleasePartial / ReleaseUncertain are NEVER retried as member denials.
//  2. ReleaseReleased with missing pins or short FramesCompleted never marks
//     undelivered or short-delivered pins Verified and never retries.
//  3. Unexpected RefusalReason returns an error matching ReadServed.
//  4. Speculative frames emitted before a known refusal are discarded.
func TestVerifyBatchPartialUncertainAndUnexpectedRefusal(t *testing.T) {
	recA := fakeRecord(nil)
	recB := []byte(`{"payload":{"n":2},"record_id":"b","revision":1,"stream":"s","v":1}`)
	pinA := fakePin("a", recA)
	pinB := fakePin("b", recB)
	col := mustList(t, pinA, pinB)

	for _, outcome := range []recordprims.ReleaseOutcome{recordprims.ReleasePartial, recordprims.ReleaseUncertain} {
		t.Run("never_retry_"+string(outcome), func(t *testing.T) {
			fr := &fakeBatchReader{
				releaseFn: func(ctx context.Context, req recordprims.UseRequest, sink recordprims.ReleaseSink) (recordprims.ReleaseResult, error) {
					_ = sink.Frame(ctx, recordprims.FrameHeader{Index: 0, Pin: pinA, Kind: recordprims.FrameKindRecord, Length: int64(len(recA)), Digest: pinA.Digest}, bytes.NewReader(recA))
					return recordprims.ReleaseResult{Outcome: outcome, Cut: 11, FramesCompleted: 1}, nil
				},
				readServedFn: func(context.Context, recordprims.Pin, recordprims.UseClosure, recordprims.ReleaseSink) (recordprims.ServedRead, error) {
					t.Fatal("ReadServed must never be called on partial/uncertain delivery")
					return recordprims.ServedRead{}, nil
				},
			}
			rep, err := verify(bg, func(string) (servedReader, error) { return fr, nil }, col, false)
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if fr.readServedCnt != 0 || fr.releaseCnt != 1 {
				t.Fatalf("counts: release=%d readServed=%d", fr.releaseCnt, fr.readServedCnt)
			}
			if rep.Outcome != ReportIncomplete || rep.Members[0].Outcome != OutcomeIncomplete || rep.Members[1].Outcome != OutcomeIncomplete {
				t.Fatalf("want ReportIncomplete: %+v", rep)
			}
		})
	}

	t.Run("partial_still_reports_complete_frame_digest_mismatch", func(t *testing.T) {
		fr := &fakeBatchReader{
			releaseFn: func(ctx context.Context, req recordprims.UseRequest, sink recordprims.ReleaseSink) (recordprims.ReleaseResult, error) {
				bad := []byte("tampered bytes")
				_ = sink.Frame(ctx, recordprims.FrameHeader{Index: 0, Pin: pinA, Kind: recordprims.FrameKindRecord, Length: int64(len(bad)), Digest: pinA.Digest}, bytes.NewReader(bad))
				return recordprims.ReleaseResult{Outcome: recordprims.ReleasePartial, Cut: 12, FramesCompleted: 1}, nil
			},
		}
		rep, err := verify(bg, func(string) (servedReader, error) { return fr, nil }, col, false)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if fr.readServedCnt != 0 {
			t.Fatalf("ReadServed must not run on partial: %d", fr.readServedCnt)
		}
		if rep.Outcome != ReportRefuse || rep.Reason != OutcomeMemberDigestMismatch || rep.Members[0].Outcome != OutcomeMemberDigestMismatch || rep.Members[1].Outcome != OutcomeIncomplete {
			t.Fatalf("unexpected report: %+v", rep)
		}
	})

	t.Run("released_missing_pin_is_incomplete_not_verified", func(t *testing.T) {
		fr := &fakeBatchReader{
			releaseFn: func(ctx context.Context, req recordprims.UseRequest, sink recordprims.ReleaseSink) (recordprims.ReleaseResult, error) {
				// Deliver only pinA, omit pinB even though Outcome says ReleaseReleased.
				_ = sink.Frame(ctx, recordprims.FrameHeader{Index: 0, Pin: pinA, Kind: recordprims.FrameKindRecord, Length: int64(len(recA)), Digest: pinA.Digest}, bytes.NewReader(recA))
				return recordprims.ReleaseResult{Outcome: recordprims.ReleaseReleased, Cut: 13, FramesCompleted: 1}, nil
			},
		}
		rep, err := verify(bg, func(string) (servedReader, error) { return fr, nil }, col, false)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if fr.readServedCnt != 0 {
			t.Fatalf("must not fall back on non-refused Release: %d", fr.readServedCnt)
		}
		if rep.Outcome != ReportIncomplete || rep.Members[0].Outcome != OutcomeIncomplete || rep.Members[1].Outcome != OutcomeIncomplete {
			t.Fatalf("short batch delivery must be OutcomeIncomplete: %+v", rep)
		}
	})

	t.Run("unexpected_refusal_reason_returns_error", func(t *testing.T) {
		fr := &fakeBatchReader{
			releaseFn: func(ctx context.Context, req recordprims.UseRequest, sink recordprims.ReleaseSink) (recordprims.ReleaseResult, error) {
				return recordprims.ReleaseResult{Outcome: recordprims.ReleaseRefused, RefusalReason: "unexpected_future_reason", Cut: 14}, nil
			},
		}
		_, err := verify(bg, func(string) (servedReader, error) { return fr, nil }, col, false)
		if err == nil || !strings.Contains(err.Error(), "unexpected serve refusal") {
			t.Fatalf("want unexpected serve refusal error, got %v", err)
		}
		if fr.readServedCnt != 0 {
			t.Fatalf("must not fall back on unexpected refusal reason: %d", fr.readServedCnt)
		}
	})

	t.Run("speculative_frames_discarded_on_known_refusal", func(t *testing.T) {
		cutA, cutB := uint64(21), uint64(22)
		fr := &fakeBatchReader{
			releaseFn: func(ctx context.Context, req recordprims.UseRequest, sink recordprims.ReleaseSink) (recordprims.ReleaseResult, error) {
				// Emit a bogus tampered frame before returning ReleaseRefused.
				_ = sink.Frame(ctx, recordprims.FrameHeader{Index: 0, Pin: pinA, Kind: recordprims.FrameKindRecord, Length: 5, Digest: pinA.Digest}, bytes.NewReader([]byte("bogus")))
				return recordprims.ReleaseResult{Outcome: recordprims.ReleaseRefused, RefusalReason: "protected_use", Cut: 20}, nil
			},
			readServedFn: func(ctx context.Context, pin recordprims.Pin, _ recordprims.UseClosure, sink recordprims.ReleaseSink) (recordprims.ServedRead, error) {
				if pin == pinA {
					_ = sink.Frame(ctx, recordprims.FrameHeader{Index: 0, Pin: pinA, Kind: recordprims.FrameKindRecord, Length: int64(len(recA)), Digest: pinA.Digest}, bytes.NewReader(recA))
					return recordprims.ServedRead{Outcome: recordprims.ServedReadServed, Cut: &cutA, Frames: 1, Delivery: recordprims.ReleaseReleased, FramesCompleted: 1}, nil
				}
				return recordprims.ServedRead{Outcome: recordprims.ServedReadNotServed, Cut: &cutB}, nil
			},
		}
		rep, err := verify(bg, func(string) (servedReader, error) { return fr, nil }, col, false)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if fr.readServedCnt != 2 {
			t.Fatalf("want 2 fallback ReadServed calls, got %d", fr.readServedCnt)
		}
		if rep.Members[0].Outcome != OutcomeVerified || *rep.Members[0].Cut != cutA ||
			rep.Members[1].Outcome != OutcomeNotServed || *rep.Members[1].Cut != cutB {
			t.Fatalf("speculative batch frame leaked or fallback cuts wrong: %+v", rep)
		}
	})

	// Silence unused io import check if refactored; verify io.Reader interface used.
	_ = io.EOF
}
