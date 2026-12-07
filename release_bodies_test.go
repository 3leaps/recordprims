package recordprims

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// countBodyLoads counts the full-content body loads a release makes.
func countBodyLoads(s *Store) *int {
	n := new(int)
	s.hook = func(p string) error {
		if p == "release.body_load" {
			*n++
		}
		return nil
	}
	return n
}

// A held or retired record's body is never read: the refusal is decided
// before any body is loaded.
func TestReleaseRefusalLoadsNoBody(t *testing.T) {
	f := newReadServedFixture(t)
	clk := f.clk
	ref, lease := put(t, f.s, []byte("held body bytes"))
	clk.t = clk.t.Add(time.Second)
	rc, err := f.st.Append(ctx, Write{Record: recordJSON("rs", "held-body", 1, nil, "", &ref), IdempotencyKey: "k-held-body", Lease: &lease})
	if err != nil || rc.Pin == nil {
		t.Fatal(rc, err)
	}
	heldBody := *rc.Pin
	clk.t = clk.t.Add(time.Second)
	hold := fmt.Sprintf(
		`{"v":1,"stream":"rs","idempotency_key":"k-hold-body","action":"tombstone","target":{"stream":"rs","record_id":"held-body","revision":1,"digest":%q},"scope":"revision","reason":"operator_hold","evidence":{"ref":"case-1","digest":%q},"observed_at":%q,"provenance":{"actor_kind":"process","actor":"test"}}`,
		heldBody.Digest, digestOf([]byte("ev")), FormatInstant(clk.t))
	if pr, err := f.st.Protect(ctx, ProtectionRequest{Raw: []byte(hold)}); err != nil || pr.Outcome != "tombstoned" {
		t.Fatal(pr, err)
	}

	loads := countBodyLoads(f.s)
	got, err := f.st.ReadServed(ctx, heldBody, ClosureFullContent, &collectSink{})
	if err != nil || got.Outcome != ServedReadNotServed {
		t.Fatalf("held: %+v, %v", got, err)
	}
	// A selection that pairs the held record with a served body-backed one
	// is refused as a whole, before either body is read.
	rel, err := f.st.Release(ctx, UseRequest{Purpose: PurposeExport, Selection: []Pin{f.pins["body"], heldBody}, Closure: ClosureFullContent}, &collectSink{})
	if err != nil || rel.Outcome != ReleaseRefused || rel.RefusalReason != "protected_use" {
		t.Fatalf("mixed selection: %+v, %v", rel, err)
	}
	if *loads != 0 {
		t.Fatalf("%d body loads for refused releases", *loads)
	}
	// The served body-backed record still loads its body.
	got, err = f.st.ReadServed(ctx, f.pins["body"], ClosureFullContent, &collectSink{})
	if err != nil || got.Outcome != ServedReadServed || got.Frames != 2 || *loads != 1 {
		t.Fatalf("served: %+v, %v, %d loads", got, err, *loads)
	}
}

// Records sharing one body load it once, and each still gets its body frame.
func TestReleaseLoadsEachBodyOnce(t *testing.T) {
	s, _, clk := openBodyStore(t)
	st, err := s.OpenStream("shared", ModeRevisioned)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("shared body")
	var pins []Pin
	for i := 0; i < 3; i++ {
		ref, lease := put(t, s, body)
		clk.t = clk.t.Add(time.Second)
		rc, err := st.Append(ctx, Write{Record: recordJSON("shared", fmt.Sprintf("r%d", i), 1, nil, "", &ref), IdempotencyKey: fmt.Sprintf("k%d", i), Lease: &lease})
		if err != nil || rc.Pin == nil {
			t.Fatal(rc, err)
		}
		pins = append(pins, *rc.Pin)
	}
	loads := countBodyLoads(s)
	sink := &collectSink{}
	rel, err := st.Release(ctx, UseRequest{Purpose: PurposeServe, Selection: pins, Closure: ClosureFullContent}, sink)
	if err != nil || rel.Outcome != ReleaseReleased || rel.FramesCompleted != 6 {
		t.Fatalf("%+v, %v", rel, err)
	}
	if *loads != 1 {
		t.Fatalf("%d loads of one shared body", *loads)
	}
	for i := 1; i < 6; i += 2 {
		if sink.headers[i].Kind != FrameKindBody || string(sink.payload[i]) != string(body) {
			t.Fatalf("frame %d: %+v %q", i, sink.headers[i], sink.payload[i])
		}
	}
	// The whole-stream release loads it once as well.
	*loads = 0
	if rel, err := st.Release(ctx, UseRequest{Purpose: PurposeServe, Closure: ClosureFullContent}, &collectSink{}); err != nil || rel.FramesCompleted != 6 || *loads != 1 {
		t.Fatalf("whole stream: %+v, %v, %d loads", rel, err, *loads)
	}
}

// Cancellation is checked before each body load; a cancelled release
// delivers nothing.
func TestReleaseBodyLoadsStopOnCancel(t *testing.T) {
	s, _, clk := openBodyStore(t)
	st, err := s.OpenStream("bodies-cancel", ModeRevisioned)
	if err != nil {
		t.Fatal(err)
	}
	var pins []Pin
	for i := 0; i < 3; i++ {
		ref, lease := put(t, s, []byte(fmt.Sprintf("body %d", i)))
		clk.t = clk.t.Add(time.Second)
		rc, err := st.Append(ctx, Write{Record: recordJSON("bodies-cancel", fmt.Sprintf("r%d", i), 1, nil, "", &ref), IdempotencyKey: fmt.Sprintf("k%d", i), Lease: &lease})
		if err != nil || rc.Pin == nil {
			t.Fatal(rc, err)
		}
		pins = append(pins, *rc.Pin)
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	loads := 0
	s.hook = func(p string) error {
		if p == "release.body_load" {
			loads++
			cancel()
		}
		return nil
	}
	sink := &collectSink{}
	rel, err := st.Release(cctx, UseRequest{Purpose: PurposeServe, Selection: pins, Closure: ClosureFullContent}, sink)
	if !errors.Is(err, context.Canceled) || rel.Outcome != "" || len(sink.headers) != 0 {
		t.Fatalf("%+v, %v, %d frames", rel, err, len(sink.headers))
	}
	if loads != 1 {
		t.Fatalf("%d body loads after cancellation", loads)
	}
}
