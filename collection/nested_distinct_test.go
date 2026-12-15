package collection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/3leaps/recordprims"
)

// Exercise 10,001 distinct, non-repeating leaf pins across two child sets
// (10,000 + 1) through verify's serving-mode path: all verified, held/missing
// leaf, integrity failure precedence over not_served, and mid-child
// cancellation.
func TestNested10001DistinctLeaves(t *testing.T) {
	const total = MaxMembers + 1
	pins := make([]recordprims.Pin, total)
	reads := make(map[recordprims.Pin]fakeRead, total)

	for i := range total {
		id := fmt.Sprintf("leaf-%05d", i)
		rec := []byte(fmt.Sprintf(`{"payload":{"i":%d},"record_id":%q,"revision":1,"stream":"s","v":1}`, i, id))
		p := recordprims.Pin{Stream: "s", RecordID: id, Revision: 1, Digest: sha(rec)}
		pins[i] = p
		reads[p] = served(p, rec, nil)
	}

	// Flat 10,001-member set is refused by MaxMembers.
	var ce *Error
	if _, err := NewSet(pins...); !errors.As(err, &ce) || ce.Reason != ReasonShape {
		t.Fatalf("flat 10,001-member set: want *Error(%s), got %v", ReasonShape, err)
	}

	child0, err := NewSet(pins[:MaxMembers]...)
	if err != nil {
		t.Fatalf("NewSet child0: %v", err)
	}
	child1, err := NewSet(pins[MaxMembers:]...)
	if err != nil {
		t.Fatalf("NewSet child1: %v", err)
	}

	// Verify both child sets: 10,000 + 1 = 10,001 distinct verified leaves.
	f := &fakeReader{reads: reads}
	rep0, err := verify(bg, fakeOpen(f), child0, false)
	if err != nil || rep0.Outcome != ReportOK || len(rep0.Members) != MaxMembers {
		t.Fatalf("child0 verify: outcome=%s len=%d err=%v", rep0.Outcome, len(rep0.Members), err)
	}
	rep1, err := verify(bg, fakeOpen(f), child1, false)
	if err != nil || rep1.Outcome != ReportOK || len(rep1.Members) != 1 {
		t.Fatalf("child1 verify: outcome=%s len=%d err=%v", rep1.Outcome, len(rep1.Members), err)
	}

	// Missing/held leaf at #10,001 (in child1) reports not_served.
	delete(f.reads, pins[MaxMembers])
	repMissing, err := verify(bg, fakeOpen(f), child1, false)
	if err != nil || repMissing.Outcome != ReportRefuse || repMissing.Reason != OutcomeNotServed {
		t.Fatalf("missing 10,001st leaf: %+v, %v", repMissing, err)
	}

	// Integrity mismatch on one distinct leaf in child0 takes precedence over
	// an absent leaf earlier in child0.
	unservedPin := child0.Members[0].Pin
	corruptPin := child0.Members[MaxMembers-1].Pin
	delete(f.reads, unservedPin)
	badRec := []byte(`{"payload":{"tampered":true},"record_id":"tampered","revision":1,"stream":"s","v":1}`)
	f.reads[corruptPin] = served(corruptPin, badRec, nil)
	repCorrupt, err := verify(bg, fakeOpen(f), child0, false)
	if err != nil || repCorrupt.Outcome != ReportRefuse || repCorrupt.Reason != OutcomeMemberDigestMismatch {
		t.Fatalf("integrity precedence across 10,000 distinct leaves: outcome=%s reason=%s err=%v", repCorrupt.Outcome, repCorrupt.Reason, err)
	}

	// Mid-child cancellation on a 10,000-member child stops early and reports
	// incomplete with every unread member marked incomplete.
	ctx, cancel := context.WithCancel(bg)
	defer cancel()
	const cancelAfter = 7
	seen := 0
	counting := &countingCancelReader{
		inner:       f,
		cancelAfter: cancelAfter,
		cancel:      cancel,
		count:       &seen,
	}
	// Restore the two mutated entries so nothing fails before cancellation.
	for _, p := range []recordprims.Pin{unservedPin, corruptPin} {
		var idx int
		if _, err := fmt.Sscanf(p.RecordID, "leaf-%05d", &idx); err != nil {
			t.Fatal(err)
		}
		rec := []byte(fmt.Sprintf(`{"payload":{"i":%d},"record_id":%q,"revision":1,"stream":"s","v":1}`, idx, p.RecordID))
		f.reads[p] = served(p, rec, nil)
	}
	repCancel, err := verify(ctx, func(string) (servedReader, error) { return counting, nil }, child0, false)
	if !errors.Is(err, context.Canceled) || repCancel.Outcome != ReportIncomplete {
		t.Fatalf("mid-child cancel: outcome=%s err=%v", repCancel.Outcome, err)
	}
	if seen != cancelAfter {
		t.Fatalf("reads before cancel = %d, want %d", seen, cancelAfter)
	}
	if repCancel.Members[cancelAfter].Outcome != OutcomeIncomplete || repCancel.Members[MaxMembers-1].Outcome != OutcomeIncomplete {
		t.Fatalf("expected unread members to be incomplete")
	}

	// Verify parent payload member_count counts children (2), not 10,001 leaves.
	p0Payload, err := child0.Payload()
	if err != nil {
		t.Fatal(err)
	}
	p1Payload, err := child1.Payload()
	if err != nil {
		t.Fatal(err)
	}
	c0Pin := recordprims.Pin{Stream: "chunks", RecordID: "c0", Revision: 1, Digest: sha(p0Payload)}
	c1Pin := recordprims.Pin{Stream: "chunks", RecordID: "c1", Revision: 1, Digest: sha(p1Payload)}
	parent, err := NewList([]recordprims.Pin{c0Pin, c1Pin}, false)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := parent.Payload()
	if err != nil {
		t.Fatal(err)
	}
	var hdr struct {
		MemberCount int `json:"member_count"`
	}
	if err := json.Unmarshal(raw, &hdr); err != nil {
		t.Fatal(err)
	}
	if hdr.MemberCount != 2 {
		t.Fatalf("parent member_count = %d, want 2", hdr.MemberCount)
	}
}

type countingCancelReader struct {
	inner       servedReader
	cancelAfter int
	cancel      context.CancelFunc
	count       *int
}

func (r *countingCancelReader) ReadServed(ctx context.Context, pin recordprims.Pin, cl recordprims.UseClosure, sink recordprims.ReleaseSink) (recordprims.ServedRead, error) {
	sr, err := r.inner.ReadServed(ctx, pin, cl, sink)
	*r.count++
	if *r.count >= r.cancelAfter {
		r.cancel()
	}
	return sr, err
}
