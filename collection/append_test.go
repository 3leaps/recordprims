package collection

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/3leaps/recordprims"
)

func revisions(t *testing.T, st *recordprims.Stream, id string) int {
	t.Helper()
	rv, err := st.Revisions(id)
	if err != nil {
		t.Fatal(err)
	}
	return len(rv)
}

func TestAppendCollectionFirstRevisionAndSuccessor(t *testing.T) {
	ts := newTestStore(t)
	items, colls := ts.stream("items"), ts.stream("colls")
	a := ts.record(items, "a", `{"n":1}`)
	b := ts.record(items, "b", `{"n":2}`)

	c1 := mustList(t, a)
	c1.AppendOnly = true
	r1, err := AppendCollection(bg, colls, ts.open, baseWrite("run", "k1", c1))
	if err != nil || r1.Receipt.Outcome != recordprims.OutcomeAppended || r1.Bound == nil || *r1.Bound != *r1.Receipt.Pin {
		t.Fatalf("first: %+v, %v", r1, err)
	}
	if r1.Predecessor != nil || r1.Observations.Outcome != ReportOK {
		t.Fatalf("first observations: %+v", r1)
	}

	c2 := mustList(t, a, b)
	c2.AppendOnly = true
	w := baseWrite("run", "k2", c2)
	w.Predecessor = r1.Bound
	r2, err := AppendCollection(bg, colls, ts.open, w)
	if err != nil || r2.Receipt.Outcome != recordprims.OutcomeRevised || r2.Bound == nil {
		t.Fatalf("successor: %+v, %v", r2, err)
	}
	if r2.Bound.Revision != 2 || r2.Predecessor == nil || r2.Predecessor.Pin != *r1.Bound ||
		r2.Predecessor.Outcome != OutcomeVerified || r2.Predecessor.Cut == nil {
		t.Fatalf("successor predecessor: %+v", r2.Predecessor)
	}

	// The stored payload is the collection's payload.
	got, err := Verify(bg, ts.open, mustList(t, *r2.Bound), VerifyOptions{})
	if err != nil || got.Outcome != ReportOK {
		t.Fatalf("collection record not served: %+v, %v", got, err)
	}
}

// The successor check runs against the exact predecessor pin's stored
// payload, and the write is conditioned on that pin.
func TestAppendCollectionUsesExactPredecessorPin(t *testing.T) {
	ts := newTestStore(t)
	items, colls := ts.stream("items"), ts.stream("colls")
	a := ts.record(items, "a", `{"n":1}`)
	b := ts.record(items, "b", `{"n":2}`)
	x := ts.record(items, "x", `{"n":3}`)

	ao := func(c Collection) Collection { c.AppendOnly = true; return c }
	r1, err := AppendCollection(bg, colls, ts.open, baseWrite("run", "k1", ao(mustList(t, a))))
	if err != nil || r1.Bound == nil {
		t.Fatal(r1, err)
	}
	w := baseWrite("run", "k2", ao(mustList(t, a, b)))
	w.Predecessor = r1.Bound
	r2, err := AppendCollection(bg, colls, ts.open, w)
	if err != nil || r2.Bound == nil {
		t.Fatal(r2, err)
	}

	// Against revision 2 ([a b]), [a x] is not an extension. The caller
	// cannot substitute its own predecessor payload: the stored one decides.
	w = baseWrite("run", "k3", ao(mustList(t, a, b, x)))
	w.Collection = ao(mustList(t, a, x, b))
	w.Predecessor = r2.Bound
	_, err = AppendCollection(bg, colls, ts.open, w)
	wantReason(t, err, ReasonAppendOnlyPrefixMismatch)
	if n := revisions(t, colls, "run"); n != 2 {
		t.Fatalf("refused successor published: %d revisions", n)
	}

	// Naming the superseded revision 1: [a x] extends it, but the append is
	// conditioned on revision 1, which is no longer the head.
	w = baseWrite("run", "k4", ao(mustList(t, a, x)))
	w.Predecessor = r1.Bound
	r, err := AppendCollection(bg, colls, ts.open, w)
	if err != nil || r.Receipt.Outcome != recordprims.OutcomeRevisionConflict || r.Bound != nil ||
		r.Receipt.Current == nil || *r.Receipt.Current != *r2.Bound {
		t.Fatalf("stale predecessor: %+v, %v", r, err)
	}
	if n := revisions(t, colls, "run"); n != 2 {
		t.Fatalf("conflicting successor published: %d revisions", n)
	}

	// A predecessor pin whose digest names no revision is not served; the
	// write stops before publication.
	bad := *r2.Bound
	bad.Digest = sha([]byte("other"))
	w = baseWrite("run", "k5", ao(mustList(t, a, b, x)))
	w.Predecessor = &bad
	if _, err := AppendCollection(bg, colls, ts.open, w); !errors.Is(err, ErrPredecessorNotServed) {
		t.Fatalf("wrong-digest predecessor: %v", err)
	}
	// A predecessor on another record is refused.
	other := *r2.Bound
	other.RecordID = "other"
	w.Predecessor = &other
	if _, err := AppendCollection(bg, colls, ts.open, w); !errors.Is(err, recordprims.ErrSchema) {
		t.Fatalf("foreign predecessor: %v", err)
	}
	// A predecessor that is not a collection is refused.
	plain := ts.record(colls, "plain", `{"n":1}`)
	w = baseWrite("plain", "k6", mustList(t, a))
	w.Predecessor = &plain
	_, err = AppendCollection(bg, colls, ts.open, w)
	wantReason(t, err, ReasonPredecessorNotCollection)
	if n := revisions(t, colls, "run"); n != 2 {
		t.Fatalf("published: %d revisions", n)
	}
	if n := revisions(t, colls, "plain"); n != 1 {
		t.Fatalf("published over a non-collection: %d revisions", n)
	}
}

// A requested or carried complete_at_write is refused with a typed error
// before any member is read and before anything is published.
func TestAppendCollectionRefusesCompleteAtWriteBeforePublication(t *testing.T) {
	ts := newTestStore(t)
	items, colls := ts.stream("items"), ts.stream("colls")
	a := ts.record(items, "a", `{"n":1}`)
	opened := 0
	counting := func(id string) (*recordprims.Stream, error) { opened++; return ts.open(id) }

	request := baseWrite("run", "k1", mustList(t, a))
	request.Closure = ClosureCompleteAtWrite
	carried := baseWrite("run", "k2", mustList(t, a))
	carried.Collection.ClosureClaim = ClosureCompleteAtWrite
	bodies := request
	bodies.Bodies = true
	for name, w := range map[string]Write{"requested": request, "carried": carried, "with bodies": bodies} {
		r, err := AppendCollection(bg, colls, counting, w)
		var cr *ClosureRefusal
		if !errors.As(err, &cr) || !errors.Is(err, ErrClosureNotVerifiable) || cr.Requested != ClosureCompleteAtWrite {
			t.Fatalf("%s: %v", name, err)
		}
		if r.Bound != nil || r.Receipt.Outcome != "" || len(r.Observations.Members) != 0 {
			t.Fatalf("%s: result %+v", name, r)
		}
	}
	if opened != 0 {
		t.Fatalf("members read before the refusal: %d opens", opened)
	}
	if _, found, err := colls.Head("run"); err != nil || found {
		t.Fatalf("published: %v, %v", found, err)
	}
	// An unknown claim is refused too, never weakened to none.
	w := baseWrite("run", "k3", mustList(t, a))
	w.Closure = "complete"
	_, err := AppendCollection(bg, colls, counting, w)
	wantReason(t, err, ReasonShape)
	if _, found, _ := colls.Head("run"); found || opened != 0 {
		t.Fatal("published or read after an unknown claim")
	}
}

// A hold landing between the member read and the append does not stop the
// write (no closure is claimed) and does not change the observation: it
// records the cut at which the member was served, which precedes the
// acceptance, and a later read reports the hold.
func TestAppendCollectionHoldBetweenReadAndAppend(t *testing.T) {
	ts := newTestStore(t)
	items, colls := ts.stream("items"), ts.stream("colls")
	a := ts.record(items, "a", `{"n":1}`)
	b := ts.record(items, "b", `{"n":2}`)

	testHookBeforeAppend = func() { ts.hold(items, b) }
	t.Cleanup(func() { testHookBeforeAppend = nil })
	r, err := AppendCollection(bg, colls, ts.open, baseWrite("run", "k1", mustList(t, a, b)))
	testHookBeforeAppend = nil
	if err != nil || r.Bound == nil {
		t.Fatalf("append: %+v, %v", r, err)
	}
	obs := r.Observations
	if obs.Outcome != ReportOK || obs.Closure != "" || obs.Members[1].Outcome != OutcomeVerified || obs.Members[1].Cut == nil {
		t.Fatalf("observation: %+v", obs)
	}
	readCut := *obs.Members[1].Cut
	if len(obs.Cuts) != 1 || obs.Cuts[0].Stream != "items" || len(obs.Cuts[0].Cuts) != 2 {
		t.Fatalf("cut vector: %+v", obs.Cuts)
	}

	now := ts.verify(mustList(t, a, b), false)
	if now.Members[1].Outcome != OutcomeNotServed || now.Members[1].Cut == nil || *now.Members[1].Cut <= readCut {
		t.Fatalf("after hold: %+v", now.Members[1])
	}
	if now.Members[0].Outcome != OutcomeVerified || now.Reason != OutcomeNotServed {
		t.Fatalf("after hold: %+v", now)
	}
}

// An idempotent replay returns the earlier receipt without binding the new
// observations to it.
func TestAppendCollectionReplayIsNotBound(t *testing.T) {
	ts := newTestStore(t)
	items, colls := ts.stream("items"), ts.stream("colls")
	a := ts.record(items, "a", `{"n":1}`)
	w := baseWrite("run", "k1", mustList(t, a))
	r1, err := AppendCollection(bg, colls, ts.open, w)
	if err != nil || r1.Bound == nil {
		t.Fatal(r1, err)
	}
	r2, err := AppendCollection(bg, colls, ts.open, w)
	if err != nil || r2.Receipt.Pin == nil || *r2.Receipt.Pin != *r1.Bound {
		t.Fatalf("replay: %+v, %v", r2, err)
	}
	if r2.Bound != nil {
		t.Fatalf("replay bound new observations to an earlier acceptance: %+v", r2.Bound)
	}
	if len(r2.Observations.Members) != 1 || r2.Observations.Members[0].Outcome != OutcomeVerified {
		t.Fatalf("replay observations: %+v", r2.Observations)
	}
	if n := revisions(t, colls, "run"); n != 1 {
		t.Fatalf("%d revisions", n)
	}
}

// A lost reply leaves the result Pending and unbound; Reconcile pairs the
// observations with the receipt only once the store confirms the acceptance.
// A retry made after the acceptance gets the receipt but not the binding.
func TestAppendCollectionLostReplyReconciled(t *testing.T) {
	ts := newTestStore(t)
	items, colls := ts.stream("items"), ts.stream("colls")
	a := ts.record(items, "a", `{"n":1}`)

	lost := func(st *recordprims.Stream, ctx context.Context, w recordprims.Write) (recordprims.Receipt, error) {
		if _, err := st.Append(ctx, w); err != nil {
			t.Fatal(err)
		}
		return recordprims.Receipt{}, &recordprims.ErrBodyIncomplete{State: "unknown"}
	}
	testAppend = lost
	t.Cleanup(func() { testAppend = nil })
	w := baseWrite("run", "k1", mustList(t, a))
	r, err := AppendCollection(bg, colls, ts.open, w)
	testAppend = nil
	if err == nil || !r.Pending || r.Bound != nil || r.Receipt.Pin != nil {
		t.Fatalf("lost reply: %+v, %v", r, err)
	}
	if len(r.Observations.Members) != 1 || r.Observations.Members[0].Cut == nil {
		t.Fatalf("observations: %+v", r.Observations)
	}

	// A retry under the same key finds the acceptance already there: the
	// retry's own reads are not bound to it.
	retry, err := AppendCollection(bg, colls, ts.open, w)
	if err != nil || retry.Bound != nil || retry.Receipt.Pin == nil {
		t.Fatalf("retry: %+v, %v", retry, err)
	}

	// Reconcile confirms the acceptance this write made after its reads.
	if _, err := r.Reconcile(items); !errors.Is(err, recordprims.ErrSchema) {
		t.Fatalf("reconcile on another stream: %v", err)
	}
	rr, err := r.Reconcile(colls)
	if err != nil || rr.Pending || rr.Bound == nil || *rr.Bound != *retry.Receipt.Pin ||
		rr.Receipt.Outcome != recordprims.OutcomeAppended {
		t.Fatalf("reconciled: %+v, %v", rr, err)
	}
	if rr.Observations.Members[0] != r.Observations.Members[0] {
		t.Fatal("reconcile changed the observations")
	}
	// A result that is not pending is unchanged.
	if again, err := rr.Reconcile(colls); err != nil || again.Bound != rr.Bound {
		t.Fatalf("second reconcile: %+v, %v", again, err)
	}
}

// A lost reply on a write whose key already had an acceptance never binds,
// even once reconciled.
func TestAppendCollectionReconciledOlderAcceptanceIsNotBound(t *testing.T) {
	ts := newTestStore(t)
	items, colls := ts.stream("items"), ts.stream("colls")
	a := ts.record(items, "a", `{"n":1}`)
	w := baseWrite("run", "k1", mustList(t, a))
	if r, err := AppendCollection(bg, colls, ts.open, w); err != nil || r.Bound == nil {
		t.Fatal(r, err)
	}
	testAppend = func(st *recordprims.Stream, ctx context.Context, w recordprims.Write) (recordprims.Receipt, error) {
		return recordprims.Receipt{}, &recordprims.ErrBodyIncomplete{State: "unknown"}
	}
	t.Cleanup(func() { testAppend = nil })
	r, err := AppendCollection(bg, colls, ts.open, w)
	testAppend = nil
	if err == nil || !r.Pending {
		t.Fatalf("lost reply: %+v, %v", r, err)
	}
	rr, err := r.Reconcile(colls)
	if err != nil || rr.Pending || rr.Receipt.Pin == nil || rr.Bound != nil {
		t.Fatalf("reconciled older acceptance: %+v, %v", rr, err)
	}
}

// A lost reply for a write that never landed stays Pending after Reconcile.
func TestAppendCollectionReconcileNotFoundStaysPending(t *testing.T) {
	ts := newTestStore(t)
	items, colls := ts.stream("items"), ts.stream("colls")
	a := ts.record(items, "a", `{"n":1}`)
	testAppend = func(st *recordprims.Stream, ctx context.Context, w recordprims.Write) (recordprims.Receipt, error) {
		return recordprims.Receipt{}, &recordprims.ErrBodyIncomplete{State: "unknown"}
	}
	t.Cleanup(func() { testAppend = nil })
	r, err := AppendCollection(bg, colls, ts.open, baseWrite("run", "k1", mustList(t, a)))
	testAppend = nil
	if err == nil || !r.Pending {
		t.Fatal(r, err)
	}
	rr, err := r.Reconcile(colls)
	if err != nil || !rr.Pending || rr.Bound != nil || rr.Receipt.Pin != nil {
		t.Fatalf("not found: %+v, %v", rr, err)
	}
}

// Members that are not served do not stop a write without a closure claim;
// the observations report them, opaquely.
func TestAppendCollectionObservesUnservedMembers(t *testing.T) {
	ts := newTestStore(t)
	items, colls := ts.stream("items"), ts.stream("colls")
	a := ts.record(items, "a", `{"n":1}`)
	h := ts.record(items, "h", `{"n":2}`)
	ts.hold(items, h)
	absent := recordprims.Pin{Stream: "nowhere", RecordID: "a", Revision: 1, Digest: a.Digest}
	r, err := AppendCollection(bg, colls, ts.open, baseWrite("run", "k1", mustList(t, a, h, absent)))
	if err != nil || r.Bound == nil {
		t.Fatal(r, err)
	}
	want := []MemberOutcome{OutcomeVerified, OutcomeNotServed, OutcomeNotServed}
	if got := outcomes(r.Observations); strings.Join(asStrings(got), ",") != strings.Join(asStrings(want), ",") {
		t.Fatalf("outcomes %v", got)
	}
	if r.Observations.Members[2].Cut != nil {
		t.Fatal("cut recorded for a stream that was not read")
	}
}

func asStrings(o []MemberOutcome) []string {
	s := make([]string, len(o))
	for i, x := range o {
		s[i] = string(x)
	}
	return s
}
