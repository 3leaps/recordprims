package collection

import (
	"context"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/3leaps/recordprims"
)

// testClock is a settable store clock.
type testClock struct{ t time.Time }

func (c *testClock) Now() time.Time { return c.t }

// newClockedStore is newTestStore with an injected clock and idempotency
// window.
func newClockedStore(t *testing.T, clk *testClock, window time.Duration) *testStore {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	fs := recordprims.FSOptions{AllowOverlay: true, AllowTmpfs: true}
	if err := recordprims.Init(dir, recordprims.InitOptions{FS: fs, Clock: clk, IdempotencyWindow: window}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	s, err := recordprims.Open(dir, recordprims.OpenOptions{FS: fs, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return &testStore{t: t, dir: dir, s: s, open: ExistingStreams(s)}
}

func indeterminate(*recordprims.Stream, context.Context, recordprims.Write) (recordprims.Receipt, error) {
	return recordprims.Receipt{}, &recordprims.ErrBodyIncomplete{State: "unknown"}
}

// An earlier acceptance whose key has left the idempotency window when the
// write reads, and is live again when it appends because the clock moved
// back, is still older than the write's boundary: neither the direct receipt
// nor a reconciled one binds the new observations.
func TestAppendCollectionClockRollbackIsNotBound(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	clk := &testClock{t: t0}
	ts := newClockedStore(t, clk, time.Hour)
	items, colls := ts.stream("items"), ts.stream("colls")
	a := ts.record(items, "a", `{"n":1}`)
	w := baseWrite("run", "k1", mustList(t, a))
	r1, err := AppendCollection(bg, colls, ts.open, w)
	if err != nil || r1.Bound == nil {
		t.Fatal(r1, err)
	}

	// Past the window, a reconciliation does not find the key.
	clk.t = t0.Add(2 * time.Hour)
	if rc, err := colls.Reconcile("k1", clk.t); err != nil || rc.Result == "found" {
		t.Fatalf("key still live: %+v, %v", rc, err)
	}
	testHookBeforeAppend = func() { clk.t = t0.Add(30 * time.Minute) }
	t.Cleanup(func() { testHookBeforeAppend = nil })
	r2, err := AppendCollection(bg, colls, ts.open, w)
	testHookBeforeAppend = nil
	if err != nil || r2.Receipt.Pin == nil || *r2.Receipt.Pin != *r1.Bound || r2.Receipt.Seq != r1.Receipt.Seq {
		t.Fatalf("rolled-back replay: %+v, %v", r2, err)
	}
	if r2.Bound != nil {
		t.Fatal("rolled-back replay bound new observations to the earlier acceptance")
	}
	if n := revisions(t, colls, "run"); n != 1 {
		t.Fatalf("%d revisions", n)
	}

	// The same through a pending result: the write deduplicates, its reply is
	// lost, and reconciliation finds the earlier acceptance.
	clk.t = t0.Add(2 * time.Hour)
	testHookBeforeAppend = func() { clk.t = t0.Add(40 * time.Minute) }
	testAppend = func(st *recordprims.Stream, ctx context.Context, w recordprims.Write) (recordprims.Receipt, error) {
		if _, err := st.Append(ctx, w); err != nil {
			t.Fatal(err)
		}
		return indeterminate(st, ctx, w)
	}
	t.Cleanup(func() { testAppend = nil })
	r3, err := AppendCollection(bg, colls, ts.open, w)
	testAppend, testHookBeforeAppend = nil, nil
	if err == nil || !r3.Pending {
		t.Fatal(r3, err)
	}
	rr, err := r3.Reconcile()
	if err != nil || rr.Pending || rr.Receipt.Pin == nil || *rr.Receipt.Pin != *r1.Bound || rr.Bound != nil {
		t.Fatalf("reconciled rolled-back replay: %+v, %v", rr, err)
	}
}

// Reconcile runs on the stream handle the write was made on: an acceptance
// of the same record under the same key in another store never resolves it.
func TestAppendCollectionReconcileStaysOnOriginalStore(t *testing.T) {
	storeA, storeB := newTestStore(t), newTestStore(t)
	itemsA, collsA := storeA.stream("items"), storeA.stream("colls")
	itemsB, collsB := storeB.stream("items"), storeB.stream("colls")
	a := storeA.record(itemsA, "a", `{"n":1}`)
	if b := storeB.record(itemsB, "a", `{"n":1}`); b != a {
		t.Fatalf("fixture pins differ: %+v %+v", a, b)
	}
	w := baseWrite("run", "k1", mustList(t, a))
	rA, err := AppendCollection(bg, collsA, storeA.open, w)
	if err != nil || rA.Bound == nil {
		t.Fatal(rA, err)
	}
	testAppend = indeterminate
	t.Cleanup(func() { testAppend = nil })
	rB, err := AppendCollection(bg, collsB, storeB.open, w)
	testAppend = nil
	if err == nil || !rB.Pending || rB.expected != *rA.Bound {
		t.Fatal(rB, err)
	}
	rr, err := rB.Reconcile()
	if err != nil || !rr.Pending || rr.Bound != nil || rr.Receipt.Pin != nil {
		t.Fatalf("reconciled against another store: %+v, %v", rr, err)
	}
	if _, found, _ := collsB.Head("run"); found {
		t.Fatal("write landed in B")
	}
}

// A write whose reply is lost and which never landed is not bound to a
// different record accepted later under the same key.
func TestAppendCollectionReconcileDifferentRecordIsNotBound(t *testing.T) {
	ts := newTestStore(t)
	items, colls := ts.stream("items"), ts.stream("colls")
	a := ts.record(items, "a", `{"n":1}`)
	b := ts.record(items, "b", `{"n":2}`)
	testAppend = indeterminate
	t.Cleanup(func() { testAppend = nil })
	r, err := AppendCollection(bg, colls, ts.open, baseWrite("run", "k1", mustList(t, a)))
	testAppend = nil
	if err == nil || !r.Pending {
		t.Fatal(r, err)
	}
	other, err := AppendCollection(bg, colls, ts.open, baseWrite("run", "k1", mustList(t, a, b)))
	if err != nil || other.Bound == nil {
		t.Fatal(other, err)
	}
	if other.Receipt.Seq <= *r.boundary {
		t.Fatal("fixture: the other acceptance must follow the write's boundary")
	}
	rr, err := r.Reconcile()
	if err != nil || rr.Pending || rr.Receipt.Pin == nil || *rr.Receipt.Pin != *other.Bound || rr.Bound != nil {
		t.Fatalf("reconciled a different record: %+v, %v", rr, err)
	}
}

// advancingReader appends a record to the stream after every member read, so
// each read sees a later cut.
type advancingReader struct {
	ts *testStore
	st *recordprims.Stream
	n  int
}

func (a *advancingReader) ReadServed(ctx context.Context, pin recordprims.Pin, cl recordprims.UseClosure, sink recordprims.ReleaseSink) (recordprims.ServedRead, error) {
	sr, err := a.st.ReadServed(ctx, pin, cl, sink)
	a.n++
	a.ts.record(a.st, "filler-"+string(rune('a'+a.n)), `{"n":0}`)
	return sr, err
}

func TestVerifyRecordsAdvancingCuts(t *testing.T) {
	ts := newTestStore(t)
	items := ts.stream("items")
	a := ts.record(items, "a", `{"n":1}`)
	b := ts.record(items, "b", `{"n":2}`)
	r := &advancingReader{ts: ts, st: items}
	rep, err := verify(bg, func(string) (servedReader, error) { return r, nil }, mustList(t, a, b), false)
	if err != nil || rep.Outcome != ReportOK {
		t.Fatalf("%+v, %v", rep, err)
	}
	first := *rep.Members[0].Cut
	if *rep.Members[1].Cut != first+1 {
		t.Fatalf("member cuts %d, %d", first, *rep.Members[1].Cut)
	}
	if !reflect.DeepEqual(rep.Cuts, []StreamCuts{{Stream: "items", Cuts: []uint64{first, first + 1}}}) {
		t.Fatalf("cut list %+v", rep.Cuts)
	}
}
