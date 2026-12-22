package collection

import (
	"context"
	"os"
	"testing"

	"github.com/3leaps/recordprims"
)

// Another caller makes the same write (same key, same record) after this
// write starts: before its predecessor read, or after it and before the
// member reads. This write's append replays that acceptance, which is in the
// journal before some of this write's observations, so they are not bound to
// it, directly or through Reconcile. In the hold cases the member is held
// right after the other acceptance, so this write's observation differs from
// the one the other caller made.
func TestAppendCollectionConcurrentAcceptanceBeforeReadsIsNotBound(t *testing.T) {
	type where int
	const (
		beforePredecessor where = iota
		beforeMembers
	)
	for _, c := range []struct {
		name    string
		where   where
		hold    bool
		pending bool
	}{
		{"before predecessor, direct", beforePredecessor, false, false},
		{"before predecessor, direct, hold", beforePredecessor, true, false},
		{"before predecessor, pending", beforePredecessor, false, true},
		{"before predecessor, pending, hold", beforePredecessor, true, true},
		{"before members, direct", beforeMembers, false, false},
		{"before members, direct, hold", beforeMembers, true, false},
		{"before members, pending", beforeMembers, false, true},
		{"before members, pending, hold", beforeMembers, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			ts := newTestStore(t)
			items, colls := ts.stream("items"), ts.stream("colls")
			a := ts.record(items, "a", `{"n":1}`)
			r0, err := AppendCollection(bg, colls, ts.open, baseWrite("run", "k0", mustList(t, a)))
			if err != nil || r0.Bound == nil {
				t.Fatal(r0, err)
			}
			w := baseWrite("run", "k1", mustList(t, a))
			w.Predecessor = r0.Bound

			// The other caller's write, made once.
			var accepted recordprims.Receipt
			done := false
			concurrent := func() {
				if done {
					return
				}
				done = true
				savedHook, savedAppend := testHookBeforeReads, testAppend
				testHookBeforeReads, testAppend = nil, nil
				r, err := AppendCollection(bg, colls, ts.open, w)
				testHookBeforeReads, testAppend = savedHook, savedAppend
				if err != nil || r.Bound == nil || r.Receipt.Outcome != recordprims.OutcomeRevised {
					t.Fatalf("concurrent writer: %+v, %v", r, err)
				}
				accepted = r.Receipt
				if c.hold {
					ts.hold(items, a)
				}
			}
			t.Cleanup(func() { testHookBeforeReads, testAppend = nil, nil })
			open := ts.open
			if c.where == beforePredecessor {
				testHookBeforeReads = concurrent
			} else {
				// The opener runs for the member reads, after the
				// predecessor read.
				open = func(id string) (*recordprims.Stream, error) {
					concurrent()
					return ts.open(id)
				}
			}
			if c.pending {
				testAppend = func(st *recordprims.Stream, ctx context.Context, w recordprims.Write) (recordprims.Receipt, error) {
					if _, err := st.Append(ctx, w); err != nil {
						t.Fatal(err)
					}
					return indeterminate(st, ctx, w)
				}
			}
			r, err := AppendCollection(bg, colls, open, w)
			testHookBeforeReads, testAppend = nil, nil
			if !done {
				t.Fatal("concurrent writer did not run")
			}
			want := OutcomeVerified
			if c.hold {
				want = OutcomeNotServed
			}
			if r.Predecessor == nil || r.Predecessor.Outcome != OutcomeVerified {
				t.Fatalf("predecessor: %+v", r.Predecessor)
			}
			if c.where == beforePredecessor && *r.Predecessor.Cut < accepted.Seq {
				t.Fatalf("predecessor read at %d, before the acceptance at %d", *r.Predecessor.Cut, accepted.Seq)
			}
			if c.where == beforeMembers && *r.Predecessor.Cut >= accepted.Seq {
				t.Fatalf("predecessor read at %d, after the acceptance at %d", *r.Predecessor.Cut, accepted.Seq)
			}
			if m := r.Observations.Members[0]; m.Outcome != want {
				t.Fatalf("observation: %+v", m)
			}
			if c.pending {
				if err == nil || !r.Pending {
					t.Fatal(r, err)
				}
				if r, err = r.Reconcile(); err != nil || r.Pending {
					t.Fatal(r, err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if r.Receipt.Pin == nil || *r.Receipt.Pin != *accepted.Pin || r.Receipt.Seq != accepted.Seq {
				t.Fatalf("receipt %+v, want the other acceptance %+v", r.Receipt, accepted)
			}
			if r.Bound != nil {
				t.Fatal("observations bound to an acceptance made before them")
			}
			if n := revisions(t, colls, "run"); n != 2 {
				t.Fatalf("%d revisions", n)
			}
		})
	}
}

// Write.Bodies decides whether the observations read body bytes: with it, a
// member whose body file is gone is not served; without it, the record alone
// verifies.
func TestAppendCollectionBodiesOption(t *testing.T) {
	ts := newTestStore(t)
	items, colls := ts.stream("items"), ts.stream("colls")
	body := []byte("body that goes away")
	p := ts.bodyRecord(items, "b", body)
	if err := os.Remove(ts.bodyPath(body)); err != nil {
		t.Fatal(err)
	}
	for i, bodies := range []bool{false, true} {
		w := baseWrite("run"+string(rune('0'+i)), "k"+string(rune('0'+i)), mustList(t, p))
		w.Bodies = bodies
		r, err := AppendCollection(bg, colls, ts.open, w)
		if err != nil || r.Bound == nil {
			t.Fatal(r, err)
		}
		want := OutcomeVerified
		if bodies {
			want = OutcomeNotServed
		}
		if r.Observations.Bodies != bodies || r.Observations.Members[0].Outcome != want {
			t.Fatalf("bodies=%v: %+v", bodies, r.Observations)
		}
	}
}

// Only an acceptance binds: a receipt that names the built record after the
// boundary but reports any other outcome leaves the observations unbound.
func TestAppendCollectionNonAcceptanceReceiptIsNotBound(t *testing.T) {
	for _, o := range []recordprims.WriteOutcome{
		recordprims.OutcomeRevisionConflict, recordprims.OutcomeIdempotencyConflict,
		recordprims.OutcomeNoHead, recordprims.OutcomeModeViolation,
		recordprims.OutcomeBodyUnverified, recordprims.OutcomeRetiredRecord,
	} {
		t.Run(string(o), func(t *testing.T) {
			ts := newTestStore(t)
			items, colls := ts.stream("items"), ts.stream("colls")
			a := ts.record(items, "a", `{"n":1}`)
			t.Cleanup(func() { testAppend = nil })
			testAppend = func(st *recordprims.Stream, ctx context.Context, w recordprims.Write) (recordprims.Receipt, error) {
				rc, err := st.Append(ctx, w)
				rc.Outcome = o
				return rc, err
			}
			r, err := AppendCollection(bg, colls, ts.open, baseWrite("run", "k1", mustList(t, a)))
			testAppend = nil
			if err != nil || r.Receipt.Pin == nil || *r.Receipt.Pin != r.expected || r.Receipt.Seq <= *r.boundary {
				t.Fatal(r, err)
			}
			if r.Bound != nil {
				t.Fatal("bound on a receipt that is not an acceptance")
			}
		})
	}
}

// Another caller accepts the same write (same key, same record) in the window
// between a refused metadata-only batch and the per-pin fallback reads. The
// acceptance precedes the fallback observations, so they must not bind,
// directly or through Reconcile.
func TestAppendCollectionConcurrentAcceptanceBetweenRefusedBatchAndFallbackIsNotBound(t *testing.T) {
	for _, pending := range []bool{false, true} {
		name := "direct"
		if pending {
			name = "pending"
		}
		t.Run(name, func(t *testing.T) {
			ts := newTestStore(t)
			items, colls := ts.stream("items"), ts.stream("colls")
			a := ts.record(items, "a", `{"n":1}`)
			held := ts.record(items, "held", `{"n":2}`)
			ts.hold(items, held)

			w := baseWrite("run", "k-fallback", mustList(t, a, held))

			var accepted recordprims.Receipt
			fired := false
			t.Cleanup(func() { testHookBeforeFallback, testAppend = nil, nil })
			testHookBeforeFallback = func(stream string) {
				if fired || stream != "items" {
					return
				}
				fired = true
				savedHook, savedAppend := testHookBeforeFallback, testAppend
				testHookBeforeFallback, testAppend = nil, nil
				r, err := AppendCollection(bg, colls, ts.open, w)
				testHookBeforeFallback, testAppend = savedHook, savedAppend
				if err != nil || r.Bound == nil || r.Receipt.Outcome != recordprims.OutcomeAppended {
					t.Fatalf("concurrent writer: %+v, %v", r, err)
				}
				accepted = r.Receipt
			}
			if pending {
				testAppend = func(st *recordprims.Stream, ctx context.Context, wr recordprims.Write) (recordprims.Receipt, error) {
					if _, err := st.Append(ctx, wr); err != nil {
						t.Fatal(err)
					}
					return indeterminate(st, ctx, wr)
				}
			}

			r, err := AppendCollection(bg, colls, ts.open, w)
			testHookBeforeFallback, testAppend = nil, nil
			if !fired {
				t.Fatal("fallback hook did not fire")
			}
			if r.Observations.Members[0].Outcome != OutcomeVerified || r.Observations.Members[1].Outcome != OutcomeNotServed {
				t.Fatalf("unexpected fallback observations: %+v", r.Observations)
			}
			if pending {
				if err == nil || !r.Pending {
					t.Fatalf("want pending: %+v %v", r, err)
				}
				if r, err = r.Reconcile(); err != nil || r.Pending {
					t.Fatalf("reconcile: %+v %v", r, err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if r.Receipt.Pin == nil || *r.Receipt.Pin != *accepted.Pin || r.Receipt.Seq != accepted.Seq {
				t.Fatalf("receipt %+v, want concurrent acceptance %+v", r.Receipt, accepted)
			}
			if r.Bound != nil {
				t.Fatal("observations bound to an acceptance that landed before per-pin fallback reads")
			}
		})
	}
}
