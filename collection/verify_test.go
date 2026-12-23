package collection

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/3leaps/recordprims"
)

func TestVerifyRecordsEveryReadCut(t *testing.T) {
	ts := newTestStore(t)
	items, other := ts.stream("items"), ts.stream("other")
	a := ts.record(items, "a", `{"n":1}`)
	o := ts.record(other, "o", `{"n":2}`)
	b := ts.record(items, "b", `{"n":3}`)

	// Metadata-only verification batches all distinct pins on "items" into one
	// Release call at one actual cut, preserving stream encounter order in Cuts
	// and original member order in Members.
	rep := ts.verify(mustList(t, a, o, b), false)
	if rep.Outcome != ReportOK || rep.Reason != "" || rep.Closure != "" || rep.Bodies {
		t.Fatalf("report: %+v", rep)
	}
	if len(rep.Cuts) != 2 || rep.Cuts[0].Stream != "items" || rep.Cuts[1].Stream != "other" ||
		len(rep.Cuts[0].Cuts) != 1 || len(rep.Cuts[1].Cuts) != 1 {
		t.Fatalf("batched cuts: %+v", rep.Cuts)
	}
	for i, m := range rep.Members {
		if m.Index != i || m.Outcome != OutcomeVerified || m.Cut == nil {
			t.Fatalf("member %d: %+v", i, m)
		}
	}
	if *rep.Members[0].Cut != rep.Cuts[0].Cuts[0] || *rep.Members[2].Cut != rep.Cuts[0].Cuts[0] || *rep.Members[1].Cut != rep.Cuts[1].Cuts[0] {
		t.Fatalf("member cuts disagree with the cut vector: %+v", rep)
	}

	// Bodies: true stays per-pin, recording one cut per member read.
	repBodies := ts.verify(mustList(t, a, o, b), true)
	if repBodies.Outcome != ReportOK || !repBodies.Bodies {
		t.Fatalf("bodies report: %+v", repBodies)
	}
	if len(repBodies.Cuts) != 2 || repBodies.Cuts[0].Stream != "items" || repBodies.Cuts[1].Stream != "other" ||
		len(repBodies.Cuts[0].Cuts) != 2 || len(repBodies.Cuts[1].Cuts) != 1 {
		t.Fatalf("per-pin bodies cuts: %+v", repBodies.Cuts)
	}
	if *repBodies.Members[0].Cut != repBodies.Cuts[0].Cuts[0] || *repBodies.Members[2].Cut != repBodies.Cuts[0].Cuts[1] || *repBodies.Members[1].Cut != repBodies.Cuts[1].Cuts[0] {
		t.Fatalf("bodies member cuts disagree with the cut vector: %+v", repBodies)
	}
}

// Held, retired, absent and wrong-digest pins are one outcome. On one stream
// at one cut their observations differ only in index and pin, and neither the
// report nor its text says why a member was not served or carries its bytes.
func TestVerifyNotServedIsOpaque(t *testing.T) {
	ts := newTestStore(t)
	items := ts.stream("items")
	const secret = "protected-marker-7f3a"
	served := ts.record(items, "served", `{"s":"`+secret+`"}`)
	held := ts.record(items, "held", `{"s":"`+secret+`"}`)
	retired := ts.record(items, "retired", `{"s":"`+secret+`"}`)
	heldBody := ts.bodyRecord(items, "held-body", []byte(secret+"-body"))
	ts.hold(items, held)
	ts.hold(items, heldBody)
	ts.retire(items, "retired")
	wrong := served
	wrong.Digest = held.Digest
	absentRev := served
	absentRev.Revision = 2
	absentRec := served
	absentRec.RecordID = "never-written"

	denied := []recordprims.Pin{held, retired, heldBody, wrong, absentRev, absentRec}
	for _, bodies := range []bool{false, true} {
		rep := ts.verify(mustList(t, denied...), bodies)
		if rep.Outcome != ReportRefuse || rep.Reason != OutcomeNotServed {
			t.Fatalf("bodies=%v: %+v", bodies, rep)
		}
		first := rep.Members[0]
		for i, m := range rep.Members {
			if m.Outcome != OutcomeNotServed || m.Cut == nil || *m.Cut != *first.Cut {
				t.Fatalf("bodies=%v member %d: %+v", bodies, i, m)
			}
			m.Index, m.Pin, first.Index, first.Pin = 0, recordprims.Pin{}, 0, recordprims.Pin{}
			if !reflect.DeepEqual(m, first) {
				t.Fatalf("bodies=%v: member %d differs beyond its pin: %+v vs %+v", bodies, i, m, first)
			}
		}
		raw, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.ToLower(string(raw))
		// Drop the pins, which name record ids chosen by this test.
		for _, p := range denied {
			text = strings.ReplaceAll(text, strings.ToLower(p.RecordID), "")
			text = strings.ReplaceAll(text, p.Digest, "")
		}
		for _, word := range []string{secret, "held", "hold", "retire", "absent", "missing", "tombstone", "protect", "mismatch", "unresolved", "restricted", "body_"} {
			if strings.Contains(text, word) {
				t.Errorf("bodies=%v: report mentions %q: %s", bodies, word, raw)
			}
		}
	}

	// An absent stream is not served either, with no cut since nothing was
	// read.
	nowhere := served
	nowhere.Stream = "nowhere"
	rep := ts.verify(mustList(t, nowhere), true)
	if rep.Members[0].Outcome != OutcomeNotServed || rep.Members[0].Cut != nil || rep.Reason != OutcomeNotServed {
		t.Fatalf("absent stream: %+v", rep)
	}
}

// fakeReader serves scripted reads: frames are delivered to the sink and the
// result returned as given.
type fakeReader struct {
	reads map[recordprims.Pin]fakeRead
}

type fakeFrame struct {
	header recordprims.FrameHeader
	data   []byte
}

type fakeRead struct {
	result recordprims.ServedRead
	frames []fakeFrame
}

func (f *fakeReader) ReadServed(ctx context.Context, pin recordprims.Pin, _ recordprims.UseClosure, sink recordprims.ReleaseSink) (recordprims.ServedRead, error) {
	r, ok := f.reads[pin]
	if !ok {
		cut := uint64(9)
		return recordprims.ServedRead{Outcome: recordprims.ServedReadNotServed, Cut: &cut}, nil
	}
	for _, fr := range r.frames {
		if err := sink.Frame(ctx, fr.header, bytes.NewReader(fr.data)); err != nil {
			return r.result, recordprims.ErrSink
		}
	}
	return r.result, nil
}

func fakeOpen(f *fakeReader) openReader {
	return func(string) (servedReader, error) { return f, nil }
}

// served builds a fully delivered read of rec (and body, when non-nil) for
// pin. The record frame announces len(rec); the body frame len(body).
func served(pin recordprims.Pin, rec []byte, body []byte) fakeRead {
	cut := uint64(7)
	r := fakeRead{result: recordprims.ServedRead{Outcome: recordprims.ServedReadServed, Cut: &cut, Delivery: recordprims.ReleaseReleased}}
	r.frames = append(r.frames, fakeFrame{recordprims.FrameHeader{Index: 0, Pin: pin, Kind: recordprims.FrameKindRecord, Length: int64(len(rec)), Digest: pin.Digest}, rec})
	if body != nil {
		r.frames = append(r.frames, fakeFrame{recordprims.FrameHeader{Index: 1, Pin: pin, Kind: recordprims.FrameKindBody, Length: int64(len(body)), Digest: sha(body)}, body})
	}
	r.result.Frames = len(r.frames)
	r.result.FramesCompleted = len(r.frames)
	return r
}

func fakeRecord(body []byte) []byte {
	if body == nil {
		return []byte(`{"payload":{"n":1},"record_id":"r","revision":1,"stream":"s","v":1}`)
	}
	b, _ := json.Marshal(map[string]any{"v": 1, "stream": "s", "record_id": "r", "revision": 1,
		"body": map[string]any{"digest": sha(body), "length": len(body), "media_type": "text/plain"}})
	return b
}

func fakePin(id string, rec []byte) recordprims.Pin {
	return recordprims.Pin{Stream: "s", RecordID: id, Revision: 1, Digest: sha(rec)}
}

// Integrity outcomes decide the report ahead of not_served, whatever the
// member order.
func TestVerifyIntegrityPrecedesAvailability(t *testing.T) {
	rec := fakeRecord(nil)
	good := fakePin("good", rec)
	mismatch := fakePin("mismatch", []byte("other bytes"))
	unserved := fakePin("unserved", rec)
	body := []byte("body bytes")
	brec := fakeRecord(body)
	bodyPin := fakePin("body", brec)
	f := &fakeReader{reads: map[recordprims.Pin]fakeRead{
		good:     served(good, rec, nil),
		mismatch: served(mismatch, rec, nil),
		bodyPin:  served(bodyPin, brec, []byte("BODY BYTES")),
	}}
	for _, c := range []struct {
		pins   []recordprims.Pin
		bodies bool
		reason MemberOutcome
	}{
		{[]recordprims.Pin{unserved, mismatch}, false, OutcomeMemberDigestMismatch},
		{[]recordprims.Pin{mismatch, unserved}, false, OutcomeMemberDigestMismatch},
		{[]recordprims.Pin{unserved, good, bodyPin}, true, OutcomeBodyDigestMismatch},
		{[]recordprims.Pin{bodyPin, unserved}, true, OutcomeBodyDigestMismatch},
		{[]recordprims.Pin{unserved, bodyPin, mismatch}, true, OutcomeBodyDigestMismatch},
		{[]recordprims.Pin{unserved, mismatch, bodyPin}, true, OutcomeMemberDigestMismatch},
		{[]recordprims.Pin{good, unserved}, false, OutcomeNotServed},
	} {
		rep, err := verify(bg, fakeOpen(f), mustList(t, c.pins...), c.bodies)
		if err != nil || rep.Outcome != ReportRefuse || rep.Reason != c.reason {
			t.Fatalf("%v: %+v, %v", c.pins, rep, err)
		}
	}
	// Without Bodies the body frame is not required, so the body-backed
	// member verifies on its record.
	rep, err := verify(bg, fakeOpen(f), mustList(t, good, bodyPin), false)
	if err != nil || rep.Outcome != ReportOK {
		t.Fatalf("metadata: %+v, %v", rep, err)
	}
}

// With Bodies, a member verifies only when every required frame was delivered
// in full and the body matches the record's declared digest and length.
func TestVerifyBodiesRequireCompleteDelivery(t *testing.T) {
	body := []byte("the body bytes")
	rec := fakeRecord(body)
	p := fakePin("b", rec)
	full := served(p, rec, body)

	partial := served(p, rec, body)
	partial.frames = partial.frames[:1]
	partial.result.Delivery = recordprims.ReleasePartial
	partial.result.FramesCompleted = 1

	noBodyFrame := served(p, rec, body)
	noBodyFrame.frames = noBodyFrame.frames[:1]

	short := served(p, rec, body)
	short.frames[1].data = body[:5] // the frame announces more than it delivers

	shortDeclared := served(p, rec, body[:5]) // a whole frame, shorter than declared

	shortRecord := served(p, rec, body)
	shortRecord.frames[0].data = rec[:10]

	uncertain := served(p, rec, body)
	uncertain.result.Delivery = recordprims.ReleaseUncertain
	uncertain.result.FramesCompleted = 1

	// The record declares the body's digest but another length.
	lenRec, _ := json.Marshal(map[string]any{"v": 1, "stream": "s", "record_id": "r", "revision": 1,
		"body": map[string]any{"digest": sha(body), "length": len(body) + 1, "media_type": "text/plain"}})
	wrongLenPin := fakePin("len", lenRec)
	wrongLen := served(wrongLenPin, lenRec, body)

	for name, c := range map[string]struct {
		read fakeRead
		want MemberOutcome
	}{
		"full":          {full, OutcomeVerified},
		"partial":       {partial, OutcomeIncomplete},
		"no body frame": {noBodyFrame, OutcomeIncomplete},
		"short frame":   {short, OutcomeIncomplete},
		"short body":    {shortDeclared, OutcomeBodyDigestMismatch},
		"short record":  {shortRecord, OutcomeIncomplete},
		"not completed": {uncertain, OutcomeIncomplete},
		"wrong length":  {wrongLen, OutcomeBodyDigestMismatch},
	} {
		if name == "wrong length" {
			p = wrongLenPin
		} else {
			p = fakePin("b", rec)
		}
		f := &fakeReader{reads: map[recordprims.Pin]fakeRead{p: c.read}}
		rep, err := verify(bg, fakeOpen(f), mustList(t, p), true)
		if err != nil || rep.Members[0].Outcome != c.want {
			t.Fatalf("%s: %+v, %v", name, rep, err)
		}
		if c.want == OutcomeIncomplete && rep.Outcome != ReportIncomplete {
			t.Fatalf("%s: report %+v", name, rep)
		}
	}
}

type cancelReader struct{ cancel context.CancelFunc }

func (c cancelReader) ReadServed(ctx context.Context, _ recordprims.Pin, _ recordprims.UseClosure, _ recordprims.ReleaseSink) (recordprims.ServedRead, error) {
	c.cancel()
	return recordprims.ServedRead{}, ctx.Err()
}

// A read cut off before the store decided is incomplete, not not_served.
func TestVerifyCancelledBeforeDecisionIsIncomplete(t *testing.T) {
	ctx, cancel := context.WithCancel(bg)
	defer cancel()
	r := cancelReader{cancel}
	rep, err := verify(ctx, func(string) (servedReader, error) { return r, nil }, mustList(t, pA, pB), false)
	if !errors.Is(err, context.Canceled) || rep.Outcome != ReportIncomplete ||
		!reflect.DeepEqual(outcomes(rep), []MemberOutcome{OutcomeIncomplete, OutcomeIncomplete}) {
		t.Fatalf("%+v, %v", rep, err)
	}
}

// Against a real store, with Bodies, a body the store cannot deliver is not
// served even though the record is served metadata-only; a delivery cut short
// between the record frame and the body frame is incomplete.
func TestVerifyBodiesAgainstStore(t *testing.T) {
	ts := newTestStore(t)
	items := ts.stream("items")
	gone, tampered, kept := []byte("body that goes away"), []byte("body that is altered"), []byte("body that stays")
	pg := ts.bodyRecord(items, "gone", gone)
	pt := ts.bodyRecord(items, "tampered", tampered)
	pk := ts.bodyRecord(items, "kept", kept)
	c := mustList(t, pg, pt, pk)
	if rep := ts.verify(c, true); rep.Outcome != ReportOK {
		t.Fatalf("before: %+v", rep)
	}
	if err := os.Remove(ts.bodyPath(gone)); err != nil {
		t.Fatal(err)
	}
	alter := ts.bodyPath(tampered)
	if err := os.WriteFile(alter, []byte("BODY THAT IS ALTERED"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := ts.verify(c, true)
	if got := outcomes(rep); !reflect.DeepEqual(got, []MemberOutcome{OutcomeNotServed, OutcomeNotServed, OutcomeVerified}) {
		t.Fatalf("bodies: %v", got)
	}
	if rep := ts.verify(c, false); rep.Outcome != ReportOK {
		t.Fatalf("metadata-only: %+v", rep)
	}

	// Cancel after the record frame of the first member: the store stops
	// between frames and the member is incomplete, the rest unread.
	ctx, cancel := context.WithCancel(bg)
	defer cancel()
	testHookFrame = func(h recordprims.FrameHeader) {
		if h.Kind == recordprims.FrameKindRecord {
			cancel()
		}
	}
	t.Cleanup(func() { testHookFrame = nil })
	rep, err := Verify(ctx, ts.open, mustList(t, pk, pg), VerifyOptions{Bodies: true})
	testHookFrame = nil
	if !errors.Is(err, context.Canceled) || rep.Outcome != ReportIncomplete ||
		!reflect.DeepEqual(outcomes(rep), []MemberOutcome{OutcomeIncomplete, OutcomeIncomplete}) || rep.Members[1].Cut != nil {
		t.Fatalf("cancelled: %+v, %v", rep, err)
	}
}

// Verification is a current read: after a collection is written, later
// holds, releases, retirement and body loss change what Verify reports.
func TestVerifyAfterRetentionAndHoldChanges(t *testing.T) {
	ts := newTestStore(t)
	items, colls := ts.stream("items"), ts.stream("colls")
	a := ts.record(items, "a", `{"n":1}`)
	b := ts.record(items, "b", `{"n":2}`)
	body := []byte("retained body")
	pb := ts.bodyRecord(items, "with-body", body)
	c := mustList(t, a, b, pb)
	w := baseWrite("run", "k1", c)
	w.Bodies = true
	r, err := AppendCollection(bg, colls, ts.open, w)
	if err != nil || r.Bound == nil || r.Observations.Outcome != ReportOK {
		t.Fatalf("append: %+v, %v", r, err)
	}

	seq := ts.hold(items, a)
	if got := outcomes(ts.verify(c, false)); !reflect.DeepEqual(got, []MemberOutcome{OutcomeNotServed, OutcomeVerified, OutcomeVerified}) {
		t.Fatalf("held: %v", got)
	}
	ts.release(items, a, seq)
	if rep := ts.verify(c, true); rep.Outcome != ReportOK {
		t.Fatalf("released: %+v", rep)
	}
	ts.retire(items, "b")
	if got := outcomes(ts.verify(c, false)); !reflect.DeepEqual(got, []MemberOutcome{OutcomeVerified, OutcomeNotServed, OutcomeVerified}) {
		t.Fatalf("retired: %v", got)
	}
	if err := os.Remove(ts.bodyPath(body)); err != nil {
		t.Fatal(err)
	}
	if got := outcomes(ts.verify(c, true)); !reflect.DeepEqual(got, []MemberOutcome{OutcomeVerified, OutcomeNotServed, OutcomeNotServed}) {
		t.Fatalf("body lost: %v", got)
	}
	// The write's observations are unchanged evidence of the earlier cuts.
	if r.Observations.Outcome != ReportOK {
		t.Fatal("observations changed")
	}
	// The collection record itself is still served.
	if rep := ts.verify(mustList(t, *r.Bound), false); rep.Outcome != ReportOK {
		t.Fatalf("collection record: %+v", rep)
	}
}

func TestVerifyCompleteAtWriteIsUnproven(t *testing.T) {
	ts := newTestStore(t)
	items := ts.stream("items")
	a := ts.record(items, "a", `{"n":1}`)
	c := mustList(t, a)
	c.ClosureClaim = ClosureCompleteAtWrite
	rep := ts.verify(c, true)
	if rep.Outcome != ReportOK || rep.Closure != ClosureUnproven {
		t.Fatalf("%+v", rep)
	}
}

func TestVerifyRefusesInvalidCollection(t *testing.T) {
	c := Collection{Kind: KindSet, Members: []Member{{Pin: pB}, {Pin: pA}}}
	_, err := Verify(bg, func(string) (*recordprims.Stream, error) {
		t.Fatal("opened a stream for an invalid collection")
		return nil, nil
	}, c, VerifyOptions{})
	wantReason(t, err, ReasonSetNotCanonical)
}

// A store failure other than an absent stream is returned, not reported as
// not_served.
func TestVerifyReturnsOpenerFailure(t *testing.T) {
	boom := errors.New("boom")
	_, err := Verify(bg, func(string) (*recordprims.Stream, error) { return nil, boom }, mustList(t, pA), VerifyOptions{})
	if !errors.Is(err, boom) {
		t.Fatalf("%v", err)
	}
}

func TestCheckCoverage(t *testing.T) {
	c := mustList(t, pA, pB)
	ev := func(p recordprims.Pin) EventRef {
		return EventRef{Stream: p.Stream, RecordID: p.RecordID, Revision: p.Revision}
	}
	if got := CheckCoverage(c, []EventRef{ev(pA), ev(pB)}); got != CoverageUnproven {
		t.Fatal(got)
	}
	if got := CheckCoverage(c, nil); got != CoverageUnproven {
		t.Fatal(got)
	}
	if got := CheckCoverage(c, []EventRef{ev(pA), ev(pC)}); got != CoverageIncomplete {
		t.Fatal(got)
	}
}

var _ io.Reader = (*bytes.Reader)(nil)
