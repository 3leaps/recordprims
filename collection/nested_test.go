package collection_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/3leaps/recordprims"
	"github.com/3leaps/recordprims/collection"
)

// nestedOptions configures the reference two-level traversal below.
type nestedOptions struct {
	Bodies     bool
	LeafBudget int // 0 means unbounded; >0 caps leaf observations across children
	AfterChild func(childIndex int)
}

type childResult struct {
	Index   int
	Pin     recordprims.Pin
	Outcome collection.ReportOutcome
	Reason  collection.MemberOutcome
	Report  *collection.Report
}

type nestedReport struct {
	Outcome         collection.ReportOutcome
	Reason          collection.MemberOutcome
	Children        []childResult
	LogicalLeaves   int
	LeavesChecked   int
	DistinctLeaves  int
	DuplicateLeaves int
}

const maxChildRecordBytes = collection.MaxPayloadBytes + (64 << 10)

type singleRecordSink struct {
	pin       recordprims.Pin
	seen      bool
	complete  bool
	tooLarge  bool
	raw       []byte
	digest    string
	announced int64
}

func (s *singleRecordSink) Frame(_ context.Context, h recordprims.FrameHeader, r io.Reader) error {
	if h.Pin != s.pin || h.Kind != recordprims.FrameKindRecord {
		return nil
	}
	s.seen = true
	s.announced = h.Length
	if h.Length < 0 {
		return errors.New("negative frame length")
	}
	if h.Length > maxChildRecordBytes {
		s.tooLarge = true
		return errors.New("child record exceeds size limit")
	}
	b, err := io.ReadAll(io.LimitReader(r, maxChildRecordBytes+1))
	if err != nil {
		return err
	}
	if int64(len(b)) > maxChildRecordBytes {
		s.tooLarge = true
		return errors.New("child record exceeds size limit")
	}
	if int64(len(b)) != h.Length {
		return nil
	}
	sum := sha256.Sum256(b)
	s.raw = b
	s.digest = "sha256:" + hex.EncodeToString(sum[:])
	s.complete = true
	return nil
}

// classifyChildRead applies collection.Verify's precedence to a child record
// read: served check, frame completeness, digest check before delivery status,
// then delivery completeness.
func classifyChildRead(pin recordprims.Pin, sr recordprims.ServedRead, sink *singleRecordSink) (collection.ReportOutcome, collection.MemberOutcome) {
	if sr.Outcome != recordprims.ServedReadServed {
		return collection.ReportRefuse, collection.OutcomeNotServed
	}
	if !sink.seen || !sink.complete {
		return collection.ReportIncomplete, ""
	}
	if sink.digest != pin.Digest {
		return collection.ReportRefuse, collection.OutcomeMemberDigestMismatch
	}
	if sr.Delivery != recordprims.ReleaseReleased || sr.FramesCompleted != sr.Frames {
		return collection.ReportIncomplete, ""
	}
	return collection.ReportOK, ""
}

// verifyNested performs a declared two-level serving-mode traversal over a
// parent collection whose members are child collection records, using only the
// exported recordprims and collection APIs.
func verifyNested(ctx context.Context, open collection.StreamOpener, parent collection.Collection, opts nestedOptions) (nestedReport, error) {
	if _, err := parent.Payload(); err != nil {
		return nestedReport{}, err
	}
	rep := nestedReport{
		Children: make([]childResult, len(parent.Members)),
	}
	for i, m := range parent.Members {
		rep.Children[i] = childResult{
			Index:   i,
			Pin:     m.Pin,
			Outcome: collection.ReportIncomplete,
		}
	}

	streams := map[string]*recordprims.Stream{}
	seenLeaf := map[recordprims.Pin]int{}
	budgetRemaining := opts.LeafBudget
	budgetHit := false
	var stopErr error

	for i, m := range parent.Members {
		if err := ctx.Err(); err != nil {
			stopErr = err
			break
		}
		if opts.LeafBudget > 0 && budgetRemaining <= 0 {
			budgetHit = true
			break
		}

		st, ok := streams[m.Pin.Stream]
		if !ok {
			var err error
			st, err = open(m.Pin.Stream)
			if err != nil {
				if errors.Is(err, recordprims.ErrStreamNotFound) || errors.Is(err, recordprims.ErrSchema) {
					st = nil
				} else {
					rep.finish(budgetHit)
					return rep, err
				}
			}
			streams[m.Pin.Stream] = st
		}
		if st == nil {
			rep.Children[i].Outcome = collection.ReportRefuse
			rep.Children[i].Reason = collection.OutcomeNotServed
			continue
		}

		sink := &singleRecordSink{pin: m.Pin}
		sr, err := st.ReadServed(ctx, m.Pin, recordprims.ClosureMetadataOnly, sink)
		if err != nil && !errors.Is(err, recordprims.ErrSink) {
			if cerr := ctx.Err(); cerr != nil {
				if sr.Outcome != "" {
					outcome, reason := classifyChildRead(m.Pin, sr, sink)
					rep.Children[i].Outcome = outcome
					rep.Children[i].Reason = reason
				}
				stopErr = cerr
				break
			}
			rep.finish(budgetHit)
			return rep, err
		}
		if sink.tooLarge {
			rep.finish(budgetHit)
			return rep, fmt.Errorf("child %d exceeds record size limit", i)
		}
		childOutcome, childReason := classifyChildRead(m.Pin, sr, sink)
		if childOutcome != collection.ReportOK {
			rep.Children[i].Outcome = childOutcome
			rep.Children[i].Reason = childReason
			continue
		}

		var env struct {
			PayloadContract string          `json:"payload_contract"`
			Payload         json.RawMessage `json:"payload"`
		}
		if err := json.Unmarshal(sink.raw, &env); err != nil {
			rep.finish(budgetHit)
			return rep, fmt.Errorf("child %d envelope: %w", i, err)
		}
		if env.PayloadContract != collection.PayloadContract {
			rep.finish(budgetHit)
			return rep, fmt.Errorf("child %d payload_contract %q is not %q", i, env.PayloadContract, collection.PayloadContract)
		}
		child, err := collection.Parse(env.Payload)
		if err != nil {
			rep.finish(budgetHit)
			return rep, fmt.Errorf("child %d payload: %w", i, err)
		}

		toVerify := child
		childTruncated := false
		if opts.LeafBudget > 0 && len(child.Members) > budgetRemaining {
			pins := make([]recordprims.Pin, budgetRemaining)
			for j := range pins {
				pins[j] = child.Members[j].Pin
			}
			var lerr error
			toVerify, lerr = collection.NewList(pins, true)
			if lerr != nil {
				rep.finish(budgetHit)
				return rep, lerr
			}
			toVerify.ClosureClaim = child.ClosureClaim
			childTruncated = true
			budgetHit = true
		}

		rep.LogicalLeaves += len(child.Members)
		for _, leaf := range toVerify.Members {
			if seenLeaf[leaf.Pin] > 0 {
				rep.DuplicateLeaves++
			}
			seenLeaf[leaf.Pin]++
		}
		rep.DistinctLeaves = len(seenLeaf)

		childRep, verr := collection.Verify(ctx, open, toVerify, collection.VerifyOptions{Bodies: opts.Bodies})
		for _, obs := range childRep.Members {
			if obs.Outcome != collection.OutcomeIncomplete {
				rep.LeavesChecked++
			}
		}
		if opts.LeafBudget > 0 {
			budgetRemaining -= len(toVerify.Members)
		}

		cr := childResult{
			Index:   i,
			Pin:     m.Pin,
			Outcome: childRep.Outcome,
			Reason:  childRep.Reason,
			Report:  &childRep,
		}
		if childTruncated && cr.Outcome == collection.ReportOK {
			cr.Outcome = collection.ReportIncomplete
		}
		rep.Children[i] = cr

		if verr != nil {
			if cerr := ctx.Err(); cerr != nil {
				stopErr = cerr
				break
			}
			rep.finish(budgetHit)
			return rep, verr
		}
		if childTruncated {
			break
		}
		if opts.AfterChild != nil {
			opts.AfterChild(i)
		}
	}

	if stopErr == nil {
		stopErr = ctx.Err()
	}
	rep.finish(budgetHit)
	return rep, stopErr
}

func (r *nestedReport) finish(budgetHit bool) {
	r.Outcome, r.Reason = collection.ReportOK, ""
	notServed := false
	incomplete := budgetHit
	for _, ch := range r.Children {
		if ch.Outcome == collection.ReportRefuse && (ch.Reason == collection.OutcomeMemberDigestMismatch || ch.Reason == collection.OutcomeBodyDigestMismatch) {
			r.Outcome, r.Reason = collection.ReportRefuse, ch.Reason
			return
		}
		if ch.Outcome == collection.ReportRefuse && ch.Reason == collection.OutcomeNotServed {
			notServed = true
		}
		if ch.Outcome == collection.ReportIncomplete {
			incomplete = true
		}
	}
	switch {
	case notServed:
		r.Outcome, r.Reason = collection.ReportRefuse, collection.OutcomeNotServed
	case incomplete:
		r.Outcome = collection.ReportIncomplete
	}
}

type nestedFixture struct {
	t    *testing.T
	s    *recordprims.Store
	open collection.StreamOpener
	n    int
}

func isReason(err error, want string) bool {
	var ce *collection.Error
	return errors.As(err, &ce) && ce.Reason == want
}

func newNestedFixture(t *testing.T) *nestedFixture {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	fs := recordprims.FSOptions{AllowOverlay: true, AllowTmpfs: true}
	if err := recordprims.Init(dir, recordprims.InitOptions{FS: fs}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	s, err := recordprims.Open(dir, recordprims.OpenOptions{FS: fs})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return &nestedFixture{t: t, s: s, open: collection.ExistingStreams(s)}
}

func (f *nestedFixture) stream(id string) *recordprims.Stream {
	f.t.Helper()
	st, err := f.s.OpenStream(id, recordprims.ModeRevisioned)
	if err != nil {
		f.t.Fatal(err)
	}
	return st
}

func (f *nestedFixture) key(prefix string) string {
	f.n++
	return fmt.Sprintf("%s-%d", prefix, f.n)
}

func (f *nestedFixture) record(st *recordprims.Stream, id, payload string) recordprims.Pin {
	f.t.Helper()
	raw := fmt.Sprintf(
		`{"v":1,"stream":%q,"record_id":%q,"revision":1,"payload_contract":"contract: example/v0","payload":%s,"provenance":{"actor_kind":"process","actor":"test"},"classification":{"retention":"standard","sensitivity":"0-public"}}`,
		st.ID(), id, payload)
	rc, err := st.Append(context.Background(), recordprims.Write{
		Record:         json.RawMessage(raw),
		IdempotencyKey: f.key("rec"),
	})
	if err != nil || rc.Pin == nil {
		f.t.Fatalf("append %s: %+v, %v", id, rc, err)
	}
	return *rc.Pin
}

func (f *nestedFixture) bodyRecord(st *recordprims.Stream, id string, body []byte) recordprims.Pin {
	f.t.Helper()
	ref, lease, err := f.s.PutBody(context.Background(), bytes.NewReader(body), "text/plain")
	if err != nil {
		f.t.Fatal(err)
	}
	raw := fmt.Sprintf(
		`{"v":1,"stream":%q,"record_id":%q,"revision":1,"payload_contract":"contract: example/v0","body":{"digest":%q,"length":%d,"media_type":"text/plain"},"provenance":{"actor_kind":"process","actor":"test"},"classification":{"retention":"standard","sensitivity":"0-public"}}`,
		st.ID(), id, ref.Digest, ref.Length)
	rc, err := st.Append(context.Background(), recordprims.Write{
		Record:         json.RawMessage(raw),
		IdempotencyKey: f.key("body"),
		Lease:          &lease,
	})
	if err != nil || rc.Pin == nil {
		f.t.Fatalf("append body %s: %+v, %v", id, rc, err)
	}
	return *rc.Pin
}

// writeCollectionRecord writes a collection record directly through Stream.Append
// without pre-reading all 10,000 members (useful when staging a full-size chunk).
func (f *nestedFixture) writeCollectionRecord(st *recordprims.Stream, id string, c collection.Collection) recordprims.Pin {
	f.t.Helper()
	payload, err := c.Payload()
	if err != nil {
		f.t.Fatalf("Payload: %v", err)
	}
	raw := fmt.Sprintf(
		`{"v":1,"stream":%q,"record_id":%q,"revision":1,"payload_contract":%q,"payload":%s,"provenance":{"actor_kind":"process","actor":"test"},"classification":{"retention":"standard","sensitivity":"0-public"}}`,
		st.ID(), id, collection.PayloadContract, payload)
	rc, err := st.Append(context.Background(), recordprims.Write{
		Record:         json.RawMessage(raw),
		IdempotencyKey: f.key("col"),
	})
	if err != nil || rc.Pin == nil {
		f.t.Fatalf("append collection %s: %+v, %v", id, rc, err)
	}
	return *rc.Pin
}

func (f *nestedFixture) appendCol(st *recordprims.Stream, id string, pred *recordprims.Pin, c collection.Collection) recordprims.Pin {
	f.t.Helper()
	res, err := collection.AppendCollection(context.Background(), st, f.open, collection.Write{
		RecordID:       id,
		IdempotencyKey: f.key("ac"),
		Predecessor:    pred,
		Collection:     c,
		Provenance:     recordprims.Provenance{ActorKind: "process", Actor: "test"},
		Classification: collection.Classification{Retention: "standard", Sensitivity: "0-public"},
	})
	if err != nil || res.Receipt.Pin == nil {
		f.t.Fatalf("AppendCollection %s: %+v, %v", id, res, err)
	}
	return *res.Receipt.Pin
}

func (f *nestedFixture) hold(st *recordprims.Stream, p recordprims.Pin) {
	f.t.Helper()
	sum := sha256.Sum256([]byte("ev"))
	evDigest := "sha256:" + hex.EncodeToString(sum[:])
	raw := fmt.Sprintf(
		`{"v":1,"stream":%q,"idempotency_key":%q,"action":"tombstone","target":{"stream":%q,"record_id":%q,"revision":%d,"digest":%q},"scope":"revision","reason":"operator_hold","evidence":{"ref":"case-1","digest":%q},"observed_at":%q,"provenance":{"actor_kind":"process","actor":"test"}}`,
		st.ID(), f.key("hold"), p.Stream, p.RecordID, p.Revision, p.Digest, evDigest, recordprims.FormatInstant(time.Now()))
	rc, err := st.Protect(context.Background(), recordprims.ProtectionRequest{Raw: json.RawMessage(raw)})
	if err != nil || rc.Outcome != "tombstoned" {
		f.t.Fatalf("hold: %+v, %v", rc, err)
	}
}

// Composing two child collections (10,000 + 1 = 10,001 logical leaves) passes
// the 10,000-member bound that a flat collection refuses. Parent member_count
// counts children, parent Verify is shallow, persisted child payloads sum to
// 10,001 logical leaves, a leaf budget on the 10,001-leaf parent reports
// incomplete rather than ok, and holding the 10,001st leaf leaves parent Verify
// OK while leaf verification reports opaque not_served.
// (See TestNested10001DistinctLeaves for an in-memory full-traversal check of
// all 10,001 distinct leaf verifications.)
func TestCollectionOfCollections10001LogicalLeaves(t *testing.T) {
	f := newNestedFixture(t)
	leaves := f.stream("leaves")
	chunks := f.stream("chunks")
	parents := f.stream("parents")

	leafA := f.record(leaves, "seg-0", `{"seg":0}`)
	leafTail := f.bodyRecord(leaves, "seg-10000", []byte("segment-10000-payload"))

	// Flat 10,001-member collection is refused by the contract bound.
	flat := make([]recordprims.Pin, collection.MaxMembers+1)
	for i := range collection.MaxMembers {
		flat[i] = leafA
	}
	flat[collection.MaxMembers] = leafTail
	if _, err := collection.NewList(flat, true); !isReason(err, collection.ReasonShape) {
		t.Fatalf("expected flat 10,001-member list refusal (%s), got %v", collection.ReasonShape, err)
	}

	chunk0, err := collection.NewList(flat[:collection.MaxMembers], true)
	if err != nil {
		t.Fatalf("NewList chunk0: %v", err)
	}
	chunk1, err := collection.NewList([]recordprims.Pin{leafTail}, false)
	if err != nil {
		t.Fatalf("NewList chunk1: %v", err)
	}
	chunk0Pin := f.writeCollectionRecord(chunks, "chunk-0", chunk0)
	chunk1Pin := f.appendCol(chunks, "chunk-1", nil, chunk1)

	parent, err := collection.NewList([]recordprims.Pin{chunk0Pin, chunk1Pin}, false)
	if err != nil {
		t.Fatalf("NewList parent: %v", err)
	}
	parent.AppendOnly = true
	parentPayload, err := parent.Payload()
	if err != nil {
		t.Fatalf("parent Payload: %v", err)
	}
	var rawParent struct {
		MemberCount int `json:"member_count"`
	}
	if err := json.Unmarshal(parentPayload, &rawParent); err != nil {
		t.Fatal(err)
	}
	if rawParent.MemberCount != 2 {
		t.Fatalf("parent member_count = %d, want 2 (child count, not leaf count)", rawParent.MemberCount)
	}
	_ = f.appendCol(parents, "run-1", nil, parent)

	// Shallow parent verification checks only the 2 child collection records.
	parentRep, err := collection.Verify(context.Background(), f.open, parent, collection.VerifyOptions{})
	if err != nil || parentRep.Outcome != collection.ReportOK || len(parentRep.Members) != 2 {
		t.Fatalf("parent Verify: %+v, %v", parentRep, err)
	}

	// Read both persisted child collection records back through the serving path
	// and confirm their parsed member counts total 10,001 logical leaves.
	totalLeaves := 0
	var parsedChunk1 collection.Collection
	for i, m := range parent.Members {
		sink := &singleRecordSink{pin: m.Pin}
		sr, err := chunks.ReadServed(context.Background(), m.Pin, recordprims.ClosureMetadataOnly, sink)
		if err != nil || sr.Outcome != recordprims.ServedReadServed || !sink.complete || sink.digest != m.Pin.Digest {
			t.Fatalf("read child %d: sr=%+v complete=%v err=%v", i, sr, sink.complete, err)
		}
		var env struct {
			PayloadContract string          `json:"payload_contract"`
			Payload         json.RawMessage `json:"payload"`
		}
		if err := json.Unmarshal(sink.raw, &env); err != nil {
			t.Fatal(err)
		}
		if env.PayloadContract != collection.PayloadContract {
			t.Fatalf("child %d contract = %q", i, env.PayloadContract)
		}
		parsed, err := collection.Parse(env.Payload)
		if err != nil {
			t.Fatalf("Parse child %d: %v", i, err)
		}
		totalLeaves += len(parsed.Members)
		if i == 1 {
			parsedChunk1 = parsed
		}
	}
	if totalLeaves != 10001 {
		t.Fatalf("persisted logical leaves = %d, want 10001", totalLeaves)
	}

	// A bounded traversal over the 10,001-leaf parent stops at the budget and
	// reports incomplete, never ok.
	boundedRep, err := verifyNested(context.Background(), f.open, parent, nestedOptions{Bodies: true, LeafBudget: 5})
	if err != nil {
		t.Fatalf("bounded verifyNested: %v", err)
	}
	if boundedRep.Outcome != collection.ReportIncomplete || boundedRep.LeavesChecked != 5 {
		t.Fatalf("bounded 10,001-leaf traversal: %+v", boundedRep)
	}

	// Leaf #10,001 (body-backed, in chunk 1) verifies OK before a hold; after
	// holding it, parent Verify stays OK (shallow) while verifying chunk 1
	// reports opaque not_served.
	tailRep, err := collection.Verify(context.Background(), f.open, parsedChunk1, collection.VerifyOptions{Bodies: true})
	if err != nil || tailRep.Outcome != collection.ReportOK {
		t.Fatalf("chunk1 Verify before hold: %+v, %v", tailRep, err)
	}
	f.hold(leaves, leafTail)
	parentAfterHold, err := collection.Verify(context.Background(), f.open, parent, collection.VerifyOptions{})
	if err != nil || parentAfterHold.Outcome != collection.ReportOK {
		t.Fatalf("parent Verify after leaf hold should stay OK: %+v, %v", parentAfterHold, err)
	}
	tailAfterHold, err := collection.Verify(context.Background(), f.open, parsedChunk1, collection.VerifyOptions{Bodies: true})
	if err != nil || tailAfterHold.Outcome != collection.ReportRefuse || tailAfterHold.Reason != collection.OutcomeNotServed {
		t.Fatalf("chunk1 Verify after hold: %+v, %v", tailAfterHold, err)
	}
}

// Held and missing leaves are both reported as opaque not_served by the leaf
// traversal while shallow parent verification stays OK. Holding a child record
// itself refuses both parent verification and traversal. A non-collection child
// record is refused by traversal.
func TestCollectionOfCollectionsHeldMissingAndInvalidChild(t *testing.T) {
	f := newNestedFixture(t)
	leaves := f.stream("leaves")
	chunks := f.stream("chunks")

	const secret = "nested-secret-marker-9c4b"
	okLeaf := f.bodyRecord(leaves, "ok-leaf", []byte("public-body"))
	heldLeaf := f.bodyRecord(leaves, "held-leaf", []byte(secret))
	f.hold(leaves, heldLeaf)
	missingLeaf := recordprims.Pin{
		Stream:   "leaves",
		RecordID: "absent-leaf",
		Revision: 1,
		Digest:   okLeaf.Digest,
	}

	cHeld, err := collection.NewSet(okLeaf, heldLeaf)
	if err != nil {
		t.Fatal(err)
	}
	cMissing, err := collection.NewSet(okLeaf, missingLeaf)
	if err != nil {
		t.Fatal(err)
	}
	pHeld := f.appendCol(chunks, "c-held", nil, cHeld)
	pMissing := f.appendCol(chunks, "c-missing", nil, cMissing)

	parentHeld, _ := collection.NewList([]recordprims.Pin{pHeld}, false)
	parentMissing, _ := collection.NewList([]recordprims.Pin{pMissing}, false)

	for name, parent := range map[string]collection.Collection{
		"held":    parentHeld,
		"missing": parentMissing,
	} {
		// Parent Verify is shallow: child collection record is served.
		prep, err := collection.Verify(context.Background(), f.open, parent, collection.VerifyOptions{})
		if err != nil || prep.Outcome != collection.ReportOK {
			t.Fatalf("%s: parent Verify = %+v, %v", name, prep, err)
		}
		nrep, err := verifyNested(context.Background(), f.open, parent, nestedOptions{Bodies: true})
		if err != nil {
			t.Fatalf("%s: verifyNested error = %v", name, err)
		}
		if nrep.Outcome != collection.ReportRefuse || nrep.Reason != collection.OutcomeNotServed {
			t.Fatalf("%s: expected refuse/not_served, got %+v", name, nrep)
		}
		raw, err := json.Marshal(nrep.Children[0].Report)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.ToLower(string(raw))
		text = strings.ReplaceAll(text, "held-leaf", "")
		text = strings.ReplaceAll(text, "absent-leaf", "")
		for _, leaked := range []string{secret, "held", "tombstone", "absent", "missing", "protect"} {
			if strings.Contains(text, leaked) {
				t.Errorf("%s: report leaked %q: %s", name, leaked, raw)
			}
		}
	}

	// Holding the child collection record itself refuses both parent Verify and traversal.
	f.hold(chunks, pHeld)
	prep, err := collection.Verify(context.Background(), f.open, parentHeld, collection.VerifyOptions{})
	if err != nil || prep.Outcome != collection.ReportRefuse || prep.Reason != collection.OutcomeNotServed {
		t.Fatalf("held child parent Verify = %+v, %v", prep, err)
	}
	nrep, err := verifyNested(context.Background(), f.open, parentHeld, nestedOptions{Bodies: true})
	if err != nil || nrep.Outcome != collection.ReportRefuse || nrep.Reason != collection.OutcomeNotServed {
		t.Fatalf("held child verifyNested = %+v, %v", nrep, err)
	}

	// A parent pinning a non-collection record verifies shallowly as a record
	// pin, but the declared collection traversal refuses the wrong contract.
	parentBadChild, _ := collection.NewList([]recordprims.Pin{okLeaf}, false)
	if _, err := verifyNested(context.Background(), f.open, parentBadChild, nestedOptions{}); err == nil {
		t.Fatalf("expected error when traversing a non-collection child record")
	}
}

// Uniqueness is enforced per collection, not across sibling children: two
// duplicate-free child sets (or non-repeating lists) may share a leaf pin, and
// a parent set or non-repeating list admits both distinct child pins.
func TestCollectionOfCollectionsDuplicatesAcrossChildren(t *testing.T) {
	f := newNestedFixture(t)
	leaves := f.stream("leaves")
	chunks := f.stream("chunks")

	shared := f.record(leaves, "shared", `{"k":"shared"}`)
	onlyA := f.record(leaves, "only-a", `{"k":"a"}`)
	onlyB := f.record(leaves, "only-b", `{"k":"b"}`)

	setA, err := collection.NewSet(shared, onlyA)
	if err != nil {
		t.Fatal(err)
	}
	setB, err := collection.NewSet(shared, onlyB)
	if err != nil {
		t.Fatal(err)
	}
	pinA := f.appendCol(chunks, "set-a", nil, setA)
	pinB := f.appendCol(chunks, "set-b", nil, setB)

	parentSet, err := collection.NewSet(pinA, pinB)
	if err != nil {
		t.Fatalf("parent NewSet: %v", err)
	}
	rep, err := verifyNested(context.Background(), f.open, parentSet, nestedOptions{})
	if err != nil {
		t.Fatalf("verifyNested parentSet: %v", err)
	}
	if rep.Outcome != collection.ReportOK || rep.LogicalLeaves != 4 || rep.DistinctLeaves != 3 || rep.DuplicateLeaves != 1 {
		t.Fatalf("parentSet duplicate accounting: %+v", rep)
	}

	// Same behavior for non-repeating lists.
	listA, err := collection.NewList([]recordprims.Pin{shared, onlyA}, false)
	if err != nil {
		t.Fatal(err)
	}
	listB, err := collection.NewList([]recordprims.Pin{shared, onlyB}, false)
	if err != nil {
		t.Fatal(err)
	}
	lpinA := f.appendCol(chunks, "list-a", nil, listA)
	lpinB := f.appendCol(chunks, "list-b", nil, listB)
	parentList, err := collection.NewList([]recordprims.Pin{lpinA, lpinB}, false)
	if err != nil {
		t.Fatalf("parent NewList: %v", err)
	}
	lrep, err := verifyNested(context.Background(), f.open, parentList, nestedOptions{})
	if err != nil {
		t.Fatalf("verifyNested parentList: %v", err)
	}
	if lrep.Outcome != collection.ReportOK || lrep.LogicalLeaves != 4 || lrep.DistinctLeaves != 3 || lrep.DuplicateLeaves != 1 {
		t.Fatalf("parentList duplicate accounting: %+v", lrep)
	}
}

// Parent append_only compares the child pins directly: appending a newly sealed
// chunk succeeds, replacing a prior tail chunk pin is refused, and parent
// append_only does not make children append-only.
func TestCollectionOfCollectionsAppendOnlyAndChildMutability(t *testing.T) {
	f := newNestedFixture(t)
	leaves := f.stream("leaves")
	chunks := f.stream("chunks")
	parents := f.stream("parents")

	l1 := f.record(leaves, "l1", `{"n":1}`)
	l2 := f.record(leaves, "l2", `{"n":2}`)
	l3 := f.record(leaves, "l3", `{"n":3}`)

	c0, _ := collection.NewList([]recordprims.Pin{l1}, false)
	c1v1, _ := collection.NewList([]recordprims.Pin{l2, l3}, false)
	c1v1.AppendOnly = false // explicitly mutable child
	c2, _ := collection.NewList([]recordprims.Pin{l3}, false)

	p0 := f.appendCol(chunks, "c0", nil, c0)
	p1v1 := f.appendCol(chunks, "c1", nil, c1v1)
	p2 := f.appendCol(chunks, "c2", nil, c2)

	parentV1, _ := collection.NewList([]recordprims.Pin{p0, p1v1}, false)
	parentV1.AppendOnly = true
	parentV1Pin := f.appendCol(parents, "p", nil, parentV1)

	// Child c1 is not made append-only by the parent: superseding c1 with a
	// shorter member list succeeds on the child stream.
	c1v2, _ := collection.NewList([]recordprims.Pin{l2}, false)
	p1v2 := f.appendCol(chunks, "c1", &p1v1, c1v2)

	// Replacing the tail chunk pin in the append-only parent (same length) is
	// refused as append_only_not_extending before publication.
	badSameLen, _ := collection.NewList([]recordprims.Pin{p0, p1v2}, false)
	badSameLen.AppendOnly = true
	if _, err := collection.AppendCollection(context.Background(), parents, f.open, collection.Write{
		RecordID:       "p",
		IdempotencyKey: f.key("bad-parent-len"),
		Predecessor:    &parentV1Pin,
		Collection:     badSameLen,
		Provenance:     recordprims.Provenance{ActorKind: "process", Actor: "test"},
		Classification: collection.Classification{Retention: "standard", Sensitivity: "0-public"},
	}); !isReason(err, collection.ReasonAppendOnlyNotExtending) {
		t.Fatalf("expected %s when replacing tail chunk at same length, got %v", collection.ReasonAppendOnlyNotExtending, err)
	}

	// Replacing the tail chunk pin while also adding a chunk (strictly longer)
	// violates prefix preservation and is refused as append_only_prefix_mismatch.
	badPrefix, _ := collection.NewList([]recordprims.Pin{p0, p1v2, p2}, false)
	badPrefix.AppendOnly = true
	if _, err := collection.AppendCollection(context.Background(), parents, f.open, collection.Write{
		RecordID:       "p",
		IdempotencyKey: f.key("bad-parent-prefix"),
		Predecessor:    &parentV1Pin,
		Collection:     badPrefix,
		Provenance:     recordprims.Provenance{ActorKind: "process", Actor: "test"},
		Classification: collection.Classification{Retention: "standard", Sensitivity: "0-public"},
	}); !isReason(err, collection.ReasonAppendOnlyPrefixMismatch) {
		t.Fatalf("expected %s when replacing tail chunk in longer list, got %v", collection.ReasonAppendOnlyPrefixMismatch, err)
	}

	// Appending a newly sealed chunk extends the parent's child-pin prefix and
	// succeeds; parentV1's original pin p1v1 still resolves to rev 1 (2 leaves).
	parentV2, _ := collection.NewList([]recordprims.Pin{p0, p1v1, p2}, false)
	parentV2.AppendOnly = true
	_ = f.appendCol(parents, "p", &parentV1Pin, parentV2)

	rep, err := verifyNested(context.Background(), f.open, parentV2, nestedOptions{})
	if err != nil || rep.Outcome != collection.ReportOK || rep.LogicalLeaves != 4 {
		t.Fatalf("parentV2 traversal: %+v, %v", rep, err)
	}
}

// Cancellation and verification budgets report incomplete rather than ok, and
// an earlier refusal is not hidden behind incomplete.
func TestCollectionOfCollectionsCancellationAndBudget(t *testing.T) {
	f := newNestedFixture(t)
	leaves := f.stream("leaves")
	chunks := f.stream("chunks")

	l1 := f.record(leaves, "l1", `{"n":1}`)
	l2 := f.record(leaves, "l2", `{"n":2}`)
	l3 := f.record(leaves, "l3", `{"n":3}`)
	l4 := f.record(leaves, "l4", `{"n":4}`)

	c0, _ := collection.NewList([]recordprims.Pin{l1, l2}, false)
	c1, _ := collection.NewList([]recordprims.Pin{l3, l4}, false)
	p0 := f.appendCol(chunks, "c0", nil, c0)
	p1 := f.appendCol(chunks, "c1", nil, c1)
	parent, _ := collection.NewList([]recordprims.Pin{p0, p1}, false)

	// 1. Cancellation between children reports incomplete and context.Canceled.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	repCancel, err := verifyNested(ctx, f.open, parent, nestedOptions{
		AfterChild: func(i int) {
			if i == 0 {
				cancel()
			}
		},
	})
	if !errors.Is(err, context.Canceled) || repCancel.Outcome != collection.ReportIncomplete {
		t.Fatalf("cancel between children: %+v, %v", repCancel, err)
	}
	if repCancel.Children[0].Outcome != collection.ReportOK || repCancel.Children[1].Outcome != collection.ReportIncomplete {
		t.Fatalf("cancel child outcomes: %+v", repCancel.Children)
	}

	// 2. Budget exhausting across a child boundary (2 of 4 leaves) reports incomplete.
	repBoundary, err := verifyNested(context.Background(), f.open, parent, nestedOptions{LeafBudget: 2})
	if err != nil || repBoundary.Outcome != collection.ReportIncomplete || repBoundary.LeavesChecked != 2 {
		t.Fatalf("boundary budget: %+v, %v", repBoundary, err)
	}
	if repBoundary.Children[0].Outcome != collection.ReportOK || repBoundary.Children[1].Outcome != collection.ReportIncomplete {
		t.Fatalf("boundary budget child outcomes: %+v", repBoundary.Children)
	}

	// 3. Budget exhausting mid-child (3 of 4 leaves) reports incomplete.
	repMid, err := verifyNested(context.Background(), f.open, parent, nestedOptions{LeafBudget: 3})
	if err != nil || repMid.Outcome != collection.ReportIncomplete || repMid.LeavesChecked != 3 {
		t.Fatalf("mid-child budget: %+v, %v", repMid, err)
	}
	if repMid.Children[0].Outcome != collection.ReportOK || repMid.Children[1].Outcome != collection.ReportIncomplete {
		t.Fatalf("mid-child budget child outcomes: %+v", repMid.Children)
	}

	// 4. An already-observed refusal in child 0 takes precedence over budget
	// exhaustion before child 1.
	f.hold(leaves, l2)
	repRefuse, err := verifyNested(context.Background(), f.open, parent, nestedOptions{LeafBudget: 2})
	if err != nil || repRefuse.Outcome != collection.ReportRefuse || repRefuse.Reason != collection.OutcomeNotServed {
		t.Fatalf("refusal must precede incomplete: %+v, %v", repRefuse, err)
	}
}

// Negative controls for the reference traversal: invalid parent collections are
// refused before reading, a complete mismatching child frame reports
// member_digest_mismatch even with ReleaseUncertain (and takes precedence over
// an unserved sibling), and partial-report leaf counts remain consistent when
// a later child returns an error.
func TestCollectionOfCollectionsReferenceControls(t *testing.T) {
	f := newNestedFixture(t)
	leaves := f.stream("leaves")
	chunks := f.stream("chunks")

	l1 := f.record(leaves, "l1", `{"n":1}`)
	l2 := f.record(leaves, "l2", `{"n":2}`)
	c0, _ := collection.NewSet(l1, l2)
	p0 := f.appendCol(chunks, "c0", nil, c0)

	// 1. Invalid parent collections are refused before reading.
	invalidParents := map[string]collection.Collection{
		"zero":             {},
		"forbidden repeat": {Kind: collection.KindList, Members: []collection.Member{{Pin: p0}, {Pin: p0}}},
		"noncanonical set": {Kind: collection.KindSet, Members: []collection.Member{{Pin: p0}, {Pin: p0}}},
	}
	for name, badParent := range invalidParents {
		if _, err := verifyNested(context.Background(), f.open, badParent, nestedOptions{}); err == nil {
			t.Fatalf("invalid parent %q: expected error, got nil", name)
		}
	}

	// 2. Complete child frame with wrong digest and ReleaseUncertain reports
	// member_digest_mismatch (not incomplete), and decides ahead of not_served.
	badBytes := []byte(`{"tampered":true}`)
	sum := sha256.Sum256(badBytes)
	wrongDigest := "sha256:" + hex.EncodeToString(sum[:])
	sink := &singleRecordSink{
		pin:      p0,
		seen:     true,
		complete: true,
		raw:      badBytes,
		digest:   wrongDigest,
	}
	srUncertain := recordprims.ServedRead{
		Outcome:         recordprims.ServedReadServed,
		Delivery:        recordprims.ReleaseUncertain,
		Frames:          1,
		FramesCompleted: 1,
	}
	outcome, reason := classifyChildRead(p0, srUncertain, sink)
	if outcome != collection.ReportRefuse || reason != collection.OutcomeMemberDigestMismatch {
		t.Fatalf("mismatch + uncertain: got (%s, %s), want (refuse, member_digest_mismatch)", outcome, reason)
	}
	combined := nestedReport{
		Children: []childResult{
			{Index: 0, Outcome: collection.ReportRefuse, Reason: collection.OutcomeNotServed},
			{Index: 1, Outcome: outcome, Reason: reason},
		},
	}
	combined.finish(false)
	if combined.Outcome != collection.ReportRefuse || combined.Reason != collection.OutcomeMemberDigestMismatch {
		t.Fatalf("integrity must precede not_served across children: %+v", combined)
	}

	// 3. Valid first child followed by a failing second child preserves
	// DistinctLeaves alongside LogicalLeaves on the early-error return.
	parentPartial, _ := collection.NewList([]recordprims.Pin{p0, l1}, false)
	partialRep, err := verifyNested(context.Background(), f.open, parentPartial, nestedOptions{})
	if err == nil {
		t.Fatalf("expected error on non-collection second child")
	}
	if partialRep.LogicalLeaves != 2 || partialRep.DistinctLeaves != 2 || partialRep.LeavesChecked != 2 {
		t.Fatalf("partial report counts inconsistent on error return: %+v", partialRep)
	}
}
