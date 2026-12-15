//go:build recordprims_conformance

package collection

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"testing"

	"github.com/3leaps/recordprims"
	"github.com/3leaps/recordprims/internal/canon"
)

// The ledger rows on the "serving" and "audit-test" paths run here (the
// shape rows and the ledger's classification are checked in
// internal/conformance). A serving row runs against a real store through
// Verify. An audit-test row runs the same verification over a synthetic
// snapshot that serves the record and body bytes stored at each pinned
// revision whatever the pin's digest: bytes an authorized auditor may see. It
// is a test-only path; no public audit mode exists.

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	return filepath.Clean(filepath.Join(filepath.Dir(file), ".."))
}

func vectorsDir(t *testing.T) string {
	return filepath.Join(repoRoot(t), "contract", "crucible", "schemas", "record-collection", "v0", "vectors")
}

type vecRecord struct {
	Record json.RawMessage `json:"record"`
}

type vecBody struct {
	DeclaredDigest string  `json:"declared_digest"`
	ContentUTF8    *string `json:"content_utf8"`
	Status         string  `json:"status"`
}

type vecEvent struct {
	Stream   string `json:"stream"`
	RecordID string `json:"record_id"`
	Revision uint64 `json:"revision"`
}

type storeVector struct {
	ID                    string          `json:"id"`
	Collection            json.RawMessage `json:"collection"`
	Predecessor           json.RawMessage `json:"predecessor"`
	VerifyPredecessor     bool            `json:"verify_predecessor_resolvable"`
	RequireFullResolution *bool           `json:"require_full_resolution"`
	Store                 *struct {
		Records       []vecRecord `json:"records"`
		Bodies        []vecBody   `json:"bodies"`
		SnapshotScope string      `json:"snapshot_scope"`
	} `json:"store"`
	CoverageCheck *struct {
		JournalEvents []vecEvent `json:"journal_events"`
	} `json:"coverage_check"`
	Expected map[string]json.RawMessage `json:"expected"`
}

type recHead struct {
	Stream   string `json:"stream"`
	RecordID string `json:"record_id"`
	Revision uint64 `json:"revision"`
	Body     *struct {
		Digest    string `json:"digest"`
		Length    int64  `json:"length"`
		MediaType string `json:"media_type"`
	} `json:"body"`
}

func (v *storeVector) bodyContent(t *testing.T, digest string) ([]byte, bool) {
	t.Helper()
	for _, b := range v.Store.Bodies {
		if b.DeclaredDigest == digest && b.ContentUTF8 != nil {
			return []byte(*b.ContentUTF8), true
		}
	}
	return nil, false
}

func (v *storeVector) hasBodies(t *testing.T) bool {
	t.Helper()
	for _, r := range v.Store.Records {
		var h recHead
		if err := json.Unmarshal(r.Record, &h); err != nil {
			t.Fatal(err)
		}
		if h.Body != nil {
			return true
		}
	}
	return false
}

// servingReader builds a real store holding the vector's records and bodies.
func (v *storeVector) servingReader(t *testing.T) StreamOpener {
	t.Helper()
	ts := newTestStore(t)
	streams := map[string]*recordprims.Stream{}
	for i, r := range v.Store.Records {
		var h recHead
		if err := json.Unmarshal(r.Record, &h); err != nil {
			t.Fatal(err)
		}
		st, ok := streams[h.Stream]
		if !ok {
			st = ts.stream(h.Stream)
			streams[h.Stream] = st
		}
		var lease *recordprims.PublicationLease
		if h.Body != nil {
			content, ok := v.bodyContent(t, h.Body.Digest)
			if !ok {
				t.Fatalf("record %d: no content for its body", i)
			}
			ref, l, err := ts.s.PutBody(bg, bytes.NewReader(content), h.Body.MediaType)
			if err != nil {
				t.Fatal(err)
			}
			if ref.Digest != h.Body.Digest || ref.Length != h.Body.Length {
				t.Fatalf("record %d: stored body %s/%d, declared %s/%d", i, ref.Digest, ref.Length, h.Body.Digest, h.Body.Length)
			}
			lease = &l
		}
		p := ts.appendRaw(st, string(r.Record), lease)
		want, err := canon.Digest(r.Record)
		if err != nil || p.Digest != want {
			t.Fatalf("record %d: stored digest %s, canonical %s (%v)", i, p.Digest, want, err)
		}
	}
	return ts.open
}

// auditSnapshot serves each stored revision's bytes to any pin naming its
// stream, record_id and revision.
type auditSnapshot struct {
	t       *testing.T
	v       *storeVector
	records map[[3]string][]byte
}

func (v *storeVector) auditReader(t *testing.T) openReader {
	t.Helper()
	a := &auditSnapshot{t: t, v: v, records: map[[3]string][]byte{}}
	for _, r := range v.Store.Records {
		var h recHead
		if err := json.Unmarshal(r.Record, &h); err != nil {
			t.Fatal(err)
		}
		b, err := canon.Canonicalize(r.Record)
		if err != nil {
			t.Fatal(err)
		}
		a.records[[3]string{h.Stream, h.RecordID, fmt.Sprint(h.Revision)}] = b
	}
	return func(string) (servedReader, error) { return a, nil }
}

func (a *auditSnapshot) ReadServed(ctx context.Context, pin recordprims.Pin, closure recordprims.UseClosure, sink recordprims.ReleaseSink) (recordprims.ServedRead, error) {
	cut := uint64(1)
	rec, ok := a.records[[3]string{pin.Stream, pin.RecordID, fmt.Sprint(pin.Revision)}]
	if !ok {
		return recordprims.ServedRead{Outcome: recordprims.ServedReadNotServed, Cut: &cut}, nil
	}
	digest, err := canon.Digest(rec)
	if err != nil {
		a.t.Fatal(err)
	}
	frames := []fakeFrame{{recordprims.FrameHeader{Index: 0, Pin: pin, Kind: recordprims.FrameKindRecord, Length: int64(len(rec)), Digest: digest}, rec}}
	var h recHead
	if err := json.Unmarshal(rec, &h); err != nil {
		a.t.Fatal(err)
	}
	if closure == recordprims.ClosureFullContent && h.Body != nil {
		body, ok := a.v.bodyContent(a.t, h.Body.Digest)
		if !ok {
			return recordprims.ServedRead{Outcome: recordprims.ServedReadNotServed, Cut: &cut}, nil
		}
		frames = append(frames, fakeFrame{recordprims.FrameHeader{Index: 1, Pin: pin, Kind: recordprims.FrameKindBody, Length: int64(len(body)), Digest: h.Body.Digest}, body})
	}
	for _, f := range frames {
		if err := sink.Frame(ctx, f.header, bytes.NewReader(f.data)); err != nil {
			return recordprims.ServedRead{}, recordprims.ErrSink
		}
	}
	return recordprims.ServedRead{Outcome: recordprims.ServedReadServed, Cut: &cut, Frames: len(frames),
		Delivery: recordprims.ReleaseReleased, FramesCompleted: len(frames)}, nil
}

// run evaluates the vector on one path and returns every disagreement with
// its expectation, and every expectation it cannot evaluate.
func (v *storeVector) run(t *testing.T, path string) []string {
	t.Helper()
	var open openReader
	switch path {
	case "serving":
		open = servedOpener(v.servingReader(t))
	case "audit-test":
		open = v.auditReader(t)
	default:
		t.Fatalf("path %q", path)
	}
	c, err := Parse(v.Collection)
	if err != nil {
		return []string{fmt.Sprintf("collection refused: %v", err)}
	}
	bodies := v.hasBodies(t)
	rep, err := verify(bg, open, c, bodies)
	if err != nil {
		return []string{fmt.Sprintf("verify: %v", err)}
	}
	actual := map[string]any{}
	if rep.Outcome == ReportOK {
		actual["outcome"], actual["reason"] = "ok", nil
	} else {
		actual["outcome"], actual["reason"] = string(rep.Outcome), string(rep.Reason)
	}
	mo := make([]any, len(rep.Members))
	for i, m := range rep.Members {
		mo[i] = string(m.Outcome)
	}
	actual["member_outcomes"] = mo
	if c.Kind == KindList {
		ids := make([]any, len(c.Members))
		for i, m := range c.Members {
			ids[i] = m.Pin.RecordID
		}
		actual["ordered_record_ids"] = ids
	}
	if rep.Closure != "" {
		actual["closure_outcome"] = string(rep.Closure)
	}
	payload, err := c.Payload()
	if err != nil {
		t.Fatal(err)
	}
	actual["collection_digest"] = sha(payload)
	if v.VerifyPredecessor {
		prev, err := Parse(v.Predecessor)
		if err != nil {
			return []string{fmt.Sprintf("predecessor refused: %v", err)}
		}
		if err := CheckSuccessor(prev, c); err != nil {
			return []string{fmt.Sprintf("successor refused: %v", err)}
		}
		prep, err := verify(bg, open, prev, bodies)
		if err != nil {
			t.Fatal(err)
		}
		actual["predecessor_resolvable"] = prep.Outcome == ReportOK
	}
	if v.CoverageCheck != nil {
		ev := make([]EventRef, len(v.CoverageCheck.JournalEvents))
		for i, e := range v.CoverageCheck.JournalEvents {
			ev[i] = EventRef(e)
		}
		actual["coverage_outcome"] = string(CheckCoverage(c, ev))
	}

	var problems []string
	if len(v.Expected) == 0 {
		problems = append(problems, "expected is empty")
	}
	// The keys the contract's reference checker requires of such a vector.
	required := []string{"outcome", "reason", "member_outcomes"}
	if v.CoverageCheck != nil {
		required = append(required, "coverage_outcome")
	}
	if v.VerifyPredecessor {
		required = append(required, "predecessor_resolvable")
	}
	if _, ok := actual["closure_outcome"]; ok {
		required = append(required, "closure_outcome")
	}
	if c.Kind == KindList && string(v.Expected["outcome"]) == `"ok"` {
		required = append(required, "ordered_record_ids")
	}
	for _, k := range required {
		if _, ok := v.Expected[k]; !ok {
			problems = append(problems, "expected lacks "+k)
		}
	}
	keys := make([]string, 0, len(v.Expected))
	for k := range v.Expected {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		var want any
		if err := json.Unmarshal(v.Expected[k], &want); err != nil {
			t.Fatal(err)
		}
		got, ok := actual[k]
		if !ok {
			problems = append(problems, "cannot evaluate expected "+k)
			continue
		}
		if !reflect.DeepEqual(got, want) {
			problems = append(problems, fmt.Sprintf("%s: expected %v, got %v", k, want, got))
		}
	}
	return problems
}

func loadStoreVector(t *testing.T, path string) *storeVector {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v storeVector
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return &v
}

func TestCollectionStoreVectors(t *testing.T) {
	var ledger []struct {
		Vector, Status, Path string
	}
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "conformance", "record-collection-v0-ledger.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &ledger); err != nil {
		t.Fatal(err)
	}
	ran := map[string]int{}
	for _, row := range ledger {
		if row.Status != "pass" || (row.Path != "serving" && row.Path != "audit-test") {
			continue
		}
		v := loadStoreVector(t, filepath.Join(vectorsDir(t), row.Vector+".json"))
		if v.ID != row.Vector || v.Store == nil && v.CoverageCheck == nil {
			t.Fatalf("%s: not a store vector", row.Vector)
		}
		if v.RequireFullResolution != nil {
			t.Fatalf("%s: carries require_full_resolution, which this runner does not evaluate", row.Vector)
		}
		if v.Store == nil {
			t.Fatalf("%s: no store snapshot", row.Vector)
		}
		if v.Store.SnapshotScope != "" && v.Store.SnapshotScope != "current_read" {
			t.Fatalf("%s: snapshot scope %q is not a current read", row.Vector, v.Store.SnapshotScope)
		}
		for _, p := range v.run(t, row.Path) {
			t.Errorf("%s (%s): %s", row.Vector, row.Path, p)
		}
		ran[row.Path]++
	}
	if ran["serving"] != 5 || ran["audit-test"] != 2 {
		t.Fatalf("ran %v; the ledger names 5 serving and 2 audit-test rows", ran)
	}
	t.Logf("record-collection/v0 store vectors: %d serving, %d audit-test (test-only)", ran["serving"], ran["audit-test"])
}

// The audit-test rows report their contract outcome only on the test-only
// path. Through the serving path the same pin is not served.
func TestCollectionAuditRowsAreNotServedOnServingPath(t *testing.T) {
	v := loadStoreVector(t, filepath.Join(vectorsDir(t), "member-altered-digest-refused.json"))
	c, err := Parse(v.Collection)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := verify(bg, servedOpener(v.servingReader(t)), c, false)
	if err != nil || rep.Reason != OutcomeNotServed || rep.Members[0].Outcome != OutcomeNotServed {
		t.Fatalf("%+v, %v", rep, err)
	}
}

// The runner catches wrong expectations: every contract semantic reject that
// carries a store snapshot disagrees with a serving-path run.
func TestCollectionStoreRunnerCatchesSemanticRejects(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join(vectorsDir(t), "..", "rejects", "semantic", "reject-*.json"))
	ran := 0
	for _, f := range files {
		v := loadStoreVector(t, f)
		if v.Store == nil {
			continue
		}
		ran++
		if len(v.run(t, "serving")) == 0 {
			t.Errorf("%s: wrong expectation was not caught", filepath.Base(f))
		}
	}
	if ran < 3 {
		t.Fatalf("evaluated %d store-carrying semantic rejects, expected at least 3", ran)
	}
}
