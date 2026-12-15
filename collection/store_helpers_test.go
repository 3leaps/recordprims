package collection

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/3leaps/recordprims"
)

var bg = context.Background()

// testStore is a real store with a fixture stream "items" (revisioned) and
// helpers for the records and protection actions the tests need.
type testStore struct {
	t    *testing.T
	dir  string
	s    *recordprims.Store
	open StreamOpener
	n    int
}

func newTestStore(t *testing.T) *testStore {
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
	return &testStore{t: t, dir: dir, s: s, open: ExistingStreams(s)}
}

func (ts *testStore) stream(id string) *recordprims.Stream {
	ts.t.Helper()
	st, err := ts.s.OpenStream(id, recordprims.ModeRevisioned)
	if err != nil {
		ts.t.Fatal(err)
	}
	return st
}

func (ts *testStore) key(prefix string) string {
	ts.n++
	return fmt.Sprintf("%s-%d", prefix, ts.n)
}

// appendRaw appends a raw record and returns its pin.
func (ts *testStore) appendRaw(st *recordprims.Stream, raw string, lease *recordprims.PublicationLease) recordprims.Pin {
	ts.t.Helper()
	rc, err := st.Append(bg, recordprims.Write{Record: json.RawMessage(raw), IdempotencyKey: ts.key("rec"), Lease: lease})
	if err != nil || rc.Pin == nil {
		ts.t.Fatalf("append: %+v, %v", rc, err)
	}
	return *rc.Pin
}

// record appends revision 1 of a plain record with payload.
func (ts *testStore) record(st *recordprims.Stream, id, payload string) recordprims.Pin {
	ts.t.Helper()
	return ts.appendRaw(st, fmt.Sprintf(
		`{"v":1,"stream":%q,"record_id":%q,"revision":1,"payload_contract":"contract: example/v0","payload":%s,"provenance":{"actor_kind":"process","actor":"test"},"classification":{"retention":"standard","sensitivity":"0-public"}}`,
		st.ID(), id, payload), nil)
}

// bodyRecord stores body and appends revision 1 of a record referencing it.
func (ts *testStore) bodyRecord(st *recordprims.Stream, id string, body []byte) recordprims.Pin {
	ts.t.Helper()
	ref, lease, err := ts.s.PutBody(bg, bytes.NewReader(body), "text/plain")
	if err != nil {
		ts.t.Fatal(err)
	}
	return ts.appendRaw(st, fmt.Sprintf(
		`{"v":1,"stream":%q,"record_id":%q,"revision":1,"payload_contract":"contract: example/v0","body":{"digest":%q,"length":%d,"media_type":"text/plain"},"provenance":{"actor_kind":"process","actor":"test"},"classification":{"retention":"standard","sensitivity":"0-public"}}`,
		st.ID(), id, ref.Digest, ref.Length), &lease)
}

func sha(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// bodyPath is the store file holding body's bytes.
func (ts *testStore) bodyPath(body []byte) string {
	h := sha(body)[len("sha256:"):]
	return filepath.Join(ts.dir, "bodies", "sha256", h[:2], h)
}

// hold places a revision-scoped hold on p and returns the hold's seq.
func (ts *testStore) hold(st *recordprims.Stream, p recordprims.Pin) uint64 {
	ts.t.Helper()
	raw := fmt.Sprintf(
		`{"v":1,"stream":%q,"idempotency_key":%q,"action":"tombstone","target":{"stream":%q,"record_id":%q,"revision":%d,"digest":%q},"scope":"revision","reason":"operator_hold","evidence":{"ref":"case-1","digest":%q},"observed_at":%q,"provenance":{"actor_kind":"process","actor":"test"}}`,
		st.ID(), ts.key("hold"), p.Stream, p.RecordID, p.Revision, p.Digest, sha([]byte("ev")), recordprims.FormatInstant(time.Now()))
	rc, err := st.Protect(bg, recordprims.ProtectionRequest{Raw: json.RawMessage(raw)})
	if err != nil || rc.Outcome != "tombstoned" {
		ts.t.Fatalf("hold: %+v, %v", rc, err)
	}
	return rc.Seq
}

// release restores the hold at seq on p.
func (ts *testStore) release(st *recordprims.Stream, p recordprims.Pin, seq uint64) {
	ts.t.Helper()
	raw := fmt.Sprintf(
		`{"v":1,"stream":%q,"idempotency_key":%q,"action":"restore","restores":%d,"target":{"stream":%q,"record_id":%q,"revision":%d,"digest":%q},"scope":"revision","reason":"hold_released","evidence":{"ref":"case-1","digest":%q},"observed_at":%q,"provenance":{"actor_kind":"process","actor":"test"}}`,
		st.ID(), ts.key("restore"), seq, p.Stream, p.RecordID, p.Revision, p.Digest, sha([]byte("ev")), recordprims.FormatInstant(time.Now()))
	rc, err := st.Protect(bg, recordprims.ProtectionRequest{Raw: json.RawMessage(raw)})
	if err != nil || rc.Outcome != "untombstoned" {
		ts.t.Fatalf("restore: %+v, %v", rc, err)
	}
}

func (ts *testStore) retire(st *recordprims.Stream, id string) {
	ts.t.Helper()
	if r, err := st.Retire(bg, id, recordprims.RetireWithdrawn); err != nil || r.Outcome != recordprims.RetireOutcomeRetired {
		ts.t.Fatalf("retire: %+v, %v", r, err)
	}
}

func (ts *testStore) verify(c Collection, bodies bool) Report {
	ts.t.Helper()
	rep, err := Verify(bg, ts.open, c, VerifyOptions{Bodies: bodies})
	if err != nil {
		ts.t.Fatalf("Verify: %v", err)
	}
	return rep
}

func outcomes(r Report) []MemberOutcome {
	out := make([]MemberOutcome, len(r.Members))
	for i, m := range r.Members {
		out[i] = m.Outcome
	}
	return out
}

func mustList(t *testing.T, pins ...recordprims.Pin) Collection {
	t.Helper()
	c, err := NewList(pins, false)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func baseWrite(id, key string, c Collection) Write {
	return Write{
		RecordID:       id,
		IdempotencyKey: key,
		Collection:     c,
		Provenance:     recordprims.Provenance{ActorKind: "process", Actor: "test"},
		Classification: Classification{Retention: "standard", Sensitivity: "0-public"},
	}
}
