package recordprims

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/3leaps/recordprims/internal/canon"
	"github.com/3leaps/recordprims/internal/lock"
)

type cursorFixedClock struct {
	t time.Time
}

func (c *cursorFixedClock) Now() time.Time { return c.t }

func cursorRecordJSON(stream, id string, rev uint64, supersedes *Pin, payload string, body *BodyRef) json.RawMessage {
	m := map[string]any{
		"v":                1,
		"stream":           stream,
		"record_id":        id,
		"revision":         rev,
		"payload_contract": "contract: example/v1",
		"provenance": map[string]any{
			"actor_kind": "process",
			"actor":      "cursor-test",
		},
		"classification": map[string]any{
			"retention":   "standard",
			"sensitivity": "0-public",
		},
	}
	if supersedes != nil {
		m["supersedes"] = map[string]any{
			"revision": supersedes.Revision,
			"digest":   supersedes.Digest,
		}
	}
	if body != nil {
		m["body"] = map[string]any{
			"digest":     body.Digest,
			"length":     body.Length,
			"media_type": "application/octet-stream",
		}
	} else {
		var p any
		if err := json.Unmarshal([]byte(payload), &p); err != nil {
			panic(err)
		}
		m["payload"] = p
	}
	b, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	return b
}

func cursorProtectJSON(stream, action string, target Pin, restores uint64, key, observedAt string) json.RawMessage {
	reason := "security_hold"
	if action == "restore" {
		reason = "hold_released"
	}
	m := map[string]any{
		"v":               1,
		"stream":          stream,
		"idempotency_key": key,
		"action":          action,
		"target": map[string]any{
			"stream":    target.Stream,
			"record_id": target.RecordID,
			"revision":  target.Revision,
			"digest":    target.Digest,
		},
		"scope":  "record",
		"reason": reason,
		"evidence": map[string]any{
			"ref":    "ticket-cursor-1",
			"digest": "sha256:" + strings.Repeat("1", 64),
		},
		"observed_at": observedAt,
		"provenance": map[string]any{
			"actor_kind": "human",
			"actor":      "auditor",
		},
	}
	if action == "restore" {
		m["restores"] = restores
	}
	b, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	return b
}

func TestPageEntryKindCoversVendoredSchema(t *testing.T) {
	vendoredPath := filepath.Join("contract", "crucible", "schemas", "durable-record", "v1", "journal-entry.schema.json")
	embeddedPath := filepath.Join("internal", "shape", "schemas", "v1", "journal-entry.schema.json")

	vendoredRaw, err := os.ReadFile(vendoredPath)
	if err != nil {
		t.Fatalf("read vendored schema: %v", err)
	}
	embeddedRaw, err := os.ReadFile(embeddedPath)
	if err != nil {
		t.Fatalf("read embedded schema: %v", err)
	}
	if !bytes.Equal(vendoredRaw, embeddedRaw) {
		t.Fatal("embedded v1/journal-entry.schema.json differs from vendored contract")
	}

	var doc struct {
		Properties struct {
			Type struct {
				Enum []string `json:"enum"`
			} `json:"type"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(vendoredRaw, &doc); err != nil {
		t.Fatalf("unmarshal journal-entry schema: %v", err)
	}
	schemaEnum := doc.Properties.Type.Enum
	if len(schemaEnum) != 12 {
		t.Fatalf("expected 12 journal-entry types in schema, got %d: %v", len(schemaEnum), schemaEnum)
	}
	if len(allPageEntryKinds) != len(schemaEnum) {
		t.Fatalf("allPageEntryKinds count (%d) != schema enum count (%d)", len(allPageEntryKinds), len(schemaEnum))
	}

	seen := map[PageEntryKind]bool{}
	for _, rawType := range schemaEnum {
		k, err := parsePageEntryKind(rawType)
		if err != nil {
			t.Fatalf("schema journal-entry type %q not mapped by parsePageEntryKind: %v", rawType, err)
		}
		if string(k) != rawType {
			t.Fatalf("wire string mismatch: got %q, want %q", k, rawType)
		}
		seen[k] = true
	}
	for _, k := range allPageEntryKinds {
		if !seen[k] {
			t.Fatalf("PageEntryKind %q is not in journal-entry.schema.json type enum", k)
		}
	}

	for _, bad := range []string{"", "unknown_kind", "APPENDED", "protection_applied", "body_lifecycle"} {
		if _, err := parsePageEntryKind(bad); err == nil {
			t.Fatalf("parsePageEntryKind(%q) succeeded; want *ErrJournalInvalid", bad)
		} else {
			var ji *ErrJournalInvalid
			if !errors.As(err, &ji) || IsIndeterminate(err) {
				t.Fatalf("parsePageEntryKind(%q): got %T %v, want determinate *ErrJournalInvalid", bad, err, err)
			}
		}
	}
}

func TestReadPageScenario1JournalOrderControlEntriesAndProjectionPrivacy(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	clk := &cursorFixedClock{t: t0}
	fso := FSOptions{AllowTmpfs: true, AllowOverlay: true}

	store, err := OpenOrInit(dir, OpenOrInitOptions{Clock: clk, FS: fso})
	if err != nil {
		t.Fatalf("OpenOrInit: %v", err)
	}
	defer store.Close()

	// seq=1: stream_opened
	st, err := store.OpenStream("ledger.v1", ModeRevisioned)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}

	// Reverse lexical IDs ("rec-z" then "rec-a") at the exact same timestamp t0:
	// journal sequence order must win in ReadPage while Release stays lexical.
	rz1Raw := cursorRecordJSON("ledger.v1", "rec-z", 1, nil, `{"secret":"z1-inline"}`, nil)
	rz1, err := st.Append(ctx, Write{Record: rz1Raw, IdempotencyKey: "key-z1"})
	if err != nil || rz1.Outcome != OutcomeAppended || rz1.Pin == nil {
		t.Fatalf("Append rec-z r1: %+v, err=%v", rz1, err)
	}
	ra1Raw := cursorRecordJSON("ledger.v1", "rec-a", 1, nil, `{"secret":"a1-inline"}`, nil)
	ra1, err := st.Append(ctx, Write{Record: ra1Raw, IdempotencyKey: "key-a1"})
	if err != nil || ra1.Outcome != OutcomeAppended || ra1.Pin == nil {
		t.Fatalf("Append rec-a r1: %+v, err=%v", ra1, err)
	}

	// seq=4: revised ("rec-z" rev 2)
	rz2Raw := cursorRecordJSON("ledger.v1", "rec-z", 2, rz1.Pin, `{"secret":"z2-inline"}`, nil)
	rz2, err := st.Append(ctx, Write{Record: rz2Raw, IdempotencyKey: "key-z2"})
	if err != nil || rz2.Outcome != OutcomeRevised || rz2.Pin == nil {
		t.Fatalf("Append rec-z r2: %+v, err=%v", rz2, err)
	}

	// seq=5: deduplicated (idempotent replay of key-a1 with identical record ra1Raw)
	ra1Dup, err := st.Append(ctx, Write{Record: ra1Raw, IdempotencyKey: "key-a1"})
	if err != nil || ra1Dup.Outcome != OutcomeAppended || ra1Dup.Pin == nil || *ra1Dup.Pin != *ra1.Pin {
		t.Fatalf("Append deduplicated rec-a r1: %+v, err=%v", ra1Dup, err)
	}

	// seq=6: conflicted (CAS revision conflict on rec-z)
	staleZ2Raw := cursorRecordJSON("ledger.v1", "rec-z", 2, rz1.Pin, `{"secret":"stale-z2"}`, nil)
	rConflict, err := st.Append(ctx, Write{Record: staleZ2Raw, IdempotencyKey: "key-z-conflict"})
	if err != nil || rConflict.Outcome != OutcomeRevisionConflict {
		t.Fatalf("Append conflict: %+v, err=%v", rConflict, err)
	}

	// seq=7: tombstoned on rec-a r1
	obsAt := FormatInstant(t0)
	pHold, err := st.Protect(ctx, ProtectionRequest{
		Raw: cursorProtectJSON("ledger.v1", "tombstone", *ra1.Pin, 0, "hold-a1", obsAt),
	})
	if err != nil || pHold.Outcome != "tombstoned" {
		t.Fatalf("Protect tombstone: %+v, err=%v", pHold, err)
	}

	// seq=8: untombstoned (restore) on rec-a r1
	pRestore, err := st.Protect(ctx, ProtectionRequest{
		Raw: cursorProtectJSON("ledger.v1", "restore", *ra1.Pin, pHold.Seq, "restore-a1", obsAt),
	})
	if err != nil || pRestore.Outcome != "untombstoned" {
		t.Fatalf("Protect restore: %+v, err=%v", pRestore, err)
	}

	// seq=9: retired on rec-a
	ret, err := st.Retire(ctx, "rec-a", RetireSuperseded, WithRetireKey("retire-a"))
	if err != nil || ret.Outcome != RetireOutcomeRetired {
		t.Fatalf("Retire: %+v, err=%v", ret, err)
	}

	tip, err := st.CurrentPrefix(ctx)
	if err != nil || tip.CutSeq != 9 {
		t.Fatalf("CurrentPrefix: got %+v, err=%v", tip, err)
	}

	page, err := st.ReadPage(ctx, nil, nil, PageLimits{})
	if err != nil {
		t.Fatalf("ReadPage(nil, nil): %v", err)
	}
	if !page.AtBound || page.Through != tip || page.NextAfter != tip {
		t.Fatalf("page bounds mismatch: got AtBound=%v Through=%+v NextAfter=%+v, want tip=%+v",
			page.AtBound, page.Through, page.NextAfter, tip)
	}
	wantApplied := PageLimits{
		MaxGroups:  DefaultPageMaxGroups,
		MaxEntries: DefaultPageMaxEntries,
		MaxBytes:   DefaultPageMaxBytes,
	}
	if page.AppliedLimits != wantApplied {
		t.Fatalf("AppliedLimits: got %+v, want %+v", page.AppliedLimits, wantApplied)
	}
	if len(page.Groups) != 9 {
		t.Fatalf("len(Groups): got %d, want 9", len(page.Groups))
	}

	wantKinds := []PageEntryKind{
		PageEntryStreamOpened,
		PageEntryAppended,
		PageEntryAppended,
		PageEntryRevised,
		PageEntryDeduplicated,
		PageEntryConflicted,
		PageEntryTombstoned,
		PageEntryUntombstoned,
		PageEntryRetired,
	}
	wantPins := map[uint64]Pin{
		2: *rz1.Pin,
		3: *ra1.Pin,
		4: *rz2.Pin,
	}
	for i, g := range page.Groups {
		wantSeq := uint64(i + 1)
		if g.GroupSeq != wantSeq || g.GroupSize != 1 || g.EndSeq != wantSeq || len(g.Entries) != 1 || g.CanonicalBytes == 0 {
			t.Fatalf("group[%d] unexpected shape: %+v", i, g)
		}
		e := g.Entries[0]
		if e.Seq != wantSeq || e.Kind != wantKinds[i] || e.At != obsAt {
			t.Fatalf("entry[%d]: got %+v, want seq=%d kind=%s at=%s", i, e, wantSeq, wantKinds[i], obsAt)
		}
		if wantPin, ok := wantPins[wantSeq]; ok {
			if e.Pin == nil || *e.Pin != wantPin {
				t.Fatalf("entry seq=%d pin: got %+v, want %+v", wantSeq, e.Pin, wantPin)
			}
		} else if e.Pin != nil {
			t.Fatalf("entry seq=%d (%s) leaked non-nil Pin: %+v", wantSeq, e.Kind, e.Pin)
		}
	}

	// Verify JSON serialization of Page contains zero inline secret payloads,
	// idempotency keys, retirement/conflict record_ids, or protection evidence.
	rawPageJSON, err := json.Marshal(page)
	if err != nil {
		t.Fatalf("json.Marshal(page): %v", err)
	}
	for _, forbidden := range []string{
		"z1-inline", "a1-inline", "z2-inline", "stale-z2",
		"key-z1", "key-a1", "key-z2", "key-z-conflict", "key-a1-dup",
		"hold-a1", "restore-a1", "retire-a", "ticket-cursor-1", "auditor",
	} {
		if strings.Contains(string(rawPageJSON), forbidden) {
			t.Fatalf("Page projection leaked forbidden material %q: %s", forbidden, rawPageJSON)
		}
	}

	// Existing Release order remains lexical by record_id ("rec-a" before "rec-z")
	// and ascending by revision.
	var released []Pin
	res, err := st.Release(ctx, UseRequest{
		Purpose: PurposeReuse,
		Closure: ClosureMetadataOnly,
	}, releaseFuncSink(func(_ context.Context, h FrameHeader, r io.Reader) error {
		_, _ = io.Copy(io.Discard, r)
		released = append(released, h.Pin)
		return nil
	}))
	if err != nil || res.Outcome != ReleaseReleased {
		t.Fatalf("Release(PurposeReuse): %+v, err=%v", res, err)
	}
	wantReleaseOrder := []Pin{*ra1.Pin, *rz1.Pin, *rz2.Pin}
	if !slices.Equal(released, wantReleaseOrder) {
		t.Fatalf("Release order changed: got %+v, want %+v", released, wantReleaseOrder)
	}
}

type releaseFuncSink func(ctx context.Context, h FrameHeader, r io.Reader) error

func (f releaseFuncSink) Frame(ctx context.Context, h FrameHeader, r io.Reader) error {
	return f(ctx, h, r)
}

func TestReadPageScenario2GroupAtomicityBudgetsAndOversizedRefusal(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 24, 11, 0, 0, 0, time.UTC)
	clk := &cursorFixedClock{t: t0}
	fso := FSOptions{AllowTmpfs: true, AllowOverlay: true}

	store, err := OpenOrInit(dir, OpenOrInitOptions{Clock: clk, FS: fso})
	if err != nil {
		t.Fatalf("OpenOrInit: %v", err)
	}
	defer store.Close()

	st, err := store.OpenStream("groups.v1", ModeRevisioned)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	// seq=2: singleton group
	r1, err := st.Append(ctx, Write{
		Record:         cursorRecordJSON("groups.v1", "item-1", 1, nil, `{"n":1}`, nil),
		IdempotencyKey: "k-1",
	})
	if err != nil || r1.Outcome != OutcomeAppended {
		t.Fatalf("Append item-1: %+v, err=%v", r1, err)
	}
	p2, err := st.CurrentPrefix(ctx)
	if err != nil || p2.CutSeq != 2 {
		t.Fatalf("CurrentPrefix p2: %+v, err=%v", p2, err)
	}

	// Append a valid 2-entry atomic group at seq=3..4 (group=3, group_size=2)
	// followed by a singleton group at seq=5.
	obsAt := FormatInstant(t0.Add(time.Second))
	rec2 := cursorRecordJSON("groups.v1", "item-2", 1, nil, `{"n":2,"pad":"`+strings.Repeat("x", 120)+`"}`, nil)
	rec3 := cursorRecordJSON("groups.v1", "item-3", 1, nil, `{"n":3,"pad":"`+strings.Repeat("y", 120)+`"}`, nil)
	rec4 := cursorRecordJSON("groups.v1", "item-4", 1, nil, `{"n":4}`, nil)
	dig2, err := canon.Digest(rec2)
	if err != nil {
		t.Fatal(err)
	}
	dig3, err := canon.Digest(rec3)
	if err != nil {
		t.Fatal(err)
	}
	dig4, err := canon.Digest(rec4)
	if err != nil {
		t.Fatal(err)
	}
	e3, err := canon.Canonicalize([]byte(
		`{"v":1,"seq":3,"group":3,"group_size":2,"stream":"groups.v1","type":"appended","at":"` + obsAt + `","record":` + string(rec2) + `,"digest":"` + dig2 + `","idempotency_key":"k-2"}`,
	))
	if err != nil {
		t.Fatal(err)
	}
	e4, err := canon.Canonicalize([]byte(
		`{"v":1,"seq":4,"group":3,"group_size":2,"stream":"groups.v1","type":"appended","at":"` + obsAt + `","record":` + string(rec3) + `,"digest":"` + dig3 + `","idempotency_key":"k-3"}`,
	))
	if err != nil {
		t.Fatal(err)
	}
	e5, err := canon.Canonicalize([]byte(
		`{"v":1,"seq":5,"group":5,"group_size":1,"stream":"groups.v1","type":"appended","at":"` + obsAt + `","record":` + string(rec4) + `,"digest":"` + dig4 + `","idempotency_key":"k-4"}`,
	))
	if err != nil {
		t.Fatal(err)
	}
	wantGroup3Bytes := uint64(len(e3) + len(e4))

	jpath := filepath.Join(dir, filepath.FromSlash(streamJournalFile("groups.v1")))
	jf, err := os.OpenFile(jpath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range [][]byte{e3, e4, e5} {
		if _, err := jf.Write(append(line, '\n')); err != nil {
			_ = jf.Close()
			t.Fatal(err)
		}
	}
	_ = jf.Close()

	p5, err := st.CurrentPrefix(ctx)
	if err != nil || p5.CutSeq != 5 {
		t.Fatalf("CurrentPrefix p5: %+v, err=%v", p5, err)
	}

	// 1. Independent per-field defaults: setting MaxGroups=10 leaves MaxEntries=1024 and MaxBytes=1MiB.
	pgDefaults, err := st.ReadPage(ctx, nil, &p5, PageLimits{MaxGroups: 10})
	if err != nil {
		t.Fatalf("ReadPage(MaxGroups:10): %v", err)
	}
	if pgDefaults.AppliedLimits != (PageLimits{MaxGroups: 10, MaxEntries: DefaultPageMaxEntries, MaxBytes: DefaultPageMaxBytes}) {
		t.Fatalf("independent defaults mismatch: %+v", pgDefaults.AppliedLimits)
	}

	// 2. Ceiling violations and inverted (after > through) return ErrSchema and zero Page{}.
	for _, badLim := range []PageLimits{
		{MaxGroups: MaxPageGroupsCeiling + 1},
		{MaxEntries: MaxPageEntriesCeiling + 1},
		{MaxBytes: MaxPageBytesCeiling + 1},
	} {
		gotPage, err := st.ReadPage(ctx, nil, nil, badLim)
		if !errors.Is(err, ErrSchema) || IsIndeterminate(err) || gotPage.NextAfter != (StreamPrefix{}) {
			t.Fatalf("ceiling check %+v: got page=%+v err=%v, want determinate ErrSchema and zero Page", badLim, gotPage, err)
		}
	}
	if gotPage, err := st.ReadPage(ctx, &p5, &p2, PageLimits{}); !errors.Is(err, ErrSchema) || gotPage.NextAfter != (StreamPrefix{}) {
		t.Fatalf("inverted after>through: got page=%+v err=%v, want ErrSchema", gotPage, err)
	}

	// 3. Multi-entry group spanning a page boundary (MaxEntries: 3 starting from nil):
	// seq=1 (1 entry) + seq=2 (1 entry) fit (2 entries); group seq=3..4 (2 entries) would
	// bring total to 4 > 3, so page 1 MUST stop cleanly at seq=2 without splitting group 3..4!
	page1, err := st.ReadPage(ctx, nil, &p5, PageLimits{MaxEntries: 3})
	if err != nil {
		t.Fatalf("ReadPage page1 (MaxEntries:3): %v", err)
	}
	if page1.AtBound || len(page1.Groups) != 2 || page1.NextAfter != p2 {
		t.Fatalf("page1 expected clean stop at p2: got AtBound=%v len=%d NextAfter=%+v want p2=%+v",
			page1.AtBound, len(page1.Groups), page1.NextAfter, p2)
	}

	// 4. First group after p2 is group 3..4 (2 entries, wantGroup3Bytes canonical bytes).
	// Attempting with MaxEntries: 1 OR MaxBytes: wantGroup3Bytes-1 must return typed
	// *ErrPageLimitExceeded with zero cursor advance (zero Page{}).
	for _, tightLim := range []PageLimits{
		{MaxEntries: 1},
		{MaxBytes: wantGroup3Bytes - 1},
	} {
		zeroPage, err := st.ReadPage(ctx, &page1.NextAfter, &p5, tightLim)
		var ple *ErrPageLimitExceeded
		if !errors.As(err, &ple) || IsIndeterminate(err) {
			t.Fatalf("tight limit %+v: got err=%T %v, want determinate *ErrPageLimitExceeded", tightLim, err, err)
		}
		if zeroPage.NextAfter != (StreamPrefix{}) || zeroPage.Through != (StreamPrefix{}) || len(zeroPage.Groups) != 0 {
			t.Fatalf("tight limit %+v leaked non-zero Page on error: %+v", tightLim, zeroPage)
		}
		if ple.GroupSeq != 3 || ple.GroupEntries != 2 || ple.GroupCanonicalBytes != wantGroup3Bytes {
			t.Fatalf("ErrPageLimitExceeded fields mismatch: %+v (want seq=3 entries=2 bytes=%d)", ple, wantGroup3Bytes)
		}
	}

	// 5. Retry from the unadvanced page1.NextAfter with exact byte budget for group 3..4
	// succeeds and delivers group 3..4 whole, then final page delivers seq=5 and reaches AtBound.
	page2, err := st.ReadPage(ctx, &page1.NextAfter, &p5, PageLimits{MaxBytes: wantGroup3Bytes})
	if err != nil {
		t.Fatalf("ReadPage page2 retry: %v", err)
	}
	if page2.AtBound || len(page2.Groups) != 1 {
		t.Fatalf("page2 expected 1 group (3..4), AtBound=false: %+v", page2)
	}
	g34 := page2.Groups[0]
	if g34.GroupSeq != 3 || g34.GroupSize != 2 || g34.EndSeq != 4 || g34.CanonicalBytes != wantGroup3Bytes || len(g34.Entries) != 2 {
		t.Fatalf("group 3..4 mismatch: %+v", g34)
	}
	if page2.NextAfter.CutSeq != 4 {
		t.Fatalf("page2 NextAfter.CutSeq = %d, want 4", page2.NextAfter.CutSeq)
	}

	page3, err := st.ReadPage(ctx, &page2.NextAfter, &p5, PageLimits{MaxGroups: 1})
	if err != nil {
		t.Fatalf("ReadPage page3: %v", err)
	}
	if !page3.AtBound || page3.NextAfter != p5 || len(page3.Groups) != 1 || page3.Groups[0].GroupSeq != 5 {
		t.Fatalf("page3 mismatch: %+v", page3)
	}

	// 6. Mid-group token (cut_seq=3 inside group 3..4) rejected on both after and through
	// with *ErrPrefixMismatch (Outcome: PrefixIncompleteGroup) and zero Page{}.
	midToken := p2
	midToken.CutSeq = 3
	for _, tc := range []struct {
		bound   PrefixBound
		after   *StreamPrefix
		through *StreamPrefix
	}{
		{PrefixBoundAfter, &midToken, &p5},
		{PrefixBoundThrough, nil, &midToken},
	} {
		zp, err := st.ReadPage(ctx, tc.after, tc.through, PageLimits{})
		var pm *ErrPrefixMismatch
		if !errors.As(err, &pm) || pm.Bound != tc.bound || pm.Verification.Outcome != PrefixIncompleteGroup || zp.NextAfter != (StreamPrefix{}) {
			t.Fatalf("mid-group %s: got page=%+v err=%T %v (pm=%+v)", tc.bound, zp, err, err, pm)
		}
	}
}

func TestReadPageScenario3LiveAppendsReopenAndRepeatAtBound(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	clk := &cursorFixedClock{t: t0}
	fso := FSOptions{AllowTmpfs: true, AllowOverlay: true}

	writerStore, err := OpenOrInit(dir, OpenOrInitOptions{Clock: clk, FS: fso})
	if err != nil {
		t.Fatalf("OpenOrInit: %v", err)
	}
	defer writerStore.Close()

	wst, err := writerStore.OpenStream("feed.v1", ModeRevisioned)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	for i := 1; i <= 4; i++ {
		clk.t = clk.t.Add(time.Second)
		id := "evt-" + string(rune('a'+i-1))
		if _, err := wst.Append(ctx, Write{
			Record:         cursorRecordJSON("feed.v1", id, 1, nil, `{"i":1}`, nil),
			IdempotencyKey: "k-init-" + id,
		}); err != nil {
			t.Fatalf("Append %s: %v", id, err)
		}
	}
	prefixN, err := wst.CurrentPrefix(ctx)
	if err != nil || prefixN.CutSeq != 5 {
		t.Fatalf("prefixN: %+v, err=%v", prefixN, err)
	}

	ro, err := OpenReadOnly(dir, ReadOnlyOptions{LockTimeout: time.Second, FS: fso})
	if err != nil {
		t.Fatalf("OpenReadOnly: %v", err)
	}
	rst, err := ro.OpenExistingStream("feed.v1")
	if err != nil {
		_ = ro.Close()
		t.Fatalf("ro.OpenExistingStream: %v", err)
	}

	// First poll omits through (nil) -> captures fixed Through = prefixN (seq 5),
	// returning first 2 groups (seq 1..2).
	p1, err := rst.ReadPage(ctx, nil, nil, PageLimits{MaxGroups: 2})
	if err != nil {
		_ = ro.Close()
		t.Fatalf("ReadPage p1: %v", err)
	}
	if p1.Through != prefixN || p1.AtBound || p1.NextAfter.CutSeq != 2 {
		_ = ro.Close()
		t.Fatalf("p1 mismatch: %+v", p1)
	}

	// Concurrent writer appends 3 more records (seq 6..8) while consumer is mid-traversal!
	for i := 5; i <= 7; i++ {
		clk.t = clk.t.Add(time.Second)
		id := "evt-" + string(rune('a'+i-1))
		if _, err := wst.Append(ctx, Write{
			Record:         cursorRecordJSON("feed.v1", id, 1, nil, `{"i":2}`, nil),
			IdempotencyKey: "k-tail-" + id,
		}); err != nil {
			_ = ro.Close()
			t.Fatalf("Append tail %s: %v", id, err)
		}
	}
	prefixM, err := wst.CurrentPrefix(ctx)
	if err != nil || prefixM.CutSeq != 8 {
		_ = ro.Close()
		t.Fatalf("prefixM: %+v, err=%v", prefixM, err)
	}

	// Persist cursor and fixed upper bound as portable "v": 1 JSON, close handle,
	// reopen ReadOnlyStore, and continue bounded traversal to prefixN without seeing seq 6..8!
	afterBytes, err := FormatStreamPrefixJSON(p1.NextAfter)
	if err != nil {
		_ = ro.Close()
		t.Fatal(err)
	}
	throughBytes, err := FormatStreamPrefixJSON(p1.Through)
	if err != nil {
		_ = ro.Close()
		t.Fatal(err)
	}
	_ = ro.Close()

	ro2, err := OpenReadOnly(dir, ReadOnlyOptions{LockTimeout: time.Second, FS: fso})
	if err != nil {
		t.Fatalf("OpenReadOnly 2: %v", err)
	}
	defer ro2.Close()
	rst2, err := ro2.OpenExistingStream("feed.v1")
	if err != nil {
		t.Fatalf("ro2.OpenExistingStream: %v", err)
	}

	resumedAfter, err := ParseStreamPrefixJSON(afterBytes)
	if err != nil {
		t.Fatal(err)
	}
	resumedThrough, err := ParseStreamPrefixJSON(throughBytes)
	if err != nil {
		t.Fatal(err)
	}

	var seenSeqs []uint64
	for _, g := range p1.Groups {
		seenSeqs = append(seenSeqs, g.GroupSeq)
	}
	cur := resumedAfter
	for {
		pg, err := rst2.ReadPage(ctx, &cur, &resumedThrough, PageLimits{MaxGroups: 2})
		if err != nil {
			t.Fatalf("resumed ReadPage: %v", err)
		}
		for _, g := range pg.Groups {
			seenSeqs = append(seenSeqs, g.GroupSeq)
		}
		cur = pg.NextAfter
		if pg.AtBound {
			break
		}
	}
	if !slices.Equal(seenSeqs, []uint64{1, 2, 3, 4, 5}) || cur != prefixN {
		t.Fatalf("bounded traversal sequences: got %v (cur=%+v), want [1 2 3 4 5] (prefixN=%+v)", seenSeqs, cur, prefixN)
	}

	// Repeat poll at (prefixN, prefixN] returns an empty successful page with AtBound=true.
	emptyAtBound, err := rst2.ReadPage(ctx, &cur, &resumedThrough, PageLimits{MaxGroups: 2})
	if err != nil {
		t.Fatalf("repeat at bound: %v", err)
	}
	if !emptyAtBound.AtBound || len(emptyAtBound.Groups) != 0 || emptyAtBound.NextAfter != prefixN || emptyAtBound.Through != prefixN {
		t.Fatalf("repeat at bound mismatch: %+v", emptyAtBound)
	}

	// Next poll passes through=nil from cur=prefixN -> captures prefixM (seq 8) and delivers seq 6..8!
	var tailSeqs []uint64
	var tailBound *StreamPrefix
	for {
		pg, err := rst2.ReadPage(ctx, &cur, tailBound, PageLimits{MaxGroups: 2})
		if err != nil {
			t.Fatalf("tail ReadPage: %v", err)
		}
		if tailBound == nil {
			tb := pg.Through
			tailBound = &tb
			if tb != prefixM {
				t.Fatalf("tail poll Through: got %+v, want prefixM %+v", tb, prefixM)
			}
		}
		for _, g := range pg.Groups {
			tailSeqs = append(tailSeqs, g.GroupSeq)
		}
		cur = pg.NextAfter
		if pg.AtBound {
			break
		}
	}
	if !slices.Equal(tailSeqs, []uint64{6, 7, 8}) || cur != prefixM {
		t.Fatalf("tail sequences: got %v (cur=%+v), want [6 7 8]", tailSeqs, cur)
	}

	// Prior tip prefixN remains verifiable as PrefixExtended.
	vn, err := rst2.VerifyPrefix(ctx, prefixN)
	if err != nil || vn.Outcome != PrefixExtended || vn.Observed == nil || *vn.Observed != prefixM {
		t.Fatalf("VerifyPrefix(prefixN): %+v, err=%v", vn, err)
	}
}

func TestReadPageScenario4DivergentCopyWrongIdentityContinuationAndReclaimed(t *testing.T) {
	ctx := context.Background()
	dirA := t.TempDir()
	dirB := t.TempDir()
	for _, d := range []string{dirA, dirB} {
		if err := os.Chmod(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t0 := time.Date(2026, 12, 24, 13, 0, 0, 0, time.UTC)
	clkA := &cursorFixedClock{t: t0}
	fso := FSOptions{AllowTmpfs: true, AllowOverlay: true}

	storeA, err := OpenOrInit(dirA, OpenOrInitOptions{Clock: clkA, FS: fso})
	if err != nil {
		t.Fatal(err)
	}
	defer storeA.Close()

	stA, err := storeA.OpenStream("src.v1", ModeRevisioned)
	if err != nil {
		t.Fatal(err)
	}
	rA1, err := stA.Append(ctx, Write{
		Record:         cursorRecordJSON("src.v1", "rec-1", 1, nil, `{"branch":"A"}`, nil),
		IdempotencyKey: "ka-1",
	})
	if err != nil || rA1.Pin == nil {
		t.Fatalf("Append A1: %+v, %v", rA1, err)
	}
	pA2, err := stA.CurrentPrefix(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Copy dirA to dirFork BEFORE appending seq=3, then append different seq=3 on each!
	dirFork := filepath.Join(t.TempDir(), "fork")
	copyStoreTreeForTest(t, dirA, dirFork)

	clkA.t = clkA.t.Add(time.Second)
	rA2, err := stA.Append(ctx, Write{
		Record:         cursorRecordJSON("src.v1", "rec-2", 1, nil, `{"branch":"A-seq3"}`, nil),
		IdempotencyKey: "ka-2",
	})
	if err != nil || rA2.Pin == nil {
		t.Fatalf("Append A2: %+v, %v", rA2, err)
	}
	pA3, err := stA.CurrentPrefix(ctx)
	if err != nil || pA3.CutSeq != 3 {
		t.Fatalf("pA3: %+v, %v", pA3, err)
	}

	// Open dirFork and append a divergent seq=3 with the SAME store_id and cut_seq=3!
	clkFork := &cursorFixedClock{t: t0.Add(2 * time.Second)}
	storeFork, err := OpenExisting(dirFork, OpenOptions{Clock: clkFork, FS: fso})
	if err != nil {
		t.Fatalf("OpenExisting fork: %v", err)
	}
	defer storeFork.Close()
	stFork, err := storeFork.OpenExistingStream("src.v1", ModeRevisioned)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stFork.Append(ctx, Write{
		Record:         cursorRecordJSON("src.v1", "rec-2", 1, nil, `{"branch":"FORK-seq3"}`, nil),
		IdempotencyKey: "kf-2",
	}); err != nil {
		t.Fatal(err)
	}
	pFork3, err := stFork.CurrentPrefix(ctx)
	if err != nil || pFork3.CutSeq != 3 || pFork3.CutDigest == pA3.CutDigest {
		t.Fatalf("fork prefix expected divergent digest at seq=3: pFork3=%+v pA3=%+v", pFork3, pA3)
	}

	// 1. Divergent copy at same cut_seq=3 -> *ErrPrefixMismatch (PrefixDigestMismatch).
	if zp, err := stFork.ReadPage(ctx, &pA3, nil, PageLimits{}); zp.NextAfter != (StreamPrefix{}) {
		t.Fatalf("divergent after returned non-zero page: %+v", zp)
	} else {
		var pm *ErrPrefixMismatch
		if !errors.As(err, &pm) || pm.Bound != PrefixBoundAfter || pm.Verification.Outcome != PrefixDigestMismatch {
			t.Fatalf("divergent after: got %T %v (%+v), want PrefixDigestMismatch on after", err, err, pm)
		}
	}

	// 2. Rolled-back / shorter copy (asking for cut_seq=4 on a 3-entry stream) -> PrefixBeyondTip.
	beyond := pA3
	beyond.CutSeq = 4
	if _, err := stA.ReadPage(ctx, &beyond, nil, PageLimits{}); err == nil {
		t.Fatal("expected beyond_tip refusal")
	} else {
		var pm *ErrPrefixMismatch
		if !errors.As(err, &pm) || pm.Bound != PrefixBoundAfter || pm.Verification.Outcome != PrefixBeyondTip {
			t.Fatalf("beyond_tip: got %T %v (%+v)", err, err, pm)
		}
	}

	// 3. Malformed cursor struct fields -> ErrSchema.
	malformed := pA2
	malformed.CutSeq = 0
	if _, err := stA.ReadPage(ctx, &malformed, nil, PageLimits{}); !errors.Is(err, ErrSchema) {
		t.Fatalf("malformed after: got %v, want ErrSchema", err)
	}
	badDig := pA2
	badDig.CutDigest = "sha256:not-hex"
	if _, err := stA.ReadPage(ctx, nil, &badDig, PageLimits{}); !errors.Is(err, ErrSchema) {
		t.Fatalf("malformed through: got %v, want ErrSchema", err)
	}

	// 4. Wrong store, wrong capability, wrong stream -> *ErrPrefixMismatch (PrefixIdentityMismatch)
	// with Observed == nil (never leaking target stream's live tip on identity mismatch).
	storeB, err := OpenOrInit(dirB, OpenOrInitOptions{Clock: &cursorFixedClock{t: t0}, FS: fso})
	if err != nil {
		t.Fatal(err)
	}
	defer storeB.Close()
	stB, err := storeB.OpenStream("src.v1", ModeRevisioned)
	if err != nil {
		t.Fatal(err)
	}
	for _, badID := range []StreamPrefix{
		pA2, // wrong store ID for stB
		{Store: storeB.StoreID(), Capability: "contract: durable-record/v0", Stream: "src.v1", CutSeq: 1, CutDigest: pA2.CutDigest},
		{Store: storeB.StoreID(), Capability: durableRecordV1Capability, Stream: "other.v1", CutSeq: 1, CutDigest: pA2.CutDigest},
	} {
		if _, err := stB.ReadPage(ctx, &badID, nil, PageLimits{}); err == nil {
			t.Fatalf("expected identity_mismatch for %+v", badID)
		} else {
			var pm *ErrPrefixMismatch
			if !errors.As(err, &pm) || pm.Verification.Outcome != PrefixIdentityMismatch || pm.Verification.Observed != nil || pm.Verification.SealedFinal != nil {
				t.Fatalf("identity_mismatch %+v: got %T %v (%+v)", badID, err, err, pm)
			}
		}
	}

	// 5. Seal and compact src.v1 -> dst.v1 with ReclaimPredecessor: true:
	// - dst.v1 journal contains stream_opened (with continues), imported appended records,
	//   and restrictions_reviewed!
	// - Passing a src.v1 prefix to dst.v1 ReadPage does NOT rebase; it fails with PrefixIdentityMismatch!
	// - Calling ReadPage on the stale stA handle to reclaimed src.v1 fails with ErrStreamSealed!
	clkA.t = clkA.t.Add(time.Second)
	compRes, err := storeA.SealAndCompactStream(ctx, CompactionRequest{
		SourceStream:      "src.v1",
		DestinationStream: "dst.v1",
		Mode:              ModeRevisioned,
		Records: []CompactedRecord{
			{
				SourcePin:      *rA1.Pin,
				Record:         cursorRecordJSON("dst.v1", "rec-1", 1, nil, `{"branch":"A"}`, nil),
				IdempotencyKey: "imp-1",
			},
			{
				SourcePin:      *rA2.Pin,
				Record:         cursorRecordJSON("dst.v1", "rec-2", 1, nil, `{"branch":"A-seq3"}`, nil),
				IdempotencyKey: "imp-2",
			},
		},
		Reviewer:           Provenance{ActorKind: "human", Actor: "ops"},
		Authorization:      Authorization{Ref: "auth:compact", Digest: "sha256:" + strings.Repeat("2", 64)},
		ReclaimPredecessor: true,
	})
	if err != nil || compRes.Outcome != CompactionOutcomeCompacted {
		t.Fatalf("SealAndCompactStream: %+v, err=%v", compRes, err)
	}

	if _, err := stA.ReadPage(ctx, nil, nil, PageLimits{}); !errors.Is(err, ErrStreamSealed) {
		t.Fatalf("reclaimed source handle ReadPage: got %v, want ErrStreamSealed", err)
	}

	roA, err := OpenReadOnly(dirA, ReadOnlyOptions{FS: fso})
	if err != nil {
		t.Fatal(err)
	}
	defer roA.Close()
	if _, err := roA.OpenExistingStream("src.v1"); !errors.Is(err, ErrStreamSealed) {
		t.Fatalf("ro.OpenExistingStream(reclaimed): got %v, want ErrStreamSealed", err)
	}

	dstRO, err := roA.OpenExistingStream("dst.v1")
	if err != nil {
		t.Fatalf("ro.OpenExistingStream(dst.v1): %v", err)
	}
	if _, err := dstRO.ReadPage(ctx, &pA2, nil, PageLimits{}); err == nil {
		t.Fatal("expected identity_mismatch when passing predecessor prefix to continuation stream")
	} else {
		var pm *ErrPrefixMismatch
		if !errors.As(err, &pm) || pm.Verification.Outcome != PrefixIdentityMismatch || pm.Verification.Observed != nil {
			t.Fatalf("continuation rebase guard: got %T %v (%+v)", err, err, pm)
		}
	}

	dstPage, err := dstRO.ReadPage(ctx, nil, nil, PageLimits{})
	if err != nil {
		t.Fatalf("dstRO.ReadPage: %v", err)
	}
	if !dstPage.AtBound || len(dstPage.Groups) != 4 {
		t.Fatalf("dstPage expected 4 groups (stream_opened, 2 imports, restrictions_reviewed): %+v", dstPage)
	}
	if dstPage.Groups[0].Entries[0].Kind != PageEntryStreamOpened ||
		dstPage.Groups[1].Entries[0].Kind != PageEntryAppended ||
		dstPage.Groups[2].Entries[0].Kind != PageEntryAppended ||
		dstPage.Groups[3].Entries[0].Kind != PageEntryRestrictionsReviewed ||
		dstPage.Groups[3].Entries[0].Pin != nil {
		t.Fatalf("dstPage entry kinds/pins mismatch: %+v", dstPage.Groups)
	}
}

func copyStoreTreeForTest(t *testing.T, src, dst string) {
	t.Helper()
	if err := os.MkdirAll(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	err := filepath.WalkDir(src, func(p string, d os.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		rel, err := filepath.Rel(src, p)
		if err != nil || rel == "." {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			if err := os.MkdirAll(target, 0o700); err != nil {
				return err
			}
			return os.Chmod(target, 0o700)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o600)
	})
	if err != nil {
		t.Fatalf("copyStoreTreeForTest: %v", err)
	}
}

func TestReadPageScenario5TornTailDamagedIndexesLocksAndCancellation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 24, 14, 0, 0, 0, time.UTC)
	clk := &cursorFixedClock{t: t0}
	fso := FSOptions{AllowTmpfs: true, AllowOverlay: true}

	store, err := OpenOrInit(dir, OpenOrInitOptions{Clock: clk, FS: fso})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	st, err := store.OpenStream("ops.v1", ModeRevisioned)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		clk.t = clk.t.Add(time.Second)
		id := "r-" + string(rune('0'+i))
		if _, err := st.Append(ctx, Write{
			Record:         cursorRecordJSON("ops.v1", id, 1, nil, `{"v":1}`, nil),
			IdempotencyKey: "k-" + id,
		}); err != nil {
			t.Fatal(err)
		}
	}
	p2Prefix := func() StreamPrefix {
		pg, err := st.ReadPage(ctx, nil, nil, PageLimits{MaxGroups: 2})
		if err != nil {
			t.Fatal(err)
		}
		return pg.NextAfter
	}()

	// 1. Corrupt derived index files on disk: ReadOnlyStore and OpenSnapshot ReadPage
	// replay the journal directly, succeed, and leave the corrupted index bytes untouched!
	sdir := filepath.Join(dir, filepath.FromSlash(streamDir("ops.v1")))
	for _, idxName := range []string{"heads.idx", "records.idx", "keys.idx"} {
		if err := os.WriteFile(filepath.Join(sdir, idxName), []byte("corrupt-index-bytes"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	beforeCorruptIdx := snapshotTreeHashes(t, dir)

	ro, err := OpenReadOnly(dir, ReadOnlyOptions{FS: fso})
	if err != nil {
		t.Fatal(err)
	}
	rst, err := ro.OpenExistingStream("ops.v1")
	if err != nil {
		_ = ro.Close()
		t.Fatal(err)
	}
	roPage, err := rst.ReadPage(ctx, nil, nil, PageLimits{})
	if err != nil || !roPage.AtBound || len(roPage.Groups) != 4 {
		_ = ro.Close()
		t.Fatalf("ro ReadPage with damaged indexes: %+v, err=%v", roPage, err)
	}
	_ = ro.Close()
	assertTreeUnchanged(t, beforeCorruptIdx, snapshotTreeHashes(t, dir))

	snapDir := filepath.Join(t.TempDir(), "snap")
	copyStoreTreeForTest(t, dir, snapDir)
	_ = os.Remove(filepath.Join(snapDir, "lock"))
	beforeSnap := snapshotTreeHashes(t, snapDir)
	snap, err := OpenSnapshot(snapDir, SnapshotOptions{FS: fso})
	if err != nil {
		t.Fatal(err)
	}
	sst, err := snap.OpenExistingStream("ops.v1")
	if err != nil {
		_ = snap.Close()
		t.Fatal(err)
	}
	snapPage, err := sst.ReadPage(ctx, nil, nil, PageLimits{})
	if err != nil || !snapPage.AtBound || len(snapPage.Groups) != 4 {
		_ = snap.Close()
		t.Fatalf("snapshot ReadPage: %+v, err=%v", snapPage, err)
	}
	_ = snap.Close()
	assertTreeUnchanged(t, beforeSnap, snapshotTreeHashes(t, snapDir))

	// 2. Context cancellation (both pre-canceled and in-flight at every check point,
	// including during final NextAfter CutDigest computation on a non-final page)
	// returns the cancellation error and zero Page{} with no usable NextAfter.
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if zp, err := st.ReadPage(canceledCtx, nil, nil, PageLimits{}); !errors.Is(err, context.Canceled) || zp.NextAfter != (StreamPrefix{}) {
		t.Fatalf("canceled ReadPage: got page=%+v err=%v", zp, err)
	}
	for _, callFn := range []struct {
		label string
		run   func(context.Context) (Page, error)
	}{
		{"Stream.ReadPage(non-final)", func(c context.Context) (Page, error) {
			return st.ReadPage(c, nil, nil, PageLimits{MaxGroups: 2})
		}},
		{"ReadOnlyStream.ReadPage(non-final)", func(c context.Context) (Page, error) {
			roTmp, err := OpenReadOnly(dir, ReadOnlyOptions{FS: fso})
			if err != nil {
				t.Fatal(err)
			}
			defer roTmp.Close()
			rstTmp, err := roTmp.OpenExistingStream("ops.v1")
			if err != nil {
				t.Fatal(err)
			}
			return rstTmp.ReadPage(c, nil, nil, PageLimits{MaxGroups: 2})
		}},
	} {
		// Measure how many ctx.Err() polls a complete successful non-final ReadPage performs,
		// then fail deterministically at every single poll 1..totalPolls (including the
		// post-CutDigest check right before returning Page).
		probeCtx := &nthErrContext{Context: ctx, failAt: 1 << 30}
		okPage, err := callFn.run(probeCtx)
		if err != nil || okPage.AtBound || okPage.NextAfter.CutSeq != 2 {
			t.Fatalf("%s probe run failed: page=%+v err=%v", callFn.label, okPage, err)
		}
		totalPolls := probeCtx.calls.Load()
		if totalPolls < 4 {
			t.Fatalf("%s expected >= 4 ctx.Err() checks (entry, under-lock, group/entry walk, post-CutDigest), got %d", callFn.label, totalPolls)
		}
		for failAt := int32(1); failAt <= totalPolls; failAt++ {
			stepCtx := &nthErrContext{Context: ctx, failAt: failAt}
			zp, err := callFn.run(stepCtx)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("%s failAt=%d/%d: got err=%v, want context.DeadlineExceeded", callFn.label, failAt, totalPolls, err)
			}
			if zp.NextAfter != (StreamPrefix{}) || zp.Through != (StreamPrefix{}) || zp.AtBound || len(zp.Groups) != 0 {
				t.Fatalf("%s failAt=%d/%d leaked non-zero Page on cancellation: %+v", callFn.label, failAt, totalPolls, zp)
			}
		}
	}

	// 3. Lock contention and immediate per-call lock release:
	// - While an exclusive lock is held externally, ReadOnlyStream.ReadPage fails fast with ErrLocked.
	// - While a shared lock is held externally, writable Stream.ReadPage fails fast with ErrLocked
	//   while ReadOnlyStream.ReadPage succeeds concurrently under LOCK_SH!
	roLive, err := OpenReadOnly(dir, ReadOnlyOptions{LockTimeout: 0, FS: fso})
	if err != nil {
		t.Fatal(err)
	}
	defer roLive.Close()
	rstLive, err := roLive.OpenExistingStream("ops.v1")
	if err != nil {
		t.Fatal(err)
	}

	lf, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	relEx, err := lock.AcquireFile(lf, 0)
	if err != nil {
		_ = lf.Close()
		t.Fatal(err)
	}
	if zp, err := rstLive.ReadPage(ctx, nil, nil, PageLimits{}); !errors.Is(err, ErrLocked) || zp.NextAfter != (StreamPrefix{}) {
		_ = relEx()
		_ = lf.Close()
		t.Fatalf("ro ReadPage under exclusive lock: got page=%+v err=%v, want ErrLocked", zp, err)
	}
	_ = relEx()
	_ = lf.Close()

	lfSh, err := os.Open(filepath.Join(dir, "lock"))
	if err != nil {
		t.Fatal(err)
	}
	relSh, err := lock.AcquireFileShared(lfSh, 0)
	if err != nil {
		_ = lfSh.Close()
		t.Fatal(err)
	}
	if zp, err := st.ReadPage(ctx, nil, nil, PageLimits{}); !errors.Is(err, ErrLocked) || zp.NextAfter != (StreamPrefix{}) {
		_ = relSh()
		_ = lfSh.Close()
		t.Fatalf("writable ReadPage under shared lock: got page=%+v err=%v, want ErrLocked", zp, err)
	}
	if pg, err := rstLive.ReadPage(ctx, nil, nil, PageLimits{MaxGroups: 1}); err != nil || len(pg.Groups) != 1 {
		_ = relSh()
		_ = lfSh.Close()
		t.Fatalf("ro ReadPage under shared lock should succeed: got %+v, err=%v", pg, err)
	}
	_ = relSh()
	_ = lfSh.Close()

	// After rstLive.ReadPage returns, its shared lock is already released, so an immediate
	// writable Append with LockTimeout=0 succeeds without contention!
	clk.t = clk.t.Add(time.Second)
	if _, err := st.Append(ctx, Write{
		Record:         cursorRecordJSON("ops.v1", "r-after-read", 1, nil, `{"v":2}`, nil),
		IdempotencyKey: "k-after-read",
	}); err != nil {
		t.Fatalf("Append immediately after ro ReadPage failed: %v", err)
	}

	// 4. Torn tail (both torn_line and incomplete_group) must fail closed with *ErrDamagedTail
	// even when caller asks ONLY for an earlier undamaged (nil, p2Prefix] range!
	jpath := filepath.Join(sdir, "journal.ndjson")
	origJournal, err := os.ReadFile(jpath)
	if err != nil {
		t.Fatal(err)
	}

	// 4a. Torn final line.
	if err := os.WriteFile(jpath, append(slices.Clone(origJournal), []byte(`{"v":1,"seq":6`)...), 0o600); err != nil {
		t.Fatal(err)
	}
	beforeTorn := snapshotTreeHashes(t, dir)
	if zp, err := rstLive.ReadPage(ctx, nil, &p2Prefix, PageLimits{MaxGroups: 1}); zp.NextAfter != (StreamPrefix{}) {
		t.Fatalf("torn tail salvaged prefix page: %+v", zp)
	} else {
		var dt *ErrDamagedTail
		if !errors.As(err, &dt) || dt.Kind != DamagedTornLine {
			t.Fatalf("torn tail: got %T %v, want *ErrDamagedTail(torn_line)", err, err)
		}
	}
	assertTreeUnchanged(t, beforeTorn, snapshotTreeHashes(t, dir))

	// 4b. Incomplete final multi-entry group.
	obsAt := FormatInstant(clk.t.Add(time.Second))
	recInc := cursorRecordJSON("ops.v1", "r-inc", 1, nil, `{"v":3}`, nil)
	digInc, _ := canon.Digest(recInc)
	incLine, err := canon.Canonicalize([]byte(
		`{"v":1,"seq":6,"group":6,"group_size":2,"stream":"ops.v1","type":"appended","at":"` + obsAt + `","record":` + string(recInc) + `,"digest":"` + digInc + `","idempotency_key":"k-inc"}`,
	))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(jpath, append(append(slices.Clone(origJournal), incLine...), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if zp, err := st.ReadPage(ctx, nil, &p2Prefix, PageLimits{MaxGroups: 1}); zp.NextAfter != (StreamPrefix{}) {
		t.Fatalf("incomplete group salvaged prefix page: %+v", zp)
	} else {
		var dt *ErrDamagedTail
		if !errors.As(err, &dt) || dt.Kind != DamagedIncompleteGroup {
			t.Fatalf("incomplete group: got %T %v, want *ErrDamagedTail(incomplete_group)", err, err)
		}
	}

	// Restore clean journal, check SEALED quarantine refusal, and verify writable ReadPage
	// does NOT recreate a missing lock file.
	if err := os.WriteFile(jpath, origJournal, 0o600); err != nil {
		t.Fatal(err)
	}
	sealedMarker := filepath.Join(sdir, "SEALED")
	if err := os.WriteFile(sealedMarker, []byte("quarantine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if zp, err := st.ReadPage(ctx, nil, nil, PageLimits{}); !errors.Is(err, ErrStreamSealed) || zp.NextAfter != (StreamPrefix{}) {
		t.Fatalf("quarantine SEALED writable ReadPage: got page=%+v err=%v, want ErrStreamSealed", zp, err)
	}
	if zp, err := rstLive.ReadPage(ctx, nil, nil, PageLimits{}); !errors.Is(err, ErrStreamSealed) || zp.NextAfter != (StreamPrefix{}) {
		t.Fatalf("quarantine SEALED ro ReadPage: got page=%+v err=%v, want ErrStreamSealed", zp, err)
	}
	if err := os.Remove(sealedMarker); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "lock")); err != nil {
		t.Fatal(err)
	}
	beforeNoLock := snapshotTreeHashes(t, dir)
	if zp, err := st.ReadPage(ctx, nil, nil, PageLimits{}); zp.NextAfter != (StreamPrefix{}) {
		t.Fatalf("missing lock returned page: %+v", zp)
	} else {
		var ioe *IOError
		if !errors.As(err, &ioe) || ioe.Op != "lock" || ioe.Class != "not_found" || IsIndeterminate(err) {
			t.Fatalf("missing lock: got %T %v, want determinate *IOError{lock, not_found}", err, err)
		}
	}
	assertTreeUnchanged(t, beforeNoLock, snapshotTreeHashes(t, dir))
}

func TestReadPageScenario6PostThroughProtectionRestoreAndMissingBody(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)
	clk := &cursorFixedClock{t: t0}
	fso := FSOptions{AllowTmpfs: true, AllowOverlay: true}

	store, err := OpenOrInit(dir, OpenOrInitOptions{Clock: clk, FS: fso})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	st, err := store.OpenStream("custody.v1", ModeRevisioned)
	if err != nil {
		t.Fatal(err)
	}

	bodyBytes := []byte("external-body-payload-scenario-6")
	bref, lease, err := store.PutBody(ctx, bytes.NewReader(bodyBytes), "application/octet-stream")
	if err != nil {
		t.Fatalf("PutBody: %v", err)
	}
	clk.t = clk.t.Add(time.Second)
	r1, err := st.Append(ctx, Write{
		Record:         cursorRecordJSON("custody.v1", "doc-1", 1, nil, "", &bref),
		IdempotencyKey: "k-doc-1",
		Lease:          &lease,
	})
	if err != nil || r1.Pin == nil {
		t.Fatalf("Append doc-1: %+v, %v", r1, err)
	}
	clk.t = clk.t.Add(time.Second)
	r2, err := st.Append(ctx, Write{
		Record:         cursorRecordJSON("custody.v1", "doc-2", 1, nil, `{"public":true}`, nil),
		IdempotencyKey: "k-doc-2",
	})
	if err != nil || r2.Pin == nil {
		t.Fatalf("Append doc-2: %+v, %v", r2, err)
	}

	// Capture fixed Through BEFORE applying protection hold!
	throughBeforeHold, err := st.CurrentPrefix(ctx)
	if err != nil || throughBeforeHold.CutSeq != 3 {
		t.Fatalf("throughBeforeHold: %+v, %v", throughBeforeHold, err)
	}

	// Apply tombstone hold on doc-2 AFTER throughBeforeHold.
	clk.t = clk.t.Add(time.Second)
	obsAt := FormatInstant(t0)
	holdDoc2, err := st.Protect(ctx, ProtectionRequest{
		Raw: cursorProtectJSON("custody.v1", "tombstone", *r2.Pin, 0, "hold-doc-2", obsAt),
	})
	if err != nil || holdDoc2.Outcome != "tombstoned" {
		t.Fatalf("Protect tombstone: %+v, %v", holdDoc2, err)
	}

	// ReadPage over (nil, throughBeforeHold] still reports the historical Pin for doc-2 (metadata only),
	// proving historical prefix integrity is distinct from current serving eligibility.
	pg, err := st.ReadPage(ctx, nil, &throughBeforeHold, PageLimits{})
	if err != nil || !pg.AtBound || len(pg.Groups) != 3 {
		t.Fatalf("ReadPage(nil, throughBeforeHold): %+v, err=%v", pg, err)
	}
	if pg.Groups[2].Entries[0].Pin == nil || *pg.Groups[2].Entries[0].Pin != *r2.Pin {
		t.Fatalf("expected historical pin for doc-2 in page: %+v", pg.Groups[2])
	}

	// Through NEVER freezes authorization: attempting to serve or reuse r2.Pin via Release / ReadServed
	// MUST be refused because of the later hold at seq=4!
	sr, err := st.ReadServed(ctx, *r2.Pin, ClosureMetadataOnly, nil)
	if err != nil || sr.Outcome != ServedReadNotServed {
		t.Fatalf("ReadServed on post-Through held pin: %+v, err=%v (want not_served)", sr, err)
	}
	relHeld, err := st.Release(ctx, UseRequest{
		Purpose:   PurposeReuse,
		Selection: []Pin{*r2.Pin},
		Closure:   ClosureMetadataOnly,
	}, nil)
	if err != nil || relHeld.Outcome != ReleaseRefused || relHeld.RefusalReason != "protected_use" {
		t.Fatalf("Release(Selection:[held]) expected protected_use refusal: %+v, err=%v", relHeld, err)
	}

	// Restoring doc-2 makes r2.Pin eligible again without another content append!
	clk.t = clk.t.Add(time.Second)
	if pr, err := st.Protect(ctx, ProtectionRequest{
		Raw: cursorProtectJSON("custody.v1", "restore", *r2.Pin, holdDoc2.Seq, "restore-doc-2", obsAt),
	}); err != nil || pr.Outcome != "untombstoned" {
		t.Fatalf("Protect restore: %+v, %v", pr, err)
	}
	srRestored, err := st.ReadServed(ctx, *r2.Pin, ClosureMetadataOnly, nil)
	if err != nil || srRestored.Outcome != ServedReadServed {
		t.Fatalf("ReadServed after restore: %+v, err=%v (want served)", srRestored, err)
	}

	// Remove the external body file on disk: ReadPage and ClosureMetadataOnly Release
	// still succeed, while ClosureFullContent Release refuses on body_closure!
	if err := os.RemoveAll(filepath.Join(dir, "bodies")); err != nil {
		t.Fatal(err)
	}
	pgAfterBodyLoss, err := st.ReadPage(ctx, nil, nil, PageLimits{})
	if err != nil || !pgAfterBodyLoss.AtBound || len(pgAfterBodyLoss.Groups) != 5 {
		t.Fatalf("ReadPage after missing external body: %+v, err=%v", pgAfterBodyLoss, err)
	}
	relFull, err := st.Release(ctx, UseRequest{
		Purpose:   PurposeServe,
		Selection: []Pin{*r1.Pin},
		Closure:   ClosureFullContent,
	}, nil)
	if err != nil || relFull.Outcome != ReleaseRefused || relFull.RefusalReason != "body_closure" {
		t.Fatalf("ClosureFullContent with missing body: got %+v, err=%v (want refused/body_closure)", relFull, err)
	}
	relMeta, err := st.Release(ctx, UseRequest{
		Purpose:   PurposeReuse,
		Selection: []Pin{*r1.Pin},
		Closure:   ClosureMetadataOnly,
	}, nil)
	if err != nil || relMeta.Outcome != ReleaseReleased {
		t.Fatalf("ClosureMetadataOnly with missing body: got %+v, err=%v (want released)", relMeta, err)
	}
}

// nthErrContext transitions Err() from nil to context.DeadlineExceeded on the
// failAt-th call to Err(), allowing deterministic testing of in-flight
// cancellation at every check point (including post-CutDigest).
type nthErrContext struct {
	context.Context
	failAt int32
	calls  atomic.Int32
}

func (c *nthErrContext) Err() error {
	if c.calls.Add(1) >= c.failAt {
		return context.DeadlineExceeded
	}
	return nil
}

// consumerDerivedState models a local consumer's derived state recovered under
// PurposeReuse + ClosureMetadataOnly (retaining retired records while omitting held records).
type consumerDerivedState struct {
	records map[Pin]string
}

func fullReuseRecovery(t *testing.T, ctx context.Context, rs *ReadOnlyStream) consumerDerivedState {
	t.Helper()
	records := map[Pin]string{}
	res, err := rs.Release(ctx, UseRequest{
		Purpose: PurposeReuse,
		Closure: ClosureMetadataOnly,
	}, releaseFuncSink(func(_ context.Context, h FrameHeader, r io.Reader) error {
		b, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		records[h.Pin] = string(b)
		return nil
	}))
	if err != nil || res.Outcome != ReleaseReleased {
		t.Fatalf("fullReuseRecovery Release: %+v, err=%v", res, err)
	}
	return consumerDerivedState{records: records}
}

// incrementalReuseConsumer models an incremental state-recovery consumer:
//   - persists cursor ONLY after committing derived state (at-least-once redelivery safe),
//   - never calls Release with an empty Selection from a control-only or empty page,
//   - triggers fallback full Release(PurposeReuse, ClosureMetadataOnly) rescan whenever
//     tombstoned, untombstoned, retired, or restrictions_reviewed control entries appear,
//     OR when explicit-selection Release refuses with protected_use (e.g. post-Through hold
//     or mixed held + eligible pins in one page).
type incrementalReuseConsumer struct {
	cursorJSON               []byte
	records                  map[Pin]string
	selectedMerges           int
	explicitRefusalFallbacks int
	controlFullRescans       int
}

func (c *incrementalReuseConsumer) pollUntil(
	t *testing.T,
	ctx context.Context,
	rs *ReadOnlyStream,
	fixedThrough *StreamPrefix,
	limits PageLimits,
	crashBeforeCheckpointOnFirstPage bool,
) {
	t.Helper()
	if c.records == nil {
		c.records = map[Pin]string{}
	}
	var after *StreamPrefix
	if len(c.cursorJSON) > 0 {
		parsed, err := ParseStreamPrefixJSON(c.cursorJSON)
		if err != nil {
			t.Fatalf("ParseStreamPrefixJSON cursor: %v", err)
		}
		after = &parsed
	}

	through := fixedThrough
	pageNum := 0
	for {
		pageNum++
		pg, err := rs.ReadPage(ctx, after, through, limits)
		if err != nil {
			t.Fatalf("consumer ReadPage: %v", err)
		}
		if through == nil {
			tb := pg.Through
			through = &tb
		}

		var candidatePins []Pin
		needFullRescan := false
		for _, g := range pg.Groups {
			for _, e := range g.Entries {
				switch e.Kind {
				case PageEntryAppended, PageEntryRevised:
					if e.Pin == nil {
						t.Fatalf("missing Pin on %s entry seq=%d", e.Kind, e.Seq)
					}
					candidatePins = append(candidatePins, *e.Pin)
				case PageEntryTombstoned, PageEntryUntombstoned, PageEntryRetired, PageEntryRestrictionsReviewed:
					needFullRescan = true
				}
			}
		}

		if needFullRescan {
			c.controlFullRescans++
			full := fullReuseRecovery(t, ctx, rs)
			c.records = full.records
		} else if len(candidatePins) > 0 {
			// Explicit-selection guard: candidatePins is strictly non-empty here.
			fetched := map[Pin]string{}
			res, err := rs.Release(ctx, UseRequest{
				Purpose:   PurposeReuse,
				Selection: candidatePins,
				Closure:   ClosureMetadataOnly,
			}, releaseFuncSink(func(_ context.Context, h FrameHeader, r io.Reader) error {
				b, err := io.ReadAll(r)
				if err != nil {
					return err
				}
				fetched[h.Pin] = string(b)
				return nil
			}))
			if err != nil {
				t.Fatalf("consumer explicit Release: %v", err)
			}
			if res.Outcome == ReleaseReleased {
				c.selectedMerges++
				for k, v := range fetched {
					c.records[k] = v
				}
			} else if res.Outcome == ReleaseRefused && res.RefusalReason == "protected_use" {
				// Mixed held/eligible pins or post-Through hold: fall back to full Reuse scan
				// so eligible records are applied and held records are omitted cleanly.
				c.explicitRefusalFallbacks++
				full := fullReuseRecovery(t, ctx, rs)
				c.records = full.records
			} else {
				t.Fatalf("unexpected consumer Release outcome: %+v", res)
			}
		}

		if crashBeforeCheckpointOnFirstPage && pageNum == 1 {
			// Simulate process crash AFTER mutating in-memory/local state and BEFORE
			// persisting NextAfter, forcing redelivery on restart.
			return
		}

		rawNext, err := FormatStreamPrefixJSON(pg.NextAfter)
		if err != nil {
			t.Fatalf("FormatStreamPrefixJSON(NextAfter): %v", err)
		}
		c.cursorJSON = rawNext
		nextCopy := pg.NextAfter
		after = &nextCopy

		if pg.AtBound {
			break
		}
	}
}

func assertConsumerMatchesFullReuse(t *testing.T, label string, got map[Pin]string, want consumerDerivedState) {
	t.Helper()
	if len(got) != len(want.records) {
		t.Fatalf("%s: derived record count=%d, want=%d\ngot=%v\nwant=%v", label, len(got), len(want.records), got, want.records)
	}
	for p, body := range want.records {
		if got[p] != body {
			t.Fatalf("%s: record mismatch for pin %+v", label, p)
		}
	}
}

func assertCursorEqualsPrefix(t *testing.T, label string, cursorJSON []byte, want StreamPrefix) {
	t.Helper()
	got, err := ParseStreamPrefixJSON(cursorJSON)
	if err != nil {
		t.Fatalf("%s: ParseStreamPrefixJSON: %v", label, err)
	}
	if got != want {
		t.Fatalf("%s: persisted cursor=%+v, want %+v", label, got, want)
	}
}

func TestReadPageScenario8ConsumerRestartEquivalenceHarness(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 24, 16, 0, 0, 0, time.UTC)
	clk := &cursorFixedClock{t: t0}
	fso := FSOptions{AllowTmpfs: true, AllowOverlay: true}

	store, err := OpenOrInit(dir, OpenOrInitOptions{Clock: clk, FS: fso})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	wst, err := store.OpenStream("runner.v1", ModeRevisioned)
	if err != nil {
		t.Fatal(err)
	}

	ro, err := OpenReadOnly(dir, ReadOnlyOptions{LockTimeout: time.Second, FS: fso})
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	rst, err := ro.OpenExistingStream("runner.v1")
	if err != nil {
		t.Fatal(err)
	}

	// Phase 1A (normal appends + revision + crash/restart redelivery with ZERO control
	// entries and ZERO full rescans): proves incremental selected-Release merges build the
	// complete derived state on their own without any later full rescan masking dropped pages.
	clk.t = clk.t.Add(time.Second)
	r1v1, err := wst.Append(ctx, Write{
		Record:         cursorRecordJSON("runner.v1", "run-1", 1, nil, `{"step":1}`, nil),
		IdempotencyKey: "k-r1v1",
	})
	if err != nil || r1v1.Pin == nil {
		t.Fatal(err)
	}
	clk.t = clk.t.Add(time.Second)
	r1v2, err := wst.Append(ctx, Write{
		Record:         cursorRecordJSON("runner.v1", "run-1", 2, r1v1.Pin, `{"step":2}`, nil),
		IdempotencyKey: "k-r1v2",
	})
	if err != nil || r1v2.Pin == nil {
		t.Fatal(err)
	}
	clk.t = clk.t.Add(time.Second)
	r2v1, err := wst.Append(ctx, Write{
		Record:         cursorRecordJSON("runner.v1", "run-2", 1, nil, `{"step":1}`, nil),
		IdempotencyKey: "k-r2v1",
	})
	if err != nil || r2v1.Pin == nil {
		t.Fatal(err)
	}
	clk.t = clk.t.Add(time.Second)
	r3v1, err := wst.Append(ctx, Write{
		Record:         cursorRecordJSON("runner.v1", "run-3", 1, nil, `{"step":"retired-kept-in-reuse"}`, nil),
		IdempotencyKey: "k-r3v1",
	})
	if err != nil || r3v1.Pin == nil {
		t.Fatal(err)
	}
	tip1A, err := wst.CurrentPrefix(ctx)
	if err != nil || tip1A.CutSeq != 5 {
		t.Fatalf("tip1A: %+v, %v", tip1A, err)
	}

	consumer := &incrementalReuseConsumer{}
	// Crash after page 1 (seq 1..2: stream_opened + r1v1) before persisting cursor:
	consumer.pollUntil(t, ctx, rst, nil, PageLimits{MaxGroups: 2}, true)
	if len(consumer.cursorJSON) != 0 {
		t.Fatal("expected uncheckpointed cursor after simulated crash")
	}
	if consumer.controlFullRescans != 0 || consumer.explicitRefusalFallbacks != 0 || consumer.selectedMerges != 1 {
		t.Fatalf("phase1A crash counters unexpected: %+v", consumer)
	}
	if len(consumer.records) != 1 || consumer.records[*r1v1.Pin] == "" {
		t.Fatalf("phase1A pre-crash page merge missing r1v1: %v", consumer.records)
	}

	// Restart from uncheckpointed cursor (redelivering page 1) and finish to tip1A (seq 5)
	// using ONLY incremental selected-Release merges (zero full rescans!).
	consumer.pollUntil(t, ctx, rst, nil, PageLimits{MaxGroups: 2}, false)
	if consumer.controlFullRescans != 0 || consumer.explicitRefusalFallbacks != 0 || consumer.selectedMerges < 3 {
		t.Fatalf("phase1A expected zero full rescans and >=3 selected merges, got %+v", consumer)
	}
	assertCursorEqualsPrefix(t, "phase1A-cursor", consumer.cursorJSON, tip1A)
	want1A := fullReuseRecovery(t, ctx, rst)
	if len(want1A.records) != 4 {
		t.Fatalf("expected 4 revisions in want1A, got %d", len(want1A.records))
	}
	assertConsumerMatchesFullReuse(t, "phase1A-pure-selected-merges-after-redelivery", consumer.records, want1A)

	// Phase 1B: retire run-3 (control entry triggers rescan; PurposeReuse retains retired run-3).
	clk.t = clk.t.Add(time.Second)
	if ret, err := wst.Retire(ctx, "run-3", RetireRetention, WithRetireKey("k-ret-r3")); err != nil || ret.Outcome != RetireOutcomeRetired {
		t.Fatalf("Retire run-3: %+v, %v", ret, err)
	}
	tip1B, err := wst.CurrentPrefix(ctx)
	if err != nil {
		t.Fatal(err)
	}
	consumer.pollUntil(t, ctx, rst, nil, PageLimits{MaxGroups: 2}, false)
	if consumer.controlFullRescans != 1 {
		t.Fatalf("phase1B expected 1 control full rescan, got %d", consumer.controlFullRescans)
	}
	assertCursorEqualsPrefix(t, "phase1B-cursor", consumer.cursorJSON, tip1B)
	want1B := fullReuseRecovery(t, ctx, rst)
	if _, ok := want1B.records[*r3v1.Pin]; !ok {
		t.Fatal("expected retired run-3 to be present in PurposeReuse recovery")
	}
	assertConsumerMatchesFullReuse(t, "phase1B-retired", consumer.records, want1B)

	// Phase 2A (isolated explicit-selection refusal fallback BEFORE any control page is read):
	// Append run-4 and run-5, capture fixed through2A (seq 8, containing ONLY content appends),
	// THEN apply tombstone holds on run-2 and run-4 at seq 9..10 AFTER through2A!
	// Polling to fixed through2A reads ONLY [appended run-4, appended run-5] (zero control entries),
	// hits explicit-selection Release refusal (`protected_use` on run-4), and MUST recover
	// exact equivalence via the explicit-refusal fallback BEFORE reading seq 9..10!
	clk.t = clk.t.Add(time.Second)
	r4v1, err := wst.Append(ctx, Write{
		Record:         cursorRecordJSON("runner.v1", "run-4", 1, nil, `{"step":"will-hold"}`, nil),
		IdempotencyKey: "k-r4v1",
	})
	if err != nil || r4v1.Pin == nil {
		t.Fatal(err)
	}
	clk.t = clk.t.Add(time.Second)
	r5v1, err := wst.Append(ctx, Write{
		Record:         cursorRecordJSON("runner.v1", "run-5", 1, nil, `{"step":"eligible"}`, nil),
		IdempotencyKey: "k-r5v1",
	})
	if err != nil || r5v1.Pin == nil {
		t.Fatal(err)
	}
	through2A, err := wst.CurrentPrefix(ctx)
	if err != nil || through2A.CutSeq != 8 {
		t.Fatalf("through2A: %+v, %v", through2A, err)
	}

	obsAt := FormatInstant(t0)
	clk.t = clk.t.Add(time.Second)
	holdR2, err := wst.Protect(ctx, ProtectionRequest{
		Raw: cursorProtectJSON("runner.v1", "tombstone", *r2v1.Pin, 0, "hold-r2", obsAt),
	})
	if err != nil || holdR2.Outcome != "tombstoned" {
		t.Fatalf("hold r2: %+v, %v", holdR2, err)
	}
	clk.t = clk.t.Add(time.Second)
	if pr, err := wst.Protect(ctx, ProtectionRequest{
		Raw: cursorProtectJSON("runner.v1", "tombstone", *r4v1.Pin, 0, "hold-r4", obsAt),
	}); err != nil || pr.Outcome != "tombstoned" {
		t.Fatalf("hold r4: %+v, %v", pr, err)
	}

	consumer.pollUntil(t, ctx, rst, &through2A, PageLimits{MaxGroups: 2}, false)
	if consumer.controlFullRescans != 1 || consumer.explicitRefusalFallbacks != 1 {
		t.Fatalf("phase2A expected controlFullRescans=1 (unchanged) and explicitRefusalFallbacks=1, got %+v", consumer)
	}
	assertCursorEqualsPrefix(t, "phase2A-cursor", consumer.cursorJSON, through2A)
	want2 := fullReuseRecovery(t, ctx, rst)
	if _, heldPresent := want2.records[*r2v1.Pin]; heldPresent {
		t.Fatal("held r2v1 must not be in PurposeReuse recovery")
	}
	if _, heldPresent := want2.records[*r4v1.Pin]; heldPresent {
		t.Fatal("held r4v1 must not be in PurposeReuse recovery")
	}
	if _, ok := want2.records[*r5v1.Pin]; !ok {
		t.Fatal("eligible r5v1 must be in PurposeReuse recovery")
	}
	assertConsumerMatchesFullReuse(t, "phase2A-explicit-refusal-fallback-before-control-page", consumer.records, want2)

	// Phase 2B: advance across the control-only tombstone page (seq 9..10).
	tip2B, err := wst.CurrentPrefix(ctx)
	if err != nil || tip2B.CutSeq != 10 {
		t.Fatalf("tip2B: %+v, %v", tip2B, err)
	}
	consumer.pollUntil(t, ctx, rst, nil, PageLimits{MaxGroups: 2}, false)
	if consumer.controlFullRescans != 2 {
		t.Fatalf("phase2B expected controlFullRescans=2, got %d", consumer.controlFullRescans)
	}
	assertCursorEqualsPrefix(t, "phase2B-cursor", consumer.cursorJSON, tip2B)
	assertConsumerMatchesFullReuse(t, "phase2B-after-control-tombstone-page", consumer.records, want2)

	// Phase 3: control-only restore ("untombstoned") of run-2 with ZERO content appends!
	clk.t = clk.t.Add(time.Second)
	if pr, err := wst.Protect(ctx, ProtectionRequest{
		Raw: cursorProtectJSON("runner.v1", "restore", *r2v1.Pin, holdR2.Seq, "restore-r2", obsAt),
	}); err != nil || pr.Outcome != "untombstoned" {
		t.Fatalf("restore r2: %+v, %v", pr, err)
	}
	tip3, err := wst.CurrentPrefix(ctx)
	if err != nil {
		t.Fatal(err)
	}
	consumer.pollUntil(t, ctx, rst, nil, PageLimits{MaxGroups: 2}, false)
	if consumer.controlFullRescans != 3 {
		t.Fatalf("phase3 expected controlFullRescans=3, got %d", consumer.controlFullRescans)
	}
	assertCursorEqualsPrefix(t, "phase3-cursor", consumer.cursorJSON, tip3)
	want3 := fullReuseRecovery(t, ctx, rst)
	if _, ok := want3.records[*r2v1.Pin]; !ok {
		t.Fatal("restored r2v1 must reappear in PurposeReuse recovery")
	}
	assertConsumerMatchesFullReuse(t, "phase3-control-only-restore", consumer.records, want3)
}
