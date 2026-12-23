package recordprims

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/3leaps/recordprims/internal/canon"
	"github.com/3leaps/recordprims/internal/lock"
)

func snapshotTreeHashes(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			out[rel+"/"] = "dir"
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		out[rel] = hex.EncodeToString(sum[:])
		return nil
	})
	if err != nil {
		t.Fatalf("snapshotTreeHashes: %v", err)
	}
	return out
}

func assertTreeUnchanged(t *testing.T, before, after map[string]string) {
	t.Helper()
	if len(before) != len(after) {
		t.Fatalf("tree entry count changed: before=%d after=%d\nbefore=%v\nafter=%v", len(before), len(after), before, after)
	}
	for k, v := range before {
		if after[k] != v {
			t.Fatalf("file %s changed: before=%s after=%s", k, v, after[k])
		}
	}
}

func TestStreamPrefixJSONStrictValidationAndRoundTrip(t *testing.T) {
	validDig := "sha256:" + strings.Repeat("a", 64)
	p := StreamPrefix{
		Store:      strings.Repeat("b", 32),
		Capability: "contract: durable-record/v1",
		Stream:     "orders.v1",
		CutSeq:     42,
		CutDigest:  validDig,
	}
	raw, err := FormatStreamPrefixJSON(p)
	if err != nil {
		t.Fatalf("FormatStreamPrefixJSON: %v", err)
	}
	wantJCS := `{"capability":"contract: durable-record/v1","cut_digest":"` + validDig + `","cut_seq":42,"store":"` + p.Store + `","stream":"orders.v1","v":1}`
	if string(raw) != wantJCS {
		t.Fatalf("canonical JSON mismatch:\n got: %s\nwant: %s", raw, wantJCS)
	}

	got, err := ParseStreamPrefixJSON(raw)
	if err != nil {
		t.Fatalf("ParseStreamPrefixJSON: %v", err)
	}
	if got != p {
		t.Fatalf("round-trip mismatch: got %+v, want %+v", got, p)
	}

	// Standard encoding/json hooks delegate to the strict wire parser/formatter.
	stdBytes, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if !bytes.Equal(stdBytes, raw) {
		t.Fatalf("json.Marshal != FormatStreamPrefixJSON: %s vs %s", stdBytes, raw)
	}
	var unmarshaled StreamPrefix
	if err := json.Unmarshal(stdBytes, &unmarshaled); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if unmarshaled != p {
		t.Fatalf("json.Unmarshal mismatch: %+v", unmarshaled)
	}

	badJSONCases := []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"not_object", `[]`},
		{"missing_v", `{"store":"` + p.Store + `","capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":1,"cut_digest":"` + validDig + `"}`},
		{"wrong_v_2", `{"v":2,"store":"` + p.Store + `","capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":1,"cut_digest":"` + validDig + `"}`},
		{"float_v", `{"v":1.0,"store":"` + p.Store + `","capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":1,"cut_digest":"` + validDig + `"}`},
		{"exp_v", `{"v":1e0,"store":"` + p.Store + `","capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":1,"cut_digest":"` + validDig + `"}`},
		{"unknown_field", `{"v":1,"store":"` + p.Store + `","capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":1,"cut_digest":"` + validDig + `","extra":true}`},
		{"duplicate_key", `{"v":1,"v":1,"store":"` + p.Store + `","capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":1,"cut_digest":"` + validDig + `"}`},
		{"duplicate_cut_seq_6fields", `{"v":1,"store":"` + p.Store + `","capability":"contract: durable-record/v1","cut_seq":1,"cut_seq":2,"cut_digest":"` + validDig + `"}`},
		{"null_field", `{"v":1,"store":null,"capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":1,"cut_digest":"` + validDig + `"}`},
		{"trailing_token", wantJCS + ` {}`},
		{"cut_seq_zero", `{"v":1,"store":"` + p.Store + `","capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":0,"cut_digest":"` + validDig + `"}`},
		{"cut_seq_negative", `{"v":1,"store":"` + p.Store + `","capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":-1,"cut_digest":"` + validDig + `"}`},
		{"cut_seq_float", `{"v":1,"store":"` + p.Store + `","capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":1.0,"cut_digest":"` + validDig + `"}`},
		{"cut_seq_exp", `{"v":1,"store":"` + p.Store + `","capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":1e1,"cut_digest":"` + validDig + `"}`},
		{"cut_seq_past_max_safe", `{"v":1,"store":"` + p.Store + `","capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":9007199254740992,"cut_digest":"` + validDig + `"}`},
		{"uppercase_digest", `{"v":1,"store":"` + p.Store + `","capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":1,"cut_digest":"sha256:` + strings.Repeat("A", 64) + `"}`},
		{"short_digest", `{"v":1,"store":"` + p.Store + `","capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":1,"cut_digest":"sha256:abcd"}`},
		{"bad_store", `{"v":1,"store":"../bad","capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":1,"cut_digest":"` + validDig + `"}`},
		{"bad_capability", `{"v":1,"store":"` + p.Store + `","capability":"durable-record/v1","stream":"orders.v1","cut_seq":1,"cut_digest":"` + validDig + `"}`},
		{"bad_stream", `{"v":1,"store":"` + p.Store + `","capability":"contract: durable-record/v1","stream":"BAD_UPPER","cut_seq":1,"cut_digest":"` + validDig + `"}`},
		{"oversized_json", `{"v":1,"store":"` + p.Store + `","capability":"contract: durable-record/v1","stream":"orders.v1","cut_seq":1,"cut_digest":"` + validDig + `"}` + strings.Repeat(" ", 5000)},
	}
	for _, tc := range badJSONCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseStreamPrefixJSON([]byte(tc.raw)); !errors.Is(err, ErrSchema) {
				t.Fatalf("ParseStreamPrefixJSON(%s): got %v, want ErrSchema", tc.name, err)
			}
		})
	}
}

func TestStreamPrefixOutcomeMatrixAndZeroMutation(t *testing.T) {
	ctx := context.Background()
	store, dir, clk := openBodyStore(t)

	st, err := store.OpenStream("events", ModeRevisioned)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}

	// Freshly opened stream has seq=1 (stream_opened) as a valid complete prefix.
	p1, err := st.CurrentPrefix(ctx)
	if err != nil {
		t.Fatalf("CurrentPrefix at seq=1: %v", err)
	}
	if p1.Store != store.StoreID() || p1.Capability != "contract: durable-record/v1" || p1.Stream != "events" || p1.CutSeq != 1 || !reDigest.MatchString(p1.CutDigest) {
		t.Fatalf("unexpected seq=1 prefix: %+v", p1)
	}

	// Append Z then A (reverse lexical IDs), plus external body + protection hold + retirement.
	bodyBytes := []byte("external-body-payload")
	bRef, lease, err := store.PutBody(ctx, bytes.NewReader(bodyBytes), "text/plain")
	if err != nil {
		t.Fatalf("PutBody: %v", err)
	}
	clk.t = clk.t.Add(time.Second)
	rz, err := st.Append(ctx, Write{
		Record:         testRecordJSON("events", "rec-z", 1, "", &bRef),
		IdempotencyKey: "k-z-1",
		Lease:          &lease,
	})
	if err != nil || rz.Outcome != OutcomeAppended {
		t.Fatalf("Append Z: %+v, err=%v", rz, err)
	}
	clk.t = clk.t.Add(time.Second)
	ra, err := st.Append(ctx, Write{
		Record:         testRecordJSON("events", "rec-a", 1, "alpha", nil),
		IdempotencyKey: "k-a-1",
	})
	if err != nil || ra.Outcome != OutcomeAppended {
		t.Fatalf("Append A: %+v, err=%v", ra, err)
	}
	p3, err := st.CurrentPrefix(ctx)
	if err != nil || p3.CutSeq != 3 {
		t.Fatalf("CurrentPrefix at seq=3: %+v, err=%v", p3, err)
	}

	// Apply protection hold (seq=4) and retirement (seq=5): control-only entries advance CutDigest.
	clk.t = clk.t.Add(time.Second)
	pr, err := st.Protect(ctx, ProtectionRequest{
		Raw: protectionHoldRequestJSON("events", *rz.Pin, "hold-z-1"),
	})
	if err != nil || pr.Outcome != "tombstoned" {
		t.Fatalf("Protect: %+v, err=%v", pr, err)
	}
	p4, err := st.CurrentPrefix(ctx)
	if err != nil || p4.CutSeq != 4 || p4.CutDigest == p3.CutDigest {
		t.Fatalf("CurrentPrefix after hold: %+v (p3=%+v), err=%v", p4, p3, err)
	}

	clk.t = clk.t.Add(time.Second)
	ret, err := st.Retire(ctx, "rec-a", RetireOperator, WithRetireKey("ret-a-1"))
	if err != nil || ret.Outcome != RetireOutcomeRetired {
		t.Fatalf("Retire: %+v, err=%v", ret, err)
	}
	p5, err := st.CurrentPrefix(ctx)
	if err != nil || p5.CutSeq != 5 || p5.CutDigest == p4.CutDigest {
		t.Fatalf("CurrentPrefix after retire: %+v, err=%v", p5, err)
	}

	// Remove the derived indexes AND the external body file on disk to prove:
	// 1. Prefix verification is independent of external body presence and holds/retirements.
	// 2. CurrentPrefix / VerifyPrefix / VerifyStreamPrefix never recreate or modify indexes
	//    on EITHER writable or read-only/snapshot handles.
	sdir := filepath.Join(dir, filepath.FromSlash(streamDir("events")))
	_ = os.Remove(filepath.Join(sdir, "heads.idx"))
	_ = os.Remove(filepath.Join(sdir, "records.idx"))
	_ = os.RemoveAll(filepath.Join(dir, "bodies"))

	before := snapshotTreeHashes(t, dir)

	checkHandle := func(
		label string,
		curFn func() (StreamPrefix, error),
		verFn func(StreamPrefix) (PrefixVerification, error),
	) {
		t.Helper()
		cur, err := curFn()
		if err != nil || cur != p5 {
			t.Fatalf("%s CurrentPrefix: got %+v, err=%v; want %+v", label, cur, err, p5)
		}

		// Exact match at tip.
		vExact, err := verFn(p5)
		if err != nil {
			t.Fatalf("%s VerifyPrefix(exact): %v", label, err)
		}
		if vExact.Outcome != PrefixExact || vExact.Basis != PrefixBasisRecomputed || vExact.Observed == nil || *vExact.Observed != p5 || vExact.SealedFinal != nil {
			t.Fatalf("%s VerifyPrefix(exact) mismatch: %+v", label, vExact)
		}

		// Valid historical prefixes (seq=1, seq=3, seq=4) -> PrefixExtended with Observed=p5.
		for _, oldP := range []StreamPrefix{p1, p3, p4} {
			vExt, err := verFn(oldP)
			if err != nil {
				t.Fatalf("%s VerifyPrefix(extended %d): %v", label, oldP.CutSeq, err)
			}
			if vExt.Outcome != PrefixExtended || vExt.Basis != PrefixBasisRecomputed || vExt.Observed == nil || *vExt.Observed != p5 || vExt.SealedFinal != nil {
				t.Fatalf("%s VerifyPrefix(extended %d) mismatch: %+v", label, oldP.CutSeq, vExt)
			}
		}

		// Digest mismatch at historical cut and at tip.
		wrongDig := p3
		wrongDig.CutDigest = "sha256:" + strings.Repeat("f", 64)
		vMis, err := verFn(wrongDig)
		if err != nil {
			t.Fatalf("%s VerifyPrefix(digest_mismatch): %v", label, err)
		}
		if vMis.Outcome != PrefixDigestMismatch || vMis.Basis != PrefixBasisRecomputed || vMis.Observed == nil || *vMis.Observed != p5 {
			t.Fatalf("%s VerifyPrefix(digest_mismatch) mismatch: %+v", label, vMis)
		}

		// Beyond tip -> PrefixBeyondTip (never clamped).
		beyond := p5
		beyond.CutSeq = 6
		vBeyond, err := verFn(beyond)
		if err != nil {
			t.Fatalf("%s VerifyPrefix(beyond_tip): %v", label, err)
		}
		if vBeyond.Outcome != PrefixBeyondTip || vBeyond.Basis != PrefixBasisRecomputed || vBeyond.Observed == nil || *vBeyond.Observed != p5 {
			t.Fatalf("%s VerifyPrefix(beyond_tip) mismatch: %+v", label, vBeyond)
		}

		// Identity mismatches (wrong store, wrong capability, wrong stream) -> Observed == nil.
		wrongStore := p5
		wrongStore.Store = strings.Repeat("0", 32)
		wrongCap := p5
		wrongCap.Capability = "contract: durable-record/v0"
		wrongStream := p5
		wrongStream.Stream = "other-stream"
		for _, idCase := range []StreamPrefix{wrongStore, wrongCap, wrongStream} {
			if strings.Contains(label, "Store.VerifyStreamPrefix") && idCase.Stream == "other-stream" {
				// On store-level VerifyStreamPrefix with matching Store+Capability, a missing stream is ErrStreamNotFound.
				if _, err := verFn(idCase); !errors.Is(err, ErrStreamNotFound) {
					t.Fatalf("%s VerifyStreamPrefix(missing stream): got %v, want ErrStreamNotFound", label, err)
				}
				continue
			}
			vID, err := verFn(idCase)
			if err != nil {
				t.Fatalf("%s VerifyPrefix(identity_mismatch %+v): %v", label, idCase, err)
			}
			if vID.Outcome != PrefixIdentityMismatch || vID.Basis != PrefixBasisRecomputed || vID.Observed != nil || vID.SealedFinal != nil {
				t.Fatalf("%s VerifyPrefix(identity_mismatch) leaked Observed or wrong outcome: %+v", label, vID)
			}
		}

		// Invalid caller inputs -> ErrSchema (never an outcome).
		badZero := p5
		badZero.CutSeq = 0
		badHuge := p5
		badHuge.CutSeq = maxSafeInteger + 1
		badDig := p5
		badDig.CutDigest = "sha256:nothex"
		for _, bad := range []StreamPrefix{badZero, badHuge, badDig} {
			if _, err := verFn(bad); !errors.Is(err, ErrSchema) {
				t.Fatalf("%s VerifyPrefix(invalid %+v): got %v, want ErrSchema", label, bad, err)
			}
		}
	}

	// 1. Writable Stream & Store.VerifyStreamPrefix.
	checkHandle("writable-Stream",
		func() (StreamPrefix, error) { return st.CurrentPrefix(ctx) },
		func(exp StreamPrefix) (PrefixVerification, error) { return st.VerifyPrefix(ctx, exp) },
	)
	checkHandle("writable-Store.VerifyStreamPrefix",
		func() (StreamPrefix, error) { return st.CurrentPrefix(ctx) },
		func(exp StreamPrefix) (PrefixVerification, error) { return store.VerifyStreamPrefix(ctx, exp) },
	)

	// 2. OpenReadOnly (LOCK_SH).
	roStore, err := OpenReadOnly(dir, ReadOnlyOptions{fs: testFS})
	if err != nil {
		t.Fatalf("OpenReadOnly: %v", err)
	}
	defer roStore.Close()
	roStream, err := roStore.OpenExistingStream("events")
	if err != nil {
		t.Fatalf("roStore.OpenExistingStream: %v", err)
	}
	checkHandle("ReadOnlyStream",
		func() (StreamPrefix, error) { return roStream.CurrentPrefix(ctx) },
		func(exp StreamPrefix) (PrefixVerification, error) { return roStream.VerifyPrefix(ctx, exp) },
	)
	checkHandle("ReadOnlyStore.VerifyStreamPrefix",
		func() (StreamPrefix, error) { return roStream.CurrentPrefix(ctx) },
		func(exp StreamPrefix) (PrefixVerification, error) { return roStore.VerifyStreamPrefix(ctx, exp) },
	)

	// 3. OpenSnapshot (lockless).
	snapStore, err := OpenSnapshot(dir, SnapshotOptions{fs: testFS})
	if err != nil {
		t.Fatalf("OpenSnapshot: %v", err)
	}
	defer snapStore.Close()
	snapStream, err := snapStore.OpenExistingStream("events")
	if err != nil {
		t.Fatalf("snapStore.OpenExistingStream: %v", err)
	}
	checkHandle("SnapshotStream",
		func() (StreamPrefix, error) { return snapStream.CurrentPrefix(ctx) },
		func(exp StreamPrefix) (PrefixVerification, error) { return snapStream.VerifyPrefix(ctx, exp) },
	)

	// Designated body-removal stream refused with ErrSchema.
	bodyPrefix := p5
	bodyPrefix.Stream = store.Profile().Runtime.BodyRemovalStream
	if _, err := store.VerifyStreamPrefix(ctx, bodyPrefix); !errors.Is(err, ErrSchema) {
		t.Fatalf("designated body-removal stream: got %v, want ErrSchema", err)
	}
	if _, err := roStore.VerifyStreamPrefix(ctx, bodyPrefix); !errors.Is(err, ErrSchema) {
		t.Fatalf("roStore designated body-removal stream: got %v, want ErrSchema", err)
	}

	// Byte-level zero-mutation proof: no index recreated, no file changed.
	after := snapshotTreeHashes(t, dir)
	assertTreeUnchanged(t, before, after)
}

func TestVerifyPrefixMidGroupAndDamagedTailFailClosed(t *testing.T) {
	ctx := context.Background()
	store, dir, _ := openBodyStore(t)

	st, err := store.OpenStream("grouped", ModeRevisioned)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	p1, err := st.CurrentPrefix(ctx)
	if err != nil {
		t.Fatalf("CurrentPrefix: %v", err)
	}

	// Write a valid 2-entry atomic group (seq=2,3 with group=2, group_size=2) directly
	// to journal.ndjson so we can verify mid-group seq=2 returns PrefixIncompleteGroup
	// even when its 1..2 JCS SHA-256 digest matches.
	jpath := filepath.Join(dir, filepath.FromSlash(streamJournalFile("grouped")))
	origRaw, err := os.ReadFile(jpath)
	if err != nil {
		t.Fatalf("ReadFile journal: %v", err)
	}
	rec1 := testRecordJSON("grouped", "r1", 1, "one", nil)
	rec2 := testRecordJSON("grouped", "r2", 1, "two", nil)
	rec1Dig, err := canon.Digest(rec1)
	if err != nil {
		t.Fatal(err)
	}
	rec2Dig, err := canon.Digest(rec2)
	if err != nil {
		t.Fatal(err)
	}
	e2 := `{"at":"2026-10-25T12:00:01.000000Z","digest":"` + rec1Dig + `","group":2,"group_size":2,"idempotency_key":"g-1","record":` + string(rec1) + `,"seq":2,"stream":"grouped","type":"appended","v":1}`
	e3 := `{"at":"2026-10-25T12:00:01.000000Z","digest":"` + rec2Dig + `","group":2,"group_size":2,"idempotency_key":"g-2","record":` + string(rec2) + `,"seq":3,"stream":"grouped","type":"appended","v":1}`

	line1 := strings.TrimSpace(string(origRaw))
	midArrayDig, err := canon.Digest([]byte("[" + line1 + "," + e2 + "]"))
	if err != nil {
		t.Fatal(err)
	}

	fullJournal := string(origRaw) + e2 + "\n" + e3 + "\n"
	if err := os.WriteFile(jpath, []byte(fullJournal), 0o600); err != nil {
		t.Fatal(err)
	}

	p3, err := st.CurrentPrefix(ctx)
	if err != nil || p3.CutSeq != 3 {
		t.Fatalf("CurrentPrefix at seq=3: %+v, err=%v", p3, err)
	}

	// Mid-group seq=2 carries the exact JCS digest of entries 1..2, yet must be rejected as PrefixIncompleteGroup.
	midExpected := StreamPrefix{
		Store:      store.StoreID(),
		Capability: "contract: durable-record/v1",
		Stream:     "grouped",
		CutSeq:     2,
		CutDigest:  midArrayDig,
	}
	vMid, err := st.VerifyPrefix(ctx, midExpected)
	if err != nil {
		t.Fatalf("VerifyPrefix(mid-group): %v", err)
	}
	if vMid.Outcome != PrefixIncompleteGroup || vMid.Basis != PrefixBasisRecomputed || vMid.Observed == nil || *vMid.Observed != p3 {
		t.Fatalf("expected PrefixIncompleteGroup with Observed=p3, got %+v", vMid)
	}

	// Torn tail: truncate final entry so stream ends inside incomplete group / torn line.
	// Neither CurrentPrefix nor VerifyPrefix(p1) may salvage seq=1!
	tornJournal := string(origRaw) + e2 + "\n"
	if err := os.WriteFile(jpath, []byte(tornJournal), 0o600); err != nil {
		t.Fatal(err)
	}
	var dt *ErrDamagedTail
	if _, err := st.CurrentPrefix(ctx); !errors.As(err, &dt) || dt.Kind != DamagedIncompleteGroup {
		t.Fatalf("CurrentPrefix on incomplete group tail: got %v, want *ErrDamagedTail(incomplete_group)", err)
	}
	if _, err := st.VerifyPrefix(ctx, p1); !errors.As(err, &dt) {
		t.Fatalf("VerifyPrefix(p1) salvaged prefix from damaged tail: got %v, want *ErrDamagedTail", err)
	}
	if _, err := store.VerifyStreamPrefix(ctx, p1); !errors.As(err, &dt) {
		t.Fatalf("Store.VerifyStreamPrefix(p1) salvaged prefix from damaged tail: got %v, want *ErrDamagedTail", err)
	}
}

func TestVerifyStreamPrefixSealedReclaimedContinuationAndErrors(t *testing.T) {
	ctx := context.Background()
	store, dir, clk := openBodyStore(t)

	src, err := store.OpenStream("src-stream", ModeRevisioned)
	if err != nil {
		t.Fatalf("OpenStream src: %v", err)
	}
	pSrc1, err := src.CurrentPrefix(ctx)
	if err != nil {
		t.Fatal(err)
	}
	clk.t = clk.t.Add(time.Second)
	r1, err := src.Append(ctx, Write{
		Record:         testRecordJSON("src-stream", "item-1", 1, "v1", nil),
		IdempotencyKey: "src-k1",
	})
	if err != nil || r1.Outcome != OutcomeAppended {
		t.Fatalf("Append 1: %+v, err=%v", r1, err)
	}
	pSrc2, err := src.CurrentPrefix(ctx)
	if err != nil {
		t.Fatal(err)
	}
	clk.t = clk.t.Add(time.Second)
	r2, err := src.Append(ctx, Write{
		Record:         recordJSON("src-stream", "item-1", 2, r1.Pin, `{"v":2}`, nil),
		IdempotencyKey: "src-k2",
	})
	if err != nil || r2.Outcome != OutcomeRevised {
		t.Fatalf("Append 2: %+v, err=%v", r2, err)
	}
	pSrc3, err := src.CurrentPrefix(ctx)
	if err != nil || pSrc3.CutSeq != 3 {
		t.Fatalf("CurrentPrefix src3: %+v, err=%v", pSrc3, err)
	}

	// 1. Detached seal WITH journal still present -> normal "recomputed" verification!
	clk.t = clk.t.Add(time.Second)
	sealRes, err := store.SealStream(ctx, SealStreamRequest{
		Stream:        "src-stream",
		Provenance:    testReviewer,
		Authorization: testAuth,
	})
	if err != nil || sealRes.Outcome != SealOutcomeSealed {
		t.Fatalf("SealStream: %+v, err=%v", sealRes, err)
	}
	vSealedLive, err := store.VerifyStreamPrefix(ctx, pSrc2)
	if err != nil {
		t.Fatalf("VerifyStreamPrefix on detached-sealed live journal: %v", err)
	}
	if vSealedLive.Outcome != PrefixExtended || vSealedLive.Basis != PrefixBasisRecomputed || vSealedLive.Observed == nil || *vSealedLive.Observed != pSrc3 || vSealedLive.SealedFinal != nil {
		t.Fatalf("detached-sealed live journal mismatch: %+v", vSealedLive)
	}

	// 2. Compact into dst-stream and reclaim src-stream.
	clk.t = clk.t.Add(time.Second)
	compRes, err := store.SealAndCompactStream(ctx, CompactionRequest{
		SourceStream:      "src-stream",
		DestinationStream: "dst-stream",
		Mode:              ModeRevisioned,
		Records: []CompactedRecord{
			{
				SourcePin:      *r2.Pin,
				Record:         testRecordJSON("dst-stream", "item-1", 1, "v2", nil),
				IdempotencyKey: "imp-k1",
			},
		},
		Reviewer:           testReviewer,
		Authorization:      testAuth,
		ReclaimPredecessor: true,
	})
	if err != nil || compRes.Outcome != CompactionOutcomeCompacted || compRes.Reclaimed == nil || compRes.Reclaimed.Outcome != ReclaimOutcomeReclaimed {
		t.Fatalf("SealAndCompactStream: %+v, err=%v", compRes, err)
	}

	// Stream handle calls on reclaimed src-stream return ErrStreamSealed.
	if _, err := src.CurrentPrefix(ctx); !errors.Is(err, ErrStreamSealed) {
		t.Fatalf("reclaimed src.CurrentPrefix: got %v, want ErrStreamSealed", err)
	}
	if _, err := src.VerifyPrefix(ctx, pSrc3); !errors.Is(err, ErrStreamSealed) {
		t.Fatalf("reclaimed src.VerifyPrefix: got %v, want ErrStreamSealed", err)
	}

	// Store.VerifyStreamPrefix & ReadOnlyStore.VerifyStreamPrefix inspect verified seal + reclaimed.json:
	roStore, err := OpenReadOnly(dir, ReadOnlyOptions{fs: testFS})
	if err != nil {
		t.Fatalf("OpenReadOnly: %v", err)
	}
	defer roStore.Close()

	// Exact final sealed cut -> PrefixExact, Basis: recorded_seal, Observed: nil, SealedFinal: pSrc3.
	vRecExact, err := roStore.VerifyStreamPrefix(ctx, pSrc3)
	if err != nil {
		t.Fatalf("VerifyStreamPrefix reclaimed exact: %v", err)
	}
	if vRecExact.Outcome != PrefixExact || vRecExact.Basis != PrefixBasisRecordedSeal || vRecExact.Observed != nil || vRecExact.SealedFinal == nil || *vRecExact.SealedFinal != pSrc3 {
		t.Fatalf("reclaimed exact mismatch: %+v", vRecExact)
	}

	// Earlier recorded complete cut (seq=1, recorded in reclaimed.json HistoricalCuts) -> PrefixExtended, Basis: recorded_seal.
	vRecExt, err := roStore.VerifyStreamPrefix(ctx, pSrc1)
	if err != nil {
		t.Fatalf("VerifyStreamPrefix reclaimed extended: %v", err)
	}
	if vRecExt.Outcome != PrefixExtended || vRecExt.Basis != PrefixBasisRecordedSeal || vRecExt.Observed != nil || vRecExt.SealedFinal == nil || *vRecExt.SealedFinal != pSrc3 {
		t.Fatalf("reclaimed extended mismatch: %+v", vRecExt)
	}

	// Unrecorded earlier cut (e.g., reclaimed.json without HistoricalCuts or mid-group seq) -> PrefixReclaimedUnavailable.
	recFilePath := filepath.Join(dir, filepath.FromSlash(streamDir("src-stream")), "reclaimed.json")
	origRecBytes, err := os.ReadFile(recFilePath)
	if err != nil {
		t.Fatal(err)
	}
	var recDoc reclaimedPredecessorDoc
	if err := json.Unmarshal(origRecBytes, &recDoc); err != nil {
		t.Fatal(err)
	}
	diagKey, err := os.ReadFile(filepath.Join(dir, "diag.key"))
	if err != nil {
		t.Fatal(err)
	}
	noHistDoc := recDoc
	noHistDoc.HistoricalCuts = nil
	noHistMAC, err := computeReclaimedMAC(diagKey, noHistDoc)
	if err != nil {
		t.Fatal(err)
	}
	noHistDoc.MAC = noHistMAC
	noHistBytes, err := canonicalJSON(noHistDoc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(recFilePath, append(noHistBytes, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	vRecUnavail, err := roStore.VerifyStreamPrefix(ctx, pSrc1)
	if err != nil {
		t.Fatalf("VerifyStreamPrefix reclaimed unavailable: %v", err)
	}
	if vRecUnavail.Outcome != PrefixReclaimedUnavailable || vRecUnavail.Basis != PrefixBasisRecordedSeal || vRecUnavail.Observed != nil || vRecUnavail.SealedFinal == nil || *vRecUnavail.SealedFinal != pSrc3 {
		t.Fatalf("reclaimed unavailable mismatch: %+v", vRecUnavail)
	}
	if err := os.WriteFile(recFilePath, origRecBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// Wrong digest at final sealed cut -> PrefixDigestMismatch.
	badRecDig := pSrc3
	badRecDig.CutDigest = "sha256:" + strings.Repeat("e", 64)
	vRecMis, err := roStore.VerifyStreamPrefix(ctx, badRecDig)
	if err != nil || vRecMis.Outcome != PrefixDigestMismatch || vRecMis.Basis != PrefixBasisRecordedSeal {
		t.Fatalf("reclaimed digest_mismatch: %+v, err=%v", vRecMis, err)
	}

	// Beyond sealed final cut -> PrefixBeyondTip.
	beyondRec := pSrc3
	beyondRec.CutSeq = 4
	vRecBeyond, err := roStore.VerifyStreamPrefix(ctx, beyondRec)
	if err != nil || vRecBeyond.Outcome != PrefixBeyondTip || vRecBeyond.Basis != PrefixBasisRecordedSeal {
		t.Fatalf("reclaimed beyond_tip: %+v, err=%v", vRecBeyond, err)
	}

	// Identity mismatch on reclaimed stream omits SealedFinal too.
	wrongStoreRec := pSrc3
	wrongStoreRec.Store = strings.Repeat("9", 32)
	vRecID, err := roStore.VerifyStreamPrefix(ctx, wrongStoreRec)
	if err != nil || vRecID.Outcome != PrefixIdentityMismatch || vRecID.Basis != PrefixBasisRecordedSeal || vRecID.Observed != nil || vRecID.SealedFinal != nil {
		t.Fatalf("reclaimed identity_mismatch: %+v, err=%v", vRecID, err)
	}

	// Leftover journal.ndjson bytes must NEVER override reclaimed.json!
	srcJournalPath := filepath.Join(dir, filepath.FromSlash(streamJournalFile("src-stream")))
	if err := os.WriteFile(srcJournalPath, []byte("corrupt leftover line"), 0o600); err != nil {
		t.Fatal(err)
	}
	vLeftover, err := roStore.VerifyStreamPrefix(ctx, pSrc3)
	if err != nil || vLeftover.Outcome != PrefixExact || vLeftover.Basis != PrefixBasisRecordedSeal {
		t.Fatalf("leftover journal overrode reclaimed.json: %+v, err=%v", vLeftover, err)
	}
	_ = os.Remove(srcJournalPath)

	// Continuation boundary: checking src prefix against dst-stream handle is PrefixIdentityMismatch (never rebases!).
	dstStream, err := roStore.OpenExistingStream("dst-stream")
	if err != nil {
		t.Fatalf("OpenExistingStream dst: %v", err)
	}
	vContNoRebase, err := dstStream.VerifyPrefix(ctx, pSrc3)
	if err != nil || vContNoRebase.Outcome != PrefixIdentityMismatch || vContNoRebase.Observed != nil {
		t.Fatalf("continuation stream silently rebased or leaked Observed: %+v, err=%v", vContNoRebase, err)
	}
	pDst, err := dstStream.CurrentPrefix(ctx)
	if err != nil || pDst.Stream != "dst-stream" || pDst.CutSeq != 3 {
		t.Fatalf("dst CurrentPrefix: %+v, err=%v", pDst, err)
	}

	// Quarantine marker (SEALED) returns ErrStreamSealed from both stream-handle and store-level entry points.
	quarStream, err := store.OpenStream("quarantined", ModeSingleRevision)
	if err != nil {
		t.Fatal(err)
	}
	pQuar, err := quarStream.CurrentPrefix(ctx)
	if err != nil {
		t.Fatal(err)
	}
	quarMarker := filepath.Join(dir, filepath.FromSlash(streamDir("quarantined")), "SEALED")
	if err := os.WriteFile(quarMarker, []byte("quarantine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := quarStream.VerifyPrefix(ctx, pQuar); !errors.Is(err, ErrStreamSealed) {
		t.Fatalf("SEALED stream VerifyPrefix: got %v, want ErrStreamSealed", err)
	}
	if _, err := store.VerifyStreamPrefix(ctx, pQuar); !errors.Is(err, ErrStreamSealed) {
		t.Fatalf("SEALED Store.VerifyStreamPrefix: got %v, want ErrStreamSealed", err)
	}

	// Context cancellation, lock contention, reentry, and closed-handle checks.
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := dstStream.CurrentPrefix(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled CurrentPrefix: got %v, want context.Canceled", err)
	}
	if _, err := roStore.VerifyStreamPrefix(canceledCtx, pDst); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled VerifyStreamPrefix: got %v, want context.Canceled", err)
	}

	// Reentry inside ReleaseSink callback returns ErrSinkReentered.
	reentrySink := &roCallbackSink{
		onFrame: func(_ FrameHeader, _ []byte) error {
			if _, rerr := dstStream.CurrentPrefix(ctx); !errors.Is(rerr, ErrSinkReentered) {
				t.Errorf("reentry CurrentPrefix: got %v, want ErrSinkReentered", rerr)
			}
			if _, rerr := roStore.VerifyStreamPrefix(ctx, pDst); !errors.Is(rerr, ErrSinkReentered) {
				t.Errorf("reentry VerifyStreamPrefix: got %v, want ErrSinkReentered", rerr)
			}
			return nil
		},
	}
	if _, err := dstStream.Release(ctx, UseRequest{Purpose: PurposeServe, Closure: ClosureMetadataOnly}, reentrySink); err != nil {
		t.Fatalf("Release for reentry check: %v", err)
	}

	// Lock contention: hold exclusive file lock externally -> roStore with LockTimeout=0 returns ErrLocked.
	relLock, err := lock.Acquire(filepath.Join(dir, "lock"), 0)
	if err != nil {
		t.Fatalf("lock.Acquire: %v", err)
	}
	if _, err := dstStream.CurrentPrefix(ctx); !errors.Is(err, ErrLocked) {
		_ = relLock()
		t.Fatalf("locked CurrentPrefix: got %v, want ErrLocked", err)
	}
	_ = relLock()

	// Closed handle returns ErrClosed.
	if err := roStore.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := dstStream.CurrentPrefix(ctx); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed CurrentPrefix: got %v, want ErrClosed", err)
	}
	if _, err := roStore.VerifyStreamPrefix(ctx, pDst); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed VerifyStreamPrefix: got %v, want ErrClosed", err)
	}

	// Tampered reclaimed.json fails closed with *ErrJournalInvalid.
	recPath := filepath.Join(dir, filepath.FromSlash(streamDir("src-stream")), "reclaimed.json")
	recBytes, err := os.ReadFile(recPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(recBytes, []byte(`"v":1`), []byte(`"v":2`), 1)
	if err := os.WriteFile(recPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	var ji *ErrJournalInvalid
	if _, err := store.VerifyStreamPrefix(ctx, pSrc3); !errors.As(err, &ji) {
		t.Fatalf("tampered reclaimed.json: got %v, want *ErrJournalInvalid", err)
	}
	// Restore unused io import guard
	_ = io.EOF
}

func TestWritablePrefixMissingLockZeroMutationAndExclusiveContention(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "store")
	store, err := OpenOrInit(dir, OpenOrInitOptions{fs: testFS})
	if err != nil {
		t.Fatalf("OpenOrInit: %v", err)
	}
	defer store.Close()

	st, err := store.OpenStream("lock.check", ModeSingleRevision)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	p, err := st.CurrentPrefix(ctx)
	if err != nil {
		t.Fatalf("CurrentPrefix: %v", err)
	}

	// 1. Holding a shared OS lock externally must block writable prefix calls
	// with ErrLocked (proving writable prefix calls still acquire LOCK_EX).
	lf, err := os.Open(filepath.Join(dir, "lock"))
	if err != nil {
		t.Fatalf("os.Open lock: %v", err)
	}
	relShared, err := lock.AcquireFileShared(lf, 0)
	if err != nil {
		_ = lf.Close()
		t.Fatalf("AcquireFileShared: %v", err)
	}
	if _, err := st.CurrentPrefix(ctx); !errors.Is(err, ErrLocked) {
		_ = relShared()
		_ = lf.Close()
		t.Fatalf("writable CurrentPrefix under shared lock: got %v, want ErrLocked", err)
	}
	if _, err := st.VerifyPrefix(ctx, p); !errors.Is(err, ErrLocked) {
		_ = relShared()
		_ = lf.Close()
		t.Fatalf("writable VerifyPrefix under shared lock: got %v, want ErrLocked", err)
	}
	if _, err := store.VerifyStreamPrefix(ctx, p); !errors.Is(err, ErrLocked) {
		_ = relShared()
		_ = lf.Close()
		t.Fatalf("writable VerifyStreamPrefix under shared lock: got %v, want ErrLocked", err)
	}
	_ = relShared()
	_ = lf.Close()

	// 2. Removing lock while quiescent must NOT recreate lock on any writable
	// prefix call (including missing-stream / failure paths) and must return a
	// determinate *IOError{Op: "lock", Class: "not_found"}.
	lockPath := filepath.Join(dir, "lock")
	if err := os.Remove(lockPath); err != nil {
		t.Fatalf("Remove lock: %v", err)
	}
	before := snapshotTreeHashes(t, dir)

	checkMissingLock := func(label string, err error) {
		t.Helper()
		var ioe *IOError
		if !errors.As(err, &ioe) || ioe.Op != "lock" || ioe.Class != "not_found" || IsIndeterminate(err) {
			t.Fatalf("%s: got %v (indet=%v), want determinate *IOError{Op:\"lock\", Class:\"not_found\"}", label, err, IsIndeterminate(err))
		}
		if _, serr := os.Stat(lockPath); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("%s recreated missing lock file: stat err=%v", label, serr)
		}
		assertTreeUnchanged(t, before, snapshotTreeHashes(t, dir))
	}

	_, err = st.CurrentPrefix(ctx)
	checkMissingLock("CurrentPrefix", err)

	_, err = st.VerifyPrefix(ctx, p)
	checkMissingLock("VerifyPrefix", err)

	_, err = store.VerifyStreamPrefix(ctx, p)
	checkMissingLock("VerifyStreamPrefix", err)

	missingStream := p
	missingStream.Stream = "absent.stream"
	_, err = store.VerifyStreamPrefix(ctx, missingStream)
	checkMissingLock("VerifyStreamPrefix(missing stream)", err)
}
