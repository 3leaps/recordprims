package recordprims

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// TestTornTailOperatorRecoveryProcedure verifies the exact operator recovery
// procedure documented in docs/using-recordprims.md end to end for both a torn
// final NDJSON line and an incomplete multi-entry atomic group.
func TestTornTailOperatorRecoveryProcedure(t *testing.T) {
	cases := []struct {
		name     string
		wantKind DamagedTailKind
		appendFn func(lastSeq int64) []byte
	}{
		{
			name:     "torn_line",
			wantKind: DamagedTornLine,
			appendFn: func(lastSeq int64) []byte {
				return []byte(`{"v":1,"seq":4,"group":4,"group_size":1,"stream":"ops.recover","type":"appended"`)
			},
		},
		{
			name:     "incomplete_group",
			wantKind: DamagedIncompleteGroup,
			appendFn: func(lastSeq int64) []byte {
				return []byte(`{"v":1,"seq":4,"group":4,"group_size":2,"stream":"ops.recover","type":"protected","at":"2026-12-22T12:00:05.000000Z","action":"tombstone","scope":"revision","target":{"stream":"ops.recover","record_id":"doc-1","revision":1,"digest":"sha256:` +
					"0000000000000000000000000000000000000000000000000000000000000000" +
					`"},"reason":"operator_hold","evidence":{"ref":"ev-1","digest":"sha256:` +
					"0000000000000000000000000000000000000000000000000000000000000000" +
					`"},"observed_at":"2026-12-22T12:00:05.000000Z","provenance":{"actor_kind":"process","actor":"test"},"idempotency_key":"k-hold-torn"}` + "\n")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			dir := newStoreDir(t)
			clk := &fixedClock{t: time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)}
			if err := Init(dir, InitOptions{Clock: clk, fs: testFS}); err != nil {
				t.Fatal(err)
			}

			s, err := OpenExisting(dir, OpenOptions{Clock: clk, fs: testFS})
			if err != nil {
				t.Fatal(err)
			}
			st, err := s.OpenStream("ops.recover", ModeRevisioned)
			if err != nil {
				s.Close()
				t.Fatal(err)
			}

			// Seed rev 1 and rev 2 so derived indexes (heads.idx, keys.idx, records.idx) exist.
			clk.t = clk.t.Add(time.Second)
			r1, err := st.Append(ctx, Write{
				Record:         recordJSON("ops.recover", "doc-1", 1, nil, `{"step":1}`, nil),
				IdempotencyKey: "k-rev1",
			})
			if err != nil || r1.Outcome != OutcomeAppended || r1.Pin == nil {
				s.Close()
				t.Fatalf("append rev1: %+v %v", r1, err)
			}
			clk.t = clk.t.Add(time.Second)
			r2Time := clk.t
			r2, err := st.Append(ctx, Write{
				Record:         recordJSON("ops.recover", "doc-1", 2, r1.Pin, `{"step":2}`, nil),
				IdempotencyKey: "k-rev2",
			})
			if err != nil || r2.Outcome != OutcomeRevised || r2.Pin == nil {
				s.Close()
				t.Fatalf("append rev2: %+v %v", r2, err)
			}
			// Step 1: Quiesce writers.
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}

			// Step 2: Independently derive <stream-hash> as documented (first 16 bytes of SHA-256 -> 32 lowercase hex chars).
			sum := sha256.Sum256([]byte("ops.recover"))
			docHash := hex.EncodeToString(sum[:16])
			if docHash != streamHash("ops.recover") {
				t.Fatalf("documented stream hash %q != internal %q", docHash, streamHash("ops.recover"))
			}
			jpath := filepath.Join(dir, "streams", docHash, "journal.ndjson")
			goodBytes, err := os.ReadFile(jpath)
			if err != nil {
				t.Fatal(err)
			}
			tailBytes := tc.appendFn(3)
			damagedBytes := append(append([]byte(nil), goodBytes...), tailBytes...)
			if err := os.WriteFile(jpath, damagedBytes, 0o600); err != nil {
				t.Fatal(err)
			}

			// Opening the stream must fail closed with *ErrDamagedTail naming exact offsets.
			sDamaged, err := OpenExisting(dir, OpenOptions{Clock: clk, fs: testFS})
			if err != nil {
				t.Fatal(err)
			}
			_, err = sDamaged.OpenExistingStream("ops.recover", ModeRevisioned)
			sDamaged.Close()
			var dt *ErrDamagedTail
			if !errors.As(err, &dt) || IsIndeterminate(err) {
				t.Fatalf("expected determinate *ErrDamagedTail, got %T: %v", err, err)
			}
			if dt.Kind != tc.wantKind || dt.LastCutSeq != 3 || dt.LastCutOffset != int64(len(goodBytes)) || dt.DamagedBytesCount != int64(len(tailBytes)) {
				t.Fatalf("unexpected ErrDamagedTail: %+v (want kind=%s cut=3 offset=%d damaged=%d)",
					dt, tc.wantKind, len(goodBytes), len(tailBytes))
			}

			// Verify step 2 checks: header names stream_opened + "ops.recover", and size == LastCutOffset + DamagedBytesCount.
			rawOnDisk, err := os.ReadFile(jpath)
			if err != nil {
				t.Fatal(err)
			}
			if int64(len(rawOnDisk)) != dt.LastCutOffset+dt.DamagedBytesCount {
				t.Fatalf("file size %d != LastCutOffset(%d)+DamagedBytesCount(%d)", len(rawOnDisk), dt.LastCutOffset, dt.DamagedBytesCount)
			}
			firstNL := bytes.IndexByte(rawOnDisk, '\n')
			if firstNL < 0 {
				t.Fatal("missing seq=1 newline")
			}
			var hdr struct {
				Type   string `json:"type"`
				Stream string `json:"stream"`
			}
			if err := json.Unmarshal(rawOnDisk[:firstNL], &hdr); err != nil {
				t.Fatalf("unmarshal header: %v", err)
			}
			if hdr.Type != "stream_opened" || hdr.Stream != "ops.recover" {
				t.Fatalf("unexpected header: %+v", hdr)
			}

			// Step 3: Preserve evidence outside the store directory.
			quarantine := filepath.Join(t.TempDir(), "quarantine-journal.ndjson")
			if err := os.WriteFile(quarantine, rawOnDisk, 0o600); err != nil {
				t.Fatal(err)
			}
			preserved, err := os.ReadFile(quarantine)
			if err != nil || !bytes.Equal(preserved, damagedBytes) {
				t.Fatalf("quarantine copy mismatch: err=%v", err)
			}

			// Step 4: Truncate journal.ndjson to exact LastCutOffset and fsync file + stream dir.
			jf, err := os.OpenFile(jpath, os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			if err := jf.Truncate(dt.LastCutOffset); err != nil {
				jf.Close()
				t.Fatal(err)
			}
			if err := jf.Sync(); err != nil {
				jf.Close()
				t.Fatal(err)
			}
			if err := jf.Close(); err != nil {
				t.Fatal(err)
			}
			if runtime.GOOS != "windows" {
				df, err := os.Open(filepath.Dir(jpath))
				if err != nil {
					t.Fatal(err)
				}
				if err := df.Sync(); err != nil {
					df.Close()
					t.Fatal(err)
				}
				df.Close()
			}

			// Step 5: Reopen through a writable Store; derived indexes rebuild automatically.
			sRec, err := OpenExisting(dir, OpenOptions{Clock: clk, fs: testFS})
			if err != nil {
				t.Fatal(err)
			}
			defer sRec.Close()
			stRec, err := sRec.OpenExistingStream("ops.recover", ModeRevisioned)
			if err != nil {
				t.Fatalf("reopen after truncate: %v", err)
			}
			head, ok, err := stRec.Head("doc-1")
			if err != nil || !ok || head.Pin != *r2.Pin {
				t.Fatalf("Head after recovery: ok=%v head=%+v err=%v", ok, head, err)
			}
			revs, err := stRec.Revisions("doc-1")
			if err != nil || len(revs) != 2 || revs[1].Pin != *r2.Pin {
				t.Fatalf("Revisions after recovery: %+v err=%v", revs, err)
			}

			// Step 6: Reconcile committed prior key ("found") and interrupted key ("unknown"),
			// then append a new revision cleanly.
			recFound, err := stRec.Reconcile("k-rev2", r2Time)
			if err != nil || recFound.Result != "found" {
				t.Fatalf("Reconcile committed key: %+v err=%v", recFound, err)
			}
			clk.t = clk.t.Add(time.Second)
			recLost, err := stRec.Reconcile("k-interrupted", clk.t)
			if err != nil || recLost.Result != "unknown" {
				t.Fatalf("Reconcile interrupted key: %+v err=%v", recLost, err)
			}
			clk.t = clk.t.Add(time.Second)
			r3, err := stRec.Append(ctx, Write{
				Record:         recordJSON("ops.recover", "doc-1", 3, r2.Pin, `{"step":3}`, nil),
				IdempotencyKey: "k-rev3",
			})
			if err != nil || r3.Outcome != OutcomeRevised || r3.Pin == nil {
				t.Fatalf("post-recovery append rev3: %+v err=%v", r3, err)
			}

			// Concurrent read-only open also succeeds cleanly on the recovered store.
			ro, err := OpenReadOnly(dir, ReadOnlyOptions{Clock: clk, fs: testFS})
			if err != nil {
				t.Fatalf("OpenReadOnly after recovery: %v", err)
			}
			defer ro.Close()
			roSt, err := ro.OpenExistingStream("ops.recover")
			if err != nil {
				t.Fatalf("RO OpenExistingStream after recovery: %v", err)
			}
			roHead, ok, err := roSt.Head("doc-1")
			if err != nil || !ok || roHead.Pin != *r3.Pin {
				t.Fatalf("RO Head after recovery: ok=%v head=%+v err=%v", ok, roHead, err)
			}
		})
	}
}
