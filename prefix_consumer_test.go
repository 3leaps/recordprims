package recordprims_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/3leaps/recordprims"
)

func copyStoreTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d os.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := dst
		if rel != "." {
			target = filepath.Join(dst, rel)
		}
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
		t.Fatalf("copyStoreTree: %v", err)
	}
}

func makeConsumerRecord(stream, id string, rev int, sup *recordprims.Pin, val string) json.RawMessage {
	m := map[string]any{
		"v":                1,
		"stream":           stream,
		"record_id":        id,
		"revision":         rev,
		"payload_contract": "contract: consumer-proof/v1",
		"provenance":       map[string]any{"actor_kind": "process", "actor": "publisher"},
		"classification":   map[string]any{"retention": "standard", "sensitivity": "0-public"},
		"payload":          map[string]any{"value": val},
	}
	if sup != nil {
		m["supersedes"] = map[string]any{
			"revision": sup.Revision,
			"digest":   sup.Digest,
		}
	}
	b, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	return b
}

// TestPublicConsumerPublicationProof exercises Deliverable A strictly through
// exported recordprims APIs without touching internal journal paths:
//  1. Append records Z then A -> capture prefix N (portable JSON round-trip).
//  2. Copy quiescent N-era store directory.
//  3. Append a revision and a protection hold -> capture prefix M.
//  4. Close and copy quiescent M-era store directory.
//  5. Open M-era copy via OpenSnapshot: verify N is PrefixExtended (Observed=M),
//     M is PrefixExact, wrong digest is PrefixDigestMismatch, wrong store/stream
//     is PrefixIdentityMismatch (Observed=nil).
//  6. Open N-era copy via OpenSnapshot and present M: verify PrefixBeyondTip (Observed=N).
func TestPublicConsumerPublicationProof(t *testing.T) {
	ctx := context.Background()
	fsOpts := recordprims.FSOptions{AllowOverlay: true, AllowTmpfs: true}
	liveDir := filepath.Join(t.TempDir(), "live")

	store, err := recordprims.OpenOrInit(liveDir, recordprims.OpenOrInitOptions{FS: fsOpts})
	if err != nil {
		t.Fatalf("OpenOrInit live: %v", err)
	}
	st, err := store.OpenStream("pub.ledger", recordprims.ModeRevisioned)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}

	rz, err := st.Append(ctx, recordprims.Write{
		Record:         makeConsumerRecord("pub.ledger", "rec-z", 1, nil, "z1"),
		IdempotencyKey: "pub-z-1",
	})
	if err != nil || rz.Outcome != recordprims.OutcomeAppended {
		t.Fatalf("Append Z: %+v, err=%v", rz, err)
	}
	ra, err := st.Append(ctx, recordprims.Write{
		Record:         makeConsumerRecord("pub.ledger", "rec-a", 1, nil, "a1"),
		IdempotencyKey: "pub-a-1",
	})
	if err != nil || ra.Outcome != recordprims.OutcomeAppended {
		t.Fatalf("Append A: %+v, err=%v", ra, err)
	}

	prefixN, err := st.CurrentPrefix(ctx)
	if err != nil {
		t.Fatalf("CurrentPrefix N: %v", err)
	}
	rawN, err := recordprims.FormatStreamPrefixJSON(prefixN)
	if err != nil {
		t.Fatalf("FormatStreamPrefixJSON N: %v", err)
	}
	parsedN, err := recordprims.ParseStreamPrefixJSON(rawN)
	if err != nil || parsedN != prefixN {
		t.Fatalf("ParseStreamPrefixJSON N: got %+v, err=%v", parsedN, err)
	}

	if err := store.Close(); err != nil {
		t.Fatalf("Close at N: %v", err)
	}
	copyNDir := filepath.Join(t.TempDir(), "copy-n")
	copyStoreTree(t, liveDir, copyNDir)

	// Reopen live store, append revision on Z and protection hold on A, capture M.
	store, err = recordprims.OpenExisting(liveDir, recordprims.OpenOptions{FS: fsOpts})
	if err != nil {
		t.Fatalf("OpenExisting live: %v", err)
	}
	st, err = store.OpenExistingStream("pub.ledger", recordprims.ModeRevisioned)
	if err != nil {
		t.Fatalf("OpenExistingStream: %v", err)
	}
	rz2, err := st.Append(ctx, recordprims.Write{
		Record:         makeConsumerRecord("pub.ledger", "rec-z", 2, rz.Pin, "z2"),
		IdempotencyKey: "pub-z-2",
	})
	if err != nil || rz2.Outcome != recordprims.OutcomeRevised {
		t.Fatalf("Append Z rev 2: %+v, err=%v", rz2, err)
	}
	holdReq, _ := json.Marshal(map[string]any{
		"v":               1,
		"stream":          "pub.ledger",
		"idempotency_key": "hold-a-1",
		"action":          "tombstone",
		"target": map[string]any{
			"stream":    ra.Pin.Stream,
			"record_id": ra.Pin.RecordID,
			"revision":  ra.Pin.Revision,
			"digest":    ra.Pin.Digest,
		},
		"scope":       "record",
		"reason":      "security_hold",
		"evidence":    map[string]any{"ref": "ticket:1", "digest": "sha256:" + strings.Repeat("1", 64)},
		"observed_at": "2026-10-20T00:00:00.000000Z",
		"provenance":  map[string]any{"actor_kind": "human", "actor": "auditor"},
	})
	pr, err := st.Protect(ctx, recordprims.ProtectionRequest{Raw: holdReq})
	if err != nil || pr.Outcome != "tombstoned" {
		t.Fatalf("Protect A: %+v, err=%v", pr, err)
	}

	prefixM, err := st.CurrentPrefix(ctx)
	if err != nil || prefixM.CutSeq <= prefixN.CutSeq {
		t.Fatalf("CurrentPrefix M: %+v, err=%v", prefixM, err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close at M: %v", err)
	}
	copyMDir := filepath.Join(t.TempDir(), "copy-m")
	copyStoreTree(t, liveDir, copyMDir)

	// Verify N (extended) and M (exact) against M-era snapshot copy.
	snapM, err := recordprims.OpenSnapshot(copyMDir, recordprims.SnapshotOptions{FS: fsOpts})
	if err != nil {
		t.Fatalf("OpenSnapshot M: %v", err)
	}
	defer snapM.Close()
	roM, err := snapM.OpenExistingStream("pub.ledger")
	if err != nil {
		t.Fatalf("snapM.OpenExistingStream: %v", err)
	}

	vN, err := roM.VerifyPrefix(ctx, parsedN)
	if err != nil || vN.Outcome != recordprims.PrefixExtended || vN.Observed == nil || *vN.Observed != prefixM {
		t.Fatalf("verify N on M copy: got %+v, err=%v", vN, err)
	}
	vM, err := roM.VerifyPrefix(ctx, prefixM)
	if err != nil || vM.Outcome != recordprims.PrefixExact || vM.Observed == nil || *vM.Observed != prefixM {
		t.Fatalf("verify M on M copy: got %+v, err=%v", vM, err)
	}

	badDig := parsedN
	badDig.CutDigest = "sha256:" + strings.Repeat("c", 64)
	if v, err := roM.VerifyPrefix(ctx, badDig); err != nil || v.Outcome != recordprims.PrefixDigestMismatch {
		t.Fatalf("verify wrong digest: got %+v, err=%v", v, err)
	}

	// Verify wrong store identity via a fresh independent store B.
	otherStore, err := recordprims.OpenOrInit(filepath.Join(t.TempDir(), "other"), recordprims.OpenOrInitOptions{FS: fsOpts})
	if err != nil {
		t.Fatalf("OpenOrInit other: %v", err)
	}
	defer otherStore.Close()
	if v, err := otherStore.VerifyStreamPrefix(ctx, prefixM); err != nil || v.Outcome != recordprims.PrefixIdentityMismatch || v.Observed != nil {
		t.Fatalf("verify M on other store: got %+v, err=%v", v, err)
	}

	// Presenting earlier N-era snapshot copy for M -> PrefixBeyondTip with Observed=N.
	snapN, err := recordprims.OpenSnapshot(copyNDir, recordprims.SnapshotOptions{FS: fsOpts})
	if err != nil {
		t.Fatalf("OpenSnapshot N: %v", err)
	}
	defer snapN.Close()
	if v, err := snapN.VerifyStreamPrefix(ctx, prefixM); err != nil || v.Outcome != recordprims.PrefixBeyondTip || v.Observed == nil || *v.Observed != prefixN {
		t.Fatalf("verify M on N copy: got %+v, err=%v", v, err)
	}
}
