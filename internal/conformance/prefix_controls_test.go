//go:build recordprims_conformance

package conformance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/3leaps/recordprims"
	"github.com/3leaps/recordprims/internal/canon"
)

func testStreamDirName(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])[:32]
}

// TestVendoredSealPrefixNegativeControls extracts steps[0].verify_seal.journal
// and .seal from the five pinned durable-record/v1 seal-* fixtures (leaving
// vendored bytes untouched) and verifies the normative PrefixOutcome through
// recordprims' public OpenReadOnly / OpenSnapshot prefix inspection APIs.
func TestVendoredSealPrefixNegativeControls(t *testing.T) {
	ctx := context.Background()
	vectorsDir := filepath.Join(repoRoot(t), "contract", "crucible", "schemas", "durable-record", "v1", "vectors")
	fsOpts := recordprims.FSOptions{AllowOverlay: true, AllowTmpfs: true}

	cases := []struct {
		stem         string
		wantOutcome  recordprims.PrefixOutcome
		wantObserved uint64
	}{
		{
			stem:         "seal-golden-empty-manifest",
			wantOutcome:  recordprims.PrefixExact,
			wantObserved: 2,
		},
		{
			stem:         "seal-golden-holds-only",
			wantOutcome:  recordprims.PrefixExact,
			wantObserved: 3,
		},
		{
			stem:         "seal-cut-mid-group",
			wantOutcome:  recordprims.PrefixIncompleteGroup,
			wantObserved: 3,
		},
		{
			stem:         "seal-cut-beyond-end",
			wantOutcome:  recordprims.PrefixBeyondTip,
			wantObserved: 2,
		},
		{
			stem:         "seal-cut-digest-mismatch",
			wantOutcome:  recordprims.PrefixDigestMismatch,
			wantObserved: 2,
		},
	}

	for _, tc := range cases {
		t.Run(tc.stem, func(t *testing.T) {
			rawVec, err := os.ReadFile(filepath.Join(vectorsDir, tc.stem+".json"))
			if err != nil {
				t.Fatalf("ReadFile %s: %v", tc.stem, err)
			}
			var doc struct {
				Steps []struct {
					VerifySeal struct {
						Seal struct {
							Store      string `json:"store"`
							Capability string `json:"capability"`
							Stream     string `json:"stream"`
							CutSeq     uint64 `json:"cut_seq"`
							CutDigest  string `json:"cut_digest"`
						} `json:"seal"`
						Journal []json.RawMessage `json:"journal"`
					} `json:"verify_seal"`
				} `json:"steps"`
			}
			if err := json.Unmarshal(rawVec, &doc); err != nil {
				t.Fatalf("Unmarshal %s: %v", tc.stem, err)
			}
			if len(doc.Steps) == 0 || len(doc.Steps[0].VerifySeal.Journal) == 0 {
				t.Fatalf("%s: missing verify_seal step", tc.stem)
			}
			vs := doc.Steps[0].VerifySeal

			storeDir := filepath.Join(t.TempDir(), "store")
			st, err := recordprims.OpenOrInit(storeDir, recordprims.OpenOrInitOptions{FS: fsOpts})
			if err != nil {
				t.Fatalf("OpenOrInit: %v", err)
			}
			storeID := st.StoreID()
			if err := st.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}

			var ndjson bytes.Buffer
			for _, entry := range vs.Journal {
				jcsLine, err := canon.Canonicalize(entry)
				if err != nil {
					t.Fatalf("Canonicalize journal entry: %v", err)
				}
				ndjson.Write(jcsLine)
				ndjson.WriteByte('\n')
			}
			sdir := filepath.Join(storeDir, "streams", testStreamDirName(vs.Seal.Stream))
			if err := os.MkdirAll(sdir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(sdir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(sdir, "journal.ndjson"), ndjson.Bytes(), 0o600); err != nil {
				t.Fatal(err)
			}

			ro, err := recordprims.OpenSnapshot(storeDir, recordprims.SnapshotOptions{FS: fsOpts})
			if err != nil {
				t.Fatalf("OpenSnapshot: %v", err)
			}
			defer ro.Close()
			roStream, err := ro.OpenExistingStream(vs.Seal.Stream)
			if err != nil {
				t.Fatalf("OpenExistingStream(%s): %v", vs.Seal.Stream, err)
			}

			// 1. Unmodified fixture store ID ("store.alpha") differs from initialized storeID -> PrefixIdentityMismatch.
			unmodified := recordprims.StreamPrefix{
				Store:      vs.Seal.Store,
				Capability: vs.Seal.Capability,
				Stream:     vs.Seal.Stream,
				CutSeq:     vs.Seal.CutSeq,
				CutDigest:  vs.Seal.CutDigest,
			}
			vID, err := roStream.VerifyPrefix(ctx, unmodified)
			if err != nil {
				t.Fatalf("VerifyPrefix(unmodified store): %v", err)
			}
			if vID.Outcome != recordprims.PrefixIdentityMismatch || vID.Observed != nil {
				t.Fatalf("expected PrefixIdentityMismatch with nil Observed, got %+v", vID)
			}

			// 2. Bound to storeID -> verifies the exact prefix condition isolated by the vector.
			expected := unmodified
			expected.Store = storeID
			vGot, err := roStream.VerifyPrefix(ctx, expected)
			if err != nil {
				t.Fatalf("VerifyPrefix(%s): %v", tc.stem, err)
			}
			if vGot.Outcome != tc.wantOutcome || vGot.Basis != recordprims.PrefixBasisRecomputed {
				t.Fatalf("%s: got outcome=%s basis=%s, want outcome=%s basis=recomputed",
					tc.stem, vGot.Outcome, vGot.Basis, tc.wantOutcome)
			}
			if vGot.Observed == nil || vGot.Observed.CutSeq != tc.wantObserved {
				t.Fatalf("%s: got Observed=%+v, want CutSeq=%d", tc.stem, vGot.Observed, tc.wantObserved)
			}

			// Store-level VerifyStreamPrefix agrees identically.
			vStore, err := ro.VerifyStreamPrefix(ctx, expected)
			if err != nil || vStore.Outcome != vGot.Outcome || vStore.Basis != vGot.Basis || *vStore.Observed != *vGot.Observed {
				t.Fatalf("%s: Store.VerifyStreamPrefix disagreed: %+v vs %+v (err=%v)", tc.stem, vStore, vGot, err)
			}
		})
	}
}
