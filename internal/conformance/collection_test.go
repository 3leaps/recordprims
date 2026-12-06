//go:build recordprims_conformance

package conformance

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/3leaps/recordprims"
	"github.com/3leaps/recordprims/collection"
	"github.com/3leaps/recordprims/internal/canon"
)

// conformance/record-collection-v0-ledger.json classifies every vector in
// vectors/INVENTORY.json as "pass" or deferred (deferred-store,
// deferred-audit). A pass row names its path: "shape" (decided by payload
// shape alone, run and asserted here), "serving" (run against a store
// through the serving path) or "audit-test" (run through the same
// verification over a synthetic snapshot an authorized auditor may see; a
// test-only path, no public audit mode). Serving and audit-test rows run in
// the collection package's conformance tests. The shape classification is
// checked mechanically: a row is on the shape path exactly when its vector
// carries no store, coverage, resolvability or complete_at_write input and
// expects only keys this harness asserts.

const (
	collStatusPass          = "pass"
	collStatusDeferredStore = "deferred-store"
	collStatusDeferredAudit = "deferred-audit"

	collPathShape     = "shape"
	collPathServing   = "serving"
	collPathAuditTest = "audit-test"
)

func collectionDir(t *testing.T) string {
	return filepath.Join(repoRoot(t), "contract", "crucible", "schemas", "record-collection", "v0")
}

func readJSON(t *testing.T, path string, into any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(into); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

// collVector is one behavioural vector, kept as raw members so the harness
// can tell exactly which inputs and expectations it carries.
type collVector map[string]json.RawMessage

func (v collVector) str(t *testing.T, key string) string {
	t.Helper()
	var s string
	if raw, ok := v[key]; ok {
		if err := json.Unmarshal(raw, &s); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
	}
	return s
}

func (v collVector) expected(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	var exp map[string]json.RawMessage
	if err := json.Unmarshal(v["expected"], &exp); err != nil {
		t.Fatalf("expected: %v", err)
	}
	return exp
}

// shapeExpectedKeys are the expectation keys this harness asserts, per mode.
var shapeExpectedKeys = map[string]map[string]bool{
	"verify_collection":         {"outcome": true, "reason": true, "ordered_record_ids": true},
	"canonical_set_equivalence": {"outcome": true, "reason": true, "canonical_digest": true},
}

// beyondShape returns why a vector needs more than the shape layer, or "".
func (v collVector) beyondShape(t *testing.T) string {
	t.Helper()
	for _, k := range []string{"store", "coverage_check", "verify_predecessor_resolvable"} {
		if _, ok := v[k]; ok {
			return "carries " + k
		}
	}
	mode := v.str(t, "mode")
	allowed, ok := shapeExpectedKeys[mode]
	if !ok {
		return "mode " + mode
	}
	if mode == "verify_collection" {
		var c struct {
			ClosureClaim string `json:"closure_claim"`
		}
		if err := json.Unmarshal(v["collection"], &c); err != nil {
			t.Fatal(err)
		}
		if c.ClosureClaim == string(collection.ClosureCompleteAtWrite) {
			return "evaluates a complete_at_write claim"
		}
	}
	for k := range v.expected(t) {
		if !allowed[k] {
			return "expects " + k
		}
	}
	return ""
}

// runShape evaluates a shape-only vector and returns every disagreement with
// its expectation; nil means every expected key matched.
func (v collVector) runShape(t *testing.T) []string {
	t.Helper()
	exp := v.expected(t)
	actual := map[string]any{}
	switch mode := v.str(t, "mode"); mode {
	case "verify_collection":
		next, err := collection.Parse(v["collection"])
		if err == nil {
			if raw, ok := v["predecessor"]; ok {
				prev, perr := collection.Parse(raw)
				if perr != nil {
					return []string{fmt.Sprintf("predecessor refused: %v", perr)}
				}
				err = collection.CheckSuccessor(prev, next)
			}
		}
		if err != nil {
			var e *collection.Error
			if !errors.As(err, &e) {
				return []string{fmt.Sprintf("untyped error %v", err)}
			}
			actual["outcome"], actual["reason"] = "refuse", e.Reason
		} else {
			actual["outcome"], actual["reason"] = "ok", nil
			if next.Kind == collection.KindList {
				ids := make([]any, len(next.Members))
				for i, m := range next.Members {
					ids[i] = m.Pin.RecordID
				}
				actual["ordered_record_ids"] = ids
			}
		}
	case "canonical_set_equivalence":
		build := func(key string) (json.RawMessage, error) {
			var members []struct {
				Pin recordprims.Pin `json:"pin"`
			}
			if err := json.Unmarshal(v[key], &members); err != nil {
				t.Fatalf("%s: %v", key, err)
			}
			pins := make([]recordprims.Pin, len(members))
			for i, m := range members {
				pins[i] = m.Pin
			}
			c, err := collection.NewSet(pins...)
			if err != nil {
				return nil, err
			}
			if raw, ok := v["extra_fields"]; ok {
				var extra map[string]any
				if err := json.Unmarshal(raw, &extra); err != nil {
					t.Fatal(err)
				}
				for k, x := range extra {
					// The public constructors write canonical payloads, so an
					// explicit default here is not expressible; refuse it
					// rather than silently dropping it.
					switch {
					case k == "closure_claim" && x == string(collection.ClosureCompleteAtWrite):
						c.ClosureClaim = collection.ClosureCompleteAtWrite
					case k == "append_only" && x == true:
						c.AppendOnly = true
					default:
						t.Fatalf("extra field %s=%v is not supported by this harness", k, x)
					}
				}
			}
			return c.Payload()
		}
		a, errA := build("input_a_members")
		b, errB := build("input_b_members")
		if errA != nil || errB != nil {
			return []string{fmt.Sprintf("construction refused: %v / %v", errA, errB)}
		}
		sum := sha256.Sum256(a)
		digest := "sha256:" + hex.EncodeToString(sum[:])
		if bytes.Equal(a, b) {
			actual["outcome"], actual["reason"] = "ok", nil
		} else {
			actual["outcome"], actual["reason"] = "refuse", "canonical_digest_mismatch"
		}
		actual["canonical_digest"] = digest
	default:
		t.Fatalf("mode %q", mode)
	}

	var problems []string
	if len(exp) == 0 {
		problems = append(problems, "expected is empty")
	}
	for _, k := range []string{"outcome", "reason"} {
		if _, ok := exp[k]; !ok {
			problems = append(problems, "expected lacks "+k)
		}
	}
	keys := make([]string, 0, len(exp))
	for k := range exp {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		var want any
		if err := json.Unmarshal(exp[k], &want); err != nil {
			t.Fatal(err)
		}
		got, ok := actual[k]
		if !ok || !reflect.DeepEqual(got, want) {
			problems = append(problems, fmt.Sprintf("%s: expected %v, got %v", k, want, got))
		}
	}
	return problems
}

type collLedgerRow struct {
	Vector string `json:"vector"`
	Status string `json:"status"`
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

func TestCollectionVectors(t *testing.T) {
	dir := collectionDir(t)
	var inv struct {
		Count   int `json:"count"`
		Vectors []struct {
			ID              string `json:"id"`
			Mode            string `json:"mode"`
			ExpectedOutcome string `json:"expected_outcome"`
		} `json:"vectors"`
	}
	readJSON(t, filepath.Join(dir, "vectors", "INVENTORY.json"), &inv)
	if inv.Count != len(inv.Vectors) || inv.Count != 27 {
		t.Fatalf("inventory count %d with %d vectors; this ledger covers 27", inv.Count, len(inv.Vectors))
	}

	var ledger []collLedgerRow
	readJSON(t, filepath.Join(repoRoot(t), "conformance", "record-collection-v0-ledger.json"), &ledger)
	if len(ledger) != len(inv.Vectors) {
		t.Fatalf("ledger has %d rows, inventory %d", len(ledger), len(inv.Vectors))
	}

	counts := map[string]int{}
	for i, iv := range inv.Vectors {
		row := ledger[i]
		if row.Vector != iv.ID {
			t.Fatalf("ledger row %d is %q, inventory has %q (same order required)", i, row.Vector, iv.ID)
		}
		if strings.TrimSpace(row.Reason) == "" {
			t.Errorf("%s: ledger reason is empty", iv.ID)
		}
		var v collVector
		readJSON(t, filepath.Join(dir, "vectors", iv.ID+".json"), &v)
		if v.str(t, "id") != iv.ID || v.str(t, "mode") != iv.Mode {
			t.Fatalf("%s: vector id/mode disagree with the inventory", iv.ID)
		}
		var outcome string
		if err := json.Unmarshal(v.expected(t)["outcome"], &outcome); err != nil || outcome != iv.ExpectedOutcome {
			t.Fatalf("%s: expected outcome %q, inventory %q", iv.ID, outcome, iv.ExpectedOutcome)
		}

		why := v.beyondShape(t)
		switch row.Status {
		case collStatusPass:
			switch row.Path {
			case collPathShape:
				if why != "" {
					t.Errorf("%s: ledger says shape pass, but the vector %s", iv.ID, why)
					continue
				}
				for _, p := range v.runShape(t) {
					t.Errorf("%s: %s", iv.ID, p)
				}
			case collPathServing, collPathAuditTest:
				if why == "" {
					t.Errorf("%s: ledger puts a shape-only vector on the %s path", iv.ID, row.Path)
				}
			default:
				t.Errorf("%s: pass row with unknown path %q", iv.ID, row.Path)
			}
		case collStatusDeferredStore, collStatusDeferredAudit:
			if why == "" {
				t.Errorf("%s: ledger defers a shape-only vector; run it", iv.ID)
			}
			if row.Path != "" {
				t.Errorf("%s: deferred row names a path", iv.ID)
			}
		default:
			t.Errorf("%s: unknown ledger status %q", iv.ID, row.Status)
		}
		counts[row.Status+"/"+row.Path]++
	}
	if counts[collStatusPass+"/"+collPathShape] == 0 {
		t.Fatal("no vector ran")
	}
	t.Logf("record-collection/v0: pass %d shape, %d serving, %d audit-test (test-only); %d deferred-store, %d deferred-audit",
		counts[collStatusPass+"/"+collPathShape], counts[collStatusPass+"/"+collPathServing],
		counts[collStatusPass+"/"+collPathAuditTest], counts[collStatusDeferredStore+"/"], counts[collStatusDeferredAudit+"/"])
}

// The contract's semantic rejects carry wrong expectations. Each one the shape
// harness can evaluate must make it report a disagreement, so a green run
// above is not an artifact of a harness that accepts anything.
func TestCollectionHarnessCatchesSemanticRejects(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join(collectionDir(t), "rejects", "semantic", "reject-*.json"))
	ran := 0
	for _, f := range files {
		var v collVector
		readJSON(t, f, &v)
		if v.beyondShape(t) != "" {
			continue
		}
		ran++
		if len(v.runShape(t)) == 0 {
			t.Errorf("%s: wrong expectation was not caught", filepath.Base(f))
		}
	}
	if ran < 3 {
		t.Fatalf("evaluated %d semantic rejects, expected at least 3", ran)
	}
}

// Schema reject pairs for record-collection.schema.json: the baseline parses,
// the one-leaf reject is refused at the schema stage. The collection-document
// pair tests the standalone envelope, which this package does not parse.
func TestCollectionSchemaRejects(t *testing.T) {
	dir := filepath.Join(collectionDir(t), "rejects", "schema")
	var idx struct {
		Cases []struct {
			ID, Schema, Baseline, Reject string
		} `json:"cases"`
	}
	readJSON(t, filepath.Join(dir, "index.json"), &idx)
	ran, envelope := 0, 0
	for _, c := range idx.Cases {
		switch c.Schema {
		case "record-collection.schema.json":
		case "collection-document.schema.json":
			envelope++
			continue
		default:
			t.Fatalf("%s: unknown schema %q", c.ID, c.Schema)
		}
		base, err := os.ReadFile(filepath.Join(dir, c.Baseline))
		if err != nil {
			t.Fatal(err)
		}
		rej, err := os.ReadFile(filepath.Join(dir, c.Reject))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := collection.Parse(base); err != nil {
			t.Errorf("%s: baseline refused: %v", c.ID, err)
		}
		_, err = collection.Parse(rej)
		var e *collection.Error
		if !errors.As(err, &e) || e.Reason != collection.ReasonShape {
			t.Errorf("%s: reject gave %v, want a shape refusal", c.ID, err)
		}
		ran++
	}
	if ran != 13 || envelope != 1 {
		t.Fatalf("ran %d payload pairs and skipped %d envelope pairs; expected 13 and 1", ran, envelope)
	}
}

// Every contract example parses, and replaying it gives its RFC 8785 form, with
// the optional fields it carried.
func TestCollectionExamplesReplay(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join(collectionDir(t), "examples", "*.json"))
	if len(files) < 6 {
		t.Fatalf("found %d examples", len(files))
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(filepath.Base(f), "collection-document.") {
			var doc struct {
				Collection json.RawMessage `json:"collection"`
			}
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			raw = doc.Collection
		}
		c, err := collection.Parse(raw)
		if err != nil {
			t.Errorf("%s: %v", filepath.Base(f), err)
			continue
		}
		got, err := c.Payload()
		if err != nil {
			t.Fatal(err)
		}
		want, err := canon.Canonicalize(raw)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s: replay\n got %s\nwant %s", filepath.Base(f), got, want)
		}
	}
}
