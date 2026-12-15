package wire

import (
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// allocBytes is the heap f allocates per call, from TotalAlloc deltas.
func allocBytes(f func()) uint64 {
	const runs = 5
	f()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := 0; i < runs; i++ {
		f()
	}
	runtime.ReadMemStats(&after)
	return (after.TotalAlloc - before.TotalAlloc) / runs
}

// jsonEscape spells each byte of s as a JSON unicode escape (backslash, u,
// four hex digits). It is built from bytes so the escapes cannot be lost to
// source-level unescaping.
func jsonEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		b.WriteByte('\\')
		fmt.Fprintf(&b, "u%04x", s[i])
	}
	return b.String()
}

// limitsCorpus spans accepted and refused documents, including ones larger
// than any opt-in budget a caller sets (many values, long strings and names,
// nesting at the depth bound).
func limitsCorpus() map[string]string {
	return map[string]string{
		"object":           `{"a":1,"b":[true,false,null],"c":{"d":"eé😀"}}`,
		"numbers":          `[0,-0,1.5e300,-12.0e-3,9007199254740993]`,
		"escapes":          `["\"\\\/\b\f\n\r\t"]`,
		"many values":      "[" + strings.TrimSuffix(strings.Repeat("0,", 200000), ",") + "]",
		"many objects":     "[" + strings.TrimSuffix(strings.Repeat(`{"k":{}},`, 50000), ",") + "]",
		"long string":      `{"a":"` + strings.Repeat("x", 1<<20) + `"}`,
		"long name":        `{"` + strings.Repeat("n", 1<<20) + `":0}`,
		"long escaped":     `["` + jsonEscape(strings.Repeat("A", 100000)) + `"]`,
		"depth bound":      strings.Repeat("[", maxDepth) + strings.Repeat("]", maxDepth),
		"past depth bound": strings.Repeat("[", maxDepth+2) + strings.Repeat("]", maxDepth+2),
		"duplicate name":   `{"a":1,"a":2}`,
		"lone surrogate":   `{"a":"\ud83d"}`,
		"trailing data":    `{} {}`,
		"bad number":       `[01]`,
		"truncated":        `{"a":[1,2`,
		"empty":            ``,
		"invalid utf-8":    "[\"\xff\"]",
	}
}

// ParseJSON is unchanged by the opt-in budget: with zero Limits, and with
// limits no document reaches, every document gives the same tree or the same
// refusal as ParseJSON, and documents past any collection-sized budget still
// parse.
func TestParseJSONDefaultUnchanged(t *testing.T) {
	huge := Limits{MaxNodes: 1 << 30, MaxString: 1 << 30}
	for name, raw := range limitsCorpus() {
		want, wantErr := ParseJSON([]byte(raw))
		for _, lim := range []Limits{{}, huge} {
			got, err := ParseJSONLimits([]byte(raw), lim)
			if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(err, wantErr) {
				t.Errorf("%s under %+v: got (%v, %v), ParseJSON gave (%v, %v)", name, lim, got != nil, err, want != nil, wantErr)
			}
		}
		if want != nil && string(Encode(want)) != string(Encode(mustParse(t, raw))) {
			t.Errorf("%s: unstable encoding", name)
		}
	}
	for _, name := range []string{"many values", "many objects", "long string", "long name", "long escaped", "depth bound"} {
		if _, err := ParseJSON([]byte(limitsCorpus()[name])); err != nil {
			t.Errorf("%s: ParseJSON refused: %v", name, err)
		}
	}
}

func mustParse(t *testing.T, raw string) *Node {
	t.Helper()
	n, err := ParseJSON([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestParseJSONLimits(t *testing.T) {
	// `{"a":[1,"x"]}` has four values: the object, the array, 1 and "x".
	doc := []byte(`{"a":[1,"x"]}`)
	if _, err := ParseJSONLimits(doc, Limits{MaxNodes: 4}); err != nil {
		t.Fatalf("at the node bound: %v", err)
	}
	if _, err := ParseJSONLimits(doc, Limits{MaxNodes: 3}); reason(err) != ReasonLocalLimit {
		t.Fatalf("past the node bound: %v, want local_limit", err)
	}

	// Strings and member names count decoded bytes.
	for _, tc := range []struct {
		doc string
		max int
		ok  bool
	}{
		{`["abcd"]`, 4, true},
		{`["abcde"]`, 4, false},
		{`{"abcd":0}`, 4, true},
		{`{"abcde":0}`, 4, false},
		{`["` + jsonEscape("abcd") + `"]`, 4, true}, // 24 raw bytes, 4 decoded
		{`["` + jsonEscape("abcde") + `"]`, 4, false},
		{`{"` + jsonEscape("abcd") + `":0}`, 4, true},
		{`{"` + jsonEscape("abcde") + `":0}`, 4, false},
		{`["éé"]`, 4, true}, // 4 decoded UTF-8 bytes
		{`["ééa"]`, 4, false},
	} {
		_, err := ParseJSONLimits([]byte(tc.doc), Limits{MaxString: tc.max})
		if tc.ok && err != nil {
			t.Errorf("%s at %d: %v", tc.doc, tc.max, err)
		}
		if !tc.ok && reason(err) != ReasonLocalLimit {
			t.Errorf("%s at %d: %v, want local_limit", tc.doc, tc.max, err)
		}
	}

	// The escaped cases really are escapes: backslashes in the input bytes,
	// six raw bytes per decoded byte, decoding to the plain text.
	esc := `{"` + jsonEscape("abcd") + `":"` + jsonEscape("abcd") + `"}`
	if strings.Count(esc, `\`) != 8 || len(esc) != len(`{"":""}`)+48 {
		t.Fatalf("escape fixture is not escaped: %q", esc)
	}
	n, err := ParseJSON([]byte(esc))
	if err != nil || n.Fields[0].Name != "abcd" || n.Fields[0].Value.Str != "abcd" {
		t.Fatalf("escape fixture decodes to %+v, %v", n, err)
	}

	// Object members: the member past the bound is refused.
	if _, err := ParseJSONLimits([]byte(`{"a":0,"b":{"c":0,"d":0}}`), Limits{MaxObjectMembers: 2}); err != nil {
		t.Fatalf("at the member bound: %v", err)
	}
	if _, err := ParseJSONLimits([]byte(`[{"a":0,"b":0,"c":0}]`), Limits{MaxObjectMembers: 2}); reason(err) != ReasonLocalLimit {
		t.Fatalf("past the member bound: %v, want local_limit", err)
	}

	// The member and node budgets are charged before a member name is read: a
	// 1 MiB name past either bound is refused without being decoded.
	longB := []byte(`{"a":0,"` + strings.Repeat("n", 1<<20) + `":0}`)
	for _, lim := range []Limits{{MaxNodes: 2}, {MaxObjectMembers: 1}} {
		if _, err := ParseJSONLimits(longB, lim); reason(err) != ReasonLocalLimit {
			t.Fatalf("%+v: %v, want local_limit", lim, err)
		}
		if per := allocBytes(func() { _, _ = ParseJSONLimits(longB, lim) }); per > 4<<10 {
			t.Fatalf("%+v: refusal allocated %d bytes", lim, per)
		}
	}

	// Syntax refusals before the bound keep their reason.
	if _, err := ParseJSONLimits([]byte(`[1,`), Limits{MaxNodes: 10}); reason(err) != ReasonIngest {
		t.Fatalf("truncated: %v, want ingest", err)
	}
}
