package collection

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/3leaps/recordprims/internal/wire"
)

// The embedded schema bytes are the vendored contract's, byte for byte.
func TestEmbeddedSchemaMatchesContract(t *testing.T) {
	want, err := os.ReadFile(filepath.Join("..", "contract", "crucible", "schemas", "record-collection", "v0", "record-collection.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(schemaRaw, want) {
		t.Fatal("embedded record-collection.schema.json differs from the vendored contract")
	}
}

// bound is the most a schema position admits: the length of its RFC 8785
// serialization, the JSON values it contains, its longest decoded string
// (member names included), and the most members of any one object in it.
type bound struct{ bytes, nodes, str, members int }

// schemaBound computes bounds from the schema's own keywords. It fails on any
// position the schema leaves unbounded, rather than assuming a bound.
type schemaBound struct {
	defs map[string]any
}

func (b *schemaBound) max(node map[string]any, at string) (bound, error) {
	if ref, ok := node["$ref"].(string); ok {
		name, found := strings.CutPrefix(ref, "#/$defs/")
		def, ok := b.defs[name].(map[string]any)
		if !found || !ok {
			return bound{}, fmt.Errorf("%s: unresolved $ref %s", at, ref)
		}
		return b.max(def, at+"->"+name)
	}
	if enum, ok := node["enum"].([]any); ok {
		out := bound{nodes: 1}
		for _, v := range enum {
			s, err := json.Marshal(v)
			if err != nil {
				return bound{}, err
			}
			out.bytes = max(out.bytes, len(s))
			if str, ok := v.(string); ok {
				out.str = max(out.str, len(str))
			}
		}
		return out, nil
	}
	switch typ := node["type"]; typ {
	case "object":
		if node["additionalProperties"] != false {
			return bound{}, fmt.Errorf("%s: object admits additional properties", at)
		}
		props, _ := node["properties"].(map[string]any)
		// With additionalProperties false, the properties are every member
		// the object can hold.
		out := bound{bytes: 2 + max(len(props)-1, 0), nodes: 1, members: len(props)}
		for k, v := range props {
			key, _ := json.Marshal(k)
			n, err := b.max(v.(map[string]any), at+"."+k)
			if err != nil {
				return bound{}, err
			}
			out.bytes += len(key) + 1 + n.bytes
			out.nodes += n.nodes
			out.str = max(out.str, len(k), n.str)
			out.members = max(out.members, n.members)
		}
		return out, nil
	case "array":
		maxItems, ok := node["maxItems"].(float64)
		if !ok {
			return bound{}, fmt.Errorf("%s: array has no maxItems", at)
		}
		items, ok := node["items"].(map[string]any)
		if !ok {
			return bound{}, fmt.Errorf("%s: array has no items schema", at)
		}
		n, err := b.max(items, at+"[]")
		if err != nil {
			return bound{}, err
		}
		k := int(maxItems)
		return bound{bytes: 2 + k*n.bytes + max(k-1, 0), nodes: 1 + k*n.nodes, str: n.str, members: n.members}, nil
	case "string":
		pattern, ok := node["pattern"].(string)
		if !ok {
			return bound{}, fmt.Errorf("%s: string has no pattern", at)
		}
		n, err := patternMax(pattern)
		if err != nil {
			return bound{}, fmt.Errorf("%s: %v", at, err)
		}
		return bound{bytes: 2 + n, nodes: 1, str: n}, nil
	case "integer":
		lo, okLo := node["minimum"].(float64)
		hi, okHi := node["maximum"].(float64)
		if !okLo || !okHi {
			return bound{}, fmt.Errorf("%s: integer is not bounded on both sides", at)
		}
		return bound{bytes: max(len(strconv.FormatInt(int64(lo), 10)), len(strconv.FormatInt(int64(hi), 10))), nodes: 1}, nil
	case "boolean":
		return bound{bytes: len("false"), nodes: 1}, nil
	default:
		return bound{}, fmt.Errorf("%s: unhandled type %v", at, typ)
	}
}

// patternMax is the longest string a JSON Schema pattern admits. A pattern
// matches anywhere in the string, so it bounds the whole string only when it
// is anchored at both ends: ^ first, $ last, at the top level.
func patternMax(pattern string) (int, error) {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return 0, err
	}
	subs := re.Sub
	if re.Op != syntax.OpConcat || len(subs) < 2 ||
		subs[0].Op != syntax.OpBeginText || subs[len(subs)-1].Op != syntax.OpEndText {
		return 0, fmt.Errorf("pattern %q is not anchored with ^...$, so it does not bound the string", pattern)
	}
	return regexMax(re)
}

// plainASCII reports whether r serializes as itself under RFC 8785 (printable
// ASCII other than the quote and backslash).
func plainASCII(r rune) bool { return r >= 0x20 && r < 0x7f && r != '"' && r != '\\' }

// regexMax is the longest match of re in bytes, every character of which must
// serialize unescaped. Case folding is refused: a folded ASCII letter also
// matches multi-byte characters (k matches the Kelvin sign U+212A).
func regexMax(re *syntax.Regexp) (int, error) {
	if re.Flags&syntax.FoldCase != 0 && (re.Op == syntax.OpLiteral || re.Op == syntax.OpCharClass) {
		return 0, fmt.Errorf("case-folded %v matches characters outside its ASCII spelling", re.Op)
	}
	switch re.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginText, syntax.OpEndText:
		return 0, nil
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if !plainASCII(r) {
				return 0, fmt.Errorf("literal %q needs escaping", r)
			}
		}
		return len(re.Rune), nil
	case syntax.OpCharClass:
		for i := 0; i < len(re.Rune); i += 2 {
			for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
				if !plainASCII(r) {
					return 0, fmt.Errorf("class admits %q, which needs escaping", r)
				}
			}
		}
		return 1, nil
	case syntax.OpCapture, syntax.OpQuest:
		return regexMax(re.Sub[0])
	case syntax.OpRepeat:
		if re.Max < 0 {
			return 0, fmt.Errorf("unbounded repeat")
		}
		n, err := regexMax(re.Sub[0])
		return re.Max * n, err
	case syntax.OpConcat, syntax.OpAlternate:
		total := 0
		for _, s := range re.Sub {
			n, err := regexMax(s)
			if err != nil {
				return 0, err
			}
			if re.Op == syntax.OpConcat {
				total += n
			} else {
				total = max(total, n)
			}
		}
		return total, nil
	default:
		// Includes mid-pattern anchors and unbounded operators.
		return 0, fmt.Errorf("unbounded or unhandled regexp op %v", re.Op)
	}
}

func deriveBounds(schema []byte) (bound, error) {
	var root map[string]any
	if err := json.Unmarshal(schema, &root); err != nil {
		return bound{}, err
	}
	defs, _ := root["$defs"].(map[string]any)
	return (&schemaBound{defs: defs}).max(root, "$")
}

func TestMaxPayloadBytesMatchesSchema(t *testing.T) {
	got, err := deriveBounds(schemaRaw)
	if err != nil {
		t.Fatal(err)
	}
	if got.bytes != MaxPayloadBytes {
		t.Fatalf("schema bounds give %d bytes, MaxPayloadBytes is %d", got.bytes, MaxPayloadBytes)
	}
	if got.nodes != maxPayloadNodes || parseBudget.MaxNodes != maxPayloadNodes {
		t.Fatalf("schema bounds give %d values, budget is %d", got.nodes, parseBudget.MaxNodes)
	}
	if got.str != maxPayloadString || parseBudget.MaxString != maxPayloadString {
		t.Fatalf("schema bounds give a %d-byte string, budget is %d", got.str, parseBudget.MaxString)
	}
	if got.members != maxObjectMembers || parseBudget.MaxObjectMembers != maxObjectMembers {
		t.Fatalf("schema bounds give %d members per object, budget is %d", got.members, parseBudget.MaxObjectMembers)
	}
}

// The derivation fails closed on a schema change that unbounds a position.
func TestDerivationFailsClosed(t *testing.T) {
	// Each mutant: the text replaced, its replacement, and the refusal.
	for name, edit := range map[string][3]string{
		"pin admits extra members":   {`"additionalProperties": false,` + "\n      \"required\": [\n        \"stream\"", "\"required\": [\n        \"stream\"", "additional properties"},
		"case-folded literal":        {`"^[a-z0-9][a-z0-9._-]{0,127}$"`, `"(?i)^k{128}$"`, "case-folded"},
		"case-folded group":          {`"^[a-z0-9][a-z0-9._-]{0,127}$"`, `"^(?i:k){128}$"`, "case-folded"},
		"case-folded classes":        {`"^[a-z0-9][a-z0-9._-]{0,127}$"`, `"(?i)^[a-z0-9][a-z0-9._-]{0,127}$"`, "case-folded"},
		"members without maxItems":   {`"maxItems": 10000,`, ``, "no maxItems"},
		"member_count without bound": {`"maximum": 10000,`, ``, "not bounded"},
	} {
		t.Run(name, func(t *testing.T) {
			schema := bytes.Replace(schemaRaw, []byte(edit[0]), []byte(edit[1]), 1)
			if bytes.Equal(schema, schemaRaw) {
				t.Fatalf("mutation %q did not apply", edit[0])
			}
			got, err := deriveBounds(schema)
			if err == nil {
				t.Fatalf("derivation accepted the mutant: %+v", got)
			}
			if !strings.Contains(err.Error(), edit[2]) {
				t.Fatalf("refused for another reason: %v", err)
			}
		})
	}
	// Case folding really does widen the bound: k also matches the
	// three-byte Kelvin sign.
	kelvin := string(rune(0x212A))
	if len(kelvin) != 3 || !regexp.MustCompile(`(?i)^k$`).MatchString(kelvin) {
		t.Fatal("expected a case-folded k to match the Kelvin sign")
	}
}

// The derivation refuses a pattern that does not bound the whole string.
func TestDerivationRequiresAnchoredPatterns(t *testing.T) {
	anchored := `"pattern": "^[a-z0-9][a-z0-9._-]{0,127}$"`
	if !bytes.Contains(schemaRaw, []byte(anchored)) {
		t.Fatal("stream pattern not found in the schema")
	}
	for name, mutant := range map[string]string{
		"no anchors":   `"pattern": "[a-z0-9][a-z0-9._-]{0,127}"`,
		"no start":     `"pattern": "[a-z0-9][a-z0-9._-]{0,127}$"`,
		"no end":       `"pattern": "^[a-z0-9][a-z0-9._-]{0,127}"`,
		"alternation":  `"pattern": "^[a-z0-9]$|[a-z]"`,
		"group anchor": `"pattern": "^(?:[a-z]|$)"`,
		"unbounded":    `"pattern": "^[a-z0-9]+$"`,
	} {
		t.Run(name, func(t *testing.T) {
			schema := bytes.Replace(schemaRaw, []byte(anchored), []byte(mutant), 1)
			if _, err := deriveBounds(schema); err == nil {
				t.Fatalf("derivation accepted %s", mutant)
			}
		})
	}
}

// maximalPayload is a valid list at every schema bound: 10,000 distinct
// members with the longest stream, record_id and revision, and every optional
// field present at its longest value, in RFC 8785 form.
func maximalPayload() []byte {
	var buf bytes.Buffer
	buf.WriteString(`{"allow_repeats":false,"append_only":false,"closure_claim":"complete_at_write","kind":"list","member_count":10000,"members":[`)
	stream := strings.Repeat("a", 128)
	d := digest('f')
	for i := 0; i < MaxMembers; i++ {
		if i > 0 {
			buf.WriteByte(',')
		}
		fmt.Fprintf(&buf, `{"pin":{"digest":%q,"record_id":"%0128d","revision":9007199254740991,"stream":%q}}`, d, i, stream)
	}
	buf.WriteString(`]}`)
	return buf.Bytes()
}

func TestMaximalPayloadAccepted(t *testing.T) {
	p := maximalPayload()
	if len(p) != MaxPayloadBytes {
		t.Fatalf("maximal payload is %d bytes, MaxPayloadBytes is %d", len(p), MaxPayloadBytes)
	}
	c, err := Parse(p)
	if err != nil {
		t.Fatal(err)
	}
	back, err := c.Payload()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, p) {
		t.Fatal("maximal payload did not replay byte for byte")
	}
}

// allocPerParse is the heap Parse allocates per call on in, from TotalAlloc
// deltas (not wall time).
func allocPerParse(in []byte) uint64 {
	const runs = 5
	_, _ = Parse(in) // warm up
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for i := 0; i < runs; i++ {
		_, _ = Parse(in)
	}
	runtime.ReadMemStats(&after)
	return (after.TotalAlloc - before.TotalAlloc) / runs
}

func TestOverCeilingRefusedWithoutParsing(t *testing.T) {
	over := append(maximalPayload(), ' ')
	_, err := Parse(over)
	wantReason(t, err, ReasonLocalLimit)

	// A hostile input at the journal line ceiling. Refusal must not grow with
	// the input.
	hostile := make([]byte, 16<<20)
	hostile[0] = '['
	for i := 1; i < len(hostile)-1; i++ {
		hostile[i] = '0'
	}
	hostile[len(hostile)-1] = ']'
	for _, in := range [][]byte{over, hostile} {
		if allocs := testing.AllocsPerRun(20, func() { _, _ = Parse(in) }); allocs > 2 {
			t.Fatalf("%d-byte refusal made %.0f allocations", len(in), allocs)
		}
		if per := allocPerParse(in); per > 1024 {
			t.Fatalf("%d-byte refusal allocated %d bytes per call", len(in), per)
		}
	}
}

// fill writes unit repeatedly between open and close, separated by sep, and
// pads with spaces before close to exactly n bytes.
func fill(n int, open, unit, sep, close string) []byte {
	var b bytes.Buffer
	b.Grow(n)
	b.WriteString(open)
	first := true
	for {
		add := len(unit)
		if !first {
			add += len(sep)
		}
		if b.Len()+add+len(close) > n {
			break
		}
		if !first {
			b.WriteString(sep)
		}
		b.WriteString(unit)
		first = false
	}
	for b.Len()+len(close) < n {
		b.WriteByte(' ')
	}
	b.WriteString(close)
	return b.Bytes()
}

// wide is an object of count keyLen-digit keys, each mapped to 0, between
// open and close. Keys are distinct below 10^keyLen; past that they repeat
// (only wideTo's ceiling-sized 5-digit case goes past, and the member budget
// refuses it at its seventh member).
func wide(open string, count, keyLen int, close string) []byte {
	var b bytes.Buffer
	b.WriteString(open + "{")
	for i := 0; i < count; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		k := fmt.Sprintf("%0*d", keyLen, i)
		fmt.Fprintf(&b, `"%s":0`, k[len(k)-keyLen:])
	}
	b.WriteString("}" + close)
	return b.Bytes()
}

// wideTo is wide with as many keys as fit in n bytes, padded with spaces to
// exactly n.
func wideTo(n int, open string, keyLen int, close string) []byte {
	per := keyLen + 5 // "key":0 and a comma
	count := (n - len(open) - len(close) - 2 + 1) / per
	in := wide(open, count, keyLen, close)
	pad := bytes.Repeat([]byte(" "), n-len(in))
	return append(in[:len(in)-len(close)], append(pad, close...)...)
}

// mutateMaximal returns the maximal payload with the first old replaced by
// new, searching from the end when last is set.
func mutateMaximal(old, new string, last bool) []byte {
	p := maximalPayload()
	i := bytes.Index(p, []byte(old))
	if last {
		i = bytes.LastIndex(p, []byte(old))
	}
	if i < 0 {
		panic("mutation target not found: " + old)
	}
	return append(append(append([]byte{}, p[:i]...), new...), p[i+len(old):]...)
}

// longRevisionList is a valid list of 10,000 distinct pins whose revisions
// are the integer 1 spelled "1." and 256 zeros: well under the byte ceiling,
// it passes every stage, and each long number token is copied by the parser.
func longRevisionList() []byte {
	var b bytes.Buffer
	b.WriteString(`{"kind":"list","member_count":10000,"members":[`)
	rev := "1." + strings.Repeat("0", 256)
	d := digest('f')
	for i := 0; i < MaxMembers; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"pin":{"digest":%q,"record_id":"%04d","revision":%s,"stream":"a"}}`, d, i, rev)
	}
	b.WriteString(`]}`)
	return b.Bytes()
}

// allocLimit bounds the heap one Parse may allocate on an n-byte input: the
// parse budget's worth of values at nodeCost each, plus 4x the input for the
// strings and number tokens the parser copies.
//
// The most expensive input in TestHostileInputsAllocationBound is a valid
// list whose revisions are spelled 1.000... with 256 zeros: about 27.0 MB on
// 3.95 MB of input (Go 1.26 and 1.27, darwin/arm64). Heap sizes vary with the
// Go version, platform and allocator size classes, so nodeCost leaves at
// least 25% headroom over that maximum (a 35.0 MB limit for that input)
// rather than tracking it closely; the test logs every shape's cost.
const nodeCost = 320

func allocLimit(n int) uint64 { return uint64(4*n + nodeCost*maxPayloadNodes) }

// Hostile inputs at and just below the byte ceiling, wide objects, and
// budget-passing payloads the schema stage refuses each allocate at most
// allocLimit. The test logs every shape's cost and the worst.
func TestHostileInputsAllocationBound(t *testing.T) {
	nested := "[" + strings.Repeat("[", 499) + strings.Repeat("]", 499) + "]" // within the depth cap
	escapedA := string([]byte{'\\', 'u', '0', '0', '6', '1'})
	type shape struct {
		name   string
		in     []byte
		reason string // "" accepts
	}
	var shapes []shape
	for _, n := range []int{MaxPayloadBytes, MaxPayloadBytes - 1} {
		sfx := fmt.Sprintf(" (%d)", n)
		shapes = append(shapes,
			shape{"dense zeros" + sfx, fill(n, "[", "0", ",", "]"), ReasonLocalLimit},
			shape{"empty arrays" + sfx, fill(n, "[", "[]", ",", "]"), ReasonLocalLimit},
			shape{"empty objects" + sfx, fill(n, "[", "{}", ",", "]"), ReasonLocalLimit},
			shape{"nested empties" + sfx, fill(n, "[", nested, ",", "]"), ReasonLocalLimit},
			shape{"tiny strings" + sfx, fill(n, "[", `""`, ",", "]"), ReasonLocalLimit},
			shape{"one-member objects" + sfx, fill(n, "[", `{"a":0}`, ",", "]"), ReasonLocalLimit},
			shape{"six-member objects" + sfx, fill(n, "[", `{"a":0,"b":0,"c":0,"d":0,"e":0,"f":0}`, ",", "]"), ReasonLocalLimit},
			shape{"long key" + sfx, fill(n, `{"`, "a", "", `":0}`), ReasonLocalLimit},
			shape{"long string" + sfx, fill(n, `{"kind":"`, "a", "", `"}`), ReasonLocalLimit},
			shape{"escaped string" + sfx, fill(n, `{"kind":"`, escapedA, "", `"}`), ReasonLocalLimit},
			shape{"wide object, 65-char keys" + sfx, wideTo(n, "", 65, ""), ReasonLocalLimit},
			shape{"wide object, 5-char keys" + sfx, wideTo(n, "", 5, ""), ReasonLocalLimit},
			shape{"wide member" + sfx, wideTo(n, `{"kind":"list","members":[`, 65, `]}`), ReasonLocalLimit},
			shape{"wide pin" + sfx, wideTo(n, `{"kind":"list","members":[{"pin":`, 65, `}]}`), ReasonLocalLimit},
		)
	}
	shapes = append(shapes,
		shape{"wide object, 57716 65-char keys", wide("", 57716, 65, ""), ReasonLocalLimit},
		shape{"wide object, 60006 5-char keys", wide("", 60006, 5, ""), ReasonLocalLimit},
		shape{"dense zeros, just past the budget", fill(2*maxPayloadNodes+1, "[", "0", ",", "]"), ReasonLocalLimit},
		shape{"six-member objects, just past the budget", fill(38*(maxPayloadNodes/7+2), "[", `{"a":0,"b":0,"c":0,"d":0,"e":0,"f":0}`, ",", "]"), ReasonLocalLimit},
		shape{"maximal valid", maximalPayload(), ""},
		shape{"valid list, long revision spellings", longRevisionList(), ""},
		shape{"59413 strings of 65 bytes", fill(59413*68+1, "[", `"`+strings.Repeat("s", 65)+`"`, ",", "]"), ReasonShape},
		shape{"maximal, unknown kind", mutateMaximal(`"kind":"list"`, `"kind":"lisx"`, false), ReasonShape},
		shape{"maximal, last digest upper-case", mutateMaximal(`"digest":"sha256:ff`, `"digest":"sha256:FF`, true), ReasonShape},
		shape{"maximal, count mismatch", mutateMaximal(`"member_count":10000`, `"member_count":9999`, false), ReasonMemberCountMismatch},
		shape{"maximal, last member repeated", mutateMaximal(fmt.Sprintf(`"record_id":"%0128d"`, MaxMembers-1), fmt.Sprintf(`"record_id":"%0128d"`, MaxMembers-2), true), ReasonDuplicateMember},
		shape{"maximal as a set", mutateMaximal(`"kind":"list"`, `"kind":"set" `, false), ""},
	)
	if !bytes.Contains(shapes[9].in, []byte(`\`)) {
		t.Fatal("escaped-string input carries no escapes")
	}
	if n := len(wide("", 57716, 65, "")); n != 4040121 {
		t.Fatalf("57716-key object is %d bytes", n)
	}
	if n := len(wide("", 60006, 5, "")); n != 600061 {
		t.Fatalf("60006-key object is %d bytes", n)
	}

	var worst struct {
		name  string
		bytes uint64
		n     int
	}
	for _, s := range shapes {
		if len(s.in) > MaxPayloadBytes {
			t.Fatalf("%s: %d bytes is past the ceiling", s.name, len(s.in))
		}
		_, err := Parse(s.in)
		if s.reason == "" {
			if err != nil {
				t.Fatalf("%s: %v", s.name, err)
			}
		} else {
			var e *Error
			if !errors.As(err, &e) || e.Reason != s.reason {
				t.Fatalf("%s: got %v, want %s", s.name, err, s.reason)
			}
		}
		per := allocPerParse(s.in)
		t.Logf("%-40s %8d bytes in, %10d allocated (%.2fx)", s.name, len(s.in), per, float64(per)/float64(len(s.in)))
		if per > allocLimit(len(s.in)) {
			t.Errorf("%s: allocated %d bytes, limit %d", s.name, per, allocLimit(len(s.in)))
		}
		if per > worst.bytes {
			worst.name, worst.bytes, worst.n = s.name, per, len(s.in)
		}
	}
	t.Logf("worst: %s, %d bytes allocated on %d bytes in; limit %d", worst.name, worst.bytes, worst.n, allocLimit(worst.n))
}

// The budget refuses past the bound and admits up to it.
func TestParseBudgetEdges(t *testing.T) {
	_, err := Parse([]byte(`{"kind":"` + strings.Repeat("a", maxPayloadString+1) + `"}`))
	wantReason(t, err, ReasonLocalLimit)
	_, err = Parse([]byte(`{"kind":"` + strings.Repeat("a", maxPayloadString) + `"}`))
	wantReason(t, err, ReasonShape)

	in := fill(MaxPayloadBytes, "[", "0", ",", "]")
	var e *Error
	_, err = Parse(in)
	if !errors.As(err, &e) || e.Reason != ReasonLocalLimit {
		t.Fatalf("dense array: %v", err)
	}
	// maxPayloadNodes values: the root array and maxPayloadNodes-1 zeros.
	at := "[" + strings.TrimSuffix(strings.Repeat("0,", maxPayloadNodes-1), ",") + "]"
	_, err = Parse([]byte(at))
	wantReason(t, err, ReasonShape)
	_, err = Parse([]byte(strings.TrimSuffix(at, "]") + ",0]"))
	wantReason(t, err, ReasonLocalLimit)
}

// A protocol integer whose exponent runs to the byte ceiling is refused as a
// local limit by the schema stage's exponent cap, without converting it. The
// allocation bound is the parser's one copy of the token plus a constant; the
// 30 s timer only detects a hang and asserts no speed.
func TestOverCapExponentRefused(t *testing.T) {
	head, tail := `{"kind":"list","member_count":1e`, `,"members":[]}`
	in := []byte(head + strings.Repeat("9", MaxPayloadBytes-len(head)-len(tail)) + tail)
	if len(in) != MaxPayloadBytes {
		t.Fatalf("built %d bytes", len(in))
	}
	// The document fits the parse budget, so the refusal is the schema stage's.
	if _, err := wire.ParseJSONLimits(in, parseBudget); err != nil {
		t.Fatalf("parse budget refused first: %v", err)
	}
	done := make(chan error, 1)
	go func() { _, err := Parse(in); done <- err }()
	select {
	case err := <-done:
		wantReason(t, err, ReasonLocalLimit)
	case <-time.After(30 * time.Second):
		t.Fatal("Parse did not return within 30 s")
	}
	per, limit := allocPerParse(in), uint64(2*len(in)+64<<10)
	if per > limit {
		t.Fatalf("allocated %d bytes per call, limit %d", per, limit)
	}
	t.Logf("%d-byte input: %d bytes allocated per refusal", len(in), per)
}
