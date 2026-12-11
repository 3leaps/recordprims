package shape

import (
	"errors"
	"math/big"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/3leaps/recordprims/internal/wire"
)

// refDecimal is the arbitrary-precision reference parseDecimal is checked
// against: the grammar by regular expression and the decimal-point position
// as a big.Int. It is used only on tokens with short exponents.
type refDecimal struct {
	neg      bool
	digits   string
	pointExp *big.Int
}

var refNumberToken = regexp.MustCompile(`^(-?)(0|[1-9][0-9]*)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?$`)

func refParse(token string) (refDecimal, bool) {
	m := refNumberToken.FindStringSubmatch(token)
	if m == nil {
		return refDecimal{}, false
	}
	intPart, frac, exp := m[2], m[3], m[4]
	all := intPart + frac
	lead := len(all) - len(strings.TrimLeft(all, "0"))
	digits := strings.TrimRight(all[lead:], "0")
	if digits == "" {
		return refDecimal{pointExp: new(big.Int)}, true
	}
	e := new(big.Int)
	if exp != "" {
		e.SetString(exp, 10)
	}
	e.Add(e, big.NewInt(int64(len(intPart)-lead)))
	return refDecimal{neg: m[1] == "-", digits: digits, pointExp: e}, true
}

func (d refDecimal) cmp(o refDecimal) int {
	dz, oz := d.digits == "", o.digits == ""
	switch {
	case dz && oz:
		return 0
	case dz:
		if o.neg {
			return 1
		}
		return -1
	case oz:
		if d.neg {
			return -1
		}
		return 1
	case d.neg != o.neg:
		if d.neg {
			return -1
		}
		return 1
	}
	mag := d.pointExp.Cmp(o.pointExp)
	if mag == 0 {
		a, b := d.digits, o.digits
		if len(a) < len(b) {
			a += strings.Repeat("0", len(b)-len(a))
		} else if len(b) < len(a) {
			b += strings.Repeat("0", len(a)-len(b))
		}
		mag = strings.Compare(a, b)
	}
	if d.neg {
		return -mag
	}
	return mag
}

func (d refDecimal) isInt() bool {
	return d.digits == "" || d.pointExp.Cmp(big.NewInt(int64(len(d.digits)))) >= 0
}

// decimalCorpus is every combination of sign, integer part, fraction and
// exponent spelling, exponents up to the cap included.
func decimalCorpus() []string {
	var out []string
	for _, sign := range []string{"", "-"} {
		for _, in := range []string{"0", "1", "2", "9", "10", "120", "9007199254740991", "9007199254740992"} {
			for _, fr := range []string{"", ".0", ".5", ".000", ".0001", ".10", ".25"} {
				for _, ex := range []string{
					"", "e0", "E+1", "e-1", "e5", "e-5", "e16", "e-16", "e000", "e0001", "e-0001",
					"e" + strings.Repeat("9", maxExpDigits), "e-" + strings.Repeat("9", maxExpDigits),
					"e+" + strings.Repeat("0", 40) + strings.Repeat("9", maxExpDigits),
					"e" + "1" + strings.Repeat("0", maxExpDigits-1),
				} {
					out = append(out, sign+in+fr+ex)
				}
			}
		}
	}
	return out
}

// schemaNumbers returns every minimum, maximum and const/enum number of the
// compiled schemas.
func schemaNumbers(t *testing.T) []string {
	t.Helper()
	var out []string
	var walkValue func(n *wire.Node)
	walkValue = func(n *wire.Node) {
		switch n.Kind {
		case wire.Number:
			out = append(out, n.Token)
		case wire.Array:
			for _, e := range n.Elems {
				walkValue(e)
			}
		case wire.Object:
			for _, m := range n.Fields {
				walkValue(m.Value)
			}
		}
	}
	seen := map[*node]bool{}
	var walk func(n *node)
	walk = func(n *node) {
		if n == nil || seen[n] {
			return
		}
		seen[n] = true
		if n.minimum != nil || n.maximum != nil {
			// The bound's own spelling is not kept; rebuild an exact token.
			for _, d := range []*decimal{n.minimum, n.maximum} {
				if d != nil {
					out = append(out, decimalToken(*d))
				}
			}
		}
		for _, c := range n.consts {
			walkValue(c)
		}
		for _, p := range n.properties {
			walk(p)
		}
		for _, g := range [][]*node{n.allOf, n.anyOf, n.oneOf} {
			for _, s := range g {
				walk(s)
			}
		}
		for _, s := range []*node{n.items, n.contains, n.not, n.ifN, n.thenN, n.elseN} {
			walk(s)
		}
	}
	for _, d := range docs {
		walk(d.root)
		for _, n := range d.defs {
			walk(n)
		}
	}
	if len(out) == 0 {
		t.Fatal("no numeric bounds found in the compiled schemas")
	}
	return out
}

// decimalToken spells a decimal as a JSON number token of the same value.
func decimalToken(d decimal) string {
	if d.isZero() {
		return "0"
	}
	s := "0." + d.digits + "e" + big.NewInt(d.pointExp).String()
	if d.neg {
		s = "-" + s
	}
	return s
}

// For every exponent within the cap, parseDecimal, isInt, cmp and the
// canonical key agree exactly with the arbitrary-precision reference, and
// every comparison against every bound and const in the compiled schemas is
// the reference's.
func TestDecimalMatchesReference(t *testing.T) {
	corpus := append(decimalCorpus(), schemaNumbers(t)...)
	type parsed struct {
		tok string
		d   decimal
		r   refDecimal
		key string
	}
	var ps []parsed
	for _, tok := range corpus {
		d, st := parseDecimal(tok)
		r, ok := refParse(tok)
		if st != numOK || !ok {
			t.Fatalf("%s: status %d, reference ok %v", tok, st, ok)
		}
		if d.isInt() != r.isInt() {
			t.Errorf("isInt(%s) = %v, reference %v", tok, d.isInt(), r.isInt())
		}
		n, err := wire.ParseJSON([]byte(tok))
		if err != nil {
			t.Fatalf("%s: %v", tok, err)
		}
		var b strings.Builder
		st0 := &state{}
		st0.canonicalKey(&b, n)
		if st0.limit {
			t.Fatalf("%s: canonical key hit the local limit", tok)
		}
		ps = append(ps, parsed{tok, d, r, b.String()})
	}
	t.Logf("%d tokens, %d comparisons", len(ps), len(ps)*len(ps))
	for _, a := range ps {
		for _, b := range ps {
			want := a.r.cmp(b.r)
			if got := a.d.cmp(b.d); got != want {
				t.Fatalf("cmp(%s, %s) = %d, reference %d", a.tok, b.tok, got, want)
			}
			if (a.key == b.key) != (want == 0) {
				t.Fatalf("canonical keys of %s and %s: equal %v, reference cmp %d", a.tok, b.tok, a.key == b.key, want)
			}
		}
	}
	for _, tok := range []string{
		"", "-", "+1", "01", "-01", "1.", ".5", "1e", "1e+", "1e-", "1.5e1.0", "--1", "1e5x", "0x10", " 1", "1 ", "1.e5", "1E+-1",
	} {
		_, st := parseDecimal(tok)
		_, ok := refParse(tok)
		if ok || st != numInvalid {
			t.Errorf("%q: status %d, reference ok %v", tok, st, ok)
		}
	}
}

const longDigits = 4 << 20

// hangBound is a hang detector, not a performance bound: linear work on a
// 4 MiB token takes milliseconds, the quadratic conversion took tens of
// seconds per call, and slow or emulated runners stay far below this.
const hangBound = 30 * time.Second

// costBound runs f once under the hang detector and again for allocations;
// the allocation count is the linearity evidence.
func costBound(t *testing.T, name string, maxAllocs float64, f func()) {
	t.Helper()
	start := time.Now()
	f()
	if d := time.Since(start); d > hangBound {
		t.Errorf("%s: took %v", name, d)
	}
	if a := testing.AllocsPerRun(3, f); a > maxAllocs {
		t.Errorf("%s: %v allocations per run, want at most %v", name, a, maxAllocs)
	}
}

func TestDecimalLongTokensAreLinear(t *testing.T) {
	long := strings.Repeat("9", longDigits)
	zeros := strings.Repeat("0", longDigits)
	for _, c := range []struct {
		name, tok string
		st        numStatus
		isInt     bool
	}{
		{"long positive exponent", "1e" + long, numTooLong, false},
		{"long negative exponent", "1e-" + long, numTooLong, false},
		{"long signed positive exponent", "-1.5E+" + long, numTooLong, false},
		{"zero with long exponent", "0e" + long, numTooLong, false},
		{"negative zero with long negative exponent", "-0.0e-" + long, numTooLong, false},
		{"long exponent after leading zeros", "1e" + zeros + "1" + strings.Repeat("0", maxExpDigits), numTooLong, false},
		{"leading zeros then short exponent", "1e" + zeros + "1", numOK, true},
		{"leading zeros then short negative exponent", "1e-" + zeros + "1", numOK, false},
		{"leading zeros then exponent at the cap", "1e" + zeros + strings.Repeat("9", maxExpDigits), numOK, true},
		{"long integer part", "1" + long, numOK, true},
		{"long fraction", "0." + long, numOK, false},
		{"long integer and fraction", long + "." + long, numOK, false},
		{"long zero fraction", "5." + zeros, numOK, true},
		{"long zero fraction with exponent", "0." + zeros + "1e" + "4194305", numOK, true},
	} {
		var d decimal
		var st numStatus
		costBound(t, c.name, 1, func() { d, st = parseDecimal(c.tok) })
		if st != c.st {
			t.Errorf("%s: status %d, want %d", c.name, st, c.st)
			continue
		}
		if st == numOK && d.isInt() != c.isInt {
			t.Errorf("%s: isInt %v, want %v", c.name, d.isInt(), c.isInt)
		}
	}
}

// cmp compares long digit strings without padding them.
func TestDecimalCmpLongDigitsAllocatesNothing(t *testing.T) {
	long := strings.Repeat("9", longDigits)
	a, _ := parseDecimal("0." + long)
	b, _ := parseDecimal("0." + long[:longDigits-1] + "8")
	c, _ := parseDecimal("0.9")
	for _, x := range []struct {
		name string
		x, y decimal
		want int
	}{
		{"last digit differs", a, b, 1},
		{"prefix is smaller", c, a, -1},
		{"longer is larger", a, c, 1},
		{"equal", a, a, 0},
	} {
		var got int
		costBound(t, x.name, 0, func() { got = x.x.cmp(x.y) })
		if got != x.want {
			t.Errorf("%s: cmp %d, want %d", x.name, got, x.want)
		}
	}
}

func wantLocalLimit(t *testing.T, name string, err error) {
	t.Helper()
	var r *wire.Reject
	if !errors.As(err, &r) || r.Reason != wire.ReasonLocalLimit {
		t.Errorf("%s: %v, want local_limit", name, err)
	}
}

// Every keyword that reads a number refuses a token past the exponent cap as
// a local limit, quickly, and keeps its verdict for long integer and fraction
// parts.
func TestKeywordsRefuseLongExponentsAsLocalLimit(t *testing.T) {
	long := strings.Repeat("9", longDigits)
	overCap := map[string]string{
		"positive":      "1e" + long,
		"negative":      "1e-" + long,
		"zero":          "0e" + long,
		"leading zeros": "1e" + strings.Repeat("0", longDigits) + strings.Repeat("1", maxExpDigits+1),
		"just past cap": "1e1" + strings.Repeat("0", maxExpDigits),
	}
	schemas := map[string]struct{ body, wrap string }{
		"type integer": {`,"type":"integer"`, "%s"},
		"minimum":      {`,"minimum":1`, "%s"},
		"maximum":      {`,"maximum":9007199254740991`, "%s"},
		"const":        {`,"const":1`, "%s"},
		"enum":         {`,"enum":[0,1]`, "%s"},
		"const nested": {`,"const":{"a":[1]}`, `{"a":[%s]}`},
		"uniqueItems":  {`,"uniqueItems":true`, "[1,%s]"},
		"in anyOf":     {`,"anyOf":[{"type":"string"},{"type":"integer"}]`, "%s"},
	}
	for sn, s := range schemas {
		v := compileTest(t, s.body)
		for tn, tok := range overCap {
			inst := strings.Replace(s.wrap, "%s", tok, 1)
			var err error
			start := time.Now()
			err = v(inst)
			if d := time.Since(start); d > hangBound {
				t.Errorf("%s/%s: took %v", sn, tn, d)
			}
			wantLocalLimit(t, sn+"/"+tn, err)
		}
	}
	v := compileTest(t, `,"type":"integer","minimum":1,"maximum":9007199254740991`)
	expect(t, v,
		[]string{"1e" + strings.Repeat("0", longDigits) + "1", "5." + strings.Repeat("0", longDigits)},
		[]string{"1" + long, "0." + long, "1." + long + "e5", "1e-" + strings.Repeat("0", longDigits) + "1"})
}

// The store's validator on a vendored schema: a record whose protocol integer
// carries a 4 MiB exponent is refused as a local limit in well under a
// second, with no document content in the detail.
func TestValidateRecordWithLongExponent(t *testing.T) {
	long := strings.Repeat("9", longDigits)
	rec := func(rev string) *wire.Node {
		n, err := wire.ParseJSON([]byte(`{"v":1,"stream":"notes","record_id":"r1","revision":` + rev +
			`,"payload_contract":"contract: notes/v1","payload":{},"provenance":{"actor_kind":"process","actor":"t"},` +
			`"classification":{"retention":"standard","sensitivity":"1-confidential"}}`))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	for name, rev := range map[string]string{"positive": "1e" + long, "negative": "1e-" + long, "zero": "0e" + long} {
		n := rec(rev)
		var err error
		costBound(t, name, 4, func() { err = Validate("v1/record.schema.json", n) })
		wantLocalLimit(t, name, err)
		if err != nil && strings.Contains(err.Error(), "999") {
			t.Errorf("%s: diagnostic carries document content", name)
		}
	}
	if err := Validate("v1/record.schema.json", rec("1e"+strings.Repeat("0", longDigits))); err != nil {
		t.Errorf("revision 1e000...0: %v", err)
	}
	var r *wire.Reject
	if err := Validate("v1/record.schema.json", rec("1"+long)); !errors.As(err, &r) || r.Reason != ReasonShape || !strings.HasSuffix(r.Detail, "maximum") {
		t.Errorf("long integer revision: %v, want shape maximum", err)
	}
}

// A schema may not name a number past the exponent cap: the compiler refuses
// it in every numeric keyword, and admits one at the cap.
func TestSchemaNumbersPastExpCapAreRefused(t *testing.T) {
	over := "1e1" + strings.Repeat("0", maxExpDigits)
	for name, body := range map[string]string{
		"minimum":       `,"minimum":` + over,
		"maximum":       `,"maximum":-` + over,
		"negative exp":  `,"minimum":1e-1` + strings.Repeat("0", maxExpDigits),
		"zero":          `,"maximum":0e1` + strings.Repeat("0", maxExpDigits),
		"const":         `,"const":` + over,
		"const nested":  `,"const":{"a":[1,` + over + `]}`,
		"enum":          `,"enum":[0,` + over + `]`,
		"in $defs":      `,"$defs":{"a":{"minimum":` + over + `}}`,
		"in properties": `,"properties":{"a":{"enum":[` + over + `]}}`,
	} {
		raw := `{"$schema":"` + draft202012 + `"` + body + `}`
		if _, err := compileDoc("test.schema.json", []byte(raw)); err == nil {
			t.Errorf("%s: admitted", name)
		}
	}
	atCap := "1e" + strings.Repeat("9", maxExpDigits)
	for name, body := range map[string]string{
		"minimum at cap":       `,"minimum":` + atCap,
		"maximum leading zero": `,"maximum":1e` + strings.Repeat("0", 64) + "5",
		"const at cap":         `,"const":-` + atCap,
		"enum at cap":          `,"enum":[` + atCap + `]`,
	} {
		raw := `{"$schema":"` + draft202012 + `"` + body + `}`
		if _, err := compileDoc("test.schema.json", []byte(raw)); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
}

// Every embedded schema compiles under the cap (the package would not load
// otherwise). The vendored contract tree is scanned by the conformance suite
// (internal/conformance, TestVendoredSchemaNumbersWithinExpCap).
func TestShippedSchemasWithinExpCap(t *testing.T) {
	if len(Schemas()) == 0 {
		t.Fatal("no compiled schemas")
	}
	for name := range docs {
		raw, err := schemaFS.ReadFile("schemas/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := compileDoc(name, raw); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
