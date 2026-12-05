package recordprims

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// Append handles record number tokens with multi-megabyte exponents, integer
// parts and fractions in time linear in the token: each refusal is a
// determinate ErrSchema, an opaque payload number keeps its verdict, and the
// stream stays writable afterwards. The time bound is a hang detector only
// (each append takes tens of milliseconds on a laptop; the quadratic
// conversion took tens of seconds); allocation bounds in internal/shape carry
// the linearity evidence.
func TestAppendLongNumberTokens(t *testing.T) {
	s, _, clk := openBodyStore(t)
	st, err := s.OpenStream("notes", ModeSingleRevision)
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("9", 4<<20)
	zeros := strings.Repeat("0", 4<<20)
	pastCap := "1" + strings.Repeat("0", 18) // 19 significant exponent digits
	base := string(recordJSON("notes", "r1", 1, nil, `{"a":1}`, nil))
	withRevision := func(tok string) string {
		return strings.Replace(base, `"revision":1`, `"revision":`+tok, 1)
	}
	withBodyLength := func(tok string) string {
		return strings.Replace(base, `,"payload":{"a":1}`,
			`,"body":{"digest":"sha256:`+strings.Repeat("a", 64)+`","length":`+tok+`,"media_type":"text/plain"}`, 1)
	}
	withPayload := func(tok string) string {
		return strings.Replace(base, `{"a":1}`, `{"a":`+tok+`}`, 1)
	}
	for _, c := range []struct {
		name, record string
		refused      bool
	}{
		{"revision with long positive exponent", withRevision("1e" + long), true},
		{"revision with long negative exponent", withRevision("1e-" + long), true},
		{"revision zero with long exponent", withRevision("0e" + long), true},
		{"revision with long integer part", withRevision("1" + long), true},
		{"revision with long fraction", withRevision("1." + long), true},
		{"body length zero with exponent past the cap", withBodyLength("0e" + pastCap), true},
		{"body length zero with leading-zero exponent", withBodyLength("0e" + zeros + "1"), false},
		{"payload with long negative exponent", withPayload("1e-" + long), false},
		{"payload with long fraction", withPayload("0." + long), false},
	} {
		clk.t = clk.t.Add(time.Second)
		start := time.Now()
		rc, err := st.Append(ctx, Write{Record: json.RawMessage(c.record), IdempotencyKey: "k-" + c.name})
		if d := time.Since(start); d > 30*time.Second {
			t.Errorf("%s: took %v", c.name, d)
		}
		if c.refused {
			if !errors.Is(err, ErrSchema) || IsIndeterminate(err) {
				t.Errorf("%s: receipt %+v, err %v, want determinate ErrSchema", c.name, rc, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v, want a receipt", c.name, err)
		}
	}
	clk.t = clk.t.Add(time.Second)
	if _, err := st.Append(ctx, Write{Record: recordJSON("notes", "r2", 1, nil, `{"a":2}`, nil), IdempotencyKey: "k-after"}); err != nil {
		t.Fatalf("append after long tokens: %v", err)
	}
}
