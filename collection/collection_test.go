package collection

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/3leaps/recordprims"
)

func digest(c byte) string { return "sha256:" + strings.Repeat(string(c), 64) }

func pin(stream, id string, rev uint64, d byte) recordprims.Pin {
	return recordprims.Pin{Stream: stream, RecordID: id, Revision: rev, Digest: digest(d)}
}

func pinJSON(p recordprims.Pin) string {
	return fmt.Sprintf(`{"pin":{"digest":%q,"record_id":%q,"revision":%d,"stream":%q}}`, p.Digest, p.RecordID, p.Revision, p.Stream)
}

func membersJSON(ps ...recordprims.Pin) string {
	parts := make([]string, len(ps))
	for i, p := range ps {
		parts[i] = pinJSON(p)
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func wantReason(t *testing.T, err error, reason string) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("got %v, want refusal %q", err, reason)
	}
	if e.Reason != reason {
		t.Fatalf("got reason %q (%v), want %q", e.Reason, err, reason)
	}
}

func mustPayload(t *testing.T, c Collection) string {
	t.Helper()
	b, err := c.Payload()
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var (
	pA = pin("zeta.stream", "a-1", 1, 'a') // lowest digest, highest stream
	pB = pin("alpha.stream", "b-1", 1, 'b')
	pC = pin("alpha.stream", "a-1", 2, 'c')
)

func TestNewSetCanonicalOrderAndBytes(t *testing.T) {
	c1, err := NewSet(pC, pA, pB)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := NewSet(pB, pC, pA)
	if err != nil {
		t.Fatal(err)
	}
	// Digest is the first key, so pA sorts first despite its stream.
	for i, want := range []recordprims.Pin{pA, pB, pC} {
		if c1.Members[i].Pin != want {
			t.Fatalf("member %d = %+v, want %+v", i, c1.Members[i].Pin, want)
		}
	}
	want := `{"kind":"set","member_count":3,"members":` + membersJSON(pA, pB, pC) + `}`
	if got := mustPayload(t, c1); got != want {
		t.Fatalf("payload\n got %s\nwant %s", got, want)
	}
	if mustPayload(t, c2) != want {
		t.Fatal("identical membership gave different payload bytes")
	}
}

func TestSetOrderTieBreaks(t *testing.T) {
	// Same digest: stream, then record_id, then revision (numeric, not text).
	p1 := pin("a.s", "r", 2, 'd')
	p2 := pin("a.s", "r", 10, 'd')
	p3 := pin("a.s", "s", 1, 'd')
	p4 := pin("b.s", "a", 1, 'd')
	c, err := NewSet(p4, p3, p2, p1)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []recordprims.Pin{p1, p2, p3, p4} {
		if c.Members[i].Pin != want {
			t.Fatalf("member %d = %+v, want %+v", i, c.Members[i].Pin, want)
		}
	}
}

func TestNewSetRefusesDuplicates(t *testing.T) {
	_, err := NewSet(pA, pB, pA)
	wantReason(t, err, ReasonDuplicateMember)
}

func TestNewListOrderAndRepeats(t *testing.T) {
	c, err := NewList([]recordprims.Pin{pC, pA, pB}, false)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"kind":"list","member_count":3,"members":` + membersJSON(pC, pA, pB) + `}`
	if got := mustPayload(t, c); got != want {
		t.Fatalf("payload\n got %s\nwant %s", got, want)
	}
	_, err = NewList([]recordprims.Pin{pA, pB, pA}, false)
	wantReason(t, err, ReasonDuplicateMember)

	r, err := NewList([]recordprims.Pin{pA, pA}, true)
	if err != nil {
		t.Fatal(err)
	}
	want = `{"allow_repeats":true,"kind":"list","member_count":2,"members":` + membersJSON(pA, pA) + `}`
	if got := mustPayload(t, r); got != want {
		t.Fatalf("payload\n got %s\nwant %s", got, want)
	}
}

func TestEmptyCollections(t *testing.T) {
	s, err := NewSet()
	if err != nil {
		t.Fatal(err)
	}
	if got := mustPayload(t, s); got != `{"kind":"set","member_count":0,"members":[]}` {
		t.Fatalf("empty set payload %s", got)
	}
	l, err := NewList(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := mustPayload(t, l); got != `{"kind":"list","member_count":0,"members":[]}` {
		t.Fatalf("empty list payload %s", got)
	}
}

func TestNewRefusesInvalidPins(t *testing.T) {
	for name, p := range map[string]recordprims.Pin{
		"zero revision":    pin("a.s", "r", 0, 'a'),
		"above safe max":   pin("a.s", "r", 1<<53, 'a'),
		"uppercase digest": {Stream: "a.s", RecordID: "r", Revision: 1, Digest: digest('A')},
		"bad stream":       pin("A.s", "r", 1, 'a'),
		"empty record id":  pin("a.s", "", 1, 'a'),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewSet(p)
			wantReason(t, err, ReasonShape)
			_, err = NewList([]recordprims.Pin{p}, false)
			wantReason(t, err, ReasonShape)
		})
	}
}

// Omitted defaults and explicit false/"none" are different canonical payloads.
// Parse keeps which form it read, so Payload reproduces either exactly.
func TestOptionalFieldPresenceRoundTrips(t *testing.T) {
	m := membersJSON(pA, pB)
	cases := []string{
		`{"kind":"set","member_count":2,"members":` + m + `}`,
		`{"append_only":false,"kind":"set","member_count":2,"members":` + m + `}`,
		`{"allow_repeats":false,"kind":"set","member_count":2,"members":` + m + `}`,
		`{"closure_claim":"none","kind":"set","member_count":2,"members":` + m + `}`,
		`{"allow_repeats":false,"append_only":false,"closure_claim":"none","kind":"set","member_count":2,"members":` + m + `}`,
		`{"kind":"list","member_count":2,"members":` + m + `}`,
		`{"allow_repeats":false,"append_only":false,"closure_claim":"none","kind":"list","member_count":2,"members":` + m + `}`,
		`{"append_only":true,"closure_claim":"complete_at_write","kind":"list","member_count":2,"members":` + m + `}`,
	}
	seen := map[string]int{}
	for i, in := range cases {
		c, err := Parse([]byte(in))
		if err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		if got := mustPayload(t, c); got != in {
			t.Fatalf("case %d: replay changed the payload\n got %s\nwant %s", i, got, in)
		}
		if j, dup := seen[in]; dup {
			t.Fatalf("cases %d and %d are the same bytes", j, i)
		}
		seen[in] = i
	}

	// The parsed explicit-default form and the canonical construction differ
	// only in presence, and so in bytes.
	explicit, err := Parse([]byte(cases[4]))
	if err != nil {
		t.Fatal(err)
	}
	built, err := NewSet(pA, pB)
	if err != nil {
		t.Fatal(err)
	}
	if explicit.AppendOnly || explicit.AllowRepeats || explicit.ClosureClaim != ClosureNone {
		t.Fatalf("explicit defaults read as %+v", explicit)
	}
	if built.AppendOnly || built.AllowRepeats || built.ClosureClaim != ClosureNone {
		t.Fatalf("built defaults are %+v", built)
	}
	if mustPayload(t, built) != cases[0] || mustPayload(t, explicit) == cases[0] {
		t.Fatal("canonical construction and explicit-default replay are not distinct")
	}
}

func TestParseNonCanonicalInputReplaysCanonicalForm(t *testing.T) {
	in := " {\n \"members\": [ {\"pin\": {\"stream\":\"zeta.stream\",\"digest\":\"" + digest('a') +
		"\",\"revision\":1.0,\"record_id\":\"a-1\"}} ],\n \"closure_claim\": \"none\", \"kind\": \"list\", \"member_count\": 1e0 }\n"
	c, err := Parse([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"closure_claim":"none","kind":"list","member_count":1,"members":` + membersJSON(pA) + `}`
	if got := mustPayload(t, c); got != want {
		t.Fatalf("payload\n got %s\nwant %s", got, want)
	}
}

func TestPresenceSurvivesValueChange(t *testing.T) {
	c, err := Parse([]byte(`{"append_only":false,"kind":"list","member_count":1,"members":` + membersJSON(pA) + `}`))
	if err != nil {
		t.Fatal(err)
	}
	c.AppendOnly = true
	c.Members = append(c.Members, Member{Pin: pB})
	want := `{"append_only":true,"kind":"list","member_count":2,"members":` + membersJSON(pA, pB) + `}`
	if got := mustPayload(t, c); got != want {
		t.Fatalf("payload\n got %s\nwant %s", got, want)
	}
	// A literal with "" closure claim reads as none and omits it.
	lit := Collection{Kind: KindList}
	if got := mustPayload(t, lit); got != `{"kind":"list","member_count":0,"members":[]}` {
		t.Fatalf("literal payload %s", got)
	}
}

func TestParseRefusals(t *testing.T) {
	m2 := membersJSON(pA, pB)
	for _, tc := range []struct {
		name, in, reason string
	}{
		{"count mismatch", `{"kind":"list","member_count":3,"members":` + m2 + `}`, ReasonMemberCountMismatch},
		{"set not canonical", `{"kind":"set","member_count":2,"members":` + membersJSON(pB, pA) + `}`, ReasonSetNotCanonical},
		{"set duplicate", `{"kind":"set","member_count":2,"members":` + membersJSON(pA, pA) + `}`, ReasonDuplicateMember},
		{"set duplicate before order", `{"kind":"set","member_count":3,"members":` + membersJSON(pB, pA, pB) + `}`, ReasonDuplicateMember},
		{"list duplicate", `{"kind":"list","member_count":2,"members":` + membersJSON(pA, pA) + `}`, ReasonDuplicateMember},
		{"list duplicate explicit false", `{"allow_repeats":false,"kind":"list","member_count":2,"members":` + membersJSON(pA, pA) + `}`, ReasonDuplicateMember},
		{"set allow_repeats true", `{"allow_repeats":true,"kind":"set","member_count":2,"members":` + m2 + `}`, ReasonShape},
		{"unknown kind", `{"kind":"bag","member_count":2,"members":` + m2 + `}`, ReasonShape},
		{"unknown closure claim", `{"closure_claim":"verified","kind":"list","member_count":2,"members":` + m2 + `}`, ReasonShape},
		{"member role field", `{"kind":"list","member_count":1,"members":[{"pin":` + pinJSON(pA)[7:len(pinJSON(pA))-1] + `,"role":"stdout"}]}`, ReasonShape},
		{"extra top-level field", `{"kind":"list","member_count":0,"members":[],"name":"x"}`, ReasonShape},
		{"missing member_count", `{"kind":"list","members":[]}`, ReasonShape},
		{"negative member_count", `{"kind":"list","member_count":-1,"members":[]}`, ReasonShape},
		{"zero revision", `{"kind":"list","member_count":1,"members":[{"pin":{"digest":"` + digest('a') + `","record_id":"r","revision":0,"stream":"s"}}]}`, ReasonShape},
		{"fractional revision", `{"kind":"list","member_count":1,"members":[{"pin":{"digest":"` + digest('a') + `","record_id":"r","revision":1.5,"stream":"s"}}]}`, ReasonShape},
		{"not an object", `[]`, ReasonShape},
		{"duplicate key", `{"kind":"list","kind":"set","member_count":0,"members":[]}`, ReasonIngest},
		{"malformed", `{"kind":`, ReasonIngest},
		{"trailing data", `{"kind":"list","member_count":0,"members":[]} {}`, ReasonIngest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.in))
			wantReason(t, err, tc.reason)
		})
	}
}

func TestMemberBound(t *testing.T) {
	pins := make([]recordprims.Pin, MaxMembers+1)
	for i := range pins {
		pins[i] = recordprims.Pin{Stream: "s", RecordID: fmt.Sprintf("r-%05d", i), Revision: 1, Digest: digest('a')}
	}
	c, err := NewList(pins[:MaxMembers], false)
	if err != nil {
		t.Fatalf("%d members: %v", MaxMembers, err)
	}
	p, err := c.Payload()
	if err != nil {
		t.Fatal(err)
	}
	back, err := Parse(p)
	if err != nil {
		t.Fatalf("parse %d members: %v", MaxMembers, err)
	}
	if len(back.Members) != MaxMembers {
		t.Fatalf("parsed %d members", len(back.Members))
	}
	if _, err := NewSet(pins[:MaxMembers]...); err != nil {
		t.Fatalf("set of %d: %v", MaxMembers, err)
	}

	_, err = NewList(pins, false)
	wantReason(t, err, ReasonShape)
	_, err = NewSet(pins...)
	wantReason(t, err, ReasonShape)

	over := bytes.Replace(p, []byte(`"member_count":10000,"members":[`), []byte(`"member_count":10001,"members":[`+pinJSON(pins[MaxMembers])+`,`), 1)
	if bytes.Equal(over, p) {
		t.Fatal("did not build the over-bound payload")
	}
	_, err = Parse(over)
	wantReason(t, err, ReasonLocalLimit) // past the parse budget before the schema
}

func TestPayloadRefusesInvalidStruct(t *testing.T) {
	_, err := Collection{Kind: KindSet, Members: []Member{{pB}, {pA}}}.Payload()
	wantReason(t, err, ReasonSetNotCanonical)
	_, err = Collection{Kind: KindSet, AllowRepeats: true}.Payload()
	wantReason(t, err, ReasonSetAllowRepeatsForbidden)
	_, err = Collection{Kind: KindList, Members: []Member{{pA}, {pA}}}.Payload()
	wantReason(t, err, ReasonDuplicateMember)
	_, err = Collection{Kind: "bag"}.Payload()
	wantReason(t, err, ReasonShape)
	_, err = Collection{Kind: KindList, ClosureClaim: "verified"}.Payload()
	wantReason(t, err, ReasonShape)
}

func TestErrorsCarryNoContent(t *testing.T) {
	secret := "sekrit-value"
	for _, in := range []string{
		`{"kind":"` + secret + `","member_count":0,"members":[]}`,
		`{"kind":"list","member_count":0,"members":[],"` + secret + `":1}`,
		`{"kind":"list","member_count":0,"members":[` + secret + `]}`,
		`{"kind":"list","member_count":0,"members":[],"x":1e` + secret + `}`,
	} {
		_, err := Parse([]byte(in))
		if err == nil {
			t.Fatalf("accepted %s", in)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error discloses payload content: %v", err)
		}
	}
}

func list(t *testing.T, appendOnly bool, ps ...recordprims.Pin) Collection {
	t.Helper()
	c, err := NewList(ps, false)
	if err != nil {
		t.Fatal(err)
	}
	c.AppendOnly = appendOnly
	return c
}

func set(t *testing.T, appendOnly bool, ps ...recordprims.Pin) Collection {
	t.Helper()
	c, err := NewSet(ps...)
	if err != nil {
		t.Fatal(err)
	}
	c.AppendOnly = appendOnly
	return c
}

func TestCheckSuccessor(t *testing.T) {
	pD := pin("alpha.stream", "d-1", 1, 'd')
	for _, tc := range []struct {
		name       string
		prev, next Collection
		reason     string // "" accepts
	}{
		{"list extends", list(t, true, pA, pB), list(t, true, pA, pB, pC), ""},
		{"list same length", list(t, true, pA, pB), list(t, true, pA, pB), ReasonAppendOnlyNotExtending},
		{"list shorter", list(t, true, pA, pB), list(t, true, pA), ReasonAppendOnlyNotExtending},
		{"list reordered prefix", list(t, true, pA, pB), list(t, true, pB, pA, pC), ReasonAppendOnlyPrefixMismatch},
		{"list replaced tail", list(t, true, pA, pB), list(t, true, pA, pC, pD), ReasonAppendOnlyPrefixMismatch},
		{"set superset", set(t, true, pA, pC), set(t, true, pA, pB, pC), ""},
		{"set same", set(t, true, pA, pB), set(t, true, pA, pB), ReasonAppendOnlyNotExtending},
		{"set missing member", set(t, true, pA, pB), set(t, true, pA, pC, pD), ReasonAppendOnlyNotExtending},
		{"append_only cleared", set(t, true, pA), set(t, false, pA, pB), ReasonAppendOnlyRemoved},
		{"kind changed", set(t, true, pA, pB), list(t, true, pA, pB, pC), ReasonAppendOnlyKindChanged},
		{"cleared before kind", set(t, true, pA, pB), list(t, false, pA, pB, pC), ReasonAppendOnlyRemoved},
		{"prev not append-only", list(t, false, pA, pB), list(t, false, pB), ""},
		{"prev not append-only, kind change", list(t, false, pA, pB), set(t, true, pA), ""},
		{"next becomes append-only", set(t, false, pA, pB), set(t, true, pA), ""},
		{"invalid next", list(t, true, pA), Collection{Kind: KindSet, Members: []Member{{pB}, {pA}}, AppendOnly: true}, ReasonSetNotCanonical},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckSuccessor(tc.prev, tc.next)
			if tc.reason == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			wantReason(t, err, tc.reason)
		})
	}

	// An invalid predecessor is named as such.
	err := CheckSuccessor(Collection{Kind: KindList, Members: []Member{{pA}, {pA}}}, list(t, false, pA))
	wantReason(t, err, ReasonDuplicateMember)
	if !strings.Contains(err.Error(), "predecessor") {
		t.Fatalf("predecessor refusal not named: %v", err)
	}

	// Explicit append_only false on the predecessor binds nothing.
	prev, err := Parse([]byte(`{"append_only":false,"kind":"list","member_count":1,"members":` + membersJSON(pA) + `}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckSuccessor(prev, list(t, false)); err != nil {
		t.Fatal(err)
	}
}

func TestCompleteAtWriteIsCarried(t *testing.T) {
	c := set(t, false, pA)
	c.ClosureClaim = ClosureCompleteAtWrite
	p := mustPayload(t, c)
	want := `{"closure_claim":"complete_at_write","kind":"set","member_count":1,"members":` + membersJSON(pA) + `}`
	if p != want {
		t.Fatalf("payload\n got %s\nwant %s", p, want)
	}
	back, err := Parse([]byte(p))
	if err != nil {
		t.Fatal(err)
	}
	if back.ClosureClaim != ClosureCompleteAtWrite {
		t.Fatalf("closure claim %q", back.ClosureClaim)
	}
}
