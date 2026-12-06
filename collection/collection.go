package collection

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/3leaps/recordprims"
	"github.com/3leaps/recordprims/internal/canon"
	"github.com/3leaps/recordprims/internal/shape"
	"github.com/3leaps/recordprims/internal/wire"
)

// PayloadContract is the payload_contract of a record carrying a collection.
const PayloadContract = "contract: record-collection/v0"

// MaxMembers is the contract's bound on members and member_count.
const MaxMembers = 10000

// MaxPayloadBytes is the length of the largest schema-valid payload in its
// RFC 8785 form. Parse refuses longer input with ReasonLocalLimit before
// parsing it, so hostile input cannot make Parse build a large document
// first. Input that spells a valid collection non-canonically (whitespace,
// escapes, number spellings) past this length is refused the same way.
//
// Derivation from record-collection.schema.json, every bound being the
// schema's (TestMaxPayloadBytesMatchesSchema recomputes it from the embedded
// schema):
//
//	pin     {"digest":"sha256:" + 64 hex, "record_id": at most 128 chars,
//	         "revision": at most 9007199254740991, "stream": at most 128 chars}
//	        2 + (9+73) + 1 + (12+130) + 1 + (11+16) + 1 + (9+130)       =     395
//	member  {"pin":<pin>}  2 + 6 + 395                                   =     403
//	members [10000 members]  2 + 10000*403 + 9999                       = 4040001
//	object  {"allow_repeats":false,"append_only":false,
//	         "closure_claim":"complete_at_write","kind":"list",
//	         "member_count":10000,"members":<members>}
//	        2 + 21 + 19 + 35 + 13 + 20 + (10 + 4040001) + 5 commas     = 4040126
const MaxPayloadBytes = 4040126

// The parse budget is the most a schema-valid payload contains, so Parse stops
// building a document as soon as it holds more, whatever its byte length
// (refused as ReasonLocalLimit). TestMaxPayloadBytesMatchesSchema recomputes
// both bounds from the embedded schema.
//
// maxPayloadNodes counts every JSON value: the root object (1); kind,
// member_count, append_only, allow_repeats, closure_claim (5); the members
// array (1); and per member its object, its pin object and the pin's four
// values (6):
//
//	1 + 5 + 1 + 10000*6 = 60007
//
// maxPayloadString is the longest decoded string, member names included: the
// stream and record_id patterns admit 128 characters; the longest name is
// "allow_repeats"/"closure_claim" (13) and the longest enum value
// "complete_at_write" (17); a digest is 71.
//
// maxObjectMembers is the most members any one object holds. Every object in
// the schema has additionalProperties false, so it is the largest properties
// count: the root's six (kind, members, member_count, append_only,
// allow_repeats, closure_claim); a pin has four and a member one.
const (
	maxPayloadNodes  = 60007
	maxPayloadString = 128
	maxObjectMembers = 6
)

var parseBudget = wire.Limits{MaxNodes: maxPayloadNodes, MaxString: maxPayloadString, MaxObjectMembers: maxObjectMembers}

// The payload schema is a byte-identical copy of the vendored contract's
// record-collection.schema.json (TestEmbeddedSchemaMatchesContract). It is
// compiled when the package loads; an inadmissible schema is a build failure.
//
//go:embed schemas/record-collection.schema.json
var schemaRaw []byte

var payloadSchema = func() *shape.Schema {
	s, err := shape.Compile("record-collection.schema.json", schemaRaw)
	if err != nil {
		panic(err)
	}
	return s
}()

// Kind is the collection semantics.
type Kind string

const (
	// KindSet is unordered membership stored in canonical pin order, without
	// repeats.
	KindSet Kind = "set"
	// KindList is ordered membership; the stored order is authoritative.
	KindList Kind = "list"
)

// ClosureClaim is the writer's claim about member resolution at write time.
type ClosureClaim string

const (
	// ClosureNone makes no claim. It is the default; "" reads as ClosureNone.
	ClosureNone ClosureClaim = "none"
	// ClosureCompleteAtWrite claims every member resolved with a matching
	// digest when the collection was written. Parse and Payload carry it;
	// AppendCollection refuses to write it, and Verify reports it unproven.
	ClosureCompleteAtWrite ClosureClaim = "complete_at_write"
)

// Member is one exact durable-record/v1 revision pin. Members carry nothing
// else.
type Member struct {
	Pin recordprims.Pin
}

// Collection is a record-collection/v0 payload. member_count is not a field:
// Payload writes len(Members), and Parse refuses a payload whose declared count
// differs.
type Collection struct {
	Kind    Kind
	Members []Member
	// AppendOnly binds every later revision: it must keep AppendOnly, keep
	// Kind, and strictly extend this one (see CheckSuccessor).
	AppendOnly bool
	// AllowRepeats lets a list repeat a pin. A set must not set it.
	AllowRepeats bool
	// ClosureClaim is the writer's claim; "" reads as ClosureNone.
	ClosureClaim ClosureClaim

	// explicit records the optional fields a parsed payload carried, so
	// Payload reproduces an explicit default. A collection built by NewSet,
	// NewList or a literal has none, and its defaults are omitted.
	explicit fields
}

type fields uint8

const (
	fieldAppendOnly fields = 1 << iota
	fieldAllowRepeats
	fieldClosureClaim
)

// Refusal reasons. The collection reasons are the contract's codes; ingest,
// shape and local_limit are the parse stages.
const (
	// ReasonIngest: the payload is not strict JSON (syntax, encoding,
	// duplicate member names).
	ReasonIngest = "ingest"
	// ReasonShape: the payload fails record-collection.schema.json.
	ReasonShape = "shape"
	// ReasonLocalLimit: the payload exceeds a resource bound of this
	// implementation (nesting depth, validation work); it may be valid.
	ReasonLocalLimit = "local_limit"

	ReasonMemberCountMismatch      = "member_count_mismatch"
	ReasonDuplicateMember          = "duplicate_member"
	ReasonSetNotCanonical          = "set_not_canonical"
	ReasonSetAllowRepeatsForbidden = "set_allow_repeats_forbidden"
	ReasonAppendOnlyRemoved        = "append_only_removed"
	ReasonAppendOnlyKindChanged    = "append_only_kind_changed"
	ReasonAppendOnlyNotExtending   = "append_only_not_extending"
	ReasonAppendOnlyPrefixMismatch = "append_only_prefix_mismatch"
	// ReasonMemberDigestMismatch: delivered record bytes do not hash to the
	// pinned digest (AppendCollection's predecessor read).
	ReasonMemberDigestMismatch = "member_digest_mismatch"
)

// Error is a refusal of a collection or a successor. Reason is one of the
// Reason constants. Detail names a schema position or a member index, never
// payload content.
type Error struct {
	Reason string
	Detail string
}

func (e *Error) Error() string {
	if e.Detail == "" {
		return "collection: " + e.Reason
	}
	return "collection: " + e.Reason + " (" + e.Detail + ")"
}

func refuse(reason, detail string) error { return &Error{Reason: reason, Detail: detail} }

func memberAt(i int) string { return fmt.Sprintf("members[%d]", i) }

// stageError maps a wire or shape refusal to an Error. A wire ingest detail
// can quote payload text, so only shape details are kept.
func stageError(err error) error {
	var r *wire.Reject
	if !errors.As(err, &r) {
		return refuse(ReasonShape, "")
	}
	switch r.Reason {
	case shape.ReasonShape:
		return refuse(ReasonShape, r.Detail)
	case wire.ReasonLocalLimit:
		return refuse(ReasonLocalLimit, "")
	default:
		return refuse(ReasonIngest, "")
	}
}

// comparePins orders pins by the contract's set order: digest, stream,
// record_id (byte order), then revision.
func comparePins(a, b recordprims.Pin) int {
	if c := strings.Compare(a.Digest, b.Digest); c != 0 {
		return c
	}
	if c := strings.Compare(a.Stream, b.Stream); c != 0 {
		return c
	}
	if c := strings.Compare(a.RecordID, b.RecordID); c != 0 {
		return c
	}
	switch {
	case a.Revision < b.Revision:
		return -1
	case a.Revision > b.Revision:
		return 1
	}
	return 0
}

// NewSet builds a canonical set: pins sorted into the contract's set order,
// optional fields at their defaults. A repeated pin is refused with
// ReasonDuplicateMember, and an invalid pin or more than MaxMembers pins with
// ReasonShape.
func NewSet(pins ...recordprims.Pin) (Collection, error) {
	members := make([]Member, len(pins))
	for i, p := range pins {
		members[i] = Member{Pin: p}
	}
	sort.SliceStable(members, func(i, j int) bool { return comparePins(members[i].Pin, members[j].Pin) < 0 })
	c := Collection{Kind: KindSet, Members: members, ClosureClaim: ClosureNone}
	if _, err := c.Payload(); err != nil {
		return Collection{}, err
	}
	return c, nil
}

// NewList builds a canonical list in the given order. Without allowRepeats a
// repeated pin is refused with ReasonDuplicateMember; with it, allow_repeats
// is written as true.
func NewList(pins []recordprims.Pin, allowRepeats bool) (Collection, error) {
	members := make([]Member, len(pins))
	for i, p := range pins {
		members[i] = Member{Pin: p}
	}
	c := Collection{Kind: KindList, Members: members, AllowRepeats: allowRepeats, ClosureClaim: ClosureNone}
	if _, err := c.Payload(); err != nil {
		return Collection{}, err
	}
	return c, nil
}

// checkMembers applies the member invariants in the contract's order: for a
// set, allow_repeats, then repeats, then canonical order; for a list, repeats
// unless allowed. An unknown kind is left to the schema.
func (c *Collection) checkMembers() error {
	repeats := func() error {
		seen := make(map[recordprims.Pin]struct{}, len(c.Members))
		for i, m := range c.Members {
			if _, dup := seen[m.Pin]; dup {
				return refuse(ReasonDuplicateMember, memberAt(i))
			}
			seen[m.Pin] = struct{}{}
		}
		return nil
	}
	switch c.Kind {
	case KindSet:
		if c.AllowRepeats {
			return refuse(ReasonSetAllowRepeatsForbidden, "")
		}
		if err := repeats(); err != nil {
			return err
		}
		for i := 1; i < len(c.Members); i++ {
			if comparePins(c.Members[i-1].Pin, c.Members[i].Pin) >= 0 {
				return refuse(ReasonSetNotCanonical, memberAt(i))
			}
		}
	case KindList:
		if !c.AllowRepeats {
			return repeats()
		}
	}
	return nil
}

type wirePin struct {
	Stream   string `json:"stream"`
	RecordID string `json:"record_id"`
	Revision uint64 `json:"revision"`
	Digest   string `json:"digest"`
}

type wireMember struct {
	Pin wirePin `json:"pin"`
}

type wireCollection struct {
	Kind         Kind          `json:"kind"`
	Members      []wireMember  `json:"members"`
	MemberCount  int           `json:"member_count"`
	AppendOnly   *bool         `json:"append_only,omitempty"`
	AllowRepeats *bool         `json:"allow_repeats,omitempty"`
	ClosureClaim *ClosureClaim `json:"closure_claim,omitempty"`
}

// Payload returns the RFC 8785 canonical payload bytes. An optional field is
// written when it differs from its default or when the parsed payload carried
// it.
//
// Payload checks in a different order from Parse: the member invariants first
// (set allow_repeats, repeats, set order), then the schema. A collection that
// breaks both gets the invariant's reason here, where Parse, which runs the
// schema first, reports ReasonShape. A set with AllowRepeats, for example, is
// ReasonSetAllowRepeatsForbidden here and ReasonShape from Parse.
func (c Collection) Payload() (json.RawMessage, error) {
	if err := c.checkMembers(); err != nil {
		return nil, err
	}
	w := wireCollection{Kind: c.Kind, Members: make([]wireMember, len(c.Members)), MemberCount: len(c.Members)}
	for i, m := range c.Members {
		w.Members[i] = wireMember{Pin: wirePin(m.Pin)}
	}
	if c.AppendOnly || c.explicit&fieldAppendOnly != 0 {
		v := c.AppendOnly
		w.AppendOnly = &v
	}
	if c.AllowRepeats || c.explicit&fieldAllowRepeats != 0 {
		v := c.AllowRepeats
		w.AllowRepeats = &v
	}
	claim := c.ClosureClaim
	if claim == "" {
		claim = ClosureNone
	}
	if claim != ClosureNone || c.explicit&fieldClosureClaim != 0 {
		w.ClosureClaim = &claim
	}
	raw, err := json.Marshal(w)
	if err != nil {
		return nil, refuse(ReasonShape, "")
	}
	// A valid collection marshals to exactly its canonical length (no
	// whitespace, and the schema's patterns admit no character that needs
	// escaping) and fits the parse budget, so output past either bound breaks
	// the schema.
	if len(raw) > MaxPayloadBytes {
		return nil, refuse(ReasonShape, "")
	}
	n, err := wire.ParseJSONLimits(raw, parseBudget)
	if err != nil {
		var r *wire.Reject
		if errors.As(err, &r) && r.Reason == wire.ReasonLocalLimit {
			return nil, refuse(ReasonShape, "")
		}
		return nil, stageError(err)
	}
	if err := payloadSchema.Validate(n); err != nil {
		return nil, stageError(err)
	}
	out, err := canon.Canonicalize(raw)
	if err != nil {
		return nil, refuse(ReasonShape, "")
	}
	return out, nil
}

// Parse reads a collection payload: a length bound (longer than
// MaxPayloadBytes is ReasonLocalLimit), strict JSON under a parse budget
// (more values or a longer string than a valid payload holds is
// ReasonLocalLimit, refused while parsing), then
// record-collection.schema.json, then member_count == len(members) and the
// member invariants (set order and no repeats; list repeats only with
// allow_repeats). It records which optional fields were present, so Payload
// reproduces them.
func Parse(payload []byte) (Collection, error) {
	if len(payload) > MaxPayloadBytes {
		return Collection{}, refuse(ReasonLocalLimit, "")
	}
	n, err := wire.ParseJSONLimits(payload, parseBudget)
	if err != nil {
		return Collection{}, stageError(err)
	}
	if err := payloadSchema.Validate(n); err != nil {
		return Collection{}, stageError(err)
	}
	// The schema has fixed every member's presence and type below.
	c := Collection{Kind: Kind(n.Get("kind").Str), ClosureClaim: ClosureNone}
	elems := n.Get("members").Elems
	c.Members = make([]Member, len(elems))
	for i, e := range elems {
		p := e.Get("pin")
		rev, err := wire.SafeInt(p.Get("revision").Token)
		if err != nil || rev < 1 {
			return Collection{}, refuse(ReasonShape, memberAt(i))
		}
		c.Members[i] = Member{Pin: recordprims.Pin{
			Stream:   p.Get("stream").Str,
			RecordID: p.Get("record_id").Str,
			Revision: uint64(rev),
			Digest:   p.Get("digest").Str,
		}}
	}
	if v := n.Get("append_only"); v != nil {
		c.AppendOnly, c.explicit = v.Bool, c.explicit|fieldAppendOnly
	}
	if v := n.Get("allow_repeats"); v != nil {
		c.AllowRepeats, c.explicit = v.Bool, c.explicit|fieldAllowRepeats
	}
	if v := n.Get("closure_claim"); v != nil {
		c.ClosureClaim, c.explicit = ClosureClaim(v.Str), c.explicit|fieldClosureClaim
	}
	count, err := wire.SafeInt(n.Get("member_count").Token)
	if err != nil {
		return Collection{}, refuse(ReasonShape, "member_count")
	}
	if count != int64(len(c.Members)) {
		return Collection{}, refuse(ReasonMemberCountMismatch, "")
	}
	if err := c.checkMembers(); err != nil {
		return Collection{}, err
	}
	return c, nil
}

// CheckSuccessor checks next as the revision that supersedes prev. Both must
// be valid collections. When prev is append-only, next must keep append_only
// true and the same kind, and strictly extend prev: a strict superset for a
// set, a strict prefix extension (prev's members, in order, then at least one
// more) for a list. When prev is not append-only, any valid next is accepted.
//
// It compares one adjacent pair. Because an append-only revision can only be
// followed by an append-only revision, checking every consecutive pair binds
// the whole history. Using the exact predecessor revision is the caller's
// responsibility.
func CheckSuccessor(prev, next Collection) error {
	if _, err := next.Payload(); err != nil {
		return err
	}
	if _, err := prev.Payload(); err != nil {
		var e *Error
		if errors.As(err, &e) {
			return refuse(e.Reason, strings.TrimSuffix("predecessor "+e.Detail, " "))
		}
		return err
	}
	if !prev.AppendOnly {
		return nil
	}
	if !next.AppendOnly {
		return refuse(ReasonAppendOnlyRemoved, "")
	}
	if prev.Kind != next.Kind {
		return refuse(ReasonAppendOnlyKindChanged, "")
	}
	if len(next.Members) <= len(prev.Members) {
		return refuse(ReasonAppendOnlyNotExtending, "")
	}
	if next.Kind == KindSet {
		in := make(map[recordprims.Pin]struct{}, len(next.Members))
		for _, m := range next.Members {
			in[m.Pin] = struct{}{}
		}
		for i, m := range prev.Members {
			if _, ok := in[m.Pin]; !ok {
				return refuse(ReasonAppendOnlyNotExtending, "predecessor "+memberAt(i))
			}
		}
		return nil
	}
	for i, m := range prev.Members {
		if next.Members[i].Pin != m.Pin {
			return refuse(ReasonAppendOnlyPrefixMismatch, memberAt(i))
		}
	}
	return nil
}
