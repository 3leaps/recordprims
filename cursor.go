package recordprims

import (
	"context"
	"fmt"

	"github.com/3leaps/recordprims/internal/canon"
	"github.com/3leaps/recordprims/internal/journal"
	"github.com/3leaps/recordprims/internal/wire"
)

// Default and maximum per-call PageLimits bounds for Stream.ReadPage and
// ReadOnlyStream.ReadPage.
//
// Each zero field on PageLimits resolves independently to its default; there is
// no unlimited mode. Any field above its ceiling is refused with ErrSchema.
const (
	DefaultPageMaxGroups  uint64 = 64
	DefaultPageMaxEntries uint64 = 1024
	DefaultPageMaxBytes   uint64 = 1 << 20 // 1 MiB

	MaxPageGroupsCeiling  uint64 = 1 << 20
	MaxPageEntriesCeiling uint64 = 1 << 20
	MaxPageBytesCeiling   uint64 = uint64(maxJournalBytes) // 64 MiB
)

// PageLimits bounds the projection returned by one ReadPage call.
//
// Each zero field defaults independently to DefaultPageMaxGroups (64),
// DefaultPageMaxEntries (1024), or DefaultPageMaxBytes (1 MiB). Values above
// MaxPageGroupsCeiling, MaxPageEntriesCeiling, or MaxPageBytesCeiling fail
// determinately with ErrSchema.
//
// PageLimits bounds only the returned page projection, not the internal I/O or
// memory of the call: every ReadPage call replays and validates the full stream
// journal from the first entry. Individual page split boundaries are not a
// cross-version stability contract; only (after, through] sequence coverage and
// whole-group atomicity are normative.
type PageLimits struct {
	MaxGroups  uint64 `json:"max_groups"`
	MaxEntries uint64 `json:"max_entries"`
	MaxBytes   uint64 `json:"max_bytes"`
}

// PageEntryKind classifies one durable-record/v1 journal entry in a ReadPage
// projection using the contract's closed journal-entry type vocabulary.
type PageEntryKind string

const (
	PageEntryStreamOpened         PageEntryKind = "stream_opened"
	PageEntryAppended             PageEntryKind = "appended"
	PageEntryRevised              PageEntryKind = "revised"
	PageEntryDeduplicated         PageEntryKind = "deduplicated"
	PageEntryConflicted           PageEntryKind = "conflicted"
	PageEntryRetired              PageEntryKind = "retired"
	PageEntryTombstoned           PageEntryKind = "tombstoned"
	PageEntryUntombstoned         PageEntryKind = "untombstoned"
	PageEntryRestrictionsReviewed PageEntryKind = "restrictions_reviewed"
	PageEntryBodyPublished        PageEntryKind = "body_published"
	PageEntryBodyRemovalStarted   PageEntryKind = "body_removal_started"
	PageEntryBodyRemoved          PageEntryKind = "body_removed"
)

var allPageEntryKinds = []PageEntryKind{
	PageEntryStreamOpened,
	PageEntryAppended,
	PageEntryRevised,
	PageEntryDeduplicated,
	PageEntryConflicted,
	PageEntryRetired,
	PageEntryTombstoned,
	PageEntryUntombstoned,
	PageEntryRestrictionsReviewed,
	PageEntryBodyPublished,
	PageEntryBodyRemovalStarted,
	PageEntryBodyRemoved,
}

func parsePageEntryKind(typ string) (PageEntryKind, error) {
	switch PageEntryKind(typ) {
	case PageEntryStreamOpened,
		PageEntryAppended,
		PageEntryRevised,
		PageEntryDeduplicated,
		PageEntryConflicted,
		PageEntryRetired,
		PageEntryTombstoned,
		PageEntryUntombstoned,
		PageEntryRestrictionsReviewed,
		PageEntryBodyPublished,
		PageEntryBodyRemovalStarted,
		PageEntryBodyRemoved:
		return PageEntryKind(typ), nil
	default:
		return "", &ErrJournalInvalid{Reason: journal.ReasonOperationType}
	}
}

// PageEntry is the trusted store-reader metadata projection of one journal
// entry inside a PageGroup.
//
// Pin is populated only when Kind is PageEntryAppended or PageEntryRevised.
// Record payloads, labels, idempotency keys, retirement or conflict record IDs,
// protection requests, authorization, provenance, and external body bytes are
// never included in PageEntry; consumers must read eligible record content
// through Release or ReadServed (which always evaluate current holds and
// restrictions). Never pass an empty Selection derived from a control-only or
// empty Page to Release, because an empty Selection requests every eligible
// revision on the stream.
type PageEntry struct {
	Seq  uint64        `json:"seq"`
	Kind PageEntryKind `json:"kind"`
	At   string        `json:"at"`
	Pin  *Pin          `json:"pin,omitempty"`
}

// PageGroup is one complete atomic journal group within a Page.
//
// CanonicalBytes is the sum of RFC 8785 JCS canonical byte lengths of the
// journal entries in Entries, excluding NDJSON newline delimiters, array
// separators, and external body bytes.
type PageGroup struct {
	GroupSeq       uint64      `json:"group_seq"`
	GroupSize      uint64      `json:"group_size"`
	EndSeq         uint64      `json:"end_seq"`
	CanonicalBytes uint64      `json:"canonical_bytes"`
	Entries        []PageEntry `json:"entries"`
}

// Page is a bounded, whole-group slice of committed journal metadata covering a
// prefix of (after, through] in ascending sequence order.
//
// NextAfter is the validated StreamPrefix at the end of the last complete group
// included in Groups (or equals Through when after already equals Through).
// AtBound reports whether NextAfter reached Through.
type Page struct {
	Through       StreamPrefix `json:"through"`
	NextAfter     StreamPrefix `json:"next_after"`
	AtBound       bool         `json:"at_bound"`
	AppliedLimits PageLimits   `json:"applied_limits"`
	Groups        []PageGroup  `json:"groups"`
}

// PrefixBound identifies which cursor bound failed prefix verification in
// Stream.ReadPage or ReadOnlyStream.ReadPage.
type PrefixBound string

const (
	PrefixBoundAfter   PrefixBound = "after"
	PrefixBoundThrough PrefixBound = "through"
)

// ErrPrefixMismatch is returned determinately by Stream.ReadPage and
// ReadOnlyStream.ReadPage when a well-formed after or through StreamPrefix does
// not match the stream's live committed history (for example
// PrefixDigestMismatch, PrefixBeyondTip, PrefixIncompleteGroup, or
// PrefixIdentityMismatch). No cursor advance is returned.
type ErrPrefixMismatch struct {
	Bound        PrefixBound
	Verification PrefixVerification
}

func (e *ErrPrefixMismatch) Error() string {
	return fmt.Sprintf("recordprims: stream prefix mismatch on %s (%s)", e.Bound, e.Verification.Outcome)
}

// ErrPageLimitExceeded is returned determinately by Stream.ReadPage and
// ReadOnlyStream.ReadPage when the first complete atomic group after the
// caller's after cursor exceeds the applied PageLimits. No cursor advance is
// returned.
type ErrPageLimitExceeded struct {
	GroupSeq            uint64
	GroupEntries        uint64
	GroupCanonicalBytes uint64
	AppliedLimits       PageLimits
}

func (e *ErrPageLimitExceeded) Error() string {
	return fmt.Sprintf(
		"recordprims: page limit exceeded at group seq %d (%d entries, %d canonical bytes; limits groups=%d entries=%d bytes=%d)",
		e.GroupSeq,
		e.GroupEntries,
		e.GroupCanonicalBytes,
		e.AppliedLimits.MaxGroups,
		e.AppliedLimits.MaxEntries,
		e.AppliedLimits.MaxBytes,
	)
}

func resolvePageLimits(lim PageLimits) (PageLimits, error) {
	if lim.MaxGroups == 0 {
		lim.MaxGroups = DefaultPageMaxGroups
	}
	if lim.MaxEntries == 0 {
		lim.MaxEntries = DefaultPageMaxEntries
	}
	if lim.MaxBytes == 0 {
		lim.MaxBytes = DefaultPageMaxBytes
	}
	if lim.MaxGroups > MaxPageGroupsCeiling {
		return PageLimits{}, fmt.Errorf("%w: page max_groups exceeds ceiling", ErrSchema)
	}
	if lim.MaxEntries > MaxPageEntriesCeiling {
		return PageLimits{}, fmt.Errorf("%w: page max_entries exceeds ceiling", ErrSchema)
	}
	if lim.MaxBytes > MaxPageBytesCeiling {
		return PageLimits{}, fmt.Errorf("%w: page max_bytes exceeds ceiling", ErrSchema)
	}
	return lim, nil
}

// ReadPage reads a bounded sequence of complete atomic journal groups from st
// over (after, through] in ascending journal sequence order without modifying
// any store or index bytes.
//
// When after is nil, traversal begins before seq 1 (emitting the seq 1
// stream_opened group first). When through is nil, ReadPage captures the
// stream's live CurrentPrefix in the same locked view, returns it as
// Page.Through, and bounds this page to it; pass that fixed Page.Through on
// subsequent calls to complete a multi-page traversal against a stable upper
// bound. Repeating ReadPage when after equals through returns an empty page
// with AtBound true and NextAfter equal to through.
//
// ReadPage is a trusted store-reader metadata projection isolated from Release,
// ReadServed, and collection verification. On a writable Stream handle, each
// call acquires the exclusive store lock for a full journal replay and releases
// it before returning; cross-process tailers should open the store with
// OpenReadOnly (shared lock) or OpenSnapshot (quiescent copy). On any error or
// context cancellation, ReadPage returns a zero Page{} (no usable NextAfter)
// and a non-nil error.
func (st *Stream) ReadPage(ctx context.Context, after, through *StreamPrefix, limits PageLimits) (Page, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return Page{}, err
	}
	if err := st.store.checkReentry(); err != nil {
		return Page{}, err
	}
	applied, err := resolvePageLimits(limits)
	if err != nil {
		return Page{}, err
	}
	if after != nil {
		if err := validateStreamPrefix(*after); err != nil {
			return Page{}, err
		}
	}
	if through != nil {
		if err := validateStreamPrefix(*through); err != nil {
			return Page{}, err
		}
	}
	if after != nil && through != nil && after.CutSeq > through.CutSeq {
		return Page{}, fmt.Errorf("%w: read page after cut_seq exceeds through cut_seq", ErrSchema)
	}
	if st.store.isClosed() {
		return Page{}, ErrClosed
	}

	var out Page
	err = st.store.withLockNoCreate(func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		rep, err := st.store.replayStreamMode(st.id, false)
		if err != nil {
			return err
		}
		p, err := st.store.buildPageFromReplayed(ctx, st.id, rep, after, through, applied)
		if err != nil {
			return err
		}
		out = p
		return nil
	})
	if err != nil {
		return Page{}, err
	}
	if err := ctx.Err(); err != nil {
		return Page{}, err
	}
	return out, nil
}

func (s *Store) buildPageFromReplayed(
	ctx context.Context,
	streamID string,
	rep *replayedStream,
	after, through *StreamPrefix,
	applied PageLimits,
) (Page, error) {
	if after != nil {
		vAfter, err := s.evaluateRecomputedPrefix(streamID, rep, *after)
		if err != nil {
			return Page{}, err
		}
		if vAfter.Outcome != PrefixExact && vAfter.Outcome != PrefixExtended {
			return Page{}, &ErrPrefixMismatch{
				Bound:        PrefixBoundAfter,
				Verification: vAfter,
			}
		}
	}

	var effectiveThrough StreamPrefix
	if through != nil {
		vThrough, err := s.evaluateRecomputedPrefix(streamID, rep, *through)
		if err != nil {
			return Page{}, err
		}
		if vThrough.Outcome != PrefixExact && vThrough.Outcome != PrefixExtended {
			return Page{}, &ErrPrefixMismatch{
				Bound:        PrefixBoundThrough,
				Verification: vThrough,
			}
		}
		effectiveThrough = *through
	} else {
		tip, err := s.tipPrefixFromReplayed(streamID, rep)
		if err != nil {
			return Page{}, err
		}
		effectiveThrough = tip
	}

	var startSeq uint64 = 1
	if after != nil {
		if after.CutSeq == effectiveThrough.CutSeq {
			if err := ctx.Err(); err != nil {
				return Page{}, err
			}
			return Page{
				Through:       effectiveThrough,
				NextAfter:     effectiveThrough,
				AtBound:       true,
				AppliedLimits: applied,
				Groups:        []PageGroup{},
			}, nil
		}
		startSeq = after.CutSeq + 1
	}

	endSeq := effectiveThrough.CutSeq
	entries := rep.st.Journal()
	if endSeq > uint64(len(entries)) {
		return Page{}, &ErrJournalInvalid{Reason: journal.ReasonGroup}
	}

	groups := make([]PageGroup, 0)
	var (
		totalEntries uint64
		totalBytes   uint64
		lastEndSeq   uint64
	)

	for seq := startSeq; seq <= endSeq; {
		if err := ctx.Err(); err != nil {
			return Page{}, err
		}
		first := entries[seq-1]
		fSeq, fGrp, fSize, ok := journalGroupFields(first)
		if !ok || fSeq != seq || fGrp != seq || fSize < 1 || seq+fSize-1 > endSeq {
			return Page{}, &ErrJournalInvalid{Reason: journal.ReasonGroup}
		}

		groupEntries := make([]PageEntry, 0, fSize)
		var groupBytes uint64
		for k := uint64(0); k < fSize; k++ {
			if err := ctx.Err(); err != nil {
				return Page{}, err
			}
			eSeq := seq + k
			e := entries[eSeq-1]
			gotSeq, gotGrp, gotSize, ok := journalGroupFields(e)
			if !ok || gotSeq != eSeq || gotGrp != seq || gotSize != fSize {
				return Page{}, &ErrJournalInvalid{Reason: journal.ReasonGroup}
			}
			pe, canonLen, err := projectPageEntry(streamID, e, eSeq)
			if err != nil {
				return Page{}, err
			}
			groupBytes += canonLen
			groupEntries = append(groupEntries, pe)
		}

		grp := PageGroup{
			GroupSeq:       seq,
			GroupSize:      fSize,
			EndSeq:         seq + fSize - 1,
			CanonicalBytes: groupBytes,
			Entries:        groupEntries,
		}

		exceeds := uint64(len(groups))+1 > applied.MaxGroups ||
			totalEntries+grp.GroupSize > applied.MaxEntries ||
			totalBytes+grp.CanonicalBytes > applied.MaxBytes
		if exceeds {
			if len(groups) == 0 {
				return Page{}, &ErrPageLimitExceeded{
					GroupSeq:            grp.GroupSeq,
					GroupEntries:        grp.GroupSize,
					GroupCanonicalBytes: grp.CanonicalBytes,
					AppliedLimits:       applied,
				}
			}
			break
		}

		groups = append(groups, grp)
		totalEntries += grp.GroupSize
		totalBytes += grp.CanonicalBytes
		lastEndSeq = grp.EndSeq
		seq = grp.EndSeq + 1
	}

	if err := ctx.Err(); err != nil {
		return Page{}, err
	}

	var nextAfter StreamPrefix
	atBound := lastEndSeq == effectiveThrough.CutSeq
	if atBound {
		nextAfter = effectiveThrough
	} else {
		dig, err := rep.st.CutDigest(int64(lastEndSeq))
		if err != nil {
			return Page{}, &ErrJournalInvalid{Reason: rejectReason(err)}
		}
		if err := ctx.Err(); err != nil {
			return Page{}, err
		}
		nextAfter = StreamPrefix{
			Store:      s.meta.StoreID,
			Capability: durableRecordV1Capability,
			Stream:     streamID,
			CutSeq:     lastEndSeq,
			CutDigest:  dig,
		}
	}

	if err := ctx.Err(); err != nil {
		return Page{}, err
	}
	return Page{
		Through:       effectiveThrough,
		NextAfter:     nextAfter,
		AtBound:       atBound,
		AppliedLimits: applied,
		Groups:        groups,
	}, nil
}

func journalGroupFields(n *wire.Node) (seq, grp, size uint64, ok bool) {
	if n == nil || n.Kind != wire.Object {
		return 0, 0, 0, false
	}
	seqNode, grpNode, szNode := n.Get("seq"), n.Get("group"), n.Get("group_size")
	if seqNode == nil || !seqNode.IsInt || seqNode.Int < 1 ||
		grpNode == nil || !grpNode.IsInt || grpNode.Int < 1 ||
		szNode == nil || !szNode.IsInt || szNode.Int < 1 {
		return 0, 0, 0, false
	}
	return uint64(seqNode.Int), uint64(grpNode.Int), uint64(szNode.Int), true
}

func projectPageEntry(streamID string, e *wire.Node, expectedSeq uint64) (PageEntry, uint64, error) {
	typNode := e.Get("type")
	if typNode == nil || typNode.Kind != wire.String {
		return PageEntry{}, 0, &ErrJournalInvalid{Reason: journal.ReasonShape}
	}
	kind, err := parsePageEntryKind(typNode.Str)
	if err != nil {
		return PageEntry{}, 0, err
	}
	atNode := e.Get("at")
	if atNode == nil || atNode.Kind != wire.String || atNode.Str == "" {
		return PageEntry{}, 0, &ErrJournalInvalid{Reason: journal.ReasonShape}
	}

	canonBytes, err := canon.Canonicalize(wire.Encode(e))
	if err != nil {
		return PageEntry{}, 0, &ErrJournalInvalid{Reason: wire.ReasonIngest}
	}

	pe := PageEntry{
		Seq:  expectedSeq,
		Kind: kind,
		At:   atNode.Str,
	}
	if kind == PageEntryAppended || kind == PageEntryRevised {
		recNode := e.Get("record")
		digNode := e.Get("digest")
		if recNode == nil || recNode.Kind != wire.Object || digNode == nil || digNode.Kind != wire.String {
			return PageEntry{}, 0, &ErrJournalInvalid{Reason: journal.ReasonShape}
		}
		ridNode := recNode.Get("record_id")
		revNode := recNode.Get("revision")
		if ridNode == nil || ridNode.Kind != wire.String || revNode == nil || !revNode.IsInt || revNode.Int < 1 {
			return PageEntry{}, 0, &ErrJournalInvalid{Reason: journal.ReasonShape}
		}
		pe.Pin = &Pin{
			Stream:   streamID,
			RecordID: ridNode.Str,
			Revision: uint64(revNode.Int),
			Digest:   digNode.Str,
		}
	}
	return pe, uint64(len(canonBytes)), nil
}
