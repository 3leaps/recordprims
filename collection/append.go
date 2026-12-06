package collection

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/3leaps/recordprims"
	"github.com/3leaps/recordprims/internal/canon"
)

// ErrClosureNotVerifiable is matched (errors.Is) by a *ClosureRefusal.
var ErrClosureNotVerifiable = errors.New("collection: closure_not_verifiable")

// ClosureRefusal is returned by AppendCollection when a write requests or
// carries a complete_at_write claim. This release cannot bind the members'
// resolution and the publication to one authoritative boundary, so it does
// not write such a claim. The refusal comes before any read or write:
// nothing was published.
type ClosureRefusal struct {
	Requested ClosureClaim
}

func (e *ClosureRefusal) Error() string {
	return "collection: closure_not_verifiable (" + string(e.Requested) + " cannot be verified at write; nothing was published)"
}

// Is reports whether target is ErrClosureNotVerifiable.
func (e *ClosureRefusal) Is(target error) bool { return target == ErrClosureNotVerifiable }

// ErrPredecessorNotServed: the predecessor pin was not served, or not
// delivered in full, so the successor check could not run. Nothing was
// published.
var ErrPredecessorNotServed = errors.New("collection: predecessor not served")

// ReasonPredecessorNotCollection: the predecessor revision does not carry a
// record-collection/v0 payload.
const ReasonPredecessorNotCollection = "predecessor_not_collection"

// Classification is the record's classification.
type Classification struct {
	Retention   string `json:"retention"`
	Sensitivity string `json:"sensitivity"`
}

// Write is a request to append a collection revision.
type Write struct {
	// RecordID is the collection record's id on the stream.
	RecordID string
	// IdempotencyKey is the write's idempotency key (1..256 code points).
	IdempotencyKey string
	// Predecessor is the exact revision this write supersedes, or nil for
	// revision 1. Its payload is read from the stream, the successor check
	// runs against it, and the write is conditioned on it: the store refuses
	// the write with revision_conflict unless it is still the head.
	Predecessor *recordprims.Pin
	// Collection is the payload.
	Collection Collection
	// Closure is the requested closure claim; "" reads as ClosureNone. Only
	// ClosureNone is written in this release: ClosureCompleteAtWrite, here or
	// in Collection.ClosureClaim, is refused with a *ClosureRefusal.
	Closure ClosureClaim
	// Provenance and Classification are the record's.
	Provenance     recordprims.Provenance
	Classification Classification
	// ProducedAt, when set, is the record's produced_at instant (a UTC
	// instant at seconds, milliseconds or microseconds; source producer_clock).
	ProducedAt string
	// Bodies requires body bytes in the member observations (see
	// VerifyOptions.Bodies).
	Bodies bool
}

// AppendResult is the outcome of AppendCollection.
type AppendResult struct {
	// Receipt is the store's write receipt, or after Reconcile the receipt
	// recorded under the write's idempotency key. It is zero when the write
	// returned an error before a receipt.
	Receipt recordprims.Receipt
	// Bound is the accepted collection pin the observations are bound to. It
	// is set only when the receipt accepts exactly the record this write
	// built at a journal position after a cut of the stream taken once every
	// observation in the result was made, so the acceptance is in the journal
	// after every observation. An idempotent replay of an acceptance that
	// already existed at that cut returns its receipt with Bound nil. Binding
	// does not say the members were served at publication.
	Bound *recordprims.Pin
	// Pending is set when the write's outcome is unknown (an indeterminate
	// store error). Reconcile resolves it.
	Pending bool
	// Predecessor is the read of Write.Predecessor, nil for revision 1.
	Predecessor *Observation
	// Observations are the member reads made before the write. They are
	// returned to the caller and never stored.
	Observations Report

	st          *recordprims.Stream
	key         string
	expected    recordprims.Pin
	boundary    *uint64
	attemptedAt time.Time
}

// testHookBeforeReads, when set by a test, runs before the predecessor and
// member reads.
var testHookBeforeReads func()

// testHookBeforeAppend, when set by a test, runs after the observations and
// before the decision cut and the write.
var testHookBeforeAppend func()

// testAppend, when set by a test, replaces the store append.
var testAppend func(st *recordprims.Stream, ctx context.Context, w recordprims.Write) (recordprims.Receipt, error)

// maxEnvelopeBytes bounds the part of a predecessor record frame outside its
// payload. A frame longer than MaxPayloadBytes plus this is refused as
// ReasonLocalLimit before it is read.
const maxEnvelopeBytes = 64 << 10

// AppendCollection writes w.Collection as the payload of a durable-record/v1
// record (payload_contract PayloadContract) on st, through Stream.Append.
//
// In order, it:
//
//  1. refuses a complete_at_write claim with a *ClosureRefusal;
//  2. when w.Predecessor is set, reads that exact revision from st through
//     the serving path and runs CheckSuccessor against its payload;
//  3. reads every member through the serving path (as Verify does), opening
//     member streams with open, and keeps the reads as observations;
//  4. reads the decision cut of st (a served-read decision on the record it
//     will write, delivering nothing): the boundary the acceptance is ordered
//     against, after every read;
//  5. appends, superseding exactly w.Predecessor, so the store refuses the
//     write if another revision has become the head.
//
// A store outcome that is not an acceptance (revision_conflict,
// idempotency_conflict, retired_record, ...) is returned in the receipt with
// a nil error. Member outcomes do not stop the write: the collection makes no
// closure claim, and the observations are the caller's evidence of what was
// served at each cut.
func AppendCollection(ctx context.Context, st *recordprims.Stream, open StreamOpener, w Write) (AppendResult, error) {
	for _, claim := range []ClosureClaim{w.Closure, w.Collection.ClosureClaim} {
		switch claim {
		case "", ClosureNone:
		case ClosureCompleteAtWrite:
			return AppendResult{}, &ClosureRefusal{Requested: claim}
		default:
			return AppendResult{}, refuse(ReasonShape, "closure_claim")
		}
	}
	payload, err := w.Collection.Payload()
	if err != nil {
		return AppendResult{}, err
	}
	res := AppendResult{st: st, key: w.IdempotencyKey}

	revision := uint64(1)
	rec := map[string]any{
		"v":                1,
		"stream":           st.ID(),
		"record_id":        w.RecordID,
		"payload_contract": PayloadContract,
		"payload":          json.RawMessage(payload),
		"provenance":       w.Provenance,
		"classification":   w.Classification,
	}
	if p := w.Predecessor; p != nil {
		if p.Stream != st.ID() || p.RecordID != w.RecordID {
			return AppendResult{}, fmt.Errorf("%w: predecessor is not a revision of this record", recordprims.ErrSchema)
		}
		revision = p.Revision + 1
		rec["supersedes"] = map[string]any{"revision": p.Revision, "digest": p.Digest}
	}
	rec["revision"] = revision
	if w.ProducedAt != "" {
		at, err := recordprims.NormalizeProducerInstant(w.ProducedAt)
		if err != nil {
			return AppendResult{}, fmt.Errorf("%w: produced_at", recordprims.ErrSchema)
		}
		rec["produced_at"] = map[string]any{"instant": at, "source": "producer_clock"}
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return AppendResult{}, fmt.Errorf("%w: record", recordprims.ErrSchema)
	}
	digest, err := canon.Digest(raw)
	if err != nil {
		return AppendResult{}, fmt.Errorf("%w: record digest", recordprims.ErrSchema)
	}
	res.expected = recordprims.Pin{Stream: st.ID(), RecordID: w.RecordID, Revision: revision, Digest: digest}

	if testHookBeforeReads != nil {
		testHookBeforeReads()
	}
	if p := w.Predecessor; p != nil {
		obs, prev, err := readPredecessor(ctx, st, *p)
		if err != nil {
			return AppendResult{}, err
		}
		res.Predecessor = &obs
		if err := CheckSuccessor(prev, w.Collection); err != nil {
			return res, err
		}
	}

	obs, err := verify(ctx, servedOpener(open), w.Collection, w.Bodies)
	res.Observations = obs
	if err != nil {
		return res, err
	}
	if testHookBeforeAppend != nil {
		testHookBeforeAppend()
	}

	// The boundary: an acceptance at a journal position after this cut was
	// made after every read above. Without a cut nothing is bound.
	probe, err := st.ReadServed(ctx, res.expected, recordprims.ClosureMetadataOnly, nil)
	if err != nil {
		return res, err
	}
	if probe.Cut != nil {
		cut := *probe.Cut
		res.boundary = &cut
	}

	res.attemptedAt = time.Now().UTC().Truncate(time.Microsecond)
	appendFn := (*recordprims.Stream).Append
	if testAppend != nil {
		appendFn = testAppend
	}
	rc, err := appendFn(st, ctx, recordprims.Write{Record: raw, IdempotencyKey: w.IdempotencyKey})
	if err != nil {
		res.Pending = recordprims.IsIndeterminate(err)
		return res, err
	}
	res.Receipt = rc
	res.bind()
	return res, nil
}

// bind sets Bound when the receipt accepts exactly the record this write
// built at a journal position after the boundary. The journal sequence is
// the store's own order; the idempotency window and the clock play no part.
func (r *AppendResult) bind() {
	r.Bound = nil
	if r.boundary == nil || r.Receipt.Pin == nil || *r.Receipt.Pin != r.expected {
		return
	}
	if r.Receipt.Outcome != recordprims.OutcomeAppended && r.Receipt.Outcome != recordprims.OutcomeRevised {
		return
	}
	if r.Receipt.Seq <= *r.boundary {
		return
	}
	pin := *r.Receipt.Pin
	r.Bound = &pin
}

// Reconcile resolves a Pending result through Stream.Reconcile on the stream
// handle the write was made on, with the write's idempotency key. When the
// store finds a receipt under the key, the result takes it and Pending is
// cleared; the observations are bound only when that receipt accepts exactly
// the record the write built after the write's boundary (as for a direct
// receipt). When the store does not find the key, the result stays Pending:
// the write may be retried with the same key, as a new write with new
// observations. A result that is not Pending is returned unchanged.
func (r AppendResult) Reconcile() (AppendResult, error) {
	if !r.Pending || r.st == nil {
		return r, nil
	}
	rc, err := r.st.Reconcile(r.key, r.attemptedAt)
	if err != nil {
		return r, err
	}
	if rc.Result != "found" {
		return r, nil
	}
	var receipt recordprims.Receipt
	if err := json.Unmarshal(rc.Receipt, &receipt); err != nil {
		return r, fmt.Errorf("%w: reconciled receipt", recordprims.ErrSchema)
	}
	r.Pending = false
	r.Receipt = receipt
	r.bind()
	return r, nil
}

// predecessorSink reads the predecessor's record frame, refusing one longer
// than a collection record can be.
type predecessorSink struct {
	pin     recordprims.Pin
	data    []byte
	read    bool
	tooLong bool
}

var errFrameTooLong = errors.New("collection: frame too long")

func (s *predecessorSink) Frame(_ context.Context, h recordprims.FrameHeader, r io.Reader) error {
	if h.Kind != recordprims.FrameKindRecord || h.Pin != s.pin {
		return nil
	}
	if h.Length < 0 || h.Length > MaxPayloadBytes+maxEnvelopeBytes {
		s.tooLong = true
		return errFrameTooLong
	}
	b, err := io.ReadAll(io.LimitReader(r, h.Length+1))
	if err != nil || int64(len(b)) != h.Length {
		return nil
	}
	s.data, s.read = b, true
	return nil
}

// readPredecessor reads pin's record through the serving path and parses its
// payload as a collection, checking the delivered bytes against pin's digest.
func readPredecessor(ctx context.Context, st *recordprims.Stream, pin recordprims.Pin) (Observation, Collection, error) {
	sink := &predecessorSink{pin: pin}
	sr, err := st.ReadServed(ctx, pin, recordprims.ClosureMetadataOnly, sink)
	obs := Observation{Index: -1, Pin: pin, Outcome: OutcomeNotServed}
	if sr.Cut != nil {
		cut := *sr.Cut
		obs.Cut = &cut
	}
	if sink.tooLong {
		return obs, Collection{}, refuse(ReasonLocalLimit, "predecessor")
	}
	if err != nil {
		return obs, Collection{}, err
	}
	if sr.Outcome != recordprims.ServedReadServed {
		return obs, Collection{}, ErrPredecessorNotServed
	}
	if !sink.read || sr.Delivery != recordprims.ReleaseReleased {
		obs.Outcome = OutcomeIncomplete
		return obs, Collection{}, ErrPredecessorNotServed
	}
	sum := sha256.Sum256(sink.data)
	if "sha256:"+hex.EncodeToString(sum[:]) != pin.Digest {
		obs.Outcome = OutcomeMemberDigestMismatch
		return obs, Collection{}, refuse(ReasonMemberDigestMismatch, "predecessor")
	}
	obs.Outcome = OutcomeVerified
	var rec struct {
		PayloadContract string          `json:"payload_contract"`
		Payload         json.RawMessage `json:"payload"`
	}
	if err := json.Unmarshal(sink.data, &rec); err != nil || rec.PayloadContract != PayloadContract || rec.Payload == nil {
		return obs, Collection{}, refuse(ReasonPredecessorNotCollection, "")
	}
	prev, err := Parse(rec.Payload)
	if err != nil {
		var e *Error
		if errors.As(err, &e) {
			return obs, Collection{}, refuse(e.Reason, "predecessor")
		}
		return obs, Collection{}, err
	}
	return obs, prev, nil
}
