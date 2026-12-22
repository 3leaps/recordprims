package collection

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"

	"github.com/3leaps/recordprims"
)

// StreamOpener returns a handle on an existing stream. It must not create the
// stream. An error wrapping recordprims.ErrStreamNotFound or
// recordprims.ErrSchema is read as "no such content stream" and reported as
// OutcomeNotServed; any other error stops the operation and is returned.
type StreamOpener func(id string) (*recordprims.Stream, error)

// ExistingStreams returns a StreamOpener over s. It opens a stream without
// creating it, trying revisioned and then single-revision mode. A
// continuation stream is opened only with its continuation settings, so a
// caller whose members sit on continuation streams supplies its own opener
// (or opens the store read-only and uses ExistingReadOnlyStreams).
func ExistingStreams(s *recordprims.Store) StreamOpener {
	return func(id string) (*recordprims.Stream, error) {
		st, err := s.OpenExistingStream(id, recordprims.ModeRevisioned)
		if errors.Is(err, recordprims.ErrSchema) {
			st, err = s.OpenExistingStream(id, recordprims.ModeSingleRevision)
		}
		return st, err
	}
}

// ReadOnlyStreamOpener returns a read-only handle on an existing stream. It
// must not create or modify the stream. An error wrapping
// recordprims.ErrStreamNotFound or recordprims.ErrSchema is read as "no such
// content stream" and reported as OutcomeNotServed; any other error stops the
// operation and is returned.
type ReadOnlyStreamOpener func(id string) (*recordprims.ReadOnlyStream, error)

// ExistingReadOnlyStreams returns a ReadOnlyStreamOpener over s (opened via
// recordprims.OpenReadOnly or recordprims.OpenSnapshot). Unlike
// ExistingStreams, ReadOnlyStore.OpenExistingStream infers stream mode and
// continuation metadata from seq=1, so ExistingReadOnlyStreams opens both plain
// and continuation streams directly without extra configuration.
func ExistingReadOnlyStreams(s *recordprims.ReadOnlyStore) ReadOnlyStreamOpener {
	return func(id string) (*recordprims.ReadOnlyStream, error) {
		return s.OpenExistingStream(id)
	}
}

// MemberOutcome is the serving-mode outcome of reading one member pin.
type MemberOutcome string

const (
	// OutcomeVerified: the member's record frame was delivered in full and
	// hashes to the pinned digest, and, when bodies were required and the
	// record has a body, the body frame was delivered in full with the
	// record's declared digest and length.
	OutcomeVerified MemberOutcome = "verified"
	// OutcomeNotServed: the serving path did not serve the pin. One outcome
	// covers a held, retired or absent revision, an absent stream, a pin whose
	// digest names no revision, a body the store cannot deliver, and a stream
	// the store refuses to evaluate. No bytes of the member are returned.
	OutcomeNotServed MemberOutcome = "not_served"
	// OutcomeMemberDigestMismatch: the delivered record bytes do not hash to
	// the pinned digest.
	OutcomeMemberDigestMismatch MemberOutcome = "member_digest_mismatch"
	// OutcomeBodyDigestMismatch: the delivered body bytes do not match the
	// digest or length the record declares.
	OutcomeBodyDigestMismatch MemberOutcome = "body_digest_mismatch"
	// OutcomeIncomplete: the read was served but not every required frame was
	// delivered in full, or the read was not made because the context ended.
	// The member is neither verified nor refuted.
	OutcomeIncomplete MemberOutcome = "incomplete"
)

func (o MemberOutcome) integrity() bool {
	return o == OutcomeMemberDigestMismatch || o == OutcomeBodyDigestMismatch
}

// ReportOutcome is the outcome of a whole report.
type ReportOutcome string

const (
	// ReportOK: every member verified.
	ReportOK ReportOutcome = "ok"
	// ReportRefuse: some member failed; Report.Reason names the outcome that
	// decides.
	ReportRefuse ReportOutcome = "refuse"
	// ReportIncomplete: no member failed, but some member is
	// OutcomeIncomplete.
	ReportIncomplete ReportOutcome = "incomplete"
)

// ClosureOutcome is what a report establishes about a complete_at_write claim.
type ClosureOutcome string

// ClosureUnproven: the report is a current read. It shows the members as they
// are served now and leaves a historical complete_at_write claim unproven.
const ClosureUnproven ClosureOutcome = "closure_unproven"

// Observation is one serving-mode observation of one member pin.
type Observation struct {
	// Index is the member's position in the collection.
	Index   int             `json:"index"`
	Pin     recordprims.Pin `json:"pin"`
	Outcome MemberOutcome   `json:"outcome"`
	// Cut is the actual decision cut at which this member was observed on
	// Pin.Stream (shared across members on that stream when a metadata-only
	// batch succeeds, or per-read otherwise). It is nil when no read was made
	// or the store established no cut.
	Cut *uint64 `json:"cut,omitempty"`
}

// StreamCuts lists the actual decision cut of every read made on one stream,
// in read order. A successful metadata-only batch produces one cut for the
// stream; fallback and Bodies: true reads record one cut per member read. Cuts
// on different streams are in unrelated sequence spaces.
type StreamCuts struct {
	Stream string   `json:"stream"`
	Cuts   []uint64 `json:"cuts"`
}

// Report is a serving-mode observation of a collection's members: what the
// serving path delivered for each pin, and at which cut. It carries no member
// bytes.
type Report struct {
	Outcome ReportOutcome `json:"outcome"`
	// Reason is set when Outcome is ReportRefuse. An integrity outcome
	// (member_digest_mismatch, body_digest_mismatch) takes precedence over
	// not_served whatever the member order; among integrity outcomes the
	// first member decides.
	Reason MemberOutcome `json:"reason,omitempty"`
	// Members has one observation per member, in stored order.
	Members []Observation `json:"members"`
	// Cuts has one entry per stream read, in the order streams were first
	// read.
	Cuts []StreamCuts `json:"cuts"`
	// Bodies reports whether body bytes were required.
	Bodies bool `json:"bodies"`
	// Closure is ClosureUnproven when the collection claims
	// complete_at_write, and empty otherwise.
	Closure ClosureOutcome `json:"closure,omitempty"`
}

// VerifyOptions configure Verify.
type VerifyOptions struct {
	// Bodies requires every body-backed member's body bytes. Each member is
	// read with full_content and its body frame is read to the end and
	// checked against the digest and length the record declares, even though
	// a metadata-only read would serve the record. Without Bodies a member is
	// read metadata-only and verified on its record bytes alone.
	Bodies bool
}

// Verify reads every member of c through the serving path and reports the
// outcome of each. It is a current read: it establishes nothing about the
// members at any other time.
//
// When opts.Bodies is false (metadata-only), members on the same stream are
// verified together in one Release(PurposeServe) batch when every member on
// that stream is served, yielding one actual decision cut per stream; on a
// stream- or member-level refusal, speculative batch state is discarded and
// Verify falls back to per-pin Stream.ReadServed calls with actual per-read
// cuts. When opts.Bodies is true, members are verified per-pin through
// Stream.ReadServed so peak body memory and lock holds remain bounded.
//
// A pin the serving path does not serve is OutcomeNotServed, whatever the
// reason; Verify returns no member bytes, and a digest mismatch is reported
// only over bytes the serving path delivered. Opacity applies to the reported
// result, not constant execution timing.
//
// c must be a valid collection. When ctx ends, the members not yet read are
// OutcomeIncomplete and Verify returns the report with ctx's error. Any other
// error is a store failure.
func Verify(ctx context.Context, open StreamOpener, c Collection, opts VerifyOptions) (Report, error) {
	if _, err := c.Payload(); err != nil {
		return Report{}, err
	}
	return verify(ctx, servedOpener(open), c, opts.Bodies)
}

// VerifyReadOnly verifies c through a read-only or snapshot store handle
// (recordprims.OpenReadOnly or recordprims.OpenSnapshot) with the same
// serving-mode, batching, and opacity rules as Verify.
func VerifyReadOnly(ctx context.Context, open ReadOnlyStreamOpener, c Collection, opts VerifyOptions) (Report, error) {
	if _, err := c.Payload(); err != nil {
		return Report{}, err
	}
	return verify(ctx, readOnlyServedOpener(open), c, opts.Bodies)
}

// servedReader is the per-pin store operation verification uses.
type servedReader interface {
	ReadServed(ctx context.Context, pin recordprims.Pin, closure recordprims.UseClosure, sink recordprims.ReleaseSink) (recordprims.ServedRead, error)
}

// batchServedReader is implemented by *recordprims.Stream and
// *recordprims.ReadOnlyStream to evaluate multiple pins on one stream at a
// single cut.
type batchServedReader interface {
	servedReader
	Release(ctx context.Context, req recordprims.UseRequest, sink recordprims.ReleaseSink) (recordprims.ReleaseResult, error)
}

type openReader func(id string) (servedReader, error)

func servedOpener(open StreamOpener) openReader {
	return func(id string) (servedReader, error) {
		st, err := open(id)
		if err != nil {
			return nil, err
		}
		if st == nil {
			return nil, recordprims.ErrStreamNotFound
		}
		return st, nil
	}
}

func readOnlyServedOpener(open ReadOnlyStreamOpener) openReader {
	return func(id string) (servedReader, error) {
		st, err := open(id)
		if err != nil {
			return nil, err
		}
		if st == nil {
			return nil, recordprims.ErrStreamNotFound
		}
		return st, nil
	}
}

// testHookFrame, when set by a test, runs after each frame the member sink
// reads.
var testHookFrame func(recordprims.FrameHeader)

// testHookBeforeFallback, when set by a test, runs after a batched Release
// refuses and before per-pin fallback ReadServed calls start for that stream.
var testHookBeforeFallback func(stream string)

// testHookAfterFallbackRead, when set by a test, runs after each per-pin
// fallback ReadServed completes (outside the store lock).
var testHookAfterFallbackRead func(stream string, idx int)

func newReport(c Collection, bodies bool) Report {
	rep := Report{Members: make([]Observation, len(c.Members)), Bodies: bodies, Cuts: []StreamCuts{}}
	if c.ClosureClaim == ClosureCompleteAtWrite {
		rep.Closure = ClosureUnproven
	}
	for i, m := range c.Members {
		rep.Members[i] = Observation{Index: i, Pin: m.Pin, Outcome: OutcomeIncomplete}
	}
	return rep
}

func appendCut(rep *Report, cutIndex map[string]int, stream string, cut uint64) {
	j, seen := cutIndex[stream]
	if !seen {
		j = len(rep.Cuts)
		cutIndex[stream] = j
		rep.Cuts = append(rep.Cuts, StreamCuts{Stream: stream})
	}
	rep.Cuts[j].Cuts = append(rep.Cuts[j].Cuts, cut)
}

func verify(ctx context.Context, open openReader, c Collection, bodies bool) (Report, error) {
	if bodies {
		return verifyPerPin(ctx, open, c, true)
	}
	return verifyBatchedMetadata(ctx, open, c)
}

func verifyPerPin(ctx context.Context, open openReader, c Collection, bodies bool) (Report, error) {
	rep := newReport(c, bodies)
	readers := map[string]servedReader{}
	cutIndex := map[string]int{}
	closure := recordprims.ClosureMetadataOnly
	if bodies {
		closure = recordprims.ClosureFullContent
	}
	var stop error
	for i, m := range c.Members {
		if err := ctx.Err(); err != nil {
			stop = err
			break
		}
		r, ok := readers[m.Pin.Stream]
		if !ok {
			var err error
			r, err = open(m.Pin.Stream)
			if err != nil {
				if !errors.Is(err, recordprims.ErrStreamNotFound) && !errors.Is(err, recordprims.ErrSchema) {
					rep.finish()
					return rep, err
				}
				r = nil
			}
			readers[m.Pin.Stream] = r
		}
		if r == nil {
			rep.Members[i].Outcome = OutcomeNotServed
			continue
		}
		sErr, hardErr := readMemberPerPin(ctx, r, &rep, cutIndex, i, m.Pin, closure, bodies)
		if hardErr != nil {
			rep.finish()
			return rep, hardErr
		}
		if sErr != nil {
			stop = sErr
			break
		}
	}
	if stop == nil {
		stop = ctx.Err()
	}
	rep.finish()
	return rep, stop
}

func readMemberPerPin(
	ctx context.Context,
	r servedReader,
	rep *Report,
	cutIndex map[string]int,
	idx int,
	pin recordprims.Pin,
	closure recordprims.UseClosure,
	bodies bool,
) (stopErr error, hardErr error) {
	sink := &memberSink{pin: pin, bodies: bodies}
	sr, err := r.ReadServed(ctx, pin, closure, sink)
	if sr.Cut != nil {
		cut := *sr.Cut
		rep.Members[idx].Cut = &cut
		appendCut(rep, cutIndex, pin.Stream, cut)
	}
	if err != nil && !errors.Is(err, recordprims.ErrSink) {
		if cerr := ctx.Err(); cerr != nil {
			if sr.Outcome != "" {
				rep.Members[idx].Outcome = classify(sr, sink, bodies)
			}
			return cerr, nil
		}
		return nil, err
	}
	rep.Members[idx].Outcome = classify(sr, sink, bodies)
	return nil, nil
}

type streamBatch struct {
	stream   string
	indices  []int
	distinct []recordprims.Pin
}

func groupByStream(c Collection) []streamBatch {
	var groups []streamBatch
	byStream := map[string]int{}
	seenPins := map[recordprims.Pin]struct{}{}
	for i, m := range c.Members {
		gi, ok := byStream[m.Pin.Stream]
		if !ok {
			gi = len(groups)
			byStream[m.Pin.Stream] = gi
			groups = append(groups, streamBatch{stream: m.Pin.Stream})
		}
		groups[gi].indices = append(groups[gi].indices, i)
		if _, dup := seenPins[m.Pin]; !dup {
			seenPins[m.Pin] = struct{}{}
			groups[gi].distinct = append(groups[gi].distinct, m.Pin)
		}
	}
	return groups
}

// knownServeRefusal reports whether reason is one of the five serve refusal
// reasons mapped by recordprims.Stream.ReadServed (three member-level reasons
// plus two stream-wide reasons). Any other refusal reason is treated as an
// error matching ReadServed.
func knownServeRefusal(reason string) bool {
	switch reason {
	case "protected_use", "target_not_found", "body_closure",
		"protection_unavailable", "restrictions_pending":
		return true
	default:
		return false
	}
}

func verifyBatchedMetadata(ctx context.Context, open openReader, c Collection) (Report, error) {
	rep := newReport(c, false)
	cutIndex := map[string]int{}
	groups := groupByStream(c)

	var stop error
	for _, g := range groups {
		if err := ctx.Err(); err != nil {
			stop = err
			break
		}
		r, err := open(g.stream)
		if err != nil {
			if !errors.Is(err, recordprims.ErrStreamNotFound) && !errors.Is(err, recordprims.ErrSchema) {
				rep.finish()
				return rep, err
			}
			for _, idx := range g.indices {
				rep.Members[idx].Outcome = OutcomeNotServed
			}
			continue
		}

		// Use per-pin ReadServed directly for a single-member stream or when
		// the reader does not support batched Release.
		br, canBatch := r.(batchServedReader)
		if len(g.indices) <= 1 || !canBatch {
			for _, idx := range g.indices {
				if cerr := ctx.Err(); cerr != nil {
					stop = cerr
					break
				}
				sErr, hardErr := readMemberPerPin(ctx, r, &rep, cutIndex, idx, c.Members[idx].Pin, recordprims.ClosureMetadataOnly, false)
				if hardErr != nil {
					rep.finish()
					return rep, hardErr
				}
				if sErr != nil {
					stop = sErr
					break
				}
				if testHookAfterFallbackRead != nil {
					testHookAfterFallbackRead(g.stream, idx)
				}
			}
			if stop != nil {
				break
			}
			continue
		}

		sink := newBatchMemberSink(g.distinct)
		res, rerr := br.Release(ctx, recordprims.UseRequest{
			Purpose:   recordprims.PurposeServe,
			Selection: g.distinct,
			Closure:   recordprims.ClosureMetadataOnly,
		}, sink)

		if rerr != nil && !errors.Is(rerr, recordprims.ErrSink) {
			if cerr := ctx.Err(); cerr != nil {
				if res.Outcome != "" && res.Outcome != recordprims.ReleaseRefused {
					applyBatchDelivery(&rep, cutIndex, g, c, res, sink)
				}
				stop = cerr
				break
			}
			rep.finish()
			return rep, rerr
		}

		if res.Outcome == recordprims.ReleaseRefused {
			// Discard speculative batch state; never expose RefusalReason,
			// counts, or Omitted. Fall back to per-pin ReadServed only on the
			// five known serve refusal reasons (preserving noCut -> Cut: nil
			// for protection_unavailable).
			if !knownServeRefusal(res.RefusalReason) {
				rep.finish()
				return rep, fmt.Errorf("recordprims: unexpected serve refusal %q", res.RefusalReason)
			}
			if testHookBeforeFallback != nil {
				testHookBeforeFallback(g.stream)
			}
			for _, idx := range g.indices {
				if cerr := ctx.Err(); cerr != nil {
					stop = cerr
					break
				}
				sErr, hardErr := readMemberPerPin(ctx, r, &rep, cutIndex, idx, c.Members[idx].Pin, recordprims.ClosureMetadataOnly, false)
				if hardErr != nil {
					rep.finish()
					return rep, hardErr
				}
				if sErr != nil {
					stop = sErr
					break
				}
				if testHookAfterFallbackRead != nil {
					testHookAfterFallbackRead(g.stream, idx)
				}
			}
			if stop != nil {
				break
			}
			continue
		}

		// ReleaseReleased, ReleasePartial, or ReleaseUncertain: never retry
		// partial or uncertain delivery as a member denial.
		applyBatchDelivery(&rep, cutIndex, g, c, res, sink)
		if cerr := ctx.Err(); cerr != nil {
			stop = cerr
			break
		}
	}
	if stop == nil {
		stop = ctx.Err()
	}
	rep.finish()
	return rep, stop
}

func applyBatchDelivery(
	rep *Report,
	cutIndex map[string]int,
	g streamBatch,
	c Collection,
	res recordprims.ReleaseResult,
	sink *batchMemberSink,
) {
	cut := res.Cut
	appendCut(rep, cutIndex, g.stream, cut)

	allComplete := res.Outcome == recordprims.ReleaseReleased &&
		res.FramesCompleted == len(g.distinct) &&
		len(sink.records) == len(g.distinct) &&
		!sink.unexpectedDuplicate
	if allComplete {
		for _, p := range g.distinct {
			fc, ok := sink.records[p]
			if !ok || !fc.seen || !fc.complete {
				allComplete = false
				break
			}
		}
	}

	for _, idx := range g.indices {
		mc := cut
		rep.Members[idx].Cut = &mc
		pin := c.Members[idx].Pin
		fc, ok := sink.records[pin]
		if !ok || !fc.seen || !fc.complete {
			rep.Members[idx].Outcome = OutcomeIncomplete
			continue
		}
		if fc.digest != pin.Digest {
			rep.Members[idx].Outcome = OutcomeMemberDigestMismatch
			continue
		}
		if !allComplete {
			rep.Members[idx].Outcome = OutcomeIncomplete
			continue
		}
		rep.Members[idx].Outcome = OutcomeVerified
	}
}

type batchMemberSink struct {
	wanted              map[recordprims.Pin]struct{}
	records             map[recordprims.Pin]frameCheck
	unexpectedDuplicate bool
}

func newBatchMemberSink(pins []recordprims.Pin) *batchMemberSink {
	wanted := make(map[recordprims.Pin]struct{}, len(pins))
	for _, p := range pins {
		wanted[p] = struct{}{}
	}
	return &batchMemberSink{
		wanted:  wanted,
		records: make(map[recordprims.Pin]frameCheck, len(pins)),
	}
}

func (s *batchMemberSink) Frame(_ context.Context, h recordprims.FrameHeader, r io.Reader) error {
	if h.Kind != recordprims.FrameKindRecord {
		return nil
	}
	if _, ok := s.wanted[h.Pin]; !ok {
		return nil
	}
	if _, dup := s.records[h.Pin]; dup {
		s.unexpectedDuplicate = true
		return nil
	}
	sum := sha256.New()
	n, err := io.Copy(sum, r)
	if err != nil {
		return nil
	}
	s.records[h.Pin] = check(sum, n, h.Length)
	if testHookFrame != nil {
		testHookFrame(h)
	}
	return nil
}

// finish sets the report outcome from the member outcomes: integrity first,
// then not_served, then incomplete.
func (r *Report) finish() {
	r.Outcome, r.Reason = ReportOK, ""
	notServed, incomplete := false, false
	for _, m := range r.Members {
		switch {
		case m.Outcome.integrity():
			r.Outcome, r.Reason = ReportRefuse, m.Outcome
			return
		case m.Outcome == OutcomeNotServed:
			notServed = true
		case m.Outcome == OutcomeIncomplete:
			incomplete = true
		}
	}
	switch {
	case notServed:
		r.Outcome, r.Reason = ReportRefuse, OutcomeNotServed
	case incomplete:
		r.Outcome = ReportIncomplete
	}
}

// frameCheck is what the sink saw of one frame: the bytes it read, their
// digest, and whether it read the whole frame the header announced.
type frameCheck struct {
	seen     bool
	complete bool
	length   int64
	digest   string
}

// memberSink reads the frames of one served member. It hashes the record
// frame and, when bodies are required, keeps the record bytes to learn the
// declared body, and hashes the body frame. It keeps no body bytes.
type memberSink struct {
	pin    recordprims.Pin
	bodies bool

	record   frameCheck
	recBytes []byte
	body     frameCheck
}

func (s *memberSink) Frame(_ context.Context, h recordprims.FrameHeader, r io.Reader) error {
	if h.Pin != s.pin {
		return nil
	}
	var fc frameCheck
	var keep []byte
	sum := sha256.New()
	switch h.Kind {
	case recordprims.FrameKindRecord:
		if s.bodies {
			b, err := io.ReadAll(r)
			if err != nil {
				return nil
			}
			sum.Write(b)
			keep = b
			fc = check(sum, int64(len(b)), h.Length)
		} else {
			n, err := io.Copy(sum, r)
			if err != nil {
				return nil
			}
			fc = check(sum, n, h.Length)
		}
		s.record, s.recBytes = fc, keep
	case recordprims.FrameKindBody:
		n, err := io.Copy(sum, r)
		if err != nil {
			return nil
		}
		s.body = check(sum, n, h.Length)
	}
	if testHookFrame != nil {
		testHookFrame(h)
	}
	return nil
}

func check(sum hash.Hash, n, announced int64) frameCheck {
	return frameCheck{seen: true, complete: n == announced, length: n, digest: "sha256:" + hex.EncodeToString(sum.Sum(nil))}
}

type declaredBody struct {
	Digest string `json:"digest"`
	Length int64  `json:"length"`
}

// classify turns one served read and what its sink saw into an outcome.
// Integrity is judged only over frames the sink read in full; anything short
// of every required frame in full is incomplete.
func classify(sr recordprims.ServedRead, s *memberSink, bodies bool) MemberOutcome {
	if sr.Outcome != recordprims.ServedReadServed {
		return OutcomeNotServed
	}
	if !s.record.seen || !s.record.complete {
		return OutcomeIncomplete
	}
	if s.record.digest != s.pin.Digest {
		return OutcomeMemberDigestMismatch
	}
	if bodies {
		var rec struct {
			Body *declaredBody `json:"body"`
		}
		if err := json.Unmarshal(s.recBytes, &rec); err != nil {
			return OutcomeIncomplete
		}
		if rec.Body != nil {
			if !s.body.seen || !s.body.complete {
				return OutcomeIncomplete
			}
			if s.body.digest != rec.Body.Digest || s.body.length != rec.Body.Length {
				return OutcomeBodyDigestMismatch
			}
		}
	}
	if sr.Delivery != recordprims.ReleaseReleased || sr.FramesCompleted != sr.Frames {
		return OutcomeIncomplete
	}
	return OutcomeVerified
}

// EventRef names one journal event by revision, as a coverage check supplies
// it.
type EventRef struct {
	Stream   string `json:"stream"`
	RecordID string `json:"record_id"`
	Revision uint64 `json:"revision"`
}

// CoverageOutcome is the result of CheckCoverage.
type CoverageOutcome string

const (
	// CoverageIncomplete: a supplied event is not among the members.
	CoverageIncomplete CoverageOutcome = "coverage_incomplete"
	// CoverageUnproven: every supplied event is among the members, but a
	// collection states selected membership only and never proves complete
	// stream coverage.
	CoverageUnproven CoverageOutcome = "coverage_unproven"
)

// CheckCoverage compares c's members with supplied journal events, matching
// on stream, record_id and revision. It never reports complete coverage.
func CheckCoverage(c Collection, events []EventRef) CoverageOutcome {
	in := make(map[EventRef]struct{}, len(c.Members))
	for _, m := range c.Members {
		in[EventRef{Stream: m.Pin.Stream, RecordID: m.Pin.RecordID, Revision: m.Pin.Revision}] = struct{}{}
	}
	for _, e := range events {
		if _, ok := in[e]; !ok {
			return CoverageIncomplete
		}
	}
	return CoverageUnproven
}
