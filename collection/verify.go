package collection

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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
// caller whose members sit on continuation streams supplies its own opener.
func ExistingStreams(s *recordprims.Store) StreamOpener {
	return func(id string) (*recordprims.Stream, error) {
		st, err := s.OpenExistingStream(id, recordprims.ModeRevisioned)
		if errors.Is(err, recordprims.ErrSchema) {
			st, err = s.OpenExistingStream(id, recordprims.ModeSingleRevision)
		}
		return st, err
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

// Observation is one read of one member pin.
type Observation struct {
	// Index is the member's position in the collection.
	Index   int             `json:"index"`
	Pin     recordprims.Pin `json:"pin"`
	Outcome MemberOutcome   `json:"outcome"`
	// Cut is the decision cut of this read on Pin.Stream. It is nil when no
	// read was made or the store established no cut.
	Cut *uint64 `json:"cut,omitempty"`
}

// StreamCuts lists the decision cut of every read made on one stream, in read
// order. A stream read more than once has more than one cut; cuts on
// different streams are in unrelated sequence spaces.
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

// Verify reads every member of c through the serving path (Stream.ReadServed),
// one read per member, each at its own decision cut, and reports the outcome
// of each. It is a current read: it establishes nothing about the members at
// any other time.
//
// A pin the serving path does not serve is OutcomeNotServed, whatever the
// reason; Verify returns no member bytes, and a digest mismatch is reported
// only over bytes the serving path delivered.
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

// servedReader is the one store operation verification uses.
type servedReader interface {
	ReadServed(ctx context.Context, pin recordprims.Pin, closure recordprims.UseClosure, sink recordprims.ReleaseSink) (recordprims.ServedRead, error)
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

// testHookFrame, when set by a test, runs after each frame the member sink
// reads.
var testHookFrame func(recordprims.FrameHeader)

func verify(ctx context.Context, open openReader, c Collection, bodies bool) (Report, error) {
	rep := Report{Members: make([]Observation, len(c.Members)), Bodies: bodies, Cuts: []StreamCuts{}}
	if c.ClosureClaim == ClosureCompleteAtWrite {
		rep.Closure = ClosureUnproven
	}
	for i, m := range c.Members {
		rep.Members[i] = Observation{Index: i, Pin: m.Pin, Outcome: OutcomeIncomplete}
	}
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
		sink := &memberSink{pin: m.Pin, bodies: bodies}
		sr, err := r.ReadServed(ctx, m.Pin, closure, sink)
		if sr.Cut != nil {
			cut := *sr.Cut
			rep.Members[i].Cut = &cut
			j, seen := cutIndex[m.Pin.Stream]
			if !seen {
				j = len(rep.Cuts)
				cutIndex[m.Pin.Stream] = j
				rep.Cuts = append(rep.Cuts, StreamCuts{Stream: m.Pin.Stream})
			}
			rep.Cuts[j].Cuts = append(rep.Cuts[j].Cuts, cut)
		}
		if err != nil && !errors.Is(err, recordprims.ErrSink) {
			if cerr := ctx.Err(); cerr != nil {
				if sr.Outcome != "" {
					rep.Members[i].Outcome = classify(sr, sink, bodies)
				}
				stop = cerr
				break
			}
			rep.finish()
			return rep, err
		}
		rep.Members[i].Outcome = classify(sr, sink, bodies)
	}
	if stop == nil {
		stop = ctx.Err()
	}
	rep.finish()
	return rep, stop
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
