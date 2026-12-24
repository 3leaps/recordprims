package recordprims

import (
	"context"
	"fmt"
	"regexp"
	"strconv"

	"github.com/3leaps/recordprims/internal/canon"
	"github.com/3leaps/recordprims/internal/journal"
	"github.com/3leaps/recordprims/internal/wire"
)

const (
	// StreamPrefixVersion is the schema version ("v": 1) carried by portable
	// JSON encodings of StreamPrefix.
	StreamPrefixVersion = 1

	durableRecordV1Capability = "contract: durable-record/v1"
	maxStreamPrefixJSONBytes  = 4096
)

var (
	rePrefixStoreID    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	rePrefixCapability = regexp.MustCompile(`^contract: [a-z0-9][a-z0-9._-]{0,63}/v[0-9]{1,4}$`)
	rePrefixIntToken   = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
)

// StreamPrefix identifies a complete committed prefix of one durable-record/v1
// stream journal by logical store identifier, contract capability, stream ID,
// final complete-group sequence number, and RFC 8785 JCS SHA-256 cut digest
// over all journal entries 1..CutSeq.
type StreamPrefix struct {
	Store      string `json:"store"`
	Capability string `json:"capability"`
	Stream     string `json:"stream"`
	CutSeq     uint64 `json:"cut_seq"`
	CutDigest  string `json:"cut_digest"`
}

// PrefixBasis records whether a PrefixVerification was evaluated by replaying
// journal bytes ("recomputed") or from verified detached seal and reclamation
// metadata after predecessor reclamation ("recorded_seal").
type PrefixBasis string

const (
	PrefixBasisRecomputed   PrefixBasis = "recomputed"
	PrefixBasisRecordedSeal PrefixBasis = "recorded_seal"
)

// PrefixOutcome classifies the result of verifying a well-formed StreamPrefix
// against a stream or store.
type PrefixOutcome string

const (
	PrefixExact                PrefixOutcome = "exact"
	PrefixExtended             PrefixOutcome = "extended"
	PrefixDigestMismatch       PrefixOutcome = "digest_mismatch"
	PrefixBeyondTip            PrefixOutcome = "beyond_tip"
	PrefixIncompleteGroup      PrefixOutcome = "incomplete_group"
	PrefixIdentityMismatch     PrefixOutcome = "identity_mismatch"
	PrefixReclaimedUnavailable PrefixOutcome = "reclaimed_unavailable"
)

// PrefixVerification is returned by Stream.VerifyPrefix,
// ReadOnlyStream.VerifyPrefix, Store.VerifyStreamPrefix, and
// ReadOnlyStore.VerifyStreamPrefix.
//
// Observed carries the stream's live current tip in the same locked read view
// when Basis is PrefixBasisRecomputed and Outcome is not
// PrefixIdentityMismatch. SealedFinal carries the verified final sealed cut
// when Basis is PrefixBasisRecordedSeal and Outcome is not
// PrefixIdentityMismatch.
type PrefixVerification struct {
	Outcome     PrefixOutcome `json:"outcome"`
	Basis       PrefixBasis   `json:"basis"`
	Expected    StreamPrefix  `json:"expected"`
	Observed    *StreamPrefix `json:"observed,omitempty"`
	SealedFinal *StreamPrefix `json:"sealed_final,omitempty"`
}

func validateStreamPrefix(p StreamPrefix) error {
	if !rePrefixStoreID.MatchString(p.Store) {
		return fmt.Errorf("%w: invalid stream prefix store", ErrSchema)
	}
	if len(p.Capability) > 128 || !rePrefixCapability.MatchString(p.Capability) {
		return fmt.Errorf("%w: invalid stream prefix capability", ErrSchema)
	}
	if !reStream.MatchString(p.Stream) {
		return fmt.Errorf("%w: invalid stream prefix stream", ErrSchema)
	}
	if p.CutSeq < 1 || p.CutSeq > maxSafeInteger {
		return fmt.Errorf("%w: stream prefix cut_seq out of range", ErrSchema)
	}
	if !reDigest.MatchString(p.CutDigest) {
		return fmt.Errorf("%w: invalid stream prefix cut_digest", ErrSchema)
	}
	return nil
}

// FormatStreamPrefixJSON validates p and formats it as canonical RFC 8785 JCS
// JSON carrying explicit version "v": 1.
func FormatStreamPrefixJSON(p StreamPrefix) ([]byte, error) {
	if err := validateStreamPrefix(p); err != nil {
		return nil, err
	}
	seqTok := strconv.FormatUint(p.CutSeq, 10)
	node := &wire.Node{
		Kind: wire.Object,
		Fields: []wire.Member{
			{Name: "v", Value: &wire.Node{Kind: wire.Number, Token: "1", IsInt: true, Int: StreamPrefixVersion}},
			{Name: "store", Value: &wire.Node{Kind: wire.String, Str: p.Store}},
			{Name: "capability", Value: &wire.Node{Kind: wire.String, Str: p.Capability}},
			{Name: "stream", Value: &wire.Node{Kind: wire.String, Str: p.Stream}},
			{Name: "cut_seq", Value: &wire.Node{Kind: wire.Number, Token: seqTok, IsInt: true, Int: int64(p.CutSeq)}},
			{Name: "cut_digest", Value: &wire.Node{Kind: wire.String, Str: p.CutDigest}},
		},
	}
	b, err := canon.Canonicalize(wire.Encode(node))
	if err != nil {
		return nil, fmt.Errorf("%w: canonicalize stream prefix", ErrSchema)
	}
	return b, nil
}

// ParseStreamPrefixJSON parses a portable "v": 1 JSON representation of a
// StreamPrefix using strict wire-reader rules: duplicate member names, unknown
// or missing fields, null values, trailing tokens, fractional or exponent
// numbers, out-of-range cut_seq values, and non-canonical digests are refused
// with ErrSchema.
func ParseStreamPrefixJSON(raw []byte) (StreamPrefix, error) {
	if len(raw) == 0 || len(raw) > maxStreamPrefixJSONBytes {
		return StreamPrefix{}, fmt.Errorf("%w: invalid stream prefix json length", ErrSchema)
	}
	node, err := wire.ParseJSON(raw)
	if err != nil {
		return StreamPrefix{}, fmt.Errorf("%w: invalid stream prefix json: %s", ErrSchema, rejectReason(err))
	}
	if node.Kind != wire.Object || len(node.Fields) != 6 {
		return StreamPrefix{}, fmt.Errorf("%w: stream prefix json must be a 6-field object", ErrSchema)
	}
	vNode := node.Get("v")
	if vNode == nil || vNode.Kind != wire.Number || vNode.Token != "1" {
		return StreamPrefix{}, fmt.Errorf("%w: unsupported or invalid stream prefix version", ErrSchema)
	}
	storeNode := node.Get("store")
	capNode := node.Get("capability")
	streamNode := node.Get("stream")
	seqNode := node.Get("cut_seq")
	digNode := node.Get("cut_digest")
	if storeNode == nil || storeNode.Kind != wire.String ||
		capNode == nil || capNode.Kind != wire.String ||
		streamNode == nil || streamNode.Kind != wire.String ||
		seqNode == nil || seqNode.Kind != wire.Number || !rePrefixIntToken.MatchString(seqNode.Token) ||
		digNode == nil || digNode.Kind != wire.String {
		return StreamPrefix{}, fmt.Errorf("%w: invalid stream prefix field types", ErrSchema)
	}
	cutSeq, err := strconv.ParseUint(seqNode.Token, 10, 64)
	if err != nil || cutSeq < 1 || cutSeq > maxSafeInteger {
		return StreamPrefix{}, fmt.Errorf("%w: stream prefix cut_seq out of range", ErrSchema)
	}
	out := StreamPrefix{
		Store:      storeNode.Str,
		Capability: capNode.Str,
		Stream:     streamNode.Str,
		CutSeq:     cutSeq,
		CutDigest:  digNode.Str,
	}
	if err := validateStreamPrefix(out); err != nil {
		return StreamPrefix{}, err
	}
	return out, nil
}

// MarshalJSON implements json.Marshaler using FormatStreamPrefixJSON.
func (p StreamPrefix) MarshalJSON() ([]byte, error) {
	return FormatStreamPrefixJSON(p)
}

// UnmarshalJSON implements json.Unmarshaler using ParseStreamPrefixJSON.
func (p *StreamPrefix) UnmarshalJSON(raw []byte) error {
	parsed, err := ParseStreamPrefixJSON(raw)
	if err != nil {
		return err
	}
	*p = parsed
	return nil
}

// CurrentPrefix returns the validated current tip prefix of st without
// modifying any store or index bytes.
func (st *Stream) CurrentPrefix(ctx context.Context) (StreamPrefix, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return StreamPrefix{}, err
	}
	if err := st.store.checkReentry(); err != nil {
		return StreamPrefix{}, err
	}
	if st.store.isClosed() {
		return StreamPrefix{}, ErrClosed
	}
	var out StreamPrefix
	err := st.store.withLockNoCreate(func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		rep, err := st.store.replayStreamMode(st.id, false)
		if err != nil {
			return err
		}
		tip, err := st.store.tipPrefixFromReplayed(st.id, rep)
		if err != nil {
			return err
		}
		out = tip
		return nil
	})
	return out, err
}

// VerifyPrefix validates expected and compares it against st in a single
// locked read view, returning both the verification outcome and the observed
// live tip (except on PrefixIdentityMismatch) without modifying the store.
func (st *Stream) VerifyPrefix(ctx context.Context, expected StreamPrefix) (PrefixVerification, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return PrefixVerification{}, err
	}
	if err := st.store.checkReentry(); err != nil {
		return PrefixVerification{}, err
	}
	if err := validateStreamPrefix(expected); err != nil {
		return PrefixVerification{}, err
	}
	if st.store.isClosed() {
		return PrefixVerification{}, ErrClosed
	}
	var out PrefixVerification
	err := st.store.withLockNoCreate(func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		rep, err := st.store.replayStreamMode(st.id, false)
		if err != nil {
			return err
		}
		v, err := st.store.evaluateRecomputedPrefix(st.id, rep, expected)
		if err != nil {
			return err
		}
		out = v
		return nil
	})
	return out, err
}

// VerifyStreamPrefix verifies expected against the stream named in
// expected.Stream on s without creating or modifying any store files.
//
// Unlike stream-handle VerifyPrefix, VerifyStreamPrefix can also verify a
// reclaimed predecessor stream (whose raw journal has been removed after
// Store.ReclaimSealedAncestor) against its verified detached stream-seal.json
// and reclaimed.json metadata (reporting Basis PrefixBasisRecordedSeal).
func (s *Store) VerifyStreamPrefix(ctx context.Context, expected StreamPrefix) (PrefixVerification, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return PrefixVerification{}, err
	}
	if err := s.checkReentry(); err != nil {
		return PrefixVerification{}, err
	}
	if err := validateStreamPrefix(expected); err != nil {
		return PrefixVerification{}, err
	}
	if s.isClosed() {
		return PrefixVerification{}, ErrClosed
	}
	if expected.Stream == s.profile.Runtime.BodyRemovalStream {
		return PrefixVerification{}, fmt.Errorf("%w: %s is the designated body-removal stream", ErrSchema, expected.Stream)
	}
	var out PrefixVerification
	err := s.withLockNoCreate(func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		identityMatch := expected.Store == s.meta.StoreID && expected.Capability == durableRecordV1Capability
		sdir := streamDir(expected.Stream)
		exists, err := s.dirExists(sdir)
		if err != nil {
			return err
		}
		if !exists {
			if !identityMatch {
				out = PrefixVerification{
					Outcome:  PrefixIdentityMismatch,
					Basis:    PrefixBasisRecomputed,
					Expected: expected,
				}
				return nil
			}
			return ErrStreamNotFound
		}
		if sealed, err := s.exists(sdir + "/SEALED"); err != nil {
			return err
		} else if sealed {
			return ErrStreamSealed
		}
		if reclaimed, err := s.exists(sdir + "/reclaimed.json"); err != nil {
			return err
		} else if reclaimed {
			summary, ok := s.verifyReclaimedPredecessorDir(expected.Stream, map[string]bool{})
			if !ok {
				return &ErrJournalInvalid{Reason: journal.ReasonContinuation}
			}
			seal, ok := s.loadAndVerifySealDoc(expected.Stream)
			if !ok {
				return &ErrJournalInvalid{Reason: journal.ReasonContinuation}
			}
			if !identityMatch {
				out = PrefixVerification{
					Outcome:  PrefixIdentityMismatch,
					Basis:    PrefixBasisRecordedSeal,
					Expected: expected,
				}
				return nil
			}
			sealedFinal := &StreamPrefix{
				Store:      s.meta.StoreID,
				Capability: durableRecordV1Capability,
				Stream:     expected.Stream,
				CutSeq:     seal.CutSeq,
				CutDigest:  seal.CutDigest,
			}
			var outcome PrefixOutcome
			switch {
			case expected.CutSeq > seal.CutSeq:
				outcome = PrefixBeyondTip
			default:
				if ci, ok := summary.CutAt(int64(expected.CutSeq)); ok {
					if ci.CutDigest != expected.CutDigest {
						outcome = PrefixDigestMismatch
					} else if expected.CutSeq == seal.CutSeq {
						outcome = PrefixExact
					} else {
						outcome = PrefixExtended
					}
				} else {
					outcome = PrefixReclaimedUnavailable
				}
			}
			out = PrefixVerification{
				Outcome:     outcome,
				Basis:       PrefixBasisRecordedSeal,
				Expected:    expected,
				SealedFinal: sealedFinal,
			}
			return nil
		}

		rep, err := s.replayStreamMode(expected.Stream, false)
		if err != nil {
			return err
		}
		v, err := s.evaluateRecomputedPrefix(expected.Stream, rep, expected)
		if err != nil {
			return err
		}
		out = v
		return nil
	})
	return out, err
}

func (s *Store) tipPrefixFromReplayed(streamID string, rep *replayedStream) (StreamPrefix, error) {
	if rep.lastSeq < 1 || !rep.st.IsCompleteCut(rep.lastSeq) {
		return StreamPrefix{}, &ErrJournalInvalid{Reason: journal.ReasonGroup}
	}
	dig, err := rep.st.CutDigest(rep.lastSeq)
	if err != nil {
		return StreamPrefix{}, &ErrJournalInvalid{Reason: rejectReason(err)}
	}
	return StreamPrefix{
		Store:      s.meta.StoreID,
		Capability: durableRecordV1Capability,
		Stream:     streamID,
		CutSeq:     uint64(rep.lastSeq),
		CutDigest:  dig,
	}, nil
}

func (s *Store) evaluateRecomputedPrefix(streamID string, rep *replayedStream, expected StreamPrefix) (PrefixVerification, error) {
	tip, err := s.tipPrefixFromReplayed(streamID, rep)
	if err != nil {
		return PrefixVerification{}, err
	}
	if expected.Store != s.meta.StoreID ||
		expected.Capability != durableRecordV1Capability ||
		expected.Stream != streamID {
		return PrefixVerification{
			Outcome:  PrefixIdentityMismatch,
			Basis:    PrefixBasisRecomputed,
			Expected: expected,
		}, nil
	}
	obs := tip
	switch {
	case expected.CutSeq > tip.CutSeq:
		return PrefixVerification{
			Outcome:  PrefixBeyondTip,
			Basis:    PrefixBasisRecomputed,
			Expected: expected,
			Observed: &obs,
		}, nil
	case !rep.st.IsCompleteCut(int64(expected.CutSeq)):
		return PrefixVerification{
			Outcome:  PrefixIncompleteGroup,
			Basis:    PrefixBasisRecomputed,
			Expected: expected,
			Observed: &obs,
		}, nil
	default:
		gotDig, err := rep.st.CutDigest(int64(expected.CutSeq))
		if err != nil {
			return PrefixVerification{}, &ErrJournalInvalid{Reason: rejectReason(err)}
		}
		outcome := PrefixExtended
		if gotDig != expected.CutDigest {
			outcome = PrefixDigestMismatch
		} else if expected.CutSeq == tip.CutSeq {
			outcome = PrefixExact
		}
		return PrefixVerification{
			Outcome:  outcome,
			Basis:    PrefixBasisRecomputed,
			Expected: expected,
			Observed: &obs,
		}, nil
	}
}
