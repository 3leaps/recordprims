// SPDX-License-Identifier: MIT OR Apache-2.0

// Command difftool runs language-neutral JSON-lines conformance and
// differential scenarios against the pure-Go recordprims implementation.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/3leaps/recordprims"
	"github.com/3leaps/recordprims/internal/canon"
	"github.com/3leaps/recordprims/internal/lock"
)

type stepClock struct {
	now time.Time
}

func (c *stepClock) Now() time.Time {
	return c.now
}

type handleEntry struct {
	store   *recordprims.Store
	clock   *stepClock
	streams map[string]*recordprims.Stream
}

type roHandleEntry struct {
	store   *recordprims.ReadOnlyStore
	streams map[string]*recordprims.ReadOnlyStream
}

type scenarioInput struct {
	ID       string      `json:"id"`
	StoreDir string      `json:"store_dir,omitempty"`
	Steps    []stepInput `json:"steps"`
}

type provInput struct {
	ActorKind  string `json:"actor_kind"`
	Actor      string `json:"actor"`
	Supervisor string `json:"supervisor,omitempty"`
	Model      string `json:"model,omitempty"`
	Tool       string `json:"tool,omitempty"`
}

type authInput struct {
	Ref    string `json:"ref"`
	Digest string `json:"digest"`
}

type continuesInput struct {
	Capability string `json:"capability"`
	Stream     string `json:"stream"`
	CutSeq     uint64 `json:"cut_seq"`
	CutDigest  string `json:"cut_digest"`
}

type prefixInput struct {
	Store      string `json:"store"`
	Capability string `json:"capability"`
	Stream     string `json:"stream"`
	CutSeq     uint64 `json:"cut_seq"`
	CutDigest  string `json:"cut_digest"`
}

type sourcePinInput struct {
	Capability string          `json:"capability"`
	Pin        recordprims.Pin `json:"pin"`
}

type compactedRecordInput struct {
	Record         json.RawMessage `json:"record"`
	SourcePin      recordprims.Pin `json:"source_pin"`
	IdempotencyKey string          `json:"idempotency_key"`
}

type stepInput struct {
	Op                            string                 `json:"op"`
	Handle                        string                 `json:"handle,omitempty"`
	Subdir                        string                 `json:"subdir,omitempty"`
	At                            string                 `json:"at,omitempty"`
	WindowMS                      *int64                 `json:"window_ms,omitempty"`
	BodyRemovalStream             string                 `json:"body_removal_stream,omitempty"`
	PendingBodyTTLMS              *int64                 `json:"pending_body_ttl_ms,omitempty"`
	LockTimeoutMS                 *int64                 `json:"lock_timeout_ms,omitempty"`
	DataUTF8                      string                 `json:"data_utf8,omitempty"`
	DataHex                       string                 `json:"data_hex,omitempty"`
	MediaType                     string                 `json:"media_type,omitempty"`
	Digest                        string                 `json:"digest,omitempty"`
	Length                        int64                  `json:"length,omitempty"`
	CompleteIncarnation           *uint64                `json:"complete_incarnation,omitempty"`
	Reason                        string                 `json:"reason,omitempty"`
	Provenance                    *provInput             `json:"provenance,omitempty"`
	Authorization                 *authInput             `json:"authorization,omitempty"`
	Input                         string                 `json:"input,omitempty"`
	Rel                           string                 `json:"rel,omitempty"`
	Mode                          *uint32                `json:"mode,omitempty"`
	Stream                        string                 `json:"stream,omitempty"`
	StreamMode                    string                 `json:"stream_mode,omitempty"`
	Continues                     *continuesInput        `json:"continues,omitempty"`
	ImportedFrom                  *sourcePinInput        `json:"imported_from,omitempty"`
	Record                        json.RawMessage        `json:"record,omitempty"`
	Key                           string                 `json:"key,omitempty"`
	RecordID                      string                 `json:"record_id,omitempty"`
	AttemptedAt                   string                 `json:"attempted_at,omitempty"`
	Purpose                       string                 `json:"purpose,omitempty"`
	Closure                       string                 `json:"closure,omitempty"`
	Request                       json.RawMessage        `json:"request,omitempty"`
	RetireWithEmptyKey            bool                   `json:"retire_with_empty_key,omitempty"`
	Selection                     []recordprims.Pin      `json:"selection,omitempty"`
	Pin                           *recordprims.Pin       `json:"pin,omitempty"`
	NoSink                        bool                   `json:"no_sink,omitempty"`
	SourceStream                  string                 `json:"source_stream,omitempty"`
	DestinationStream             string                 `json:"destination_stream,omitempty"`
	PredecessorStream             string                 `json:"predecessor_stream,omitempty"`
	SuccessorStream               string                 `json:"successor_stream,omitempty"`
	Records                       []compactedRecordInput `json:"records,omitempty"`
	AllowDropUnretired            bool                   `json:"allow_drop_unretired,omitempty"`
	PendingObligations            []string               `json:"pending_obligations,omitempty"`
	Note                          string                 `json:"note,omitempty"`
	ReclaimPredecessor            bool                   `json:"reclaim_predecessor,omitempty"`
	ArchiveSubdir                 string                 `json:"archive_subdir,omitempty"`
	SourceCutSeq                  uint64                 `json:"source_cut_seq,omitempty"`
	SourceCutDigest               string                 `json:"source_cut_digest,omitempty"`
	SourceStateDigest             string                 `json:"source_state_digest,omitempty"`
	DestinationCutSeq             uint64                 `json:"destination_cut_seq,omitempty"`
	DestinationAppliedStateDigest string                 `json:"destination_applied_state_digest,omitempty"`
	Prefix                        *prefixInput           `json:"prefix,omitempty"`
	PrefixJSON                    string                 `json:"prefix_json,omitempty"`
	AfterPrefix                   *prefixInput           `json:"after_prefix,omitempty"`
	AfterPrefixJSON               string                 `json:"after_prefix_json,omitempty"`
	ThroughPrefix                 *prefixInput           `json:"through_prefix,omitempty"`
	ThroughPrefixJSON             string                 `json:"through_prefix_json,omitempty"`
	MaxGroups                     uint64                 `json:"max_groups,omitempty"`
	MaxEntries                    uint64                 `json:"max_entries,omitempty"`
	MaxBytes                      uint64                 `json:"max_bytes,omitempty"`
}

type stepOutput struct {
	Op                string          `json:"op"`
	OK                bool            `json:"ok"`
	ErrorCode         string          `json:"error_code,omitempty"`
	Reason            string          `json:"reason,omitempty"`
	State             string          `json:"state,omitempty"`
	Detail            string          `json:"detail,omitempty"`
	Indeterminate     *bool           `json:"indeterminate,omitempty"`
	StoreIDLen        int             `json:"store_id_len,omitempty"`
	WindowMS          int64           `json:"window_ms,omitempty"`
	Stratum           string          `json:"stratum,omitempty"`
	FailureModel      string          `json:"failure_model,omitempty"`
	CommitStrategy    string          `json:"commit_strategy,omitempty"`
	BodyRemovalStream string          `json:"body_removal_stream,omitempty"`
	Digest            string          `json:"digest,omitempty"`
	Length            *int64          `json:"length,omitempty"`
	MediaType         string          `json:"media_type,omitempty"`
	LeaseIDLen        int             `json:"lease_id_len,omitempty"`
	LeaseDigest       string          `json:"lease_digest,omitempty"`
	LeaseExpiresAt    string          `json:"lease_expires_at,omitempty"`
	Outcome           string          `json:"outcome,omitempty"`
	Formatted         string          `json:"formatted,omitempty"`
	Data              json.RawMessage `json:"data,omitempty"`
}

type scenarioOutput struct {
	ID      string       `json:"id"`
	Results []stepOutput `json:"results"`
}

func classifyErr(op string, err error) stepOutput {
	ind := recordprims.IsIndeterminate(err)
	out := stepOutput{
		Op:            op,
		OK:            false,
		Indeterminate: &ind,
	}
	var ji *recordprims.ErrJournalInvalid
	var bi *recordprims.ErrBodyIncomplete
	var ci *recordprims.ErrCompactionIncomplete
	var dt *recordprims.ErrDamagedTail
	var pm *recordprims.ErrPrefixMismatch
	var ple *recordprims.ErrPageLimitExceeded
	var ioe *recordprims.IOError
	switch {
	case errors.Is(err, recordprims.ErrIncompleteInit):
		out.ErrorCode = "store_invalid"
		out.Reason = "incomplete_init"
	case errors.Is(err, recordprims.ErrDirectoryNotEmpty):
		out.ErrorCode = "store_invalid"
		out.Reason = "directory_not_empty"
	case errors.Is(err, recordprims.ErrOptionMismatch):
		out.ErrorCode = "store_invalid"
		out.Reason = "option_mismatch"
		out.State = strings.TrimPrefix(err.Error(), recordprims.ErrStoreInvalid.Error()+": ")
	case errors.Is(err, recordprims.ErrStoreInvalid):
		out.ErrorCode = "store_invalid"
	case errors.Is(err, recordprims.ErrStoreNotFound):
		out.ErrorCode = "store_not_found"
	case errors.Is(err, recordprims.ErrStreamNotFound):
		out.ErrorCode = "stream_not_found"
	case errors.Is(err, recordprims.ErrLocked):
		out.ErrorCode = "locked"
	case errors.Is(err, recordprims.ErrSchema):
		out.ErrorCode = "schema"
	case errors.Is(err, recordprims.ErrUnauthorized):
		out.ErrorCode = "unauthorized"
	case errors.As(err, &ji):
		out.ErrorCode = "journal_invalid"
		out.Reason = ji.Reason
	case errors.As(err, &bi):
		out.ErrorCode = "body_incomplete"
		out.State = bi.State
	case errors.As(err, &ci):
		out.ErrorCode = "compaction_incomplete"
		out.State = ci.Phase
	case errors.Is(err, recordprims.ErrClockRegression):
		out.ErrorCode = "clock_regression"
	case errors.Is(err, recordprims.ErrStreamSealed):
		out.ErrorCode = "stream_sealed"
	case errors.Is(err, recordprims.ErrContinuationUnsupported):
		out.ErrorCode = "continuation_unsupported"
	case errors.Is(err, recordprims.ErrStaleReview):
		out.ErrorCode = "stale_review"
	case errors.Is(err, recordprims.ErrStaleCut):
		out.ErrorCode = "stale_cut"
	case errors.Is(err, recordprims.ErrClosed):
		out.ErrorCode = "closed"
	case errors.As(err, &dt):
		out.ErrorCode = "damaged_tail"
	case errors.As(err, &pm):
		out.ErrorCode = "prefix_mismatch"
		out.Reason = fmt.Sprintf("%s:%s", pm.Bound, pm.Verification.Outcome)
	case errors.As(err, &ple):
		out.ErrorCode = "page_limit_exceeded"
		out.Reason = fmt.Sprintf("%d:%d:%d", ple.GroupSeq, ple.GroupEntries, ple.GroupCanonicalBytes)
	case errors.Is(err, recordprims.ErrReaderRevoked):
		out.ErrorCode = "reader_revoked"
	case errors.Is(err, recordprims.ErrSinkReentered):
		out.ErrorCode = "sink_reentered"
	case errors.As(err, &ioe):
		out.ErrorCode = "io_error"
	default:
		out.ErrorCode = "other"
	}
	if out.ErrorCode != "io_error" && errors.As(err, &ioe) {
		out.Detail = ioe.Error()
	}
	return out
}

func decodeStepBytes(st stepInput) ([]byte, error) {
	if st.DataHex != "" {
		return hex.DecodeString(st.DataHex)
	}
	return []byte(st.DataUTF8), nil
}

func resolveDir(base, subdir string) string {
	if subdir == "" {
		return base
	}
	return base + string(filepath.Separator) + filepath.FromSlash(subdir)
}

func defaultClockTime(at string) (time.Time, error) {
	if at == "" {
		return recordprims.ParseInstant("2026-10-25T12:00:00.000000Z")
	}
	return recordprims.ParseInstant(at)
}

func runScenario(sc scenarioInput) (scenarioOutput, error) {
	storeDir := sc.StoreDir
	cleanup := false
	if storeDir == "" {
		td, err := os.MkdirTemp("", "recordprims-difftool-*")
		if err != nil {
			return scenarioOutput{}, err
		}
		if err := os.Chmod(td, 0o700); err != nil {
			os.RemoveAll(td)
			return scenarioOutput{}, err
		}
		storeDir = td
		cleanup = true
	}
	handles := map[string]*handleEntry{}
	roHandles := map[string]*roHandleEntry{}
	defer func() {
		for _, h := range handles {
			_ = h.store.Close()
		}
		for _, h := range roHandles {
			_ = h.store.Close()
		}
		if cleanup {
			_ = os.RemoveAll(storeDir)
		}
	}()

	ctx := context.Background()
	results := make([]stepOutput, 0, len(sc.Steps))

	for _, st := range sc.Steps {
		hname := st.Handle
		if hname == "" {
			hname = "default"
		}
		switch st.Op {
		case "init":
			t0, err := defaultClockTime(st.At)
			if err != nil {
				results = append(results, classifyErr(st.Op, err))
				continue
			}
			clk := &stepClock{now: t0}
			opts := recordprims.InitOptions{
				BodyRemovalStream: st.BodyRemovalStream,
				Clock:             clk,
				FS: recordprims.FSOptions{
					AllowTmpfs:   true,
					AllowOverlay: true,
				},
			}
			if st.WindowMS != nil {
				if *st.WindowMS > math.MaxInt64/int64(time.Millisecond) || *st.WindowMS < 0 {
					opts.IdempotencyWindow = -1
				} else {
					opts.IdempotencyWindow = time.Duration(*st.WindowMS) * time.Millisecond
				}
			}
			targetDir := resolveDir(storeDir, st.Subdir)
			if err := recordprims.Init(targetDir, opts); err != nil {
				results = append(results, classifyErr(st.Op, err))
				continue
			}
			results = append(results, stepOutput{Op: st.Op, OK: true})

		case "open", "open_existing":
			t0, err := defaultClockTime(st.At)
			if err != nil {
				results = append(results, classifyErr(st.Op, err))
				continue
			}
			clk := &stepClock{now: t0}
			opts := recordprims.OpenOptions{
				Clock: clk,
				FS: recordprims.FSOptions{
					AllowTmpfs:   true,
					AllowOverlay: true,
				},
			}
			if st.PendingBodyTTLMS != nil {
				opts.PendingBodyTTL = time.Duration(*st.PendingBodyTTLMS) * time.Millisecond
			}
			if st.LockTimeoutMS != nil {
				opts.LockTimeout = time.Duration(*st.LockTimeoutMS) * time.Millisecond
			}
			targetDir := resolveDir(storeDir, st.Subdir)
			var s *recordprims.Store
			if st.Op == "open_existing" {
				s, err = recordprims.OpenExisting(targetDir, opts)
			} else {
				s, err = recordprims.Open(targetDir, opts)
			}
			if err != nil {
				results = append(results, classifyErr(st.Op, err))
				continue
			}
			if old, ok := handles[hname]; ok {
				_ = old.store.Close()
			}
			handles[hname] = &handleEntry{store: s, clock: clk, streams: map[string]*recordprims.Stream{}}
			prof := s.Profile()
			results = append(results, stepOutput{
				Op:                st.Op,
				OK:                true,
				StoreIDLen:        len(s.StoreID()),
				WindowMS:          s.IdempotencyWindow().Milliseconds(),
				Stratum:           prof.Runtime.Stratum,
				FailureModel:      prof.Runtime.FailureModel,
				CommitStrategy:    prof.Runtime.CommitStrategy,
				BodyRemovalStream: prof.Runtime.BodyRemovalStream,
			})

		case "open_or_init":
			t0, err := defaultClockTime(st.At)
			if err != nil {
				results = append(results, classifyErr(st.Op, err))
				continue
			}
			clk := &stepClock{now: t0}
			opts := recordprims.OpenOrInitOptions{
				Clock:             clk,
				BodyRemovalStream: st.BodyRemovalStream,
				FS: recordprims.FSOptions{
					AllowTmpfs:   true,
					AllowOverlay: true,
				},
			}
			if st.WindowMS != nil {
				if *st.WindowMS > math.MaxInt64/int64(time.Millisecond) || *st.WindowMS < 0 {
					opts.IdempotencyWindow = -1
				} else {
					opts.IdempotencyWindow = time.Duration(*st.WindowMS) * time.Millisecond
				}
			}
			if st.PendingBodyTTLMS != nil {
				opts.PendingBodyTTL = time.Duration(*st.PendingBodyTTLMS) * time.Millisecond
			}
			if st.LockTimeoutMS != nil {
				opts.LockTimeout = time.Duration(*st.LockTimeoutMS) * time.Millisecond
			}
			targetDir := resolveDir(storeDir, st.Subdir)
			s, err := recordprims.OpenOrInit(targetDir, opts)
			if err != nil {
				out := classifyErr(st.Op, err)
				var ioe *recordprims.IOError
				if out.ErrorCode == "io_error" && errors.As(err, &ioe) {
					out.Reason = ioe.Op + "/" + ioe.Class
				}
				results = append(results, out)
				continue
			}
			if old, ok := handles[hname]; ok {
				_ = old.store.Close()
			}
			handles[hname] = &handleEntry{store: s, clock: clk, streams: map[string]*recordprims.Stream{}}
			prof := s.Profile()
			rawData, err := json.Marshal(map[string]any{
				"initialized_by_open": s.InitializedByOpen(),
			})
			if err != nil {
				return scenarioOutput{}, err
			}
			results = append(results, stepOutput{
				Op:                st.Op,
				OK:                true,
				StoreIDLen:        len(s.StoreID()),
				WindowMS:          s.IdempotencyWindow().Milliseconds(),
				Stratum:           prof.Runtime.Stratum,
				FailureModel:      prof.Runtime.FailureModel,
				CommitStrategy:    prof.Runtime.CommitStrategy,
				BodyRemovalStream: prof.Runtime.BodyRemovalStream,
				Data:              rawData,
			})

		case "close":
			he, ok := handles[hname]
			if !ok {
				return scenarioOutput{}, fmt.Errorf("unknown handle %q", hname)
			}
			if err := he.store.Close(); err != nil {
				results = append(results, classifyErr(st.Op, err))
				continue
			}
			results = append(results, stepOutput{Op: st.Op, OK: true})

		case "open_read_only", "open_snapshot":
			targetDir := resolveDir(storeDir, st.Subdir)
			fsOpts := recordprims.FSOptions{AllowTmpfs: true, AllowOverlay: true}
			var clk recordprims.Clock
			if st.At != "" {
				t0, err := recordprims.ParseInstant(st.At)
				if err != nil {
					results = append(results, classifyErr(st.Op, err))
					continue
				}
				clk = &stepClock{now: t0}
			}
			var (
				ro  *recordprims.ReadOnlyStore
				err error
			)
			if st.Op == "open_read_only" {
				opts := recordprims.ReadOnlyOptions{Clock: clk, FS: fsOpts}
				if st.LockTimeoutMS != nil {
					opts.LockTimeout = time.Duration(*st.LockTimeoutMS) * time.Millisecond
				}
				ro, err = recordprims.OpenReadOnly(targetDir, opts)
			} else {
				ro, err = recordprims.OpenSnapshot(targetDir, recordprims.SnapshotOptions{Clock: clk, FS: fsOpts})
			}
			if err != nil {
				results = append(results, classifyErr(st.Op, err))
				continue
			}
			if old, ok := roHandles[hname]; ok {
				_ = old.store.Close()
			}
			roHandles[hname] = &roHandleEntry{store: ro, streams: map[string]*recordprims.ReadOnlyStream{}}
			prof := ro.Profile()
			results = append(results, stepOutput{
				Op:                st.Op,
				OK:                true,
				StoreIDLen:        len(ro.StoreID()),
				WindowMS:          ro.IdempotencyWindow().Milliseconds(),
				Stratum:           prof.Runtime.Stratum,
				FailureModel:      prof.Runtime.FailureModel,
				CommitStrategy:    prof.Runtime.CommitStrategy,
				BodyRemovalStream: prof.Runtime.BodyRemovalStream,
			})

		case "ro_close":
			he, ok := roHandles[hname]
			if !ok {
				return scenarioOutput{}, fmt.Errorf("unknown ro handle %q", hname)
			}
			if err := he.store.Close(); err != nil {
				results = append(results, classifyErr(st.Op, err))
				continue
			}
			results = append(results, stepOutput{Op: st.Op, OK: true})

		case "set_clock":
			he, ok := handles[hname]
			if !ok {
				return scenarioOutput{}, fmt.Errorf("unknown handle %q", hname)
			}
			t, err := recordprims.ParseInstant(st.At)
			if err != nil {
				results = append(results, classifyErr(st.Op, err))
				continue
			}
			he.clock.now = t
			results = append(results, stepOutput{Op: st.Op, OK: true})

		case "put_body":
			he, ok := handles[hname]
			if !ok {
				return scenarioOutput{}, fmt.Errorf("unknown handle %q", hname)
			}
			b, err := decodeStepBytes(st)
			if err != nil {
				return scenarioOutput{}, err
			}
			ref, lease, err := he.store.PutBody(ctx, bytes.NewReader(b), st.MediaType)
			if err != nil {
				results = append(results, classifyErr(st.Op, err))
				continue
			}
			length := ref.Length
			results = append(results, stepOutput{
				Op:             st.Op,
				OK:             true,
				Digest:         ref.Digest,
				Length:         &length,
				MediaType:      ref.MediaType,
				LeaseIDLen:     len(lease.ID),
				LeaseDigest:    lease.Digest,
				LeaseExpiresAt: recordprims.FormatInstant(lease.ExpiresAt),
			})

		case "remove_body":
			he, ok := handles[hname]
			if !ok {
				return scenarioOutput{}, fmt.Errorf("unknown handle %q", hname)
			}
			var prov recordprims.Provenance
			if st.Provenance != nil {
				prov = recordprims.Provenance{
					ActorKind:  st.Provenance.ActorKind,
					Actor:      st.Provenance.Actor,
					Supervisor: st.Provenance.Supervisor,
					Model:      st.Provenance.Model,
					Tool:       st.Provenance.Tool,
				}
			}
			var auth *recordprims.Authorization
			if st.Authorization != nil {
				auth = &recordprims.Authorization{
					Ref:    st.Authorization.Ref,
					Digest: st.Authorization.Digest,
				}
			}
			req := recordprims.RemoveBodyRequest{
				Digest:              st.Digest,
				Length:              st.Length,
				CompleteIncarnation: st.CompleteIncarnation,
				Reason:              recordprims.RemoveBodyReason(st.Reason),
				Provenance:          prov,
				Authorization:       auth,
			}
			res, err := he.store.RemoveBody(ctx, req)
			if err != nil {
				results = append(results, classifyErr(st.Op, err))
				continue
			}
			results = append(results, stepOutput{
				Op:      st.Op,
				OK:      true,
				Outcome: string(res.Outcome),
			})

		case "parse_instant":
			ts, err := recordprims.ParseInstant(st.Input)
			if err != nil {
				results = append(results, classifyErr(st.Op, err))
				continue
			}
			results = append(results, stepOutput{
				Op:        st.Op,
				OK:        true,
				Formatted: recordprims.FormatInstant(ts),
			})

		case "normalize_producer_instant":
			out, err := recordprims.NormalizeProducerInstant(st.Input)
			if err != nil {
				results = append(results, classifyErr(st.Op, err))
				continue
			}
			results = append(results, stepOutput{Op: st.Op, OK: true, Formatted: out})

		case "parse_stream_prefix_json":
			parsed, err := recordprims.ParseStreamPrefixJSON([]byte(st.Input))
			if err != nil {
				results = append(results, classifyErr(st.Op, err))
				continue
			}
			canonBytes, err := recordprims.FormatStreamPrefixJSON(parsed)
			if err != nil {
				results = append(results, classifyErr(st.Op, err))
				continue
			}
			results = append(results, stepOutput{Op: st.Op, OK: true, Formatted: string(canonBytes)})

		case "fs_write":
			b, err := decodeStepBytes(st)
			if err != nil {
				return scenarioOutput{}, err
			}
			mode := os.FileMode(0o600)
			if st.Mode != nil {
				mode = os.FileMode(*st.Mode)
			}
			p := filepath.Join(storeDir, filepath.FromSlash(st.Rel))
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				return scenarioOutput{}, err
			}
			if err := os.WriteFile(p, b, mode); err != nil {
				return scenarioOutput{}, err
			}
			if err := os.Chmod(p, mode); err != nil {
				return scenarioOutput{}, err
			}
			results = append(results, stepOutput{Op: st.Op, OK: true})

		case "fs_remove":
			p := filepath.Join(storeDir, filepath.FromSlash(st.Rel))
			_ = os.RemoveAll(p)
			results = append(results, stepOutput{Op: st.Op, OK: true})

		case "fs_mkdir":
			p := filepath.Join(storeDir, filepath.FromSlash(st.Rel))
			if err := os.MkdirAll(p, 0o700); err != nil {
				return scenarioOutput{}, err
			}
			if err := os.Chmod(p, 0o700); err != nil {
				return scenarioOutput{}, err
			}
			results = append(results, stepOutput{Op: st.Op, OK: true})

		case "hold_lock_and_put":
			he, ok := handles[hname]
			if !ok {
				return scenarioOutput{}, fmt.Errorf("unknown handle %q", hname)
			}
			lockPath := filepath.Join(storeDir, "lock")
			lf, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE, 0o600)
			if err != nil {
				return scenarioOutput{}, err
			}
			_ = os.Chmod(lockPath, 0o600)
			rel, err := lock.AcquireFile(lf, 0)
			if err != nil {
				lf.Close()
				return scenarioOutput{}, err
			}
			b, err := decodeStepBytes(st)
			if err != nil {
				_ = rel()
				lf.Close()
				return scenarioOutput{}, err
			}
			_, _, putErr := he.store.PutBody(ctx, bytes.NewReader(b), st.MediaType)
			_ = rel()
			lf.Close()
			if putErr != nil {
				results = append(results, classifyErr(st.Op, putErr))
				continue
			}
			results = append(results, stepOutput{Op: st.Op, OK: true})

		case "probe_cleanup_err":
			cleanErr := fmt.Errorf("recordprims: discarding staged body after %w: %w", recordprims.ErrSchema, &recordprims.IOError{Op: "unlink", Class: "permission"})
			results = append(results, classifyErr(st.Op, cleanErr))

		case "open_stream", "open_existing_stream", "append", "retire", "protect", "head", "revisions", "reconcile", "release", "read_served",
			"continuation_state", "establish_restrictions", "resolve_source_pin", "stream_storage_usage",
			"current_prefix", "verify_prefix", "verify_stream_prefix", "read_page",
			"seal_stream", "verify_stream_seal", "seal_and_compact_stream", "reclaim_sealed_ancestor", "store_storage_usage", "list_streams":
			he, ok := handles[hname]
			if !ok {
				return scenarioOutput{}, fmt.Errorf("unknown handle %q", hname)
			}
			data, err := runStreamOp(ctx, storeDir, he, st)
			if err != nil {
				results = append(results, classifyErr(st.Op, err))
				continue
			}
			raw, err := canonData(data)
			if err != nil {
				return scenarioOutput{}, err
			}
			results = append(results, stepOutput{Op: st.Op, OK: true, Data: raw})

		case "ro_list_streams", "ro_verify_stream_seal", "ro_verify_stream_prefix", "ro_store_storage_usage", "ro_open_existing_stream",
			"ro_head", "ro_revisions", "ro_release", "ro_read_served", "ro_continuation_state",
			"ro_resolve_source_pin", "ro_stream_storage_usage", "ro_current_prefix", "ro_verify_prefix", "ro_read_page":
			he, ok := roHandles[hname]
			if !ok {
				return scenarioOutput{}, fmt.Errorf("unknown ro handle %q", hname)
			}
			data, err := runROOp(ctx, he, st)
			if err != nil {
				results = append(results, classifyErr(st.Op, err))
				continue
			}
			raw, err := canonData(data)
			if err != nil {
				return scenarioOutput{}, err
			}
			results = append(results, stepOutput{Op: st.Op, OK: true, Data: raw})

		default:
			return scenarioOutput{}, fmt.Errorf("unsupported op %q", st.Op)
		}
	}
	return scenarioOutput{ID: sc.ID, Results: results}, nil
}

func main() {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)

	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var sc scenarioInput
		if err := json.Unmarshal(line, &sc); err != nil {
			fmt.Fprintf(os.Stderr, "difftool: unmarshal scenario: %v\n", err)
			os.Exit(1)
		}
		out, err := runScenario(sc)
		if err != nil {
			fmt.Fprintf(os.Stderr, "difftool: scenario %q: %v\n", sc.ID, err)
			os.Exit(1)
		}
		if err := enc.Encode(out); err != nil {
			fmt.Fprintf(os.Stderr, "difftool: encode output: %v\n", err)
			os.Exit(1)
		}
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintf(os.Stderr, "difftool: read stdin: %v\n", err)
		os.Exit(1)
	}
}

// canonData renders a step's data as RFC 8785 JCS, so both drivers emit the
// same bytes for the same values.
func canonData(v any) (json.RawMessage, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return canon.Canonicalize(bytes.TrimSpace(buf.Bytes()))
}

func pinData(p recordprims.Pin) map[string]any {
	return map[string]any{"stream": p.Stream, "record_id": p.RecordID, "revision": p.Revision, "digest": p.Digest}
}

type collectSink struct {
	frames []map[string]any
}

func (c *collectSink) Frame(_ context.Context, h recordprims.FrameHeader, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	c.frames = append(c.frames, map[string]any{
		"index": h.Index, "kind": string(h.Kind), "length": h.Length, "digest": h.Digest,
		"pin": pinData(h.Pin), "bytes_hex": hex.EncodeToString(b),
	})
	return nil
}

func provFromInput(p *provInput) recordprims.Provenance {
	if p == nil {
		return recordprims.Provenance{}
	}
	return recordprims.Provenance{
		ActorKind:  p.ActorKind,
		Actor:      p.Actor,
		Supervisor: p.Supervisor,
		Model:      p.Model,
		Tool:       p.Tool,
	}
}

func authFromInput(a *authInput) recordprims.Authorization {
	if a == nil {
		return recordprims.Authorization{}
	}
	return recordprims.Authorization{Ref: a.Ref, Digest: a.Digest}
}

func sourcePinData(sp recordprims.SourcePin) map[string]any {
	return map[string]any{"capability": sp.Capability, "pin": pinData(sp.Pin)}
}

func continuesData(c recordprims.Continues) map[string]any {
	return map[string]any{
		"capability": c.Capability,
		"stream":     c.Stream,
		"cut_seq":    c.CutSeq,
		"cut_digest": c.CutDigest,
	}
}

func provData(p recordprims.Provenance) map[string]any {
	out := map[string]any{"actor_kind": p.ActorKind, "actor": p.Actor}
	if p.Supervisor != "" {
		out["supervisor"] = p.Supervisor
	}
	if p.Model != "" {
		out["model"] = p.Model
	}
	if p.Tool != "" {
		out["tool"] = p.Tool
	}
	return out
}

func sealData(s recordprims.StreamSeal) map[string]any {
	anc := make([]map[string]any, 0, len(s.AncestorSeals))
	for _, a := range s.AncestorSeals {
		anc = append(anc, map[string]any{
			"store":       a.Store,
			"capability":  a.Capability,
			"stream":      a.Stream,
			"cut_seq":     a.CutSeq,
			"seal_digest": a.SealDigest,
		})
	}
	return map[string]any{
		"v":                                     s.V,
		"store":                                 s.Store,
		"capability":                            s.Capability,
		"stream":                                s.Stream,
		"cut_seq":                               s.CutSeq,
		"cut_digest":                            s.CutDigest,
		"effective_restriction_manifest_digest": s.EffectiveRestrictionManifestDigest,
		"ancestor_seals":                        anc,
		"trust_profile":                         map[string]any{"id": s.TrustProfile.ID, "version": s.TrustProfile.Version},
		"sealed_at":                             s.SealedAt,
		"provenance":                            provData(s.Provenance),
		"authorization":                         map[string]any{"ref": s.Authorization.Ref, "digest": s.Authorization.Digest},
		"seal_digest":                           s.SealDigest,
	}
}

func reclaimData(r recordprims.ReclaimResult) map[string]any {
	out := map[string]any{
		"outcome":                 string(r.Outcome),
		"predecessor_stream":      r.PredecessorStream,
		"successor_stream":        r.SuccessorStream,
		"reclaimed_journal_bytes": r.ReclaimedJournalBytes,
		"reclaimed_index_bytes":   r.ReclaimedIndexBytes,
	}
	if r.RefusalReason != "" {
		out["refusal_reason"] = string(r.RefusalReason)
	}
	if r.SealDigest != "" {
		out["seal_digest"] = r.SealDigest
	}
	if r.ArchivedJournalPath != "" {
		out["archived_journal_name"] = filepath.Base(r.ArchivedJournalPath)
	}
	if r.ArchivedSealPath != "" {
		out["archived_seal_name"] = filepath.Base(r.ArchivedSealPath)
	}
	return out
}

func streamUsageData(u recordprims.StreamStorageUsage) map[string]any {
	return map[string]any{
		"stream":                         u.Stream,
		"sealed":                         u.Sealed,
		"reclaimed":                      u.Reclaimed,
		"logical_journal_bytes":          u.LogicalJournalBytes,
		"derived_index_bytes":            u.DerivedIndexBytes,
		"seal_metadata_bytes":            u.SealMetadataBytes,
		"temp_rewrite_bytes":             u.TempRewriteBytes,
		"max_single_index_rewrite_bytes": u.MaxSingleIndexRewriteBytes,
		"physical_allocated_bytes":       u.PhysicalAllocatedBytes,
	}
}

func runStreamOp(ctx context.Context, storeDir string, he *handleEntry, st stepInput) (any, error) {
	switch st.Op {
	case "seal_stream":
		res, err := he.store.SealStream(ctx, recordprims.SealStreamRequest{
			Stream:             st.Stream,
			Provenance:         provFromInput(st.Provenance),
			Authorization:      authFromInput(st.Authorization),
			PendingObligations: st.PendingObligations,
		})
		if err != nil {
			return nil, err
		}
		out := map[string]any{"outcome": string(res.Outcome)}
		if res.RefusalReason != "" {
			out["refusal_reason"] = string(res.RefusalReason)
		}
		if res.Seal != nil {
			out["seal"] = sealData(*res.Seal)
		}
		return out, nil

	case "verify_stream_seal":
		seal, found, err := he.store.VerifyStreamSeal(st.Stream)
		if err != nil {
			return nil, err
		}
		if !found {
			return map[string]any{"found": false}, nil
		}
		return map[string]any{"found": true, "seal": sealData(seal)}, nil

	case "verify_stream_prefix":
		exp, err := prefixFromStep(st)
		if err != nil {
			return nil, err
		}
		v, err := he.store.VerifyStreamPrefix(ctx, exp)
		if err != nil {
			return nil, err
		}
		return prefixVerificationData(v), nil

	case "seal_and_compact_stream":
		recs := make([]recordprims.CompactedRecord, 0, len(st.Records))
		for _, cr := range st.Records {
			recs = append(recs, recordprims.CompactedRecord{
				Record:         cr.Record,
				SourcePin:      cr.SourcePin,
				IdempotencyKey: cr.IdempotencyKey,
			})
		}
		archDir := ""
		if st.ArchiveSubdir != "" {
			archDir = resolveDir(storeDir, st.ArchiveSubdir)
		}
		res, err := he.store.SealAndCompactStream(ctx, recordprims.CompactionRequest{
			SourceStream:       st.SourceStream,
			DestinationStream:  st.DestinationStream,
			Mode:               recordprims.Mode(st.StreamMode),
			Records:            recs,
			AllowDropUnretired: st.AllowDropUnretired,
			PendingObligations: st.PendingObligations,
			Reviewer:           provFromInput(st.Provenance),
			Authorization:      authFromInput(st.Authorization),
			Note:               st.Note,
			ReclaimPredecessor: st.ReclaimPredecessor,
			ArchiveDir:         archDir,
		})
		if err != nil {
			return nil, err
		}
		out := map[string]any{"outcome": string(res.Outcome)}
		if res.RefusalReason != "" {
			out["refusal_reason"] = string(res.RefusalReason)
		}
		if res.Seal != nil {
			out["seal"] = sealData(*res.Seal)
		}
		if res.Continues != nil {
			out["continues"] = continuesData(*res.Continues)
		}
		if len(res.ImportedPins) > 0 {
			imps := make([]map[string]any, 0, len(res.ImportedPins))
			for _, m := range res.ImportedPins {
				imps = append(imps, map[string]any{
					"source_pin":      pinData(m.SourcePin),
					"destination_pin": pinData(m.DestinationPin),
				})
			}
			out["imported_pins"] = imps
		}
		if res.ReviewSeq != 0 {
			out["review_seq"] = res.ReviewSeq
		}
		if res.Reclaimed != nil {
			out["reclaimed"] = reclaimData(*res.Reclaimed)
		}
		return out, nil

	case "reclaim_sealed_ancestor":
		archDir := ""
		if st.ArchiveSubdir != "" {
			archDir = resolveDir(storeDir, st.ArchiveSubdir)
		}
		res, err := he.store.ReclaimSealedAncestor(ctx, recordprims.ReclaimRequest{
			PredecessorStream:  st.PredecessorStream,
			SuccessorStream:    st.SuccessorStream,
			ArchiveDir:         archDir,
			PendingObligations: st.PendingObligations,
		})
		if err != nil {
			return nil, err
		}
		return reclaimData(res), nil

	case "store_storage_usage":
		u, err := he.store.StorageUsage()
		if err != nil {
			return nil, err
		}
		return storeUsageData(u), nil

	case "list_streams":
		items, err := he.store.ListStreams()
		if err != nil {
			return nil, err
		}
		return streamInfoListData(items), nil
	}

	if st.Op == "open_stream" || st.Op == "open_existing_stream" {
		var opts []recordprims.StreamOption
		if st.Continues != nil {
			opts = append(opts, recordprims.WithContinues(recordprims.Continues{
				Capability: st.Continues.Capability,
				Stream:     st.Continues.Stream,
				CutSeq:     st.Continues.CutSeq,
				CutDigest:  st.Continues.CutDigest,
			}))
		}
		var (
			s   *recordprims.Stream
			err error
		)
		if st.Op == "open_existing_stream" {
			s, err = he.store.OpenExistingStream(st.Stream, recordprims.Mode(st.StreamMode), opts...)
		} else {
			s, err = he.store.OpenStream(st.Stream, recordprims.Mode(st.StreamMode), opts...)
		}
		if err != nil {
			return nil, err
		}
		he.streams[st.Stream] = s
		return map[string]any{"id": s.ID(), "mode": string(s.Mode())}, nil
	}
	s, ok := he.streams[st.Stream]
	if !ok {
		return nil, fmt.Errorf("%w: stream %q not opened in this scenario", recordprims.ErrSchema, st.Stream)
	}
	switch st.Op {
	case "append":
		w := recordprims.Write{Record: st.Record, IdempotencyKey: st.Key}
		if st.ImportedFrom != nil {
			w.ImportedFrom = &recordprims.SourcePin{
				Capability: st.ImportedFrom.Capability,
				Pin:        st.ImportedFrom.Pin,
			}
		}
		r, err := s.Append(ctx, w)
		if err != nil {
			return nil, err
		}
		return r, nil
	case "retire":
		var opts []recordprims.RetireOption
		if st.Key != "" || st.RetireWithEmptyKey {
			opts = append(opts, recordprims.WithRetireKey(st.Key))
		}
		r, err := s.Retire(ctx, st.RecordID, recordprims.RetireReason(st.Reason), opts...)
		if err != nil {
			return nil, err
		}
		out := map[string]any{"outcome": string(r.Outcome)}
		if r.Seq != 0 {
			out["seq"] = r.Seq
		}
		if r.At != "" {
			out["at"] = r.At
		}
		if len(r.Receipt) > 0 {
			out["receipt"] = r.Receipt
		}
		return out, nil
	case "protect":
		r, err := s.Protect(ctx, recordprims.ProtectionRequest{Raw: st.Request})
		if err != nil {
			return nil, err
		}
		out := map[string]any{"outcome": r.Outcome, "receipt": r.Raw}
		if r.Seq != 0 {
			out["seq"] = r.Seq
		}
		if r.At != "" {
			out["at"] = r.At
		}
		if r.Reason != "" {
			out["reason"] = r.Reason
		}
		return out, nil
	case "head":
		info, found, err := s.Head(st.RecordID)
		if err != nil {
			return nil, err
		}
		if !found {
			return map[string]any{"found": false}, nil
		}
		out := map[string]any{"found": true, "pin": pinData(info.Pin), "retired": info.Retired}
		if info.ImportedFrom != nil {
			out["imported_from"] = sourcePinData(*info.ImportedFrom)
		}
		return out, nil
	case "revisions":
		revs, err := s.Revisions(st.RecordID)
		if err != nil {
			return nil, err
		}
		out := []map[string]any{}
		for _, rv := range revs {
			m := map[string]any{
				"pin": pinData(rv.Pin), "payload_contract": rv.PayloadContract,
				"has_body": rv.HasBody, "retired": rv.Retired, "at": rv.At,
			}
			if rv.Supersedes != nil {
				m["supersedes"] = pinData(*rv.Supersedes)
			}
			if rv.ImportedFrom != nil {
				m["imported_from"] = sourcePinData(*rv.ImportedFrom)
			}
			out = append(out, m)
		}
		return map[string]any{"revisions": out}, nil
	case "reconcile":
		att, err := recordprims.ParseInstant(st.AttemptedAt)
		if err != nil {
			return nil, err
		}
		return s.Reconcile(st.Key, att)
	case "release":
		sel := st.Selection
		sink := &collectSink{}
		res, err := s.Release(ctx, recordprims.UseRequest{
			Purpose: recordprims.UsePurpose(st.Purpose), Selection: sel, Closure: recordprims.UseClosure(st.Closure),
		}, sink)
		if err != nil {
			return nil, err
		}
		selOut := []map[string]any{}
		for _, p := range res.Selection {
			selOut = append(selOut, pinData(p))
		}
		omOut := []map[string]any{}
		for _, p := range res.Omitted {
			omOut = append(omOut, pinData(p))
		}
		frames := sink.frames
		if frames == nil {
			frames = []map[string]any{}
		}
		out := map[string]any{
			"outcome": string(res.Outcome), "cut": res.Cut, "selection": selOut, "omitted": omOut,
			"frames_completed": res.FramesCompleted, "frames": frames,
		}
		if res.RefusalReason != "" {
			out["refusal_reason"] = res.RefusalReason
		}
		return out, nil
	case "read_served":
		var pin recordprims.Pin
		if st.Pin != nil {
			pin = *st.Pin
		}
		sink := &collectSink{}
		var rs recordprims.ReleaseSink = sink
		if st.NoSink {
			rs = nil
		}
		res, err := s.ReadServed(ctx, pin, recordprims.UseClosure(st.Closure), rs)
		if err != nil {
			return nil, err
		}
		frames := sink.frames
		if frames == nil {
			frames = []map[string]any{}
		}
		out := map[string]any{
			"outcome": string(res.Outcome), "frame_count": res.Frames,
			"frames_completed": res.FramesCompleted, "frames": frames,
		}
		if res.Reason != "" {
			out["reason"] = res.Reason
		}
		if res.Cut != nil {
			out["cut"] = *res.Cut
		}
		if res.Delivery != "" {
			out["delivery"] = string(res.Delivery)
		}
		if res.FrameInFlight != nil {
			out["frame_in_flight"] = *res.FrameInFlight
		}
		return out, nil
	case "continuation_state":
		cs, err := s.ContinuationState()
		if err != nil {
			return nil, err
		}
		out := map[string]any{
			"is_continuation":                  cs.IsContinuation,
			"review_pending":                   cs.ReviewPending,
			"destination_applied_state_digest": cs.DestinationAppliedStateDigest,
			"destination_cut_seq":              cs.DestinationCutSeq,
			"source_sealed":                    cs.SourceSealed,
		}
		if cs.Continues != nil {
			out["continues"] = continuesData(*cs.Continues)
		}
		if cs.SourceStateDigest != "" {
			out["source_state_digest"] = cs.SourceStateDigest
		}
		if cs.SourceSealDigest != "" {
			out["source_seal_digest"] = cs.SourceSealDigest
		}
		if cs.LastReviewSeq != 0 {
			out["last_review_seq"] = cs.LastReviewSeq
		}
		if cs.LastReviewAt != "" {
			out["last_review_at"] = cs.LastReviewAt
		}
		return out, nil
	case "establish_restrictions":
		res, err := s.EstablishRestrictions(ctx, recordprims.RestrictionReview{
			SourceCutSeq:                  st.SourceCutSeq,
			SourceCutDigest:               st.SourceCutDigest,
			SourceStateDigest:             st.SourceStateDigest,
			DestinationCutSeq:             st.DestinationCutSeq,
			DestinationAppliedStateDigest: st.DestinationAppliedStateDigest,
			Reviewer:                      provFromInput(st.Provenance),
			Authorization:                 authFromInput(st.Authorization),
			Note:                          st.Note,
		})
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"outcome": string(res.Outcome),
			"seq":     res.Seq,
			"at":      res.At,
		}, nil
	case "resolve_source_pin":
		var pin recordprims.Pin
		if st.Pin != nil {
			pin = *st.Pin
		}
		resolved, found, err := s.ResolveSourcePin(pin)
		if err != nil {
			return nil, err
		}
		if !found {
			return map[string]any{"found": false}, nil
		}
		return map[string]any{"found": true, "pin": pinData(resolved)}, nil
	case "stream_storage_usage":
		u, err := s.StorageUsage()
		if err != nil {
			return nil, err
		}
		return streamUsageData(u), nil
	case "current_prefix":
		p, err := s.CurrentPrefix(ctx)
		if err != nil {
			return nil, err
		}
		raw, err := recordprims.FormatStreamPrefixJSON(p)
		if err != nil {
			return nil, err
		}
		return map[string]any{"prefix": prefixData(p), "prefix_json": string(raw)}, nil
	case "verify_prefix":
		exp, err := prefixFromStep(st)
		if err != nil {
			return nil, err
		}
		v, err := s.VerifyPrefix(ctx, exp)
		if err != nil {
			return nil, err
		}
		return prefixVerificationData(v), nil
	case "read_page":
		after, through, lim, err := readPageArgsFromStep(st)
		if err != nil {
			return nil, err
		}
		pg, err := s.ReadPage(ctx, after, through, lim)
		if err != nil {
			return nil, err
		}
		return pageData(pg)
	}
	return nil, fmt.Errorf("unsupported stream op %q", st.Op)
}

func optionalPrefix(p *prefixInput, pj string) (*recordprims.StreamPrefix, error) {
	if pj != "" {
		parsed, err := recordprims.ParseStreamPrefixJSON([]byte(pj))
		if err != nil {
			return nil, err
		}
		return &parsed, nil
	}
	if p != nil {
		out := recordprims.StreamPrefix{
			Store:      p.Store,
			Capability: p.Capability,
			Stream:     p.Stream,
			CutSeq:     p.CutSeq,
			CutDigest:  p.CutDigest,
		}
		return &out, nil
	}
	return nil, nil
}

func readPageArgsFromStep(st stepInput) (*recordprims.StreamPrefix, *recordprims.StreamPrefix, recordprims.PageLimits, error) {
	after, err := optionalPrefix(st.AfterPrefix, st.AfterPrefixJSON)
	if err != nil {
		return nil, nil, recordprims.PageLimits{}, err
	}
	through, err := optionalPrefix(st.ThroughPrefix, st.ThroughPrefixJSON)
	if err != nil {
		return nil, nil, recordprims.PageLimits{}, err
	}
	lim := recordprims.PageLimits{
		MaxGroups:  st.MaxGroups,
		MaxEntries: st.MaxEntries,
		MaxBytes:   st.MaxBytes,
	}
	return after, through, lim, nil
}

func pageData(pg recordprims.Page) (map[string]any, error) {
	tJSON, err := recordprims.FormatStreamPrefixJSON(pg.Through)
	if err != nil {
		return nil, err
	}
	nJSON, err := recordprims.FormatStreamPrefixJSON(pg.NextAfter)
	if err != nil {
		return nil, err
	}
	groups := make([]map[string]any, 0, len(pg.Groups))
	for _, g := range pg.Groups {
		entries := make([]map[string]any, 0, len(g.Entries))
		for _, e := range g.Entries {
			em := map[string]any{
				"seq":  e.Seq,
				"kind": string(e.Kind),
				"at":   e.At,
			}
			if e.Pin != nil {
				em["pin"] = pinData(*e.Pin)
			}
			entries = append(entries, em)
		}
		groups = append(groups, map[string]any{
			"group_seq":       g.GroupSeq,
			"group_size":      g.GroupSize,
			"end_seq":         g.EndSeq,
			"canonical_bytes": g.CanonicalBytes,
			"entries":         entries,
		})
	}
	return map[string]any{
		"through":         prefixData(pg.Through),
		"through_json":    string(tJSON),
		"next_after":      prefixData(pg.NextAfter),
		"next_after_json": string(nJSON),
		"at_bound":        pg.AtBound,
		"applied_limits": map[string]any{
			"max_groups":  pg.AppliedLimits.MaxGroups,
			"max_entries": pg.AppliedLimits.MaxEntries,
			"max_bytes":   pg.AppliedLimits.MaxBytes,
		},
		"groups": groups,
	}, nil
}

func prefixFromStep(st stepInput) (recordprims.StreamPrefix, error) {
	if st.PrefixJSON != "" {
		return recordprims.ParseStreamPrefixJSON([]byte(st.PrefixJSON))
	}
	if st.Prefix != nil {
		return recordprims.StreamPrefix{
			Store:      st.Prefix.Store,
			Capability: st.Prefix.Capability,
			Stream:     st.Prefix.Stream,
			CutSeq:     st.Prefix.CutSeq,
			CutDigest:  st.Prefix.CutDigest,
		}, nil
	}
	return recordprims.StreamPrefix{}, nil
}

func prefixData(p recordprims.StreamPrefix) map[string]any {
	return map[string]any{
		"store":      p.Store,
		"capability": p.Capability,
		"stream":     p.Stream,
		"cut_seq":    p.CutSeq,
		"cut_digest": p.CutDigest,
	}
}

func prefixVerificationData(v recordprims.PrefixVerification) map[string]any {
	out := map[string]any{
		"outcome":  string(v.Outcome),
		"basis":    string(v.Basis),
		"expected": prefixData(v.Expected),
	}
	if v.Observed != nil {
		out["observed"] = prefixData(*v.Observed)
	}
	if v.SealedFinal != nil {
		out["sealed_final"] = prefixData(*v.SealedFinal)
	}
	return out
}

func storeUsageData(u recordprims.StoreStorageUsage) map[string]any {
	streams := make([]map[string]any, 0, len(u.Streams))
	for _, su := range u.Streams {
		streams = append(streams, streamUsageData(su))
	}
	return map[string]any{
		"logical_journal_bytes":          u.LogicalJournalBytes,
		"active_logical_journal_bytes":   u.ActiveLogicalJournalBytes,
		"sealed_logical_journal_bytes":   u.SealedLogicalJournalBytes,
		"derived_index_bytes":            u.DerivedIndexBytes,
		"seal_metadata_bytes":            u.SealMetadataBytes,
		"body_bytes":                     u.BodyBytes,
		"temp_rewrite_bytes":             u.TempRewriteBytes,
		"max_single_index_rewrite_bytes": u.MaxSingleIndexRewriteBytes,
		"physical_allocated_bytes":       u.PhysicalAllocatedBytes,
		"streams":                        streams,
	}
}

func streamInfoListData(items []recordprims.StreamInfo) map[string]any {
	out := make([]map[string]any, 0, len(items))
	for _, it := range items {
		m := map[string]any{
			"id":        it.ID,
			"sealed":    it.Sealed,
			"reclaimed": it.Reclaimed,
		}
		if it.Mode != "" {
			m["mode"] = string(it.Mode)
		}
		if it.Continues != nil {
			m["continues"] = continuesData(*it.Continues)
		}
		out = append(out, m)
	}
	return map[string]any{"streams": out}
}

func runROOp(ctx context.Context, he *roHandleEntry, st stepInput) (any, error) {
	switch st.Op {
	case "ro_list_streams":
		items, err := he.store.ListStreams()
		if err != nil {
			return nil, err
		}
		return streamInfoListData(items), nil
	case "ro_verify_stream_seal":
		seal, found, err := he.store.VerifyStreamSeal(st.Stream)
		if err != nil {
			return nil, err
		}
		if !found {
			return map[string]any{"found": false}, nil
		}
		return map[string]any{"found": true, "seal": sealData(seal)}, nil
	case "ro_verify_stream_prefix":
		exp, err := prefixFromStep(st)
		if err != nil {
			return nil, err
		}
		v, err := he.store.VerifyStreamPrefix(ctx, exp)
		if err != nil {
			return nil, err
		}
		return prefixVerificationData(v), nil
	case "ro_store_storage_usage":
		u, err := he.store.StorageUsage()
		if err != nil {
			return nil, err
		}
		return storeUsageData(u), nil
	case "ro_open_existing_stream":
		s, err := he.store.OpenExistingStream(st.Stream)
		if err != nil {
			return nil, err
		}
		he.streams[st.Stream] = s
		return map[string]any{"id": s.ID(), "mode": string(s.Mode())}, nil
	}
	s, ok := he.streams[st.Stream]
	if !ok {
		return nil, fmt.Errorf("%w: ro stream %q not opened in this scenario", recordprims.ErrSchema, st.Stream)
	}
	switch st.Op {
	case "ro_head":
		hi, found, err := s.Head(st.RecordID)
		if err != nil {
			return nil, err
		}
		if !found {
			return map[string]any{"found": false}, nil
		}
		m := map[string]any{"found": true, "pin": pinData(hi.Pin), "retired": hi.Retired}
		if hi.ImportedFrom != nil {
			m["imported_from"] = sourcePinData(*hi.ImportedFrom)
		}
		return m, nil
	case "ro_revisions":
		revs, err := s.Revisions(st.RecordID)
		if err != nil {
			return nil, err
		}
		out := []map[string]any{}
		for _, rv := range revs {
			m := map[string]any{
				"pin": pinData(rv.Pin), "payload_contract": rv.PayloadContract,
				"has_body": rv.HasBody, "retired": rv.Retired, "at": rv.At,
			}
			if rv.Supersedes != nil {
				m["supersedes"] = pinData(*rv.Supersedes)
			}
			if rv.ImportedFrom != nil {
				m["imported_from"] = sourcePinData(*rv.ImportedFrom)
			}
			out = append(out, m)
		}
		return map[string]any{"revisions": out}, nil
	case "ro_release":
		sink := &collectSink{}
		res, err := s.Release(ctx, recordprims.UseRequest{
			Purpose: recordprims.UsePurpose(st.Purpose), Selection: st.Selection, Closure: recordprims.UseClosure(st.Closure),
		}, sink)
		if err != nil {
			return nil, err
		}
		selOut := []map[string]any{}
		for _, p := range res.Selection {
			selOut = append(selOut, pinData(p))
		}
		omOut := []map[string]any{}
		for _, p := range res.Omitted {
			omOut = append(omOut, pinData(p))
		}
		frames := sink.frames
		if frames == nil {
			frames = []map[string]any{}
		}
		out := map[string]any{
			"outcome": string(res.Outcome), "cut": res.Cut, "selection": selOut, "omitted": omOut,
			"frames_completed": res.FramesCompleted, "frames": frames,
		}
		if res.RefusalReason != "" {
			out["refusal_reason"] = res.RefusalReason
		}
		return out, nil
	case "ro_read_served":
		var pin recordprims.Pin
		if st.Pin != nil {
			pin = *st.Pin
		}
		sink := &collectSink{}
		var rs recordprims.ReleaseSink = sink
		if st.NoSink {
			rs = nil
		}
		res, err := s.ReadServed(ctx, pin, recordprims.UseClosure(st.Closure), rs)
		if err != nil {
			return nil, err
		}
		frames := sink.frames
		if frames == nil {
			frames = []map[string]any{}
		}
		out := map[string]any{
			"outcome": string(res.Outcome), "frame_count": res.Frames,
			"frames_completed": res.FramesCompleted, "frames": frames,
		}
		if res.Reason != "" {
			out["reason"] = res.Reason
		}
		if res.Cut != nil {
			out["cut"] = *res.Cut
		}
		if res.Delivery != "" {
			out["delivery"] = string(res.Delivery)
		}
		if res.FrameInFlight != nil {
			out["frame_in_flight"] = *res.FrameInFlight
		}
		return out, nil
	case "ro_continuation_state":
		cs, err := s.ContinuationState()
		if err != nil {
			return nil, err
		}
		out := map[string]any{
			"is_continuation":                  cs.IsContinuation,
			"review_pending":                   cs.ReviewPending,
			"destination_applied_state_digest": cs.DestinationAppliedStateDigest,
			"destination_cut_seq":              cs.DestinationCutSeq,
			"source_sealed":                    cs.SourceSealed,
		}
		if cs.Continues != nil {
			out["continues"] = continuesData(*cs.Continues)
		}
		if cs.SourceStateDigest != "" {
			out["source_state_digest"] = cs.SourceStateDigest
		}
		if cs.SourceSealDigest != "" {
			out["source_seal_digest"] = cs.SourceSealDigest
		}
		if cs.LastReviewSeq != 0 {
			out["last_review_seq"] = cs.LastReviewSeq
		}
		if cs.LastReviewAt != "" {
			out["last_review_at"] = cs.LastReviewAt
		}
		return out, nil
	case "ro_resolve_source_pin":
		var pin recordprims.Pin
		if st.Pin != nil {
			pin = *st.Pin
		}
		resolved, found, err := s.ResolveSourcePin(pin)
		if err != nil {
			return nil, err
		}
		if !found {
			return map[string]any{"found": false}, nil
		}
		return map[string]any{"found": true, "pin": pinData(resolved)}, nil
	case "ro_stream_storage_usage":
		u, err := s.StorageUsage()
		if err != nil {
			return nil, err
		}
		return streamUsageData(u), nil
	case "ro_current_prefix":
		p, err := s.CurrentPrefix(ctx)
		if err != nil {
			return nil, err
		}
		raw, err := recordprims.FormatStreamPrefixJSON(p)
		if err != nil {
			return nil, err
		}
		return map[string]any{"prefix": prefixData(p), "prefix_json": string(raw)}, nil
	case "ro_verify_prefix":
		exp, err := prefixFromStep(st)
		if err != nil {
			return nil, err
		}
		v, err := s.VerifyPrefix(ctx, exp)
		if err != nil {
			return nil, err
		}
		return prefixVerificationData(v), nil
	case "ro_read_page":
		after, through, lim, err := readPageArgsFromStep(st)
		if err != nil {
			return nil, err
		}
		pg, err := s.ReadPage(ctx, after, through, lim)
		if err != nil {
			return nil, err
		}
		return pageData(pg)
	}
	return nil, fmt.Errorf("unsupported ro op %q", st.Op)
}
