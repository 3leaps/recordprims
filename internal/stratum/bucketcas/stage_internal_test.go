package bucketcas

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/3leaps/recordprims/internal/canon"
	"github.com/3leaps/recordprims/internal/shape"
	"github.com/3leaps/recordprims/internal/stratum"
	"github.com/3leaps/recordprims/internal/wire"
)

func TestSizeForcedCheckpointFailurePreservesCauseAndHead(t *testing.T) {
	ctx := context.Background()
	mem := NewMemStore()
	cur := time.Date(2026, 3, 29, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		cur = cur.Add(time.Millisecond)
		return cur
	}

	// Raise entry/byte thresholds above MaxHeadBytes (16 KiB) so compaction is
	// forced specifically by the serialized head.json size check.
	bs, err := Init(ctx, mem, Options{
		Prefix:                    "sizecp",
		Now:                       nowFn,
		CheckpointIntervalEntries: 10_000,
		CheckpointIntervalBytes:   64 << 20,
	})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	const stream = "events"
	if err := bs.OpenStream(ctx, stream, "single_revision"); err != nil {
		t.Fatalf("OpenStream: %v", err)
	}

	backendErr := errors.New("injected determinate checkpoint backend failure")
	cpAttempts := 0
	mem.SetPutIfAbsentHook(func(key string, _ []byte) (bool, bool, stratum.CommitKnowledge, error) {
		if strings.Contains(key, "/checkpoints/") {
			cpAttempts++
			return true, false, stratum.CommitNotCommitted, backendErr
		}
		return false, false, 0, nil
	})

	headKey := bs.headKey(stream)
	var headBefore []byte
	var valBefore string
	var forcedIdx int
	for i := 1; i <= 200; i++ {
		var herr error
		headBefore, valBefore, _, herr = mem.GetCoherent(ctx, headKey)
		if herr != nil {
			t.Fatalf("GetCoherent(head.json) before append %d: %v", i, herr)
		}
		rid := fmt.Sprintf("ev-%03d", i)
		rec := []byte(fmt.Sprintf(
			`{"v":1,"stream":%q,"record_id":%q,"revision":1,"payload_contract":"contract: notes/v1","payload":{"i":%d},"provenance":{"actor_kind":"process","actor":"test"},"classification":{"retention":"standard","sensitivity":"1-confidential"}}`,
			stream, rid, i,
		))
		_, aerr := bs.Append(ctx, AppendInput{
			Stream:         stream,
			Record:         rec,
			IdempotencyKey: "key-" + rid,
		})
		if aerr != nil {
			if cpAttempts != 1 {
				t.Fatalf("append %d failed before size-forced checkpoint (cpAttempts=%d): %v", i, cpAttempts, aerr)
			}
			if !errors.Is(aerr, backendErr) {
				t.Fatalf("Append size-forced checkpoint error = %v, want errors.Is(..., backendErr)", aerr)
			}
			if errors.Is(aerr, ErrInvalidStore) {
				t.Fatalf("Append size-forced checkpoint error = %v, must not return shadowed ErrInvalidStore", aerr)
			}
			forcedIdx = i
			break
		}
	}
	if forcedIdx == 0 {
		t.Fatal("200 appends did not exceed MaxHeadBytes to trigger a size-forced checkpoint")
	}

	headAfterAppend, valAfterAppend, _, err := mem.GetCoherent(ctx, headKey)
	if err != nil {
		t.Fatalf("GetCoherent(head.json) after failed Append: %v", err)
	}
	if valAfterAppend != valBefore || !bytes.Equal(headAfterAppend, headBefore) {
		t.Fatal("published head.json changed after failed size-forced checkpoint in Append")
	}

	// Verify stageSegmentAndAdvanceHead directly on the same >16 KiB boundary:
	// it must report CommitNotCommitted, ConflictNone, and backendErr, leaving head.json untouched.
	cpAttempts = 0
	ls, _, exists, err := bs.loadStream(ctx, stream)
	if err != nil || !exists {
		t.Fatalf("loadStream: exists=%v err=%v", exists, err)
	}
	nextSeq := ls.head.CutSeq + 1
	seqTok := strconv.FormatInt(nextSeq, 10)
	recRaw := []byte(fmt.Sprintf(
		`{"v":1,"stream":%q,"record_id":"ev-direct","revision":1,"payload_contract":"contract: notes/v1","payload":{"direct":true},"provenance":{"actor_kind":"process","actor":"test"},"classification":{"retention":"standard","sensitivity":"1-confidential"}}`,
		stream,
	))
	recNode, err := wire.Ingest(recRaw, wire.KindRecord)
	if err != nil {
		t.Fatalf("wire.Ingest(record): %v", err)
	}
	recCanon, err := canon.Canonicalize(wire.Encode(recNode))
	if err != nil {
		t.Fatalf("canon.Canonicalize(record): %v", err)
	}
	entry := &wire.Node{
		Kind: wire.Object,
		Fields: []wire.Member{
			{Name: "v", Value: &wire.Node{Kind: wire.Number, Token: "1", IsInt: true, Int: 1}},
			{Name: "seq", Value: &wire.Node{Kind: wire.Number, Token: seqTok, IsInt: true, Int: nextSeq}},
			{Name: "group", Value: &wire.Node{Kind: wire.Number, Token: seqTok, IsInt: true, Int: nextSeq}},
			{Name: "group_size", Value: &wire.Node{Kind: wire.Number, Token: "1", IsInt: true, Int: 1}},
			{Name: "stream", Value: &wire.Node{Kind: wire.String, Str: stream}},
			{Name: "type", Value: &wire.Node{Kind: wire.String, Str: "appended"}},
			{Name: "at", Value: &wire.Node{Kind: wire.String, Str: formatInstant(nowFn())}},
			{Name: "idempotency_key", Value: &wire.Node{Kind: wire.String, Str: "key-ev-direct"}},
			{Name: "digest", Value: &wire.Node{Kind: wire.String, Str: sha256Prefixed(recCanon)}},
			{Name: "record", Value: recNode},
		},
	}
	if err := shape.Validate("v1/journal-entry.schema.json", entry); err != nil {
		t.Fatalf("shape.Validate: %v", err)
	}
	if err := ls.st.Ingest(entry); err != nil {
		t.Fatalf("ls.st.Ingest: %v", err)
	}

	_, commit, conflict, serr := bs.stageSegmentAndAdvanceHead(ctx, ls, []*wire.Node{entry})
	if cpAttempts != 1 {
		t.Fatalf("stageSegmentAndAdvanceHead cpAttempts = %d, want 1", cpAttempts)
	}
	if commit != stratum.CommitNotCommitted {
		t.Fatalf("stageSegmentAndAdvanceHead commit = %v, want CommitNotCommitted", commit)
	}
	if conflict != stratum.ConflictNone {
		t.Fatalf("stageSegmentAndAdvanceHead conflict = %v, want ConflictNone", conflict)
	}
	if !errors.Is(serr, backendErr) || errors.Is(serr, ErrInvalidStore) {
		t.Fatalf("stageSegmentAndAdvanceHead err = %v, want backendErr without ErrInvalidStore", serr)
	}

	headAfterStage, valAfterStage, _, err := mem.GetCoherent(ctx, headKey)
	if err != nil {
		t.Fatalf("GetCoherent(head.json) after stageSegmentAndAdvanceHead: %v", err)
	}
	if valAfterStage != valBefore || !bytes.Equal(headAfterStage, headBefore) {
		t.Fatal("published head.json changed after failed size-forced checkpoint in stageSegmentAndAdvanceHead")
	}

	// Clearing the checkpoint fault allows the size-forced checkpoint to succeed and compact the tail.
	mem.SetPutIfAbsentHook(nil)
	rid := fmt.Sprintf("ev-%03d", forcedIdx)
	rec := []byte(fmt.Sprintf(
		`{"v":1,"stream":%q,"record_id":%q,"revision":1,"payload_contract":"contract: notes/v1","payload":{"i":%d},"provenance":{"actor_kind":"process","actor":"test"},"classification":{"retention":"standard","sensitivity":"1-confidential"}}`,
		stream, rid, forcedIdx,
	))
	rcpt, err := bs.Append(ctx, AppendInput{
		Stream:         stream,
		Record:         rec,
		IdempotencyKey: "key-" + rid,
	})
	if err != nil || rcpt.Outcome != "appended" {
		t.Fatalf("Append after clearing checkpoint fault: rcpt=%+v err=%v", rcpt, err)
	}
	_, headCompacted, err := bs.State(ctx, stream)
	if err != nil {
		t.Fatalf("State(%s): %v", stream, err)
	}
	if headCompacted.LatestCheckpoint == nil || len(headCompacted.SegmentsTail) != 0 {
		t.Fatalf("expected compacted head with LatestCheckpoint and empty SegmentsTail, got %+v", headCompacted)
	}
}
