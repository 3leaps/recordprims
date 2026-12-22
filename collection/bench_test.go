package collection_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"

	"github.com/3leaps/recordprims"
	"github.com/3leaps/recordprims/collection"
)

func benchEnvInt(tb testing.TB, name string, def int) int {
	tb.Helper()
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		tb.Fatalf("%s=%q: must be a positive integer", name, v)
	}
	return n
}

type benchFixture struct {
	tb       testing.TB
	dir      string
	store    *recordprims.Store
	open     collection.StreamOpener
	keySeq   int
	journals map[string]int64
}

func newBenchFixture(tb testing.TB) *benchFixture {
	tb.Helper()
	dir := tb.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		tb.Fatal(err)
	}
	fso := recordprims.FSOptions{AllowOverlay: true, AllowTmpfs: true}
	if err := recordprims.Init(dir, recordprims.InitOptions{FS: fso}); err != nil {
		tb.Fatalf("Init: %v", err)
	}
	s, err := recordprims.Open(dir, recordprims.OpenOptions{FS: fso})
	if err != nil {
		tb.Fatalf("Open: %v", err)
	}
	tb.Cleanup(func() { s.Close() })
	return &benchFixture{
		tb:       tb,
		dir:      dir,
		store:    s,
		open:     collection.ExistingStreams(s),
		journals: map[string]int64{},
	}
}

func (f *benchFixture) nextKey(prefix string) string {
	f.keySeq++
	return fmt.Sprintf("%s-%d", prefix, f.keySeq)
}

func (f *benchFixture) stream(id string) *recordprims.Stream {
	f.tb.Helper()
	st, err := f.store.OpenStream(id, recordprims.ModeRevisioned)
	if err != nil {
		f.tb.Fatalf("OpenStream %s: %v", id, err)
	}
	return st
}

func (f *benchFixture) appendRecord(st *recordprims.Stream, id, payload string) recordprims.Pin {
	f.tb.Helper()
	raw := fmt.Sprintf(
		`{"v":1,"stream":%q,"record_id":%q,"revision":1,"payload_contract":"contract: example/v0","payload":%s,"provenance":{"actor_kind":"process","actor":"bench"},"classification":{"retention":"standard","sensitivity":"0-public"}}`,
		st.ID(), id, payload)
	rc, err := st.Append(context.Background(), recordprims.Write{
		Record:         json.RawMessage(raw),
		IdempotencyKey: f.nextKey("rec"),
	})
	if err != nil || rc.Pin == nil {
		f.tb.Fatalf("Append %s/%s: %+v, %v", st.ID(), id, rc, err)
	}
	return *rc.Pin
}

func (f *benchFixture) appendBodyRecord(st *recordprims.Stream, id string, body []byte) recordprims.Pin {
	f.tb.Helper()
	ref, lease, err := f.store.PutBody(context.Background(), bytes.NewReader(body), "application/octet-stream")
	if err != nil {
		f.tb.Fatalf("PutBody %s: %v", id, err)
	}
	raw := fmt.Sprintf(
		`{"v":1,"stream":%q,"record_id":%q,"revision":1,"payload_contract":"contract: example/v0","body":{"digest":%q,"length":%d,"media_type":"application/octet-stream"},"provenance":{"actor_kind":"process","actor":"bench"},"classification":{"retention":"standard","sensitivity":"0-public"}}`,
		st.ID(), id, ref.Digest, ref.Length)
	rc, err := st.Append(context.Background(), recordprims.Write{
		Record:         json.RawMessage(raw),
		IdempotencyKey: f.nextKey("body"),
		Lease:          &lease,
	})
	if err != nil || rc.Pin == nil {
		f.tb.Fatalf("Append body %s/%s: %+v, %v", st.ID(), id, rc, err)
	}
	return *rc.Pin
}

// streamJournalSize returns the on-disk byte length of id's journal file.
// recordprims stores each stream under streams/<sha256(id)[:32]>/journal.ndjson.
func (f *benchFixture) streamJournalSize(id string) int64 {
	f.tb.Helper()
	if sz, ok := f.journals[id]; ok {
		return sz
	}
	sum := sha256.Sum256([]byte(id))
	jpath := filepath.Join(f.dir, "streams", hex.EncodeToString(sum[:])[:32], "journal.ndjson")
	info, err := os.Stat(jpath)
	if err != nil {
		f.tb.Fatalf("stat journal %s (%s): %v", id, jpath, err)
	}
	f.journals[id] = info.Size()
	return info.Size()
}

// memberStreamsJournalBytes sums journal.ndjson sizes strictly across streams
// (excluding the designated body-removal stream and any collection streams).
func (f *benchFixture) memberStreamsJournalBytes(streams []*recordprims.Stream) int64 {
	f.tb.Helper()
	var total int64
	for _, st := range streams {
		total += f.streamJournalSize(st.ID())
	}
	return total
}

// storeDiskBytes returns total journal and index bytes across the store.
func (f *benchFixture) storeDiskBytes() (journalBytes, indexBytes int64) {
	f.tb.Helper()
	streamsRoot := filepath.Join(f.dir, "streams")
	err := filepath.WalkDir(streamsRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		info, serr := d.Info()
		if serr != nil {
			return serr
		}
		switch filepath.Base(path) {
		case "journal.ndjson":
			journalBytes += info.Size()
		default:
			if filepath.Ext(path) == ".idx" || filepath.Base(path) == "index.json" {
				indexBytes += info.Size()
			}
		}
		return nil
	})
	if err != nil {
		f.tb.Fatalf("walk streams: %v", err)
	}
	return journalBytes, indexBytes
}

func reportHeapMetrics(b *testing.B) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	b.ReportMetric(float64(ms.HeapAlloc)/(1024*1024), "heap-alloc-MiB")
	b.ReportMetric(float64(ms.HeapSys)/(1024*1024), "heap-sys-MiB")
}

// BenchmarkCollectionShape10k measures pure shape construction, canonical
// serialization, and strict parsing of a 10,000-member set with no store I/O.
func BenchmarkCollectionShape10k(b *testing.B) {
	pins := make([]recordprims.Pin, collection.MaxMembers)
	for i := range pins {
		h := sha256.Sum256([]byte(fmt.Sprintf("shape-leaf-%05d", i)))
		pins[i] = recordprims.Pin{
			Stream:   fmt.Sprintf("seg-%02d", i%100),
			RecordID: fmt.Sprintf("rec-%05d", i),
			Revision: 1,
			Digest:   "sha256:" + hex.EncodeToString(h[:]),
		}
	}

	col, err := collection.NewSet(pins...)
	if err != nil {
		b.Fatal(err)
	}
	payload, err := col.Payload()
	if err != nil {
		b.Fatal(err)
	}

	b.Run("NewSet+Payload", func(b *testing.B) {
		b.SetBytes(int64(len(payload)))
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			c, err := collection.NewSet(pins...)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := c.Payload(); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("Parse", func(b *testing.B) {
		b.SetBytes(int64(len(payload)))
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			if _, err := collection.Parse(payload); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// BenchmarkVerify10kMultiStream benchmarks serving-mode Verify on a 10,000-member
// collection spread across multiple streams, reporting journal bytes read per op,
// replay count, and replay amplification to measure whether one independent full
// stream scan per member dominates.
//
// Override stream count with RECORDPRIMS_BENCH_10K_STREAMS (default 100,
// yielding 100 records per stream).
func BenchmarkVerify10kMultiStream(b *testing.B) {
	const totalMembers = collection.MaxMembers
	streamCount := benchEnvInt(b, "RECORDPRIMS_BENCH_10K_STREAMS", 100)
	if streamCount > totalMembers {
		streamCount = totalMembers
	}

	f := newBenchFixture(b)
	streams := make([]*recordprims.Stream, streamCount)
	for s := range streamCount {
		streams[s] = f.stream(fmt.Sprintf("shard-%03d", s))
	}

	pins := make([]recordprims.Pin, totalMembers)
	for i := range totalMembers {
		st := streams[i%streamCount]
		pins[i] = f.appendRecord(st, fmt.Sprintf("rec-%05d", i), fmt.Sprintf(`{"i":%d}`, i))
	}

	col, err := collection.NewSet(pins...)
	if err != nil {
		b.Fatal(err)
	}

	memberJournalBytes := f.memberStreamsJournalBytes(streams)
	_, storeIndexBytes := f.storeDiskBytes()

	runVerify := func(b *testing.B, wantOutcome collection.ReportOutcome, extraRefusedStreamBytes int64) {
		b.ReportAllocs()
		b.ResetTimer()
		var memberReplays int64
		var cutJournalBytes int64
		for range b.N {
			rep, err := collection.Verify(context.Background(), f.open, col, collection.VerifyOptions{})
			if err != nil || rep.Outcome != wantOutcome {
				b.Fatalf("Verify: outcome=%s reason=%s err=%v", rep.Outcome, rep.Reason, err)
			}
			for _, sc := range rep.Cuts {
				memberReplays += int64(len(sc.Cuts))
				cutJournalBytes += int64(len(sc.Cuts)) * f.streamJournalSize(sc.Stream)
			}
		}
		b.StopTimer()

		openReplays := float64(streamCount)
		readReplays := float64(memberReplays) / float64(b.N)
		refusedBatchReplays := 0.0
		if extraRefusedStreamBytes > 0 {
			refusedBatchReplays = 1.0
		}
		totalJournalBytesReadPerOp := float64(cutJournalBytes)/float64(b.N) + float64(memberJournalBytes) + float64(extraRefusedStreamBytes)
		b.ReportMetric(readReplays+openReplays+refusedBatchReplays, "replays/op")
		b.ReportMetric(openReplays, "open-replays/op")
		b.ReportMetric(totalJournalBytesReadPerOp, "journal-bytes-read/op")
		b.ReportMetric(float64(memberJournalBytes), "member-journal-bytes")
		b.ReportMetric(float64(storeIndexBytes), "store-index-bytes")
		if memberJournalBytes > 0 {
			b.ReportMetric(totalJournalBytesReadPerOp/float64(memberJournalBytes), "replay-amplification")
		}
		b.ReportMetric(float64(streamCount), "streams")
		reportHeapMetrics(b)
	}

	b.Run("AllServed", func(b *testing.B) {
		runVerify(b, collection.ReportOK, 0)
	})

	b.Run("OneMemberNotServed", func(b *testing.B) {
		// Retire one member on shard-000 so shard-000 refuses the batch and
		// falls back to per-pin ReadServed (N+1 replays on that stream) while
		// remaining shards stay batched.
		if _, err := streams[0].Retire(context.Background(), "rec-00000", recordprims.RetireWithdrawn); err != nil {
			b.Fatalf("Retire: %v", err)
		}
		delete(f.journals, streams[0].ID())
		memberJournalBytes = f.memberStreamsJournalBytes(streams)
		runVerify(b, collection.ReportRefuse, f.streamJournalSize(streams[0].ID()))
	})
}

// BenchmarkList2kDescriptors benchmarks the analytics descriptor-list shape:
// an ordered list of ~2,000 descriptor pins spread across multiple streams,
// exercising AppendCollection and serving-mode Verify.
//
// Override count/streams with RECORDPRIMS_BENCH_2K_MEMBERS (default 2000) and
// RECORDPRIMS_BENCH_2K_STREAMS (default 20).
func BenchmarkList2kDescriptors(b *testing.B) {
	memberCount := benchEnvInt(b, "RECORDPRIMS_BENCH_2K_MEMBERS", 2000)
	if memberCount > collection.MaxMembers {
		memberCount = collection.MaxMembers
	}
	streamCount := benchEnvInt(b, "RECORDPRIMS_BENCH_2K_STREAMS", 20)
	if streamCount > memberCount {
		streamCount = memberCount
	}

	f := newBenchFixture(b)
	streams := make([]*recordprims.Stream, streamCount)
	for s := range streamCount {
		streams[s] = f.stream(fmt.Sprintf("desc-%02d", s))
	}

	pins := make([]recordprims.Pin, memberCount)
	for i := range memberCount {
		st := streams[i%streamCount]
		payload := fmt.Sprintf(
			`{"segment":%d,"rows":500000,"encoding":"ndjson+zstd","min_key":"k%08d","max_key":"k%08d"}`,
			i, i*500000, (i+1)*500000-1)
		pins[i] = f.appendRecord(st, fmt.Sprintf("seg-%05d", i), payload)
	}

	col, err := collection.NewList(pins, false)
	if err != nil {
		b.Fatal(err)
	}

	memberJournalBytes := f.memberStreamsJournalBytes(streams)
	_, storeIndexBytes := f.storeDiskBytes()

	b.Run("AppendCollection", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		var memberReplays int64
		var cutJournalBytes int64
		var colJournalBytesRead int64
		for range b.N {
			// Fresh collection stream and unique RecordID per iteration so
			// multi-iteration calibration passes never collide or accumulate
			// quadratic replay growth on the collection stream.
			b.StopTimer()
			colStream := f.stream(f.nextKey("collections"))
			colHeaderBytes := f.streamJournalSize(colStream.ID())
			recID := f.nextKey("run")
			key := f.nextKey("append-2k")
			b.StartTimer()

			res, err := collection.AppendCollection(context.Background(), colStream, f.open, collection.Write{
				RecordID:       recID,
				IdempotencyKey: key,
				Collection:     col,
				Provenance:     recordprims.Provenance{ActorKind: "process", Actor: "bench"},
				Classification: collection.Classification{Retention: "standard", Sensitivity: "0-public"},
			})
			if err != nil || res.Bound == nil || res.Observations.Outcome != collection.ReportOK {
				b.Fatalf("AppendCollection: bound=%v outcome=%s err=%v", res.Bound, res.Observations.Outcome, err)
			}
			for _, sc := range res.Observations.Cuts {
				memberReplays += int64(len(sc.Cuts))
				cutJournalBytes += int64(len(sc.Cuts)) * f.streamJournalSize(sc.Stream)
			}
			// AppendCollection replays colStream twice per call: boundary cut
			// probe (ReadServed) and Stream.Append.
			colJournalBytesRead += 2 * colHeaderBytes
		}
		b.StopTimer()
		openReplays := float64(streamCount)
		colReplays := 2.0
		readReplays := float64(memberReplays) / float64(b.N)
		memberReadBytes := float64(cutJournalBytes)/float64(b.N) + float64(memberJournalBytes)
		totalBytesRead := memberReadBytes + float64(colJournalBytesRead)/float64(b.N)
		b.ReportMetric(readReplays+openReplays+colReplays, "replays/op")
		b.ReportMetric(openReplays, "open-replays/op")
		b.ReportMetric(totalBytesRead, "journal-bytes-read/op")
		b.ReportMetric(float64(memberJournalBytes), "member-journal-bytes")
		b.ReportMetric(float64(storeIndexBytes), "store-index-bytes")
		if memberJournalBytes > 0 {
			b.ReportMetric(memberReadBytes/float64(memberJournalBytes), "replay-amplification")
		}
		reportHeapMetrics(b)
	})

	b.Run("Verify", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		var memberReplays int64
		var cutJournalBytes int64
		for range b.N {
			rep, err := collection.Verify(context.Background(), f.open, col, collection.VerifyOptions{})
			if err != nil || rep.Outcome != collection.ReportOK {
				b.Fatalf("Verify: outcome=%s reason=%s err=%v", rep.Outcome, rep.Reason, err)
			}
			for _, sc := range rep.Cuts {
				memberReplays += int64(len(sc.Cuts))
				cutJournalBytes += int64(len(sc.Cuts)) * f.streamJournalSize(sc.Stream)
			}
		}
		b.StopTimer()
		openReplays := float64(streamCount)
		readReplays := float64(memberReplays) / float64(b.N)
		memberReadBytes := float64(cutJournalBytes)/float64(b.N) + float64(memberJournalBytes)
		b.ReportMetric(readReplays+openReplays, "replays/op")
		b.ReportMetric(openReplays, "open-replays/op")
		b.ReportMetric(memberReadBytes, "journal-bytes-read/op")
		b.ReportMetric(float64(memberJournalBytes), "member-journal-bytes")
		b.ReportMetric(float64(storeIndexBytes), "store-index-bytes")
		if memberJournalBytes > 0 {
			b.ReportMetric(memberReadBytes/float64(memberJournalBytes), "replay-amplification")
		}
		reportHeapMetrics(b)
	})
}

// BenchmarkVerifyBodiesLargeSegments benchmarks Verify with VerifyOptions{Bodies: true}
// over large body-backed segment records, reporting body throughput (MB/s via
// b.SetBytes) alongside wall time, body bytes read, and journal replay bytes.
//
// Override with RECORDPRIMS_BENCH_SEGMENTS (default 16) and
// RECORDPRIMS_BENCH_SEGMENT_MIB (default 4, yielding 64 MiB per Verify).
func BenchmarkVerifyBodiesLargeSegments(b *testing.B) {
	segCount := benchEnvInt(b, "RECORDPRIMS_BENCH_SEGMENTS", 16)
	if segCount > collection.MaxMembers {
		b.Fatalf("RECORDPRIMS_BENCH_SEGMENTS=%d: exceeds MaxMembers (%d)", segCount, collection.MaxMembers)
	}
	segMiB := benchEnvInt(b, "RECORDPRIMS_BENCH_SEGMENT_MIB", 4)
	if segMiB > 1024 {
		b.Fatalf("RECORDPRIMS_BENCH_SEGMENT_MIB=%d: exceeds 1024 MiB cap", segMiB)
	}
	segSize := segMiB << 20

	f := newBenchFixture(b)
	st := f.stream("segments")

	buf := make([]byte, segSize)
	pins := make([]recordprims.Pin, segCount)
	for i := range segCount {
		// Distinct content per segment (full uint64 index mixed into bytes) so
		// each body stores its own file even past 255 segments.
		var tag [8]byte
		binary.LittleEndian.PutUint64(tag[:], uint64(i+1))
		for j := range buf {
			buf[j] = tag[j&7] ^ byte(j>>3)
		}
		pins[i] = f.appendBodyRecord(st, fmt.Sprintf("seg-%03d", i), buf)
	}

	col, err := collection.NewList(pins, false)
	if err != nil {
		b.Fatal(err)
	}

	totalBodyBytes := int64(segCount) * int64(segSize)
	// Verify with Bodies=true performs:
	//   - 1 OpenExistingStream replay of st,
	//   - segCount ReadServed replays of st, and
	//   - segCount designated body-removal stream replays (ClosureFullContent).
	segJournalSize := f.streamJournalSize(st.ID())
	bodiesJournalSize := f.streamJournalSize(recordprims.DefaultBodyRemovalStream)
	memberJournalBytesReadPerOp := int64(segCount+1) * segJournalSize
	designatedJournalBytesReadPerOp := int64(segCount) * bodiesJournalSize
	totalJournalBytesReadPerOp := memberJournalBytesReadPerOp + designatedJournalBytesReadPerOp

	b.SetBytes(totalBodyBytes)
	b.ReportAllocs()
	b.ResetTimer()
	var memberReplays int64
	for range b.N {
		rep, err := collection.Verify(context.Background(), f.open, col, collection.VerifyOptions{Bodies: true})
		if err != nil || rep.Outcome != collection.ReportOK {
			b.Fatalf("Verify(Bodies=true): outcome=%s reason=%s err=%v", rep.Outcome, rep.Reason, err)
		}
		for _, sc := range rep.Cuts {
			memberReplays += int64(len(sc.Cuts))
		}
	}
	b.StopTimer()

	readServedReplays := float64(memberReplays) / float64(b.N)
	// +1 open replay on st, +segCount designated body-stream replays.
	totalReplays := readServedReplays + 1 + float64(segCount)
	b.ReportMetric(float64(totalBodyBytes), "body-bytes-read/op")
	b.ReportMetric(float64(totalJournalBytesReadPerOp), "journal-bytes-read/op")
	b.ReportMetric(float64(designatedJournalBytesReadPerOp), "designated-journal-bytes-read/op")
	b.ReportMetric(totalReplays, "replays/op")
	reportHeapMetrics(b)
}
