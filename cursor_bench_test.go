package recordprims

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type benchSinkFunc func(ctx context.Context, h FrameHeader, r io.Reader) error

func (f benchSinkFunc) Frame(ctx context.Context, h FrameHeader, r io.Reader) error {
	return f(ctx, h, r)
}

// pinUnderSharedLockContext coordinates deterministic reader/writer lock
// overlap in BenchmarkReadPageReplayCost:
//   - Poll 1 of Err() runs on entry to ReadPage before lock acquisition.
//   - Poll 2 of Err() runs inside withLockNoCreate immediately after LOCK_SH
//     is acquired (before journal replay begins). It closes readerHoldsLock
//     and blocks on releaseReader until the writer goroutine is ready to enter
//     (or has begun) its exclusive lock wait.
type pinUnderSharedLockContext struct {
	context.Context
	polls           atomic.Int32
	readerHoldsLock chan struct{}
	releaseReader   chan struct{}
	releaseOnce     sync.Once
}

func (c *pinUnderSharedLockContext) Release() {
	c.releaseOnce.Do(func() {
		close(c.releaseReader)
	})
}

func (c *pinUnderSharedLockContext) Err() error {
	if c.polls.Add(1) == 2 {
		close(c.readerHoldsLock)
		<-c.releaseReader
	}
	return c.Context.Err()
}

// heapHighWaterSampler polls lock-free runtime/metrics heap counters every
// 200µs in a background goroutine (plus explicit Sample() checkpoints at page
// and frame boundaries) to capture a sampled Go heap maximum for a benchmark
// scenario without triggering stop-the-world ReadMemStats pauses.
type heapHighWaterSampler struct {
	mu               sync.Mutex
	baseObjectsBytes uint64
	peakObjectsBytes uint64
	peakGCLiveBytes  uint64
	peakHeapSysBytes uint64
	stopCh           chan struct{}
	doneCh           chan struct{}
}

func readRuntimeHeapSample() (objectsBytes, gcLiveBytes, heapSysBytes uint64) {
	samples := []metrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/gc/heap/live:bytes"},
		{Name: "/memory/classes/heap/free:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
		{Name: "/memory/classes/heap/stacks:bytes"},
		{Name: "/memory/classes/heap/unused:bytes"},
	}
	metrics.Read(samples)
	if samples[0].Value.Kind() == metrics.KindUint64 {
		objectsBytes = samples[0].Value.Uint64()
	}
	if samples[1].Value.Kind() == metrics.KindUint64 {
		gcLiveBytes = samples[1].Value.Uint64()
	}
	for _, idx := range []int{0, 2, 3, 4, 5} {
		if samples[idx].Value.Kind() == metrics.KindUint64 {
			heapSysBytes += samples[idx].Value.Uint64()
		}
	}
	return objectsBytes, gcLiveBytes, heapSysBytes
}

func startHeapHighWaterSampler() *heapHighWaterSampler {
	runtime.GC()
	obj, live, sys := readRuntimeHeapSample()
	s := &heapHighWaterSampler{
		baseObjectsBytes: obj,
		peakObjectsBytes: obj,
		peakGCLiveBytes:  live,
		peakHeapSysBytes: sys,
		stopCh:           make(chan struct{}),
		doneCh:           make(chan struct{}),
	}
	go func() {
		defer close(s.doneCh)
		ticker := time.NewTicker(200 * time.Microsecond)
		defer ticker.Stop()
		for {
			select {
			case <-s.stopCh:
				return
			case <-ticker.C:
				s.Sample()
			}
		}
	}()
	return s
}

func (s *heapHighWaterSampler) Sample() {
	obj, live, sys := readRuntimeHeapSample()
	s.mu.Lock()
	if obj > s.peakObjectsBytes {
		s.peakObjectsBytes = obj
	}
	if live > s.peakGCLiveBytes {
		s.peakGCLiveBytes = live
	}
	if sys > s.peakHeapSysBytes {
		s.peakHeapSysBytes = sys
	}
	s.mu.Unlock()
}

func (s *heapHighWaterSampler) Stop() (peakObjectsMiB, peakDeltaMiB, peakGCLiveMiB, peakHeapSysMiB float64) {
	s.Sample()
	close(s.stopCh)
	<-s.doneCh
	s.Sample()

	s.mu.Lock()
	defer s.mu.Unlock()
	var delta uint64
	if s.peakObjectsBytes > s.baseObjectsBytes {
		delta = s.peakObjectsBytes - s.baseObjectsBytes
	}
	const mib = float64(1 << 20)
	return float64(s.peakObjectsBytes) / mib,
		float64(delta) / mib,
		float64(s.peakGCLiveBytes) / mib,
		float64(s.peakHeapSysBytes) / mib
}

func cursorBenchEnvInt(tb testing.TB, name string, def int) int {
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

func streamJournalSizeOnDisk(tb testing.TB, dir, streamID string) int64 {
	tb.Helper()
	sum := sha256.Sum256([]byte(streamID))
	sh := hex.EncodeToString(sum[:16])
	fi, err := os.Stat(filepath.Join(dir, "streams", sh, "journal.ndjson"))
	if err != nil {
		tb.Fatalf("stat journal.ndjson: %v", err)
	}
	return fi.Size()
}

func reportCursorMetrics(
	b *testing.B,
	journalBytes int64,
	replaysPerOp float64,
	peakObjectsMiB, peakDeltaMiB, peakGCLiveMiB, peakHeapSysMiB float64,
) {
	b.Helper()
	bytesRead := float64(journalBytes) * replaysPerOp
	amp := 0.0
	if journalBytes > 0 {
		amp = bytesRead / float64(journalBytes)
	}
	b.ReportMetric(float64(journalBytes), "journal-bytes")
	b.ReportMetric(bytesRead, "journal-bytes-read/op")
	b.ReportMetric(replaysPerOp, "replays/op")
	b.ReportMetric(amp, "replay-amplification")
	b.ReportMetric(peakObjectsMiB, "peak-heap-objects-MiB")
	b.ReportMetric(peakDeltaMiB, "peak-heap-delta-MiB")
	b.ReportMetric(peakGCLiveMiB, "peak-gc-live-MiB")
	b.ReportMetric(peakHeapSysMiB, "heap-sys-MiB")
}

// BenchmarkReadPageReplayCost compares a single full Release(PurposeReuse,
// ClosureMetadataOnly) scan against 1-, 10-, and 100-page ReadPage traversals
// over the same journal, a 1-group tail poll after a long prefix (cold
// OpenReadOnly vs warm ReadOnlyStream), confirmed-overlap writer LOCK_EX
// acquisition wait while ReadPage holds LOCK_SH, and reader-signaled concurrent
// end-to-end Append latency.
func BenchmarkReadPageReplayCost(b *testing.B) {
	ctx := context.Background()
	// Total content appends in the base prefix (plus seq=1 stream_opened => baseGroups = appends + 1).
	appends := cursorBenchEnvInt(b, "RECORDPRIMS_BENCH_GROUPS", 99)
	dir := b.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		b.Fatal(err)
	}
	fso := FSOptions{AllowOverlay: true, AllowTmpfs: true}
	store, err := OpenOrInit(dir, OpenOrInitOptions{
		LockTimeout: 5 * time.Second,
		FS:          fso,
	})
	if err != nil {
		b.Fatalf("OpenOrInit: %v", err)
	}
	defer store.Close()

	const streamID = "bench.cursor"
	wst, err := store.OpenStream(streamID, ModeRevisioned)
	if err != nil {
		b.Fatalf("OpenStream: %v", err)
	}

	pad := strings.Repeat("p", 256)
	for i := 0; i < appends; i++ {
		rec := fmt.Sprintf(
			`{"v":1,"stream":%q,"record_id":"rec-%06d","revision":1,"payload_contract":"contract: bench/v1","provenance":{"actor_kind":"process","actor":"bench"},"classification":{"retention":"standard","sensitivity":"0-public"},"payload":{"i":%d,"pad":%q}}`,
			streamID, i, i, pad,
		)
		rc, err := wst.Append(ctx, Write{
			Record:         json.RawMessage(rec),
			IdempotencyKey: fmt.Sprintf("k-%06d", i),
		})
		if err != nil || rc.Pin == nil {
			b.Fatalf("Append %d: %+v, %v", i, rc, err)
		}
	}

	prefixBase, err := wst.CurrentPrefix(ctx)
	if err != nil {
		b.Fatalf("CurrentPrefix base: %v", err)
	}
	totalBaseGroups := uint64(appends + 1)
	baseJournalBytes := streamJournalSizeOnDisk(b, dir, streamID)

	ro, err := OpenReadOnly(dir, ReadOnlyOptions{
		LockTimeout: 5 * time.Second,
		FS:          fso,
	})
	if err != nil {
		b.Fatalf("OpenReadOnly: %v", err)
	}
	defer ro.Close()
	rst, err := ro.OpenExistingStream(streamID)
	if err != nil {
		b.Fatalf("ro.OpenExistingStream: %v", err)
	}

	b.Run("FullScanReleaseReuse", func(b *testing.B) {
		sampler := startHeapHighWaterSampler()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			res, err := rst.Release(ctx, UseRequest{
				Purpose: PurposeReuse,
				Closure: ClosureMetadataOnly,
			}, benchSinkFunc(func(_ context.Context, _ FrameHeader, r io.Reader) error {
				_, err := io.Copy(io.Discard, r)
				sampler.Sample()
				return err
			}))
			if err != nil || res.Outcome != ReleaseReleased {
				sampler.Stop()
				b.Fatalf("Release: %+v, %v", res, err)
			}
			sampler.Sample()
		}
		b.StopTimer()
		pObj, pDelta, pLive, pSys := sampler.Stop()
		reportCursorMetrics(b, baseJournalBytes, 1.0, pObj, pDelta, pLive, pSys)
	})

	for _, targetPages := range []uint64{1, 10, 100} {
		maxGroups := (totalBaseGroups + targetPages - 1) / targetPages
		if maxGroups == 0 {
			maxGroups = 1
		}
		b.Run(fmt.Sprintf("ReadPage/%dPages", targetPages), func(b *testing.B) {
			sampler := startHeapHighWaterSampler()
			var totalCalls uint64
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				var after *StreamPrefix
				var through *StreamPrefix
				var seen uint64
				for {
					pg, err := rst.ReadPage(ctx, after, through, PageLimits{
						MaxGroups:  maxGroups,
						MaxEntries: MaxPageEntriesCeiling,
						MaxBytes:   MaxPageBytesCeiling,
					})
					if err != nil {
						sampler.Stop()
						b.Fatalf("ReadPage: %v", err)
					}
					sampler.Sample()
					totalCalls++
					if through == nil {
						tb := pg.Through
						through = &tb
					}
					seen += uint64(len(pg.Groups))
					next := pg.NextAfter
					after = &next
					if pg.AtBound {
						break
					}
				}
				if seen != totalBaseGroups {
					sampler.Stop()
					b.Fatalf("seen groups=%d, want %d", seen, totalBaseGroups)
				}
			}
			b.StopTimer()
			pObj, pDelta, pLive, pSys := sampler.Stop()
			reportCursorMetrics(b, baseJournalBytes, float64(totalCalls)/float64(b.N), pObj, pDelta, pLive, pSys)
		})
	}

	// Append 1 tail group after prefixBase to measure 1-group tail polling after a long prefix.
	tailRec := fmt.Sprintf(
		`{"v":1,"stream":%q,"record_id":"rec-tail","revision":1,"payload_contract":"contract: bench/v1","provenance":{"actor_kind":"process","actor":"bench"},"classification":{"retention":"standard","sensitivity":"0-public"},"payload":{"tail":true,"pad":%q}}`,
		streamID, pad,
	)
	if rc, err := wst.Append(ctx, Write{
		Record:         json.RawMessage(tailRec),
		IdempotencyKey: "k-tail",
	}); err != nil || rc.Pin == nil {
		b.Fatalf("Append tail: %+v, %v", rc, err)
	}
	tailJournalBytes := streamJournalSizeOnDisk(b, dir, streamID)

	b.Run("Tail1Group/WarmHandle", func(b *testing.B) {
		sampler := startHeapHighWaterSampler()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			pg, err := rst.ReadPage(ctx, &prefixBase, nil, PageLimits{})
			sampler.Sample()
			if err != nil || !pg.AtBound || len(pg.Groups) != 1 {
				sampler.Stop()
				b.Fatalf("warm tail ReadPage: %+v, %v", pg, err)
			}
		}
		b.StopTimer()
		pObj, pDelta, pLive, pSys := sampler.Stop()
		reportCursorMetrics(b, tailJournalBytes, 1.0, pObj, pDelta, pLive, pSys)
	})

	b.Run("Tail1Group/ColdOpenReadOnly", func(b *testing.B) {
		sampler := startHeapHighWaterSampler()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			coldRO, err := OpenReadOnly(dir, ReadOnlyOptions{
				LockTimeout: 5 * time.Second,
				FS:          fso,
			})
			if err != nil {
				sampler.Stop()
				b.Fatalf("cold OpenReadOnly: %v", err)
			}
			coldSt, err := coldRO.OpenExistingStream(streamID)
			if err != nil {
				_ = coldRO.Close()
				sampler.Stop()
				b.Fatalf("cold OpenExistingStream: %v", err)
			}
			sampler.Sample()
			pg, err := coldSt.ReadPage(ctx, &prefixBase, nil, PageLimits{})
			sampler.Sample()
			_ = coldRO.Close()
			if err != nil || !pg.AtBound || len(pg.Groups) != 1 {
				sampler.Stop()
				b.Fatalf("cold tail ReadPage: %+v, %v", pg, err)
			}
		}
		b.StopTimer()
		pObj, pDelta, pLive, pSys := sampler.Stop()
		// OpenExistingStream replays once + ReadPage replays once = 2 replays/op.
		reportCursorMetrics(b, tailJournalBytes, 2.0, pObj, pDelta, pLive, pSys)
	})

	// 1. Confirmed-overlap writer LOCK_EX acquisition wait while ReadPage holds
	// LOCK_SH across a full journal replay (pure lock acquisition wait,
	// excluding writer Append replay and fsync work).
	b.Run("WriterLockWaitDuringReadPage", func(b *testing.B) {
		sampler := startHeapHighWaterSampler()
		var totalLockWait time.Duration
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			pinCtx := &pinUnderSharedLockContext{
				Context:         ctx,
				readerHoldsLock: make(chan struct{}),
				releaseReader:   make(chan struct{}),
			}
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := rst.ReadPage(pinCtx, &prefixBase, nil, PageLimits{}); err != nil {
					b.Errorf("concurrent ReadPage: %v", err)
				}
			}()
			<-pinCtx.readerHoldsLock

			// Prove LOCK_SH is actively held right now via a zero-timeout LOCK_EX probe.
			if _, probeRel, probeErr := acquireRootLockExclusive(store.root, store.fso, 0); !errors.Is(probeErr, ErrLocked) {
				if probeRel != nil {
					_ = probeRel()
				}
				pinCtx.Release()
				wg.Wait()
				sampler.Stop()
				b.Fatalf("expected zero-timeout LOCK_EX probe to fail with ErrLocked while ReadPage holds LOCK_SH, got %v", probeErr)
			}

			// Start a 200µs timer immediately before the timed blocking LOCK_EX
			// call so pinCtx.Release fires ~200µs after the wait begins under normal
			// goroutine scheduling (without guaranteeing overlap across arbitrary stalls).
			timer := time.AfterFunc(200*time.Microsecond, pinCtx.Release)
			tLock := time.Now()
			_, relEx, lockErr := acquireRootLockExclusive(store.root, store.fso, 30*time.Second)
			lockWait := time.Since(tLock)
			timer.Stop()
			pinCtx.Release()
			if lockErr != nil {
				wg.Wait()
				sampler.Stop()
				b.Fatalf("writer LOCK_EX acquisition wait failed: %v", lockErr)
			}
			_ = relEx()
			totalLockWait += lockWait
			sampler.Sample()
			wg.Wait()
		}
		b.StopTimer()
		pObj, pDelta, pLive, pSys := sampler.Stop()
		reportCursorMetrics(b, tailJournalBytes, 1.0, pObj, pDelta, pLive, pSys)
		b.ReportMetric(float64(totalLockWait.Microseconds())/float64(b.N), "writer-lock-wait-us/op")
	})

	// 2. Reader-signaled concurrent end-to-end Append latency (LOCK_EX wait +
	// writer journal replay + write + fsync).
	b.Run("ConcurrentWriterEndToEndAppend", func(b *testing.B) {
		sampler := startHeapHighWaterSampler()
		var totalAppendLatency time.Duration
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			wRec := json.RawMessage(fmt.Sprintf(
				`{"v":1,"stream":%q,"record_id":"rec-w-%06d","revision":1,"payload_contract":"contract: bench/v1","provenance":{"actor_kind":"process","actor":"bench"},"classification":{"retention":"standard","sensitivity":"0-public"},"payload":{"w":%d}}`,
				streamID, i, i,
			))
			wKey := fmt.Sprintf("kw-%06d", i)
			pinCtx := &pinUnderSharedLockContext{
				Context:         ctx,
				readerHoldsLock: make(chan struct{}),
				releaseReader:   make(chan struct{}),
			}
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := rst.ReadPage(pinCtx, &prefixBase, nil, PageLimits{}); err != nil {
					b.Errorf("concurrent ReadPage: %v", err)
				}
			}()
			<-pinCtx.readerHoldsLock
			timer := time.AfterFunc(200*time.Microsecond, pinCtx.Release)
			tStart := time.Now()
			_, appendErr := wst.Append(ctx, Write{
				Record:         wRec,
				IdempotencyKey: wKey,
			})
			appendElapsed := time.Since(tStart)
			timer.Stop()
			pinCtx.Release()
			if appendErr != nil {
				wg.Wait()
				sampler.Stop()
				b.Fatalf("concurrent writer Append: %v", appendErr)
			}
			totalAppendLatency += appendElapsed
			sampler.Sample()
			wg.Wait()
		}
		b.StopTimer()
		pObj, pDelta, pLive, pSys := sampler.Stop()
		finalJournalBytes := streamJournalSizeOnDisk(b, dir, streamID)
		reportCursorMetrics(b, finalJournalBytes, 1.0, pObj, pDelta, pLive, pSys)
		b.ReportMetric(float64(totalAppendLatency.Microseconds())/float64(b.N), "reader-signaled-append-us/op")
	})
}
