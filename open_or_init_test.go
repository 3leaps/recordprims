package recordprims

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/3leaps/recordprims/internal/lock"
)

type ooiFixedClock struct{ t time.Time }

func (c *ooiFixedClock) Now() time.Time { return c.t }

func makeEmptyOwnerDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "empty")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func openOrInitTestOpts() OpenOrInitOptions {
	return OpenOrInitOptions{
		FS: FSOptions{AllowTmpfs: true, AllowOverlay: true},
	}
}

func TestOpenOrInitCreatesLeafAndReopensIdempotently(t *testing.T) {
	parent := t.TempDir()
	leaf := filepath.Join(parent, "store")

	clk := &ooiFixedClock{t: time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)}
	opts := openOrInitTestOpts()
	opts.Clock = clk
	opts.IdempotencyWindow = 48 * time.Hour
	opts.BodyRemovalStream = "custom-bodies"

	s1, err := OpenOrInit(leaf, opts)
	if err != nil {
		t.Fatalf("first OpenOrInit: %v", err)
	}
	if !s1.InitializedByOpen() {
		t.Fatal("first OpenOrInit: expected InitializedByOpen() == true")
	}
	storeID := s1.StoreID()
	if got := s1.IdempotencyWindow(); got != 48*time.Hour {
		t.Fatalf("IdempotencyWindow = %v, want 48h", got)
	}
	if got := s1.Profile().Runtime.BodyRemovalStream; got != "custom-bodies" {
		t.Fatalf("BodyRemovalStream = %q, want custom-bodies", got)
	}

	// Verify child stream, record, and body writes succeed inside newly created leaf.
	ctx := context.Background()
	ref, lease, err := s1.PutBody(ctx, bytes.NewReader([]byte("hello-open-or-init")), "text/plain")
	if err != nil {
		t.Fatalf("PutBody: %v", err)
	}
	st, err := s1.OpenStream("s.ooi", ModeRevisioned)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	rec, err := st.Append(ctx, Write{
		IdempotencyKey: "k-ooi-1",
		Record:         testRecordJSON("s.ooi", "r1", 1, "", &ref),
		Lease:          &lease,
	})
	if err != nil || rec.Outcome != OutcomeAppended {
		t.Fatalf("Append: rec=%+v err=%v", rec, err)
	}
	if err := s1.Close(); err != nil {
		t.Fatalf("Close s1: %v", err)
	}

	// Reopen with unset creation options accepts persisted settings and reports InitializedByOpen() == false.
	s2, err := OpenOrInit(leaf, openOrInitTestOpts())
	if err != nil {
		t.Fatalf("second OpenOrInit (unset): %v", err)
	}
	defer s2.Close()
	if s2.InitializedByOpen() {
		t.Fatal("second OpenOrInit (unset): expected InitializedByOpen() == false")
	}
	if s2.StoreID() != storeID {
		t.Fatalf("StoreID changed: got %s want %s", s2.StoreID(), storeID)
	}
	if s2.IdempotencyWindow() != 48*time.Hour || s2.Profile().Runtime.BodyRemovalStream != "custom-bodies" {
		t.Fatalf("persisted options changed: win=%v brs=%q", s2.IdempotencyWindow(), s2.Profile().Runtime.BodyRemovalStream)
	}

	// Reopen with identical explicit options succeeds idempotently.
	s3, err := OpenOrInit(leaf, opts)
	if err != nil {
		t.Fatalf("third OpenOrInit (matching explicit): %v", err)
	}
	defer s3.Close()
	if s3.InitializedByOpen() {
		t.Fatal("third OpenOrInit (matching explicit): expected InitializedByOpen() == false")
	}
	if s3.StoreID() != storeID {
		t.Fatalf("StoreID mismatch: got %s want %s", s3.StoreID(), storeID)
	}

	// Open and OpenExisting always report InitializedByOpen() == false.
	s4, err := Open(leaf, OpenOptions{FS: FSOptions{AllowTmpfs: true, AllowOverlay: true}})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s4.Close()
	if s4.InitializedByOpen() {
		t.Fatal("Open: expected InitializedByOpen() == false")
	}
	s5, err := OpenExisting(leaf, OpenOptions{FS: FSOptions{AllowTmpfs: true, AllowOverlay: true}})
	if err != nil {
		t.Fatalf("OpenExisting: %v", err)
	}
	defer s5.Close()
	if s5.InitializedByOpen() {
		t.Fatal("OpenExisting: expected InitializedByOpen() == false")
	}
}

func TestOpenOrInitExistingEmptyDir(t *testing.T) {
	dir := makeEmptyOwnerDir(t)
	s, err := OpenOrInit(dir, openOrInitTestOpts())
	if err != nil {
		t.Fatalf("OpenOrInit on empty 0700 dir: %v", err)
	}
	defer s.Close()
	if !s.InitializedByOpen() {
		t.Fatal("expected InitializedByOpen() == true for empty dir")
	}
}

func TestOpenOrInitOptionMismatchRefused(t *testing.T) {
	parent := t.TempDir()
	leaf := filepath.Join(parent, "store")

	initOpts := openOrInitTestOpts()
	initOpts.IdempotencyWindow = 24 * time.Hour
	initOpts.BodyRemovalStream = "bodies.custom"
	s, err := OpenOrInit(leaf, initOpts)
	if err != nil {
		t.Fatalf("OpenOrInit create: %v", err)
	}
	s.Close()

	// Mismatched IdempotencyWindow: exact message text preserved, matches both ErrOptionMismatch and ErrStoreInvalid.
	badWin := openOrInitTestOpts()
	badWin.IdempotencyWindow = 12 * time.Hour
	_, err = OpenOrInit(leaf, badWin)
	if !errors.Is(err, ErrOptionMismatch) || !errors.Is(err, ErrStoreInvalid) ||
		errors.Is(err, ErrIncompleteInit) || errors.Is(err, ErrDirectoryNotEmpty) || IsIndeterminate(err) {
		t.Fatalf("mismatched window: got %v (indet=%v), want determinate ErrOptionMismatch wrapping ErrStoreInvalid", err, IsIndeterminate(err))
	}
	if err.Error() != "recordprims: invalid store: idempotency window mismatch" {
		t.Fatalf("mismatched window message changed: got %q", err.Error())
	}

	// Mismatched BodyRemovalStream: exact message text preserved, matches both ErrOptionMismatch and ErrStoreInvalid.
	badBRS := openOrInitTestOpts()
	badBRS.BodyRemovalStream = "bodies"
	_, err = OpenOrInit(leaf, badBRS)
	if !errors.Is(err, ErrOptionMismatch) || !errors.Is(err, ErrStoreInvalid) ||
		errors.Is(err, ErrIncompleteInit) || errors.Is(err, ErrDirectoryNotEmpty) || IsIndeterminate(err) {
		t.Fatalf("mismatched body_removal_stream: got %v (indet=%v), want determinate ErrOptionMismatch wrapping ErrStoreInvalid", err, IsIndeterminate(err))
	}
	if err.Error() != "recordprims: invalid store: body_removal_stream mismatch" {
		t.Fatalf("mismatched body_removal_stream message changed: got %q", err.Error())
	}

	// Both options mismatched: IdempotencyWindow is reported first.
	badBoth := openOrInitTestOpts()
	badBoth.IdempotencyWindow = 12 * time.Hour
	badBoth.BodyRemovalStream = "bodies"
	_, err = OpenOrInit(leaf, badBoth)
	if !errors.Is(err, ErrOptionMismatch) || !errors.Is(err, ErrStoreInvalid) || IsIndeterminate(err) {
		t.Fatalf("both mismatched: got %v (indet=%v)", err, IsIndeterminate(err))
	}
	if err.Error() != "recordprims: invalid store: idempotency window mismatch" {
		t.Fatalf("both mismatched precedence: got %q, want idempotency window mismatch first", err.Error())
	}

	// Matching millisecond quantization (e.g. 24h + 500us == 24h in ms) succeeds idempotently.
	quantized := openOrInitTestOpts()
	quantized.IdempotencyWindow = 24*time.Hour + 500*time.Microsecond
	s2, err := OpenOrInit(leaf, quantized)
	if err != nil {
		t.Fatalf("ms-quantized matching window: %v", err)
	}
	s2.Close()

	// Store damage (profile digest mismatch) must remain ErrStoreInvalid and NOT match ErrOptionMismatch.
	profPath := filepath.Join(leaf, fileProfile)
	rawProf, err := os.ReadFile(profPath)
	if err != nil {
		t.Fatal(err)
	}
	corruptProf := strings.Replace(string(rawProf), "bodies.custom", "bodies.tamper", 1)
	if corruptProf == string(rawProf) {
		t.Fatal("failed to tamper profile.json")
	}
	if err := os.WriteFile(profPath, []byte(corruptProf), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = OpenOrInit(leaf, openOrInitTestOpts())
	if !errors.Is(err, ErrStoreInvalid) || errors.Is(err, ErrOptionMismatch) || IsIndeterminate(err) {
		t.Fatalf("profile mismatch damage: got %v (isOptionMismatch=%v), want ErrStoreInvalid and not ErrOptionMismatch", err, errors.Is(err, ErrOptionMismatch))
	}
}

func TestOpenOrInitPhase0ValidationBeforeDiskTouch(t *testing.T) {
	parent := t.TempDir()
	leaf := filepath.Join(parent, "should-not-exist")

	cases := []struct {
		name string
		opts func() OpenOrInitOptions
	}{
		{"negative_window", func() OpenOrInitOptions {
			o := openOrInitTestOpts()
			o.IdempotencyWindow = -time.Second
			return o
		}},
		{"sub_ms_window", func() OpenOrInitOptions {
			o := openOrInitTestOpts()
			o.IdempotencyWindow = 500 * time.Microsecond
			return o
		}},
		{"invalid_body_stream", func() OpenOrInitOptions {
			o := openOrInitTestOpts()
			o.BodyRemovalStream = "../evil"
			return o
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := OpenOrInit(leaf, tc.opts()); !errors.Is(err, ErrSchema) || IsIndeterminate(err) {
				t.Fatalf("got %v (indet=%v), want determinate ErrSchema", err, IsIndeterminate(err))
			}
			if _, statErr := os.Lstat(leaf); !os.IsNotExist(statErr) {
				t.Fatalf("leaf was created despite Phase 0 ErrSchema: stat=%v", statErr)
			}
		})
	}
}

func TestOpenOrInitMissingParentAndNotFoundExclusivity(t *testing.T) {
	base := t.TempDir()
	missingParentLeaf := filepath.Join(base, "no-such-parent", "store")

	_, err := OpenOrInit(missingParentLeaf, openOrInitTestOpts())
	var ioe *IOError
	if !errors.As(err, &ioe) || ioe.Op != "open" || ioe.Class != "not_found" || IsIndeterminate(err) {
		t.Fatalf("missing parent: got %v (indet=%v), want determinate IOError{open, not_found}", err, IsIndeterminate(err))
	}
	if errors.Is(err, ErrStoreInvalid) || errors.Is(err, ErrStoreNotFound) {
		t.Fatalf("missing parent must not be ErrStoreInvalid or ErrStoreNotFound: %v", err)
	}
	if _, statErr := os.Lstat(filepath.Join(base, "no-such-parent")); !os.IsNotExist(statErr) {
		t.Fatalf("OpenOrInit created ancestor directory: %v", statErr)
	}

	// Verify no other refusal path in OpenOrInit returns IOError{Class: "not_found"}:
	// 1) Invalid lexical paths ("", ".", "..", root, intermediate "..")
	badPaths := []string{
		"",
		".",
		"..",
		string(filepath.Separator),
		filepath.Join(base, "sub") + string(filepath.Separator) + "..",
		base + string(filepath.Separator) + "sub" + string(filepath.Separator) + ".." + string(filepath.Separator) + "leaf",
	}
	for _, p := range badPaths {
		_, berr := OpenOrInit(p, openOrInitTestOpts())
		if !errors.Is(berr, ErrStoreInvalid) || IsIndeterminate(berr) {
			t.Fatalf("bad path %q: got %v, want determinate ErrStoreInvalid", p, berr)
		}
		var bioe *IOError
		if errors.As(berr, &bioe) && bioe.Class == "not_found" {
			t.Fatalf("bad path %q unexpectedly returned not_found: %v", p, berr)
		}
	}

	// 2) Corrupt existing store missing profile.json (STORE present, profile.json absent) -> ErrStoreInvalid, never not_found.
	corrupt := makeEmptyOwnerDir(t)
	if err := os.WriteFile(filepath.Join(corrupt, "STORE"), []byte(`{"format":"recordprims-fs/v2","store_id":"0123456789abcdef0123456789abcdef","key_generation":1,"created_at":"2026-12-22T00:00:00.000000Z","idempotency_window_ms":60000}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, cerr := OpenOrInit(corrupt, openOrInitTestOpts())
	if !errors.Is(cerr, ErrStoreInvalid) {
		t.Fatalf("corrupt store missing profile.json: got %v, want ErrStoreInvalid", cerr)
	}
	var cioe *IOError
	if errors.As(cerr, &cioe) && cioe.Class == "not_found" {
		t.Fatalf("corrupt store unexpectedly returned not_found: %v", cerr)
	}

	// 3) Existing file as parent -> ErrStoreInvalid (not not_found).
	fileParent := filepath.Join(base, "not-a-dir")
	if err := os.WriteFile(fileParent, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, fperr := OpenOrInit(filepath.Join(fileParent, "leaf"), openOrInitTestOpts())
	if !errors.Is(fperr, ErrStoreInvalid) {
		t.Fatalf("file parent: got %v, want ErrStoreInvalid", fperr)
	}
	var fpioe *IOError
	if errors.As(fperr, &fpioe) && fpioe.Class == "not_found" {
		t.Fatalf("file parent unexpectedly returned not_found: %v", fperr)
	}
}

func TestOpenOrInitInvariantAIncompleteVsForeignAndLockCases(t *testing.T) {
	// All 5 known store artifacts without STORE -> ErrIncompleteInit (both without lock and with empty lock).
	artifacts := []struct {
		name  string
		isDir bool
	}{
		{"attempt.key", false},
		{"diag.key", false},
		{"profile.json", false},
		{"streams", true},
		{"bodies", true},
	}
	for _, withLock := range []bool{false, true} {
		for _, art := range artifacts {
			label := art.name
			if withLock {
				label += "+lock"
			}
			t.Run("incomplete_"+label, func(t *testing.T) {
				dir := makeEmptyOwnerDir(t)
				if art.isDir {
					if err := os.Mkdir(filepath.Join(dir, art.name), 0o700); err != nil {
						t.Fatal(err)
					}
				} else {
					if err := os.WriteFile(filepath.Join(dir, art.name), []byte("partial"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				if withLock {
					if err := os.WriteFile(filepath.Join(dir, "lock"), nil, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				_, err := OpenOrInit(dir, openOrInitTestOpts())
				if !errors.Is(err, ErrIncompleteInit) || !errors.Is(err, ErrStoreInvalid) || errors.Is(err, ErrDirectoryNotEmpty) || IsIndeterminate(err) {
					t.Fatalf("artifact %s: got %v (indet=%v), want determinate ErrIncompleteInit", label, err, IsIndeterminate(err))
				}
				if !withLock {
					if _, lerr := os.Lstat(filepath.Join(dir, "lock")); !os.IsNotExist(lerr) {
						t.Fatalf("OpenOrInit created stray lock file in lock-absent incomplete dir: %v", lerr)
					}
				}
				// Verify no repair / STORE not created.
				if _, serr := os.Lstat(filepath.Join(dir, "STORE")); !os.IsNotExist(serr) {
					t.Fatalf("OpenOrInit unexpectedly wrote STORE: %v", serr)
				}
			})
		}
	}

	// Foreign non-empty directory -> ErrDirectoryNotEmpty, zero stray lock created.
	t.Run("foreign_dir_no_stray_lock", func(t *testing.T) {
		dir := makeEmptyOwnerDir(t)
		if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("user data"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := OpenOrInit(dir, openOrInitTestOpts())
		if !errors.Is(err, ErrDirectoryNotEmpty) || !errors.Is(err, ErrStoreInvalid) || errors.Is(err, ErrIncompleteInit) || IsIndeterminate(err) {
			t.Fatalf("foreign dir: got %v (indet=%v), want determinate ErrDirectoryNotEmpty", err, IsIndeterminate(err))
		}
		if _, lerr := os.Lstat(filepath.Join(dir, "lock")); !os.IsNotExist(lerr) {
			t.Fatalf("OpenOrInit created stray lock file in foreign directory: %v", lerr)
		}
	})

	// Lock-only case 1: empty 0-byte lock file only (crash after lock before attempt.key, or empty foreign lock) -> initializes cleanly.
	t.Run("empty_lock_only_initializes", func(t *testing.T) {
		dir := makeEmptyOwnerDir(t)
		if err := os.WriteFile(filepath.Join(dir, "lock"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := OpenOrInit(dir, openOrInitTestOpts())
		if err != nil {
			t.Fatalf("empty lock-only dir: %v", err)
		}
		defer s.Close()
		if !s.InitializedByOpen() {
			t.Fatal("empty lock-only dir: expected InitializedByOpen() == true")
		}
	})

	// Lock-only case 2: non-empty lock file (> 0 bytes) without STORE -> ErrDirectoryNotEmpty, content preserved.
	t.Run("nonempty_lock_only_refused", func(t *testing.T) {
		dir := makeEmptyOwnerDir(t)
		lockPath := filepath.Join(dir, "lock")
		if err := os.WriteFile(lockPath, []byte("pid=9999\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := OpenOrInit(dir, openOrInitTestOpts())
		if !errors.Is(err, ErrDirectoryNotEmpty) || !errors.Is(err, ErrStoreInvalid) || errors.Is(err, ErrIncompleteInit) || IsIndeterminate(err) {
			t.Fatalf("nonempty lock-only dir: got %v (indet=%v), want determinate ErrDirectoryNotEmpty", err, IsIndeterminate(err))
		}
		got, rerr := os.ReadFile(lockPath)
		if rerr != nil || string(got) != "pid=9999\n" {
			t.Fatalf("nonempty lock modified: data=%q err=%v", string(got), rerr)
		}
	})

	// Legacy pre-0.1.3 store (STORE present, lock absent) -> OpenOrInit opens cleanly and reports InitializedByOpen() == false.
	t.Run("legacy_store_without_lock", func(t *testing.T) {
		dir := makeEmptyOwnerDir(t)
		if err := Init(dir, InitOptions{FS: FSOptions{AllowTmpfs: true, AllowOverlay: true}}); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(dir, "lock")); err != nil {
			t.Fatal(err)
		}
		s, err := OpenOrInit(dir, openOrInitTestOpts())
		if err != nil {
			t.Fatalf("legacy store without lock: %v", err)
		}
		defer s.Close()
		if s.InitializedByOpen() {
			t.Fatal("legacy store without lock: expected InitializedByOpen() == false")
		}
	})
}

func TestOpenOrInitConcurrentRaceAndPartialArtifactContention(t *testing.T) {
	// 1. N concurrent goroutines calling OpenOrInit on an absent leaf serialize
	//    on LOCK_EX: exactly 1 initializes, N-1 open the exact same StoreID.
	parent := t.TempDir()
	leaf := filepath.Join(parent, "race-store")
	const n = 8
	start := make(chan struct{})
	var (
		wg        sync.WaitGroup
		initCount atomic.Int32
		storeIDs  = make([]string, n)
		errs      = make([]error, n)
	)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			opts := openOrInitTestOpts()
			opts.LockTimeout = 5 * time.Second
			s, err := OpenOrInit(leaf, opts)
			if err != nil {
				errs[idx] = err
				return
			}
			storeIDs[idx] = s.StoreID()
			if s.InitializedByOpen() {
				initCount.Add(1)
			}
			_ = s.Close()
		}(i)
	}
	close(start)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("goroutine %d failed: %v", i, err)
		}
	}
	if got := initCount.Load(); got != 1 {
		t.Fatalf("InitializedByOpen count = %d, want exactly 1", got)
	}
	for i := 1; i < n; i++ {
		if storeIDs[i] != storeIDs[0] {
			t.Fatalf("StoreID diverged: [0]=%s [%d]=%s", storeIDs[0], i, storeIDs[i])
		}
	}

	// 2. Partial-artifact contention under LOCK_EX:
	//    simulate a first initializer holding LOCK_EX after writing attempt.key
	//    but before committing STORE. A second OpenOrInit with LockTimeout == 0
	//    must return ErrLocked (NOT false ErrIncompleteInit!).
	dir := makeEmptyOwnerDir(t)
	lockPath := filepath.Join(dir, "lock")
	if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "attempt.key"), bytes.Repeat([]byte{0x42}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	rel, err := lock.Acquire(lockPath, 0)
	if err != nil {
		t.Fatalf("acquire external lock: %v", err)
	}
	fastOpts := openOrInitTestOpts()
	fastOpts.LockTimeout = 0
	_, err = OpenOrInit(dir, fastOpts)
	if !errors.Is(err, ErrLocked) || IsIndeterminate(err) {
		rel()
		t.Fatalf("contended partial-artifact OpenOrInit: got %v (indet=%v), want determinate ErrLocked", err, IsIndeterminate(err))
	}
	rel()

	// Once lock is released without STORE having been written (simulating crash),
	// the next OpenOrInit determinately refuses with ErrIncompleteInit.
	_, err = OpenOrInit(dir, openOrInitTestOpts())
	if !errors.Is(err, ErrIncompleteInit) {
		t.Fatalf("post-crash partial-artifact OpenOrInit: got %v, want ErrIncompleteInit", err)
	}
}

func TestOpenOrInitVsOpenReadOnlyConcurrency(t *testing.T) {
	parent := t.TempDir()
	leaf := filepath.Join(parent, "ro-race-store")

	// Start OpenOrInit and OpenReadOnly concurrently; OpenReadOnly either
	// fails cleanly (before lock/leaf exist) or sees a complete valid store.
	var wg sync.WaitGroup
	roErrCh := make(chan error, 1)
	start := make(chan struct{})
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		opts := openOrInitTestOpts()
		opts.LockTimeout = 5 * time.Second
		s, err := OpenOrInit(leaf, opts)
		if err != nil {
			t.Errorf("OpenOrInit: %v", err)
			return
		}
		defer s.Close()
		st, err := s.OpenStream("s.ro", ModeSingleRevision)
		if err != nil {
			t.Errorf("OpenStream: %v", err)
			return
		}
		_, err = st.Append(context.Background(), Write{
			IdempotencyKey: "k1",
			Record:         testRecordJSON("s.ro", "r1", 1, "ok", nil),
		})
		if err != nil {
			t.Errorf("Append: %v", err)
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		ro, err := OpenReadOnly(leaf, ReadOnlyOptions{
			LockTimeout: 5 * time.Second,
			FS:          FSOptions{AllowTmpfs: true, AllowOverlay: true},
		})
		if err != nil {
			roErrCh <- err
			return
		}
		defer ro.Close()
		_, err = ro.ListStreams()
		roErrCh <- err
	}()
	close(start)
	wg.Wait()
	roErr := <-roErrCh
	if roErr != nil {
		// Acceptable pre-init errors: ErrStoreInvalid (dir not yet created) or
		// IOError{lock, not_found} (dir created, lock not yet created).
		var ioe *IOError
		if !errors.Is(roErr, ErrStoreInvalid) && !(errors.As(roErr, &ioe) && ioe.Op == "lock" && ioe.Class == "not_found") {
			t.Fatalf("unexpected OpenReadOnly error during OpenOrInit race: %v", roErr)
		}
	}

	// After OpenOrInit finishes, OpenReadOnly must succeed and see stream s.ro.
	ro, err := OpenReadOnly(leaf, ReadOnlyOptions{
		LockTimeout: 5 * time.Second,
		FS:          FSOptions{AllowTmpfs: true, AllowOverlay: true},
	})
	if err != nil {
		t.Fatalf("OpenReadOnly after OpenOrInit: %v", err)
	}
	defer ro.Close()
	streams, err := ro.ListStreams()
	if err != nil || len(streams) != 1 || streams[0].ID != "s.ro" {
		t.Fatalf("ListStreams = %+v err=%v", streams, err)
	}
	st, err := ro.OpenExistingStream("s.ro")
	if err != nil {
		t.Fatalf("OpenExistingStream: %v", err)
	}
	res, err := st.ReadServed(context.Background(), Pin{Stream: "s.ro", RecordID: "r1", Revision: 1, Digest: mustHeadDigest(t, st, "r1")}, ClosureMetadataOnly, nil)
	if err != nil || res.Outcome != ServedReadServed {
		t.Fatalf("ReadServed = %+v err=%v", res, err)
	}
}

func mustHeadDigest(t *testing.T, st *ReadOnlyStream, recID string) string {
	t.Helper()
	h, ok, err := st.Head(recID)
	if err != nil || !ok {
		t.Fatalf("Head(%s): ok=%v err=%v", recID, ok, err)
	}
	return h.Pin.Digest
}

func TestOpenOrInitErrorNeverDisclosesPath(t *testing.T) {
	base := t.TempDir()
	sentinel := "unique-secret-path-token-ooi"
	missing := filepath.Join(base, sentinel, "leaf")
	_, err := OpenOrInit(missing, openOrInitTestOpts())
	if err == nil {
		t.Fatal("expected error for missing parent")
	}
	if strings.Contains(err.Error(), sentinel) || strings.Contains(err.Error(), base) {
		t.Fatalf("error leaked local path: %v", err)
	}
	_ = runtime.GOOS
}
