package recordprims

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/3leaps/recordprims/internal/fsroot"
)

// testFS admits the temp filesystems tests run on (tmpfs on Linux CI, overlay
// in containers).
var testFS = fsroot.Options{AllowTmpfs: true, AllowOverlay: true}

type fixedClock struct{ t time.Time }

func (c *fixedClock) Now() time.Time { return c.t }

func newStoreDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func initStore(t *testing.T) string {
	t.Helper()
	dir := newStoreDir(t)
	if err := Init(dir, InitOptions{fs: testFS}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	return dir
}

func openStore(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := Open(dir, OpenOptions{fs: testFS})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestInitOpenRoundTrip(t *testing.T) {
	dir := initStore(t)
	s := openStore(t, dir)
	if len(s.StoreID()) != 32 {
		t.Fatalf("store_id %q", s.StoreID())
	}
	if s.IdempotencyWindow() != DefaultIdempotencyWindow {
		t.Fatalf("window %v", s.IdempotencyWindow())
	}
	if len(s.attemptKey) != keyLen || len(s.diagKey) != keyLen {
		t.Fatal("keys not loaded")
	}
	prof := s.Profile()
	if prof.Runtime.Stratum != "journal-files" || prof.Runtime.BodyRemovalStream != DefaultBodyRemovalStream || prof.Runtime.CommitStrategy != "fsync_file_and_dir" {
		t.Fatalf("profile runtime %+v", prof.Runtime)
	}
}

func TestOpenRefusesV1StoreFormat(t *testing.T) {
	dir := initStore(t)
	p := filepath.Join(dir, fileStore)
	os.WriteFile(p, []byte(`{"format":"recordprims-fs/v1","store_id":"0123456789abcdef0123456789abcdef","key_generation":1,"created_at":"2026-11-10T00:00:00.000000Z","idempotency_window_ms":60000}`), 0o600)
	_, err := Open(dir, OpenOptions{fs: testFS})
	if !errors.Is(err, ErrStoreInvalid) || !contains(err.Error(), "pre-journal store format") {
		t.Fatalf("want ErrStoreInvalid pre-journal store format, got %v", err)
	}
}

func TestInitRecordsCustomWindow(t *testing.T) {
	dir := newStoreDir(t)
	if err := Init(dir, InitOptions{IdempotencyWindow: time.Minute, fs: testFS}); err != nil {
		t.Fatal(err)
	}
	if got := openStore(t, dir).IdempotencyWindow(); got != time.Minute {
		t.Fatalf("window %v, want 1m", got)
	}
}

func TestInitRefusesNegativeWindow(t *testing.T) {
	if err := Init(newStoreDir(t), InitOptions{IdempotencyWindow: -time.Second, fs: testFS}); !errors.Is(err, ErrSchema) {
		t.Fatalf("want ErrSchema, got %v", err)
	}
}

func TestInitRefusesNonEmptyDir(t *testing.T) {
	dir := newStoreDir(t)
	os.WriteFile(filepath.Join(dir, "x"), nil, 0o600)
	if err := Init(dir, InitOptions{fs: testFS}); !errors.Is(err, ErrStoreInvalid) {
		t.Fatalf("want ErrStoreInvalid, got %v", err)
	}
}

func TestStoreIDsAreUnique(t *testing.T) {
	a := openStore(t, initStore(t))
	b := openStore(t, initStore(t))
	if a.StoreID() == b.StoreID() {
		t.Fatal("two stores share a store_id")
	}
	if string(a.attemptKey) == string(b.attemptKey) {
		t.Fatal("two stores share an attempt key")
	}
}

func TestOpenRefusesWrongKeyLength(t *testing.T) {
	dir := initStore(t)
	p := filepath.Join(dir, fileAttemptKey)
	os.Chmod(p, 0o600)
	os.WriteFile(p, []byte("short"), 0o600)
	if _, err := Open(dir, OpenOptions{fs: testFS}); !errors.Is(err, ErrStoreInvalid) {
		t.Fatalf("want ErrStoreInvalid, got %v", err)
	}
}

func TestOpenRefusesPermissiveKey(t *testing.T) {
	dir := initStore(t)
	makePermissive(t, filepath.Join(dir, fileDiagKey))
	if _, err := Open(dir, OpenOptions{fs: testFS}); !errors.Is(err, ErrStoreInvalid) {
		t.Fatalf("want ErrStoreInvalid, got %v", err)
	}
}

func TestOpenRefusesTamperedMetadata(t *testing.T) {
	dir := initStore(t)
	p := filepath.Join(dir, fileStore)
	os.WriteFile(p, []byte(`{"format":"something-else"}`), 0o600)
	if _, err := Open(dir, OpenOptions{fs: testFS}); !errors.Is(err, ErrStoreInvalid) {
		t.Fatalf("want ErrStoreInvalid, got %v", err)
	}
}

func TestOpenRefusesMissingStore(t *testing.T) {
	if _, err := Open(newStoreDir(t), OpenOptions{fs: testFS}); !errors.Is(err, ErrStoreInvalid) {
		t.Fatalf("want ErrStoreInvalid, got %v", err)
	}
}

func TestErrorsCarryNoPath(t *testing.T) {
	dir := newStoreDir(t)
	_, err := Open(dir, OpenOptions{fs: testFS})
	if err == nil {
		t.Fatal("expected an error")
	}
	if containsPath(err.Error(), dir) {
		t.Fatalf("error discloses the store path: %v", err)
	}
}

func containsPath(msg, dir string) bool {
	return len(dir) > 0 && (contains(msg, dir) || contains(msg, filepath.Base(dir)))
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestWithLockIsExclusiveInProcess(t *testing.T) {
	dir := initStore(t)
	a := openStore(t, dir)
	b := openStore(t, dir)
	held := make(chan struct{})
	done := make(chan struct{})
	go a.withLock(func() error {
		close(held)
		<-done
		return nil
	})
	<-held
	if err := b.withLock(func() error { return nil }); !errors.Is(err, ErrLocked) {
		t.Fatalf("want ErrLocked while another handle holds the lock, got %v", err)
	}
	close(done)
}

func TestInstantCanonicalAndStrict(t *testing.T) {
	ts := time.Date(2026, 10, 25, 14, 0, 0, 123456000, time.FixedZone("x", 3600))
	if got := FormatInstant(ts); got != "2026-10-25T13:00:00.123456Z" {
		t.Fatalf("FormatInstant = %s", got)
	}
	if got := FormatInstant(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)); got != "2026-01-01T00:00:00.000000Z" {
		t.Fatalf("zero fraction = %s", got)
	}
}

// The canonical v1 spelling is the only one ParseInstant accepts. The table
// agrees with the contract's reference checker (the vendored v1 interpreter);
// rows taken from contract vectors name them.
func TestParseInstantCanonicalSpelling(t *testing.T) {
	cases := []struct {
		in  string
		ok  bool
		why string
	}{
		{"2026-10-20T00:00:01.000000Z", true, "canonical"},
		{"2026-10-25T13:00:00.123456Z", true, "six fractional digits"},
		{"2024-02-29T12:00:00.000000Z", true, "leap day"},
		{"0001-01-01T00:00:00.000000Z", true, "first year"},
		{"9999-12-31T23:59:59.999999Z", true, "last instant"},
		{"2026-10-20T00:00:03Z", false, "no fraction (vector instant-journal-at)"},
		{"2026-10-20T00:00:01.25Z", false, "two fractional digits (vector produced-at-instant-spelling)"},
		{"2026-10-20T00:00:03.0000000Z", false, "seven digits, trailing zero (vector instant-observed-at-seven-digits)"},
		{"2026-10-25T13:00:00.1234567Z", false, "seven digits"},
		{"2026-10-20T00:00:01.000000+00:00", false, "numeric offset (vector instant-stream-opened-offset)"},
		{"2026-10-20t00:00:01.000000Z", false, "lowercase t"},
		{"2026-10-20T00:00:01.000000z", false, "lowercase z"},
		{"2026-10-20 00:00:01.000000Z", false, "space separator"},
		{"2026-10-20T00:00:01,000000Z", false, "comma fraction"},
		{" 2026-10-20T00:00:01.000000Z", false, "leading space"},
		{"2026-10-20T00:00:01.000000Z\n", false, "trailing newline"},
		{"2026-02-30T00:00:01.000000Z", false, "February 30 (vector instant-impossible-date)"},
		{"2026-02-29T00:00:01.000000Z", false, "February 29 in a common year"},
		{"2026-10-20T24:00:00.000000Z", false, "hour 24 (vector instant-hour-24)"},
		{"2026-10-20T23:60:00.000000Z", false, "minute 60"},
		{"2026-12-31T23:59:60.000000Z", false, "leap second"},
		{"2026-13-01T00:00:00.000000Z", false, "month 13"},
		{"2026-00-01T00:00:00.000000Z", false, "month 00"},
		{"2026-10-00T00:00:00.000000Z", false, "day 00"},
		{"0000-01-01T00:00:00.000000Z", false, "year 0000"},
		{"\uff12026-10-20T00:00:01.000000Z", false, "non-ASCII digit"},
		{"", false, "empty"},
	}
	for _, c := range cases {
		got, err := ParseInstant(c.in)
		if c.ok {
			if err != nil {
				t.Errorf("%s: ParseInstant(%q) = %v, want accepted", c.why, c.in, err)
			} else if FormatInstant(got) != c.in {
				t.Errorf("%s: round trip %q -> %q", c.why, c.in, FormatInstant(got))
			}
			continue
		}
		if !errors.Is(err, ErrSchema) {
			t.Errorf("%s: ParseInstant(%q) = %v, want ErrSchema", c.why, c.in, err)
		}
	}
}

func TestInitPrecreatesLockFileAndFSOptionsOR(t *testing.T) {
	dir := newStoreDir(t)
	if err := Init(dir, InitOptions{
		FS:           FSOptions{AllowOverlay: true, AllowTmpfs: true},
		AllowOverlay: false,
		AllowTmpfs:   false,
	}); err != nil {
		t.Fatalf("Init with FSOptions: %v", err)
	}
	fi, err := os.Lstat(filepath.Join(dir, fileLock))
	if err != nil {
		t.Fatalf("expected pre-created lock file: %v", err)
	}
	if !fi.Mode().IsRegular() || fi.Size() != 0 {
		t.Fatalf("unexpected lock file metadata: mode=%v size=%d", fi.Mode(), fi.Size())
	}

	// Verify conflict between deprecated flat booleans and FSOptions resolves via logical OR.
	gotA := resolveFSOptions(FSOptions{AllowOverlay: true, AllowTmpfs: true}, false, false, fsroot.Options{})
	if !gotA.AllowOverlay || !gotA.AllowTmpfs {
		t.Fatalf("resolveFSOptions(FS=true, flat=false) = %+v, want both true", gotA)
	}
	gotB := resolveFSOptions(FSOptions{AllowOverlay: false, AllowTmpfs: false}, true, true, fsroot.Options{})
	if !gotB.AllowOverlay || !gotB.AllowTmpfs {
		t.Fatalf("resolveFSOptions(FS=false, flat=true) = %+v, want both true", gotB)
	}

	s, err := OpenExisting(dir, OpenOptions{
		FS:           FSOptions{AllowOverlay: true, AllowTmpfs: true},
		AllowOverlay: false,
		AllowTmpfs:   false,
	})
	if err != nil {
		t.Fatalf("OpenExisting with FSOptions conflict: %v", err)
	}
	if !s.fso.AllowOverlay || !s.fso.AllowTmpfs {
		t.Fatalf("Store.fso = %+v, want both true", s.fso)
	}
	_ = s.Close()
}

func TestOpenExistingAndOpenExistingStreamSemantics(t *testing.T) {
	base := newStoreDir(t)
	missing := filepath.Join(base, "absent-store")

	// Missing directory: Open returns ErrStoreInvalid, OpenExisting returns ErrStoreNotFound.
	if _, err := Open(missing, OpenOptions{fs: testFS}); !errors.Is(err, ErrStoreInvalid) {
		t.Fatalf("Open(missing) = %v, want ErrStoreInvalid", err)
	}
	if _, err := OpenExisting(missing, OpenOptions{fs: testFS}); !errors.Is(err, ErrStoreNotFound) || IsIndeterminate(err) {
		t.Fatalf("OpenExisting(missing) = %v (indeterminate=%v), want determinate ErrStoreNotFound", err, IsIndeterminate(err))
	}
	if _, err := os.Lstat(missing); !os.IsNotExist(err) {
		t.Fatalf("OpenExisting created %s: %v", missing, err)
	}

	// Empty valid 0700 directory: OpenExisting returns ErrStoreNotFound and writes nothing.
	emptyDir := newStoreDir(t)
	if _, err := OpenExisting(emptyDir, OpenOptions{fs: testFS}); !errors.Is(err, ErrStoreNotFound) {
		t.Fatalf("OpenExisting(emptyDir) = %v, want ErrStoreNotFound", err)
	}
	entries, err := os.ReadDir(emptyDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("emptyDir modified by OpenExisting: entries=%v err=%v", entries, err)
	}

	// Non-empty directory missing STORE (e.g., interrupted Init leaving attempt.key) MUST stay ErrStoreInvalid, never ErrStoreNotFound.
	halfDir := newStoreDir(t)
	if err := os.WriteFile(filepath.Join(halfDir, fileAttemptKey), make([]byte, keyLen), 0o600); err != nil {
		t.Fatal(err)
	}
	halfErr := func() error {
		_, err := OpenExisting(halfDir, OpenOptions{fs: testFS})
		return err
	}()
	if !errors.Is(halfErr, ErrStoreInvalid) || errors.Is(halfErr, ErrStoreNotFound) {
		t.Fatalf("OpenExisting(halfDir) = %v, want ErrStoreInvalid and not ErrStoreNotFound", halfErr)
	}

	// Regular file at path or as ancestor -> ErrStoreInvalid.
	filePath := filepath.Join(base, "regular-file")
	if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filePath, filepath.Join(filePath, "child"), filePath + "/../missing"} {
		if _, err := OpenExisting(p, OpenOptions{fs: testFS}); !errors.Is(err, ErrStoreInvalid) || errors.Is(err, ErrStoreNotFound) {
			t.Fatalf("OpenExisting(%q) = %v, want ErrStoreInvalid", p, err)
		}
	}

	// Symlink to valid dir, dangling symlink (with/without trailing slash or /.), and dangling ancestor -> ErrStoreInvalid, never ErrStoreNotFound.
	symPath := filepath.Join(base, "dangling-symlink")
	if err := os.Symlink(filepath.Join(base, "nowhere"), symPath); err == nil {
		validTarget := newStoreDir(t)
		validLink := filepath.Join(base, "valid-symlink")
		if err := os.Symlink(validTarget, validLink); err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{
			symPath,
			symPath + "/",
			symPath + "/.",
			filepath.Join(symPath, "child"),
			symPath + "/../missing",
			validLink,
			validLink + "/",
			validLink + "/.",
		} {
			if _, err := OpenExisting(p, OpenOptions{fs: testFS}); !errors.Is(err, ErrStoreInvalid) || errors.Is(err, ErrStoreNotFound) {
				t.Fatalf("OpenExisting(symlink %q) = %v, want ErrStoreInvalid", p, err)
			}
		}
	}

	// Initialize emptyDir after ErrStoreNotFound, then OpenExisting succeeds.
	if err := Init(emptyDir, InitOptions{fs: testFS}); err != nil {
		t.Fatalf("Init(emptyDir): %v", err)
	}
	s, err := OpenExisting(emptyDir, OpenOptions{fs: testFS})
	if err != nil {
		t.Fatalf("OpenExisting(initialized): %v", err)
	}
	defer s.Close()

	// Missing stream -> ErrStreamNotFound, without creating stream dir on disk.
	streamsBefore, err := os.ReadDir(filepath.Join(emptyDir, dirStreams))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.OpenExistingStream("obs.absent", ModeSingleRevision); !errors.Is(err, ErrStreamNotFound) || IsIndeterminate(err) {
		t.Fatalf("OpenExistingStream(absent) = %v, want determinate ErrStreamNotFound", err)
	}
	streamsAfter, err := os.ReadDir(filepath.Join(emptyDir, dirStreams))
	if err != nil || len(streamsBefore) != len(streamsAfter) {
		t.Fatalf("OpenExistingStream created directory: before=%d after=%d err=%v", len(streamsBefore), len(streamsAfter), err)
	}

	// Designated body_removal_stream -> ErrSchema, never ErrStreamNotFound.
	if _, err := s.OpenExistingStream(DefaultBodyRemovalStream, ModeSingleRevision); !errors.Is(err, ErrSchema) {
		t.Fatalf("OpenExistingStream(designated) = %v, want ErrSchema", err)
	}

	// Create stream, then OpenExistingStream succeeds without creating .idx files, and refuses mismatched mode without creating .idx files.
	if _, err := s.OpenStream("obs.present", ModeSingleRevision); err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	presentDir := filepath.Join(emptyDir, streamDir("obs.present"))
	st, err := s.OpenExistingStream("obs.present", ModeSingleRevision)
	if err != nil || st.ID() != "obs.present" || st.Mode() != ModeSingleRevision {
		t.Fatalf("OpenExistingStream(present) = %v, %v", st, err)
	}
	if _, err := s.OpenExistingStream("obs.present", ModeRevisioned); !errors.Is(err, ErrSchema) {
		t.Fatalf("OpenExistingStream(mode mismatch) = %v, want ErrSchema", err)
	}
	for _, idx := range []string{"heads.idx", "keys.idx", "records.idx"} {
		if _, err := os.Lstat(filepath.Join(presentDir, idx)); !os.IsNotExist(err) {
			t.Fatalf("OpenExistingStream created %s: %v", idx, err)
		}
	}

	// Permissive stream directory (Unix) -> ErrStoreInvalid on OpenExistingStream and OpenStream.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(presentDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := s.OpenExistingStream("obs.present", ModeSingleRevision); !errors.Is(err, ErrStoreInvalid) {
			t.Fatalf("OpenExistingStream(0755 stream dir) = %v, want ErrStoreInvalid", err)
		}
		if _, err := s.OpenStream("obs.present", ModeSingleRevision); !errors.Is(err, ErrStoreInvalid) {
			t.Fatalf("OpenStream(0755 stream dir) = %v, want ErrStoreInvalid", err)
		}
		if err := os.Chmod(presentDir, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Existing stream directory missing journal.ndjson -> ErrStoreInvalid, not IOError/ErrStreamNotFound.
	brokenDir := filepath.Join(emptyDir, streamDir("obs.broken"))
	if err := os.Mkdir(brokenDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.OpenExistingStream("obs.broken", ModeSingleRevision); !errors.Is(err, ErrStoreInvalid) || errors.Is(err, ErrStreamNotFound) {
		t.Fatalf("OpenExistingStream(missing journal) = %v, want ErrStoreInvalid", err)
	}
	if _, err := s.OpenStream("obs.broken", ModeSingleRevision); !errors.Is(err, ErrStoreInvalid) {
		t.Fatalf("OpenStream(missing journal) = %v, want ErrStoreInvalid", err)
	}

	// Closed store takes precedence over designated-stream check.
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := s.OpenExistingStream(DefaultBodyRemovalStream, ModeSingleRevision); !errors.Is(err, ErrClosed) {
		t.Fatalf("OpenExistingStream(closed, designated) = %v, want ErrClosed", err)
	}
}
