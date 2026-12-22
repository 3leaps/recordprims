//go:build unix

package recordprims

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestOpenOrInitUnixPermissiveParentCreatesOwnerOnlyLeaf(t *testing.T) {
	base := t.TempDir()
	parent := filepath.Join(base, "parent-0755")
	if err := os.Mkdir(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o755); err != nil {
		t.Fatal(err)
	}

	leaf := filepath.Join(parent, "store")
	s, err := OpenOrInit(leaf, openOrInitTestOpts())
	if err != nil {
		t.Fatalf("OpenOrInit under 0755 parent: %v", err)
	}
	defer s.Close()
	if !s.InitializedByOpen() {
		t.Fatal("expected InitializedByOpen() == true")
	}
	fi, err := os.Lstat(leaf)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o700 {
		t.Fatalf("created leaf mode = %04o, want 0700", got)
	}
}

func TestOpenOrInitUnixSymlinkAndNonDirParentRefused(t *testing.T) {
	base := t.TempDir()
	realParent := filepath.Join(base, "real-parent")
	if err := os.Mkdir(realParent, 0o755); err != nil {
		t.Fatal(err)
	}
	symParent := filepath.Join(base, "sym-parent")
	if err := os.Symlink(realParent, symParent); err != nil {
		t.Fatal(err)
	}

	for _, candidate := range []string{
		filepath.Join(symParent, "leaf"),
		symParent + "/./leaf",
		symParent + "/././leaf",
	} {
		_, err := OpenOrInit(candidate, openOrInitTestOpts())
		if !errors.Is(err, ErrStoreInvalid) || !strings.Contains(err.Error(), "parent is a symlink") || IsIndeterminate(err) {
			t.Fatalf("symlink parent (%q): got %v (indet=%v), want determinate ErrStoreInvalid mentioning parent is a symlink", candidate, err, IsIndeterminate(err))
		}
		if strings.Contains(err.Error(), symParent) || strings.Contains(err.Error(), base) {
			t.Fatalf("symlink parent (%q) error leaked path: %v", candidate, err)
		}
		if _, serr := os.Lstat(filepath.Join(realParent, "leaf")); !os.IsNotExist(serr) {
			t.Fatalf("OpenOrInit (%q) created leaf through symlink parent: %v", candidate, serr)
		}
	}

	// Read-only (0400) lock file fails lock acquisition with determinate IOError{Op: "lock", Class: "permission"}.
	roLockDir := makeEmptyOwnerDir(t)
	if err := Init(roLockDir, InitOptions{FS: FSOptions{AllowTmpfs: true, AllowOverlay: true}}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(roLockDir, "lock"), 0o400); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(filepath.Join(roLockDir, "lock"), 0o600)
	_, lperr := OpenOrInit(roLockDir, openOrInitTestOpts())
	var lpioe *IOError
	if !errors.As(lperr, &lpioe) || lpioe.Op != "lock" || lpioe.Class != "permission" || IsIndeterminate(lperr) {
		t.Fatalf("0400 lock OpenOrInit: got %v (indet=%v), want determinate IOError{lock, permission}", lperr, IsIndeterminate(lperr))
	}

	// Unreadable (0000) parent fails with determinate IOError{Op: "open", Class: "permission"} (not stat/not_found).
	if os.Geteuid() != 0 {
		noPermParent := filepath.Join(base, "parent-0000")
		if err := os.Mkdir(noPermParent, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(noPermParent, 0o000); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(noPermParent, 0o700)
		_, pperr := OpenOrInit(filepath.Join(noPermParent, "leaf"), openOrInitTestOpts())
		var ppioe *IOError
		if !errors.As(pperr, &ppioe) || ppioe.Op != "open" || ppioe.Class != "permission" || IsIndeterminate(pperr) {
			t.Fatalf("0000 parent OpenOrInit: got %v (indet=%v), want determinate IOError{open, permission}", pperr, IsIndeterminate(pperr))
		}
	}

	// Dangling symlink ancestor -> ErrStoreInvalid (symlink), NOT not_found.
	dangling := filepath.Join(base, "dangling")
	if err := os.Symlink(filepath.Join(base, "nonexistent-target"), dangling); err != nil {
		t.Fatal(err)
	}
	_, derr := OpenOrInit(filepath.Join(dangling, "sub", "leaf"), openOrInitTestOpts())
	if !errors.Is(derr, ErrStoreInvalid) {
		t.Fatalf("dangling symlink ancestor: got %v, want ErrStoreInvalid", derr)
	}
	var dioe *IOError
	if errors.As(derr, &dioe) && dioe.Class == "not_found" {
		t.Fatalf("dangling symlink ancestor returned not_found: %v", derr)
	}

	// FIFO parent -> refused promptly without blocking.
	fifoParent := filepath.Join(base, "fifo-parent")
	if err := syscall.Mkfifo(fifoParent, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenOrInit(filepath.Join(fifoParent, "leaf"), openOrInitTestOpts()); !errors.Is(err, ErrStoreInvalid) {
		t.Fatalf("fifo parent: got %v, want ErrStoreInvalid", err)
	}
}

func TestOpenOrInitUnixPreExistingBadLeafNeverChmodded(t *testing.T) {
	base := t.TempDir()

	// 1. Pre-existing permissive 0755 directory refused without changing mode.
	permLeaf := filepath.Join(base, "perm-leaf")
	if err := os.Mkdir(permLeaf, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(permLeaf, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenOrInit(permLeaf, openOrInitTestOpts()); !errors.Is(err, ErrStoreInvalid) || IsIndeterminate(err) {
		t.Fatalf("0755 leaf: got %v, want determinate ErrStoreInvalid", err)
	}
	fi, err := os.Lstat(permLeaf)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o755 {
		t.Fatalf("OpenOrInit mutated pre-existing leaf mode to %04o (want 0755 unchanged)", fi.Mode().Perm())
	}

	// 2. Pre-existing symlink leaf refused.
	target := filepath.Join(base, "target-0700")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	symLeaf := filepath.Join(base, "sym-leaf")
	if err := os.Symlink(target, symLeaf); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenOrInit(symLeaf, openOrInitTestOpts()); !errors.Is(err, ErrStoreInvalid) {
		t.Fatalf("symlink leaf: got %v, want ErrStoreInvalid", err)
	}

	// 3. Pre-existing regular file and FIFO leaf refused.
	regLeaf := filepath.Join(base, "reg-leaf")
	if err := os.WriteFile(regLeaf, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenOrInit(regLeaf, openOrInitTestOpts()); !errors.Is(err, ErrStoreInvalid) {
		t.Fatalf("regular file leaf: got %v, want ErrStoreInvalid", err)
	}
	fifoLeaf := filepath.Join(base, "fifo-leaf")
	if err := syscall.Mkfifo(fifoLeaf, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenOrInit(fifoLeaf, openOrInitTestOpts()); !errors.Is(err, ErrStoreInvalid) {
		t.Fatalf("fifo leaf: got %v, want ErrStoreInvalid", err)
	}
}

func TestOpenOrInitUnixNonUTF8ForeignEntry(t *testing.T) {
	dir := makeEmptyOwnerDir(t)
	badName := filepath.Join(dir, string([]byte{0xff, 0xfe, 'x'}))
	if err := os.WriteFile(badName, []byte("foreign"), 0o600); err != nil {
		// APFS rejects invalid UTF-8 filenames with EILSEQ/EINVAL; skip only when OS forbids creating it.
		t.Skipf("filesystem does not allow non-UTF-8 filenames: %v", err)
	}
	_, err := OpenOrInit(dir, openOrInitTestOpts())
	if !errors.Is(err, ErrDirectoryNotEmpty) || !errors.Is(err, ErrStoreInvalid) {
		t.Fatalf("non-UTF-8 foreign entry: got %v, want ErrDirectoryNotEmpty", err)
	}
	if _, lerr := os.Lstat(filepath.Join(dir, "lock")); !os.IsNotExist(lerr) {
		t.Fatalf("OpenOrInit created stray lock in non-UTF-8 foreign dir: %v", lerr)
	}
}
