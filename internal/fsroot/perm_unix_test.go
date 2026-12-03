//go:build unix

package fsroot

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// makePermissive grants the group read access to path.
func makePermissive(t *testing.T, path string) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, fi.Mode().Perm()|0o040); err != nil {
		t.Fatal(err)
	}
}

func TestOpenDirVerifiedRefusesFIFOAndSwapsWithoutBlocking(t *testing.T) {
	dir, r := newRoot(t)

	// 1. FIFO replacement after Lstat must fail immediately with ErrSpecialFile and never block.
	fifoPath := filepath.Join(dir, "fifo-dir")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := r.openDirVerified("fifo-dir", testOpts)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrSpecialFile) {
			t.Fatalf("openDirVerified(fifo) = %v, want ErrSpecialFile", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("openDirVerified blocked on FIFO")
	}
	if err := r.StatDirVerified("fifo-dir", testOpts); !errors.Is(err, ErrSpecialFile) {
		t.Fatalf("StatDirVerified(fifo) = %v, want ErrSpecialFile", err)
	}

	// 2. Regular-file replacement after Lstat fails with ErrSpecialFile.
	if err := os.WriteFile(filepath.Join(dir, "reg-file"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.openDirVerified("reg-file", testOpts); !errors.Is(err, ErrSpecialFile) {
		t.Fatalf("openDirVerified(reg) = %v, want ErrSpecialFile", err)
	}

	// 3. In-root symlink to a valid 0700 directory fails directly at openDirVerified via O_NOFOLLOW.
	if err := os.Mkdir(filepath.Join(dir, "real-sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real-sub", filepath.Join(dir, "sym-sub")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.openDirVerified("sym-sub", testOpts); !errors.Is(err, ErrSymlink) {
		t.Fatalf("openDirVerified(symlink) = %v, want ErrSymlink", err)
	}

	// 4. Permissive 0755 directory replacement after Lstat fails at openDirVerified via d.Stat()+checkObject.
	if err := os.Mkdir(filepath.Join(dir, "perm-sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "perm-sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := r.openDirVerified("perm-sub", testOpts); !errors.Is(err, ErrMode) {
		t.Fatalf("openDirVerified(0755) = %v, want ErrMode", err)
	}

	// 5. Permissive intermediate directory ("perm-sub/leaf" where leaf is 0700) fails at openDirVerified before descending.
	if err := os.Mkdir(filepath.Join(dir, "perm-sub", "leaf"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := r.openDirVerified("perm-sub/leaf", testOpts); !errors.Is(err, ErrMode) {
		t.Fatalf("openDirVerified(perm-sub/leaf) = %v, want ErrMode", err)
	}
}
