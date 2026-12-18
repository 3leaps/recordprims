package lock

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// The helper process holds the lock until its stdin closes.
func TestMain(m *testing.M) {
	if p := os.Getenv("RECORDPRIMS_LOCK_HELPER"); p != "" {
		var (
			rel func() error
			err error
		)
		if os.Getenv("RECORDPRIMS_LOCK_MODE") == "shared" {
			f, oerr := os.OpenFile(p, os.O_RDONLY, 0)
			if oerr != nil {
				os.Stdout.WriteString("fail\n")
				os.Exit(1)
			}
			rel, err = AcquireFileShared(f, 0)
			if err != nil {
				f.Close()
				os.Stdout.WriteString("fail\n")
				os.Exit(1)
			}
			origRel := rel
			rel = func() error {
				origRel()
				return f.Close()
			}
		} else {
			rel, err = Acquire(p, 0)
			if err != nil {
				os.Stdout.WriteString("fail\n")
				os.Exit(1)
			}
		}
		os.Stdout.WriteString("held\n")
		buf := make([]byte, 1)
		os.Stdin.Read(buf)
		rel()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestExclusiveAcrossProcesses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "RECORDPRIMS_LOCK_HELPER="+path)
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := stdout.Read(buf); err != nil || string(buf[:4]) != "held" {
		t.Fatalf("helper did not acquire: %q %v", buf, err)
	}
	// Fail fast while the other process holds it.
	if _, err := Acquire(path, 0); !errors.Is(err, ErrLocked) {
		t.Fatalf("want ErrLocked, got %v", err)
	}
	// A timed acquire succeeds once the holder releases.
	go func() { time.Sleep(100 * time.Millisecond); stdin.Close() }()
	rel, err := Acquire(path, 5*time.Second)
	if err != nil {
		t.Fatalf("timed acquire after release: %v", err)
	}
	rel()
	cmd.Wait()
}

func TestReleaseOnProcessExit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "RECORDPRIMS_LOCK_HELPER="+path)
	stdout, _ := cmd.StdoutPipe()
	cmd.StdinPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	stdout.Read(buf)
	// Kill the holder: the OS must release the lock (no stale lock).
	cmd.Process.Kill()
	cmd.Wait()
	rel, err := Acquire(path, 2*time.Second)
	if err != nil {
		t.Fatalf("lock not released after holder was killed: %v", err)
	}
	rel()
}

func TestSharedAndExclusiveAcrossProcesses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	// Start a helper holding a shared lock.
	cmdSh := exec.Command(os.Args[0], "-test.run=^$")
	cmdSh.Env = append(os.Environ(), "RECORDPRIMS_LOCK_HELPER="+path, "RECORDPRIMS_LOCK_MODE=shared")
	stdinSh, _ := cmdSh.StdinPipe()
	stdoutSh, _ := cmdSh.StdoutPipe()
	if err := cmdSh.Start(); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := stdoutSh.Read(buf); err != nil || string(buf[:4]) != "held" {
		t.Fatalf("shared helper did not acquire: %q %v", buf, err)
	}

	// Another shared lock in this process succeeds concurrently.
	rf, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	relSh, err := AcquireFileShared(rf, 0)
	if err != nil {
		rf.Close()
		t.Fatalf("concurrent shared lock failed: %v", err)
	}
	relSh()
	rf.Close()

	// Exclusive lock fails fast while shared holder is active.
	if _, err := Acquire(path, 0); !errors.Is(err, ErrLocked) {
		t.Fatalf("exclusive while shared held: want ErrLocked, got %v", err)
	}

	// Release shared helper and confirm exclusive succeeds.
	stdinSh.Close()
	cmdSh.Wait()

	// Now start an exclusive helper and verify shared fails fast, then succeeds once released.
	cmdEx := exec.Command(os.Args[0], "-test.run=^$")
	cmdEx.Env = append(os.Environ(), "RECORDPRIMS_LOCK_HELPER="+path)
	stdinEx, _ := cmdEx.StdinPipe()
	stdoutEx, _ := cmdEx.StdoutPipe()
	if err := cmdEx.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := stdoutEx.Read(buf); err != nil || string(buf[:4]) != "held" {
		t.Fatalf("exclusive helper did not acquire: %q %v", buf, err)
	}
	rf2, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer rf2.Close()
	if _, err := AcquireFileShared(rf2, 0); !errors.Is(err, ErrLocked) {
		t.Fatalf("shared while exclusive held: want ErrLocked, got %v", err)
	}
	go func() { time.Sleep(100 * time.Millisecond); stdinEx.Close() }()
	relSh2, err := AcquireFileShared(rf2, 5*time.Second)
	if err != nil {
		t.Fatalf("timed shared acquire after exclusive release: %v", err)
	}
	relSh2()
	cmdEx.Wait()
}
