package recordprims

import (
	"errors"
	"os"
	"time"

	"github.com/3leaps/recordprims/internal/fsroot"
	"github.com/3leaps/recordprims/internal/lock"
)

// acquireRootLockExclusive opens the lock file through the confined root and
// takes an exclusive store lock (Unix LOCK_EX; Windows exclusive LockFileEx),
// returning both the open handle (so callers can inspect it without reopening)
// and a release function that unlocks and closes the handle.
func acquireRootLockExclusive(root *fsroot.Root, fso fsroot.Options, timeout time.Duration) (*os.File, func() error, error) {
	f, err := root.OpenLockFile(fileLock, fso)
	if err != nil {
		return nil, nil, ioErr("lock", err, false)
	}
	rel, err := lock.AcquireFile(f, timeout)
	if err != nil {
		f.Close()
		if errors.Is(err, lock.ErrLocked) {
			return nil, nil, ErrLocked
		}
		return nil, nil, ioErr("lock", err, false)
	}
	return f, func() error {
		rel()
		return f.Close()
	}, nil
}

// acquireStoreLock opens the lock file through the confined root (so a
// renamed ancestor cannot redirect it) and flocks the handle.
func (s *Store) acquireStoreLock() (func() error, error) {
	_, rel, err := acquireRootLockExclusive(s.root, s.fso, s.opts.LockTimeout)
	return rel, err
}

// acquireStoreLockNoCreate opens the existing lock file read-only through the
// confined root (never creating it) and takes an exclusive store lock (Unix
// LOCK_EX; Windows exclusive LockFileEx).
func (s *Store) acquireStoreLockNoCreate() (func() error, error) {
	f, err := s.root.OpenLockFileReadOnly(fileLock, s.fso)
	if err != nil {
		return nil, ioErr("lock", err, false)
	}
	rel, err := lock.AcquireFile(f, s.opts.LockTimeout)
	if err != nil {
		f.Close()
		if errors.Is(err, lock.ErrLocked) {
			return nil, ErrLocked
		}
		return nil, ioErr("lock", err, false)
	}
	return func() error {
		rel()
		return f.Close()
	}, nil
}

// acquireStoreLockShared opens the existing lock file read-only through the
// confined root (never creating it) and takes a shared store lock (Unix
// LOCK_SH; Windows shared LockFileEx).
func (s *Store) acquireStoreLockShared() (func() error, error) {
	f, err := s.root.OpenLockFileReadOnly(fileLock, s.fso)
	if err != nil {
		return nil, ioErr("lock", err, false)
	}
	rel, err := lock.AcquireFileShared(f, s.opts.LockTimeout)
	if err != nil {
		f.Close()
		if errors.Is(err, lock.ErrLocked) {
			return nil, ErrLocked
		}
		return nil, ioErr("lock", err, false)
	}
	return func() error {
		rel()
		return f.Close()
	}, nil
}
