//go:build unix

package fsroot

import (
	"errors"
	"io/fs"
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// oNoFollow makes open fail on a final-component symlink. The component checks
// already refuse symlinks; this closes the window between check and open.
const oNoFollow = syscall.O_NOFOLLOW

// oDirOpenFlags ensures directory opens through os.Root fail immediately on
// symlinks, FIFOs, and regular files without blocking.
const oDirOpenFlags = syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK

// checkObject verifies an opened object: owned by the effective uid, no group
// or other permission bits, and (for regular files) exactly one link.
func checkObject(fi fs.FileInfo, isDir bool, opts Options) error {
	if isDir != fi.IsDir() {
		return ErrSpecialFile
	}
	if !isDir && !fi.Mode().IsRegular() {
		return ErrSpecialFile
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return ErrMode
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return ErrOwner
	}
	if !opts.SkipOwnerCheck && int(st.Uid) != os.Geteuid() {
		return ErrOwner
	}
	if !isDir && st.Nlink != 1 {
		return ErrMultipleLink
	}
	return nil
}

type rootPin struct{}

func (*rootPin) close() error { return nil }

// syncDir opens the directory through the root and fsyncs it.
func syncDir(r *Root, name string) error {
	d, err := openDirRaw(r, name, nil)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// ProcessIdentityAmbiguous reports whether the process runs with differing
// real and effective uids (setuid or elevated), which the same-owner
// authorization default refuses.
func ProcessIdentityAmbiguous() bool {
	return os.Getuid() != os.Geteuid()
}

// checkHandle is a no-op on Unix: checkObject already checks owner, mode and
// link count from the opened object's stat.
func checkHandle(f *os.File, isDir bool, opts Options) error { return nil }

func openDirRaw(r *Root, name string, opts *Options) (*os.File, error) {
	cur, err := r.r.OpenFile(".", os.O_RDONLY|oDirOpenFlags, 0)
	if err != nil {
		return nil, err
	}
	if name == "." {
		return cur, nil
	}
	parts := strings.Split(name, "/")
	for i, part := range parts {
		if i > 0 && opts != nil {
			cfi, serr := cur.Stat()
			if serr != nil {
				cur.Close()
				return nil, serr
			}
			if cerr := checkObject(cfi, true, *opts); cerr != nil {
				cur.Close()
				return nil, cerr
			}
		}
		parentFD := int(cur.Fd())
		fd, err := unix.Openat(
			parentFD,
			part,
			unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC,
			0,
		)
		if err != nil {
			if isSymlinkLoopErr(err) {
				cur.Close()
				return nil, ErrSymlink
			}
			if isNotDirErr(err) {
				// On Darwin/XNU, openat(O_DIRECTORY|O_NOFOLLOW) on a symlink
				// returns ENOTDIR rather than ELOOP; distinguish symlink from
				// non-directory without following it.
				var st unix.Stat_t
				if serr := unix.Fstatat(parentFD, part, &st, unix.AT_SYMLINK_NOFOLLOW); serr == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
					cur.Close()
					return nil, ErrSymlink
				}
				cur.Close()
				return nil, ErrSpecialFile
			}
			cur.Close()
			return nil, err
		}
		cur.Close()
		cur = os.NewFile(uintptr(fd), part)
	}
	return cur, nil
}

func isPathSep(b byte) bool { return b == '/' }

func isNotDirErr(err error) bool { return errors.Is(err, syscall.ENOTDIR) }

func isSymlinkLoopErr(err error) bool {
	return errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK)
}

func openRootVerified(clean string, li fs.FileInfo) (*os.Root, rootPin, error) {
	fd, err := syscall.Open(clean, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if isSymlinkLoopErr(err) {
			return nil, rootPin{}, ErrSymlink
		}
		if isNotDirErr(err) {
			if fi, lerr := os.Lstat(clean); lerr == nil && fi.Mode()&fs.ModeSymlink != 0 {
				return nil, rootPin{}, ErrSymlink
			}
			return nil, rootPin{}, ErrSpecialFile
		}
		return nil, rootPin{}, err
	}
	nf := os.NewFile(uintptr(fd), clean)
	defer nf.Close()
	nfi, err := nf.Stat()
	if err != nil {
		return nil, rootPin{}, err
	}
	if !os.SameFile(li, nfi) {
		return nil, rootPin{}, ErrSymlink
	}
	r, err := os.OpenRoot(clean)
	if err != nil {
		return nil, rootPin{}, err
	}
	rfi, err := r.Stat(".")
	if err != nil {
		r.Close()
		return nil, rootPin{}, err
	}
	if !os.SameFile(nfi, rfi) {
		r.Close()
		return nil, rootPin{}, ErrSymlink
	}
	return r, rootPin{}, nil
}
