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

func openOrCreateLeaf(clean, parent, leaf string, opts Options) (*EnsuredRoot, error) {
	pli, err := os.Lstat(parent)
	if err != nil {
		cerr := classifyRootStatErr(parent, err)
		if errors.Is(cerr, fs.ErrNotExist) {
			return nil, &OpError{Op: "open", Err: fs.ErrNotExist}
		}
		return nil, cerr
	}
	if pli.Mode()&fs.ModeSymlink != 0 {
		return nil, ErrParentSymlink
	}
	if !pli.IsDir() {
		return nil, ErrSpecialFile
	}
	pfd, err := syscall.Open(parent, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if isSymlinkLoopErr(err) {
			return nil, ErrParentSymlink
		}
		if isNotDirErr(err) {
			if fi, lerr := os.Lstat(parent); lerr == nil && fi.Mode()&fs.ModeSymlink != 0 {
				return nil, ErrParentSymlink
			}
			return nil, ErrSpecialFile
		}
		cerr := classifyRootStatErr(parent, err)
		if errors.Is(cerr, fs.ErrNotExist) {
			return nil, &OpError{Op: "open", Err: fs.ErrNotExist}
		}
		return nil, cerr
	}
	pf := os.NewFile(uintptr(pfd), parent)
	closePF := true
	defer func() {
		if closePF {
			pf.Close()
		}
	}()
	pfi, err := pf.Stat()
	if err != nil {
		return nil, &OpError{Op: "open", Err: err}
	}
	if !os.SameFile(pli, pfi) {
		return nil, ErrParentSymlink
	}

	var lst unix.Stat_t
	statErr := unix.Fstatat(int(pf.Fd()), leaf, &lst, unix.AT_SYMLINK_NOFOLLOW)
	parentSynced := false
	switch {
	case statErr == nil:
		switch lst.Mode & unix.S_IFMT {
		case unix.S_IFLNK:
			return nil, ErrSymlink
		case unix.S_IFDIR:
			// Existing directory: do not chmod and do not pre-reject parent FS
			// (leaf may be an existing allowed-FS mountpoint).
		default:
			return nil, ErrSpecialFile
		}
	case errors.Is(statErr, syscall.ENOENT):
		// Pre-create filesystem allowlist check on parent so no directory is
		// ever created on a refused filesystem.
		if err := checkFSTypeFD(int(pf.Fd()), opts); err != nil {
			return nil, err
		}
		if mkErr := unix.Mkdirat(int(pf.Fd()), leaf, uint32(DirMode)); mkErr != nil && !errors.Is(mkErr, syscall.EEXIST) {
			return nil, &OpError{Op: "mkdir", Err: mkErr}
		}
		// Durability barrier on parent for both creator and EEXIST loser.
		if err := pf.Sync(); err != nil {
			return nil, &OpError{Op: "fsync_dir", Err: err}
		}
		parentSynced = true
	default:
		if isSymlinkLoopErr(statErr) {
			return nil, ErrSymlink
		}
		if isNotDirErr(statErr) {
			return nil, ErrSpecialFile
		}
		return nil, &OpError{Op: "stat", Err: statErr}
	}

	lfd, err := unix.Openat(
		int(pf.Fd()),
		leaf,
		unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC,
		0,
	)
	if err != nil {
		if isSymlinkLoopErr(err) {
			return nil, ErrSymlink
		}
		if isNotDirErr(err) {
			var st unix.Stat_t
			if serr := unix.Fstatat(int(pf.Fd()), leaf, &st, unix.AT_SYMLINK_NOFOLLOW); serr == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
				return nil, ErrSymlink
			}
			return nil, ErrSpecialFile
		}
		if errors.Is(err, syscall.ENOENT) {
			return nil, ErrLeafVanished
		}
		return nil, &OpError{Op: "open", Err: err}
	}
	lf := os.NewFile(uintptr(lfd), leaf)
	defer lf.Close()
	lfi, err := lf.Stat()
	if err != nil {
		return nil, &OpError{Op: "stat", Err: err}
	}
	if err := checkObject(lfi, true, opts); err != nil {
		return nil, err
	}
	if err := checkFSTypeFD(int(lf.Fd()), opts); err != nil {
		return nil, err
	}

	r, err := os.OpenRoot(clean)
	if err != nil {
		cerr := classifyRootStatErr(clean, err)
		if errors.Is(cerr, fs.ErrNotExist) {
			return nil, ErrLeafVanished
		}
		return nil, cerr
	}
	root := &Root{r: r}
	rfi, err := r.Stat(".")
	if err != nil {
		root.Close()
		return nil, err
	}
	if !os.SameFile(lfi, rfi) {
		root.Close()
		return nil, ErrSymlink
	}
	if err := checkObject(rfi, true, opts); err != nil {
		root.Close()
		return nil, err
	}
	if err := root.checkDirHandle(".", opts); err != nil {
		root.Close()
		return nil, err
	}
	if err := checkFSType(root, opts); err != nil {
		root.Close()
		return nil, err
	}

	if parentSynced {
		return &EnsuredRoot{Root: root}, nil
	}
	closePF = false
	synced := false
	return &EnsuredRoot{
		Root: root,
		syncParent: func() error {
			if synced {
				return nil
			}
			synced = true
			if err := pf.Sync(); err != nil {
				return &OpError{Op: "fsync_dir", Err: err}
			}
			return nil
		},
		closeParent: func() error {
			return pf.Close()
		},
	}, nil
}
