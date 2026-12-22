// Package fsroot confines every filesystem operation to one verified store
// root.
//
// The root is opened once as a directory handle (os.Root) and held for the
// store's lifetime, so renaming an ancestor afterwards cannot redirect writes.
// os.Root already refuses names that escape the root; this package adds the
// store's stricter rules on top:
//
//   - every path component is checked with Lstat and refused if it is a
//     symlink (os.Root would follow an in-root symlink; the store refuses);
//   - only regular files and directories are accepted (no FIFOs, devices,
//     sockets or Windows reparse points);
//   - store-created regular files must have exactly one link;
//   - new files are created exclusively (O_CREAT|O_EXCL) with owner-only mode;
//   - ownership and mode (on Windows, owner and DACL) are checked on the
//     opened object, not on an earlier path stat.
//
// Errors never carry paths: they are mapped to an operation and a class.
package fsroot

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// FileMode is the mode for every file the store creates.
const FileMode fs.FileMode = 0o600

// DirMode is the mode for every directory the store creates.
const DirMode fs.FileMode = 0o700

// Error kinds. Callers map these to the public error sets.
var (
	ErrSymlink       = errors.New("fsroot: symlink refused")
	ErrParentSymlink = errors.New("fsroot: parent is a symlink")
	ErrLeafVanished  = errors.New("fsroot: leaf vanished during open")
	ErrSpecialFile   = errors.New("fsroot: special file refused")
	ErrMultipleLink  = errors.New("fsroot: hardlinked file refused")
	ErrOwner         = errors.New("fsroot: wrong owner")
	ErrMode          = errors.New("fsroot: group/other permissions refused")
	ErrBadName       = errors.New("fsroot: invalid name")
	ErrFSType        = errors.New("fsroot: filesystem type refused")
)

// OpError tags a filesystem error with the operation name ("open", "mkdir",
// "fsync_dir") while preserving errors.Is / errors.As on Err.
type OpError struct {
	Op  string
	Err error
}

func (e *OpError) Error() string { return e.Op + ": " + e.Err.Error() }

func (e *OpError) Unwrap() error { return e.Err }

// EnsuredRoot holds a confined store root opened by OpenOrCreate together with
// an optional parent durability barrier for callers that initialize the store.
type EnsuredRoot struct {
	Root        *Root
	syncParent  func() error
	closeParent func() error
}

// SyncParent flushes the parent directory entry when it has not already been
// synced during OpenOrCreate. Safe to call at most once before CloseParent.
func (e *EnsuredRoot) SyncParent() error {
	if e == nil || e.syncParent == nil {
		return nil
	}
	return e.syncParent()
}

// CloseParent releases any retained parent directory handle without closing
// Root.
func (e *EnsuredRoot) CloseParent() error {
	if e == nil || e.closeParent == nil {
		return nil
	}
	fn := e.closeParent
	e.closeParent = nil
	e.syncParent = nil
	return fn()
}

// OpenOrCreate ensures the single leaf directory dir exists inside an existing
// non-symlink parent directory (never creating ancestor directories and never
// mutating permissions or DACLs of a pre-existing entry), and opens dir as a
// verified confined Root.
func OpenOrCreate(dir string, opts Options) (*EnsuredRoot, error) {
	clean, err := cleanRootTarget(dir)
	if err != nil {
		return nil, err
	}
	if hasDotDotSegment(clean) {
		return nil, ErrBadName
	}
	parent, leaf, err := splitParentLeaf(clean)
	if err != nil {
		return nil, err
	}
	return openOrCreateLeaf(clean, parent, leaf, opts)
}

func splitParentLeaf(clean string) (parent, leaf string, err error) {
	if clean == "" || strings.ContainsRune(clean, '\x00') {
		return "", "", ErrBadName
	}
	floor := 0
	if vol := filepath.VolumeName(clean); vol != "" {
		if len(clean) == len(vol) || !isPathSep(clean[len(vol)]) {
			// Refuse bare volume roots ("C:", "\\server\share") and
			// drive-relative paths ("C:store").
			return "", "", ErrBadName
		}
		floor = len(vol) + 1
	} else if isPathSep(clean[0]) {
		floor = 1
	}
	if len(clean) <= floor {
		return "", "", ErrBadName
	}
	sepIdx := -1
	for i := len(clean) - 1; i >= floor; i-- {
		if isPathSep(clean[i]) {
			sepIdx = i
			break
		}
	}
	if sepIdx < 0 {
		if floor == 0 {
			parent = "."
			leaf = clean
		} else {
			parent = clean[:floor]
			leaf = clean[floor:]
		}
	} else {
		leaf = clean[sepIdx+1:]
		pEnd := sepIdx
		for pEnd > floor && isPathSep(clean[pEnd-1]) {
			pEnd--
		}
		parent = clean[:pEnd]
	}
	if leaf == "" || leaf == "." || leaf == ".." || strings.ContainsAny(leaf, `/\:`) {
		return "", "", ErrBadName
	}
	parent, err = cleanRootTarget(parent)
	if err != nil {
		return "", "", err
	}
	return parent, leaf, nil
}

// Root is a verified, confined store root.
type Root struct {
	r   *os.Root
	pin rootPin
}

// Open opens dir as the store root and verifies it: a real directory (not a
// symlink), owned by the current principal, with no group or other permission
// bits, on an allowed filesystem type.
func Open(dir string, opts Options) (*Root, error) {
	clean, err := cleanRootTarget(dir)
	if err != nil {
		return nil, err
	}
	// Refuse a symlinked root path itself: os.OpenRoot follows symlinks in the
	// directory name, so check the cleaned final component first and verify the
	// opened handle matches without following symlinks.
	li, err := os.Lstat(clean)
	if err != nil {
		return nil, classifyRootStatErr(clean, err)
	}
	if li.Mode()&fs.ModeSymlink != 0 {
		return nil, ErrSymlink
	}
	if !li.IsDir() {
		return nil, ErrSpecialFile
	}
	r, pin, err := openRootVerified(clean, li)
	if err != nil {
		return nil, classifyRootStatErr(clean, err)
	}
	root := &Root{r: r, pin: pin}
	// Verify the OPENED directory: stat through the handle, not the path.
	fi, err := r.Stat(".")
	if err != nil {
		root.Close()
		return nil, err
	}
	if err := checkObject(fi, true, opts); err != nil {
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
	return root, nil
}

// cleanRootTarget strips trailing path separators and trailing "/." segments
// lexically without resolving ".." or following symlinks, so paths like
// "link/" or "link/." inspect the symlink itself rather than dereferencing it.
func cleanRootTarget(dir string) (string, error) {
	if dir == "" {
		return "", ErrBadName
	}
	floor := 0
	if vol := filepath.VolumeName(dir); vol != "" {
		floor = len(vol)
		if len(dir) > floor && isPathSep(dir[floor]) {
			floor++
		}
	} else if isPathSep(dir[0]) {
		floor = 1
	}
	s := dir
	for {
		for len(s) > floor && len(s) > 1 && isPathSep(s[len(s)-1]) {
			s = s[:len(s)-1]
		}
		if len(s) >= floor+2 && s[len(s)-1] == '.' && isPathSep(s[len(s)-2]) {
			s = s[:len(s)-1]
			continue
		}
		break
	}
	return s, nil
}

func classifyRootStatErr(clean string, err error) error {
	if errors.Is(err, ErrSymlink) || errors.Is(err, ErrSpecialFile) {
		return err
	}
	if isSymlinkLoopErr(err) {
		return ErrSymlink
	}
	if isNotDirErr(err) || strings.HasSuffix(err.Error(), "not a directory") {
		return ErrSpecialFile
	}
	if errors.Is(err, fs.ErrNotExist) {
		cur := clean
		for first := true; ; first = false {
			if !first {
				parent, ok := rawParentDir(cur)
				if !ok {
					break
				}
				cur = parent
			}
			afi, aerr := os.Lstat(cur)
			if aerr == nil {
				if afi.Mode()&fs.ModeSymlink != 0 {
					tfi, terr := os.Stat(cur)
					if terr != nil {
						if errors.Is(terr, fs.ErrNotExist) || isSymlinkLoopErr(terr) {
							return ErrSymlink
						}
						if isNotDirErr(terr) {
							return ErrSpecialFile
						}
						return terr
					}
					if !tfi.IsDir() {
						return ErrSpecialFile
					}
				} else if !afi.IsDir() {
					return ErrSpecialFile
				}
				if !hasDotDotSegment(cur) {
					break
				}
				continue
			}
			if isSymlinkLoopErr(aerr) {
				return ErrSymlink
			}
			if isNotDirErr(aerr) {
				return ErrSpecialFile
			}
			if !errors.Is(aerr, fs.ErrNotExist) {
				break
			}
		}
	}
	return err
}

// rawParentDir strips the final path component without calling filepath.Clean,
// so unresolved ".." segments after a broken symlink (e.g. "base/dangling/../x")
// still inspect "base/dangling" rather than collapsing lexically to "base".
func rawParentDir(s string) (string, bool) {
	floor := 0
	if vol := filepath.VolumeName(s); vol != "" {
		floor = len(vol)
		if len(s) > floor && isPathSep(s[floor]) {
			floor++
		}
	} else if len(s) > 0 && isPathSep(s[0]) {
		floor = 1
	}
	end := len(s)
	for end > floor && isPathSep(s[end-1]) {
		end--
	}
	if end <= floor {
		return "", false
	}
	i := end - 1
	for i >= floor && !isPathSep(s[i]) {
		i--
	}
	if i < floor {
		if floor > 0 {
			return s[:floor], true
		}
		return "", false
	}
	for i > floor && isPathSep(s[i-1]) {
		i--
	}
	return s[:i], true
}

func hasDotDotSegment(s string) bool {
	for i := 0; i < len(s); {
		if isPathSep(s[i]) {
			i++
			continue
		}
		j := i
		for j < len(s) && !isPathSep(s[j]) {
			j++
		}
		if s[i:j] == ".." {
			return true
		}
		i = j
	}
	return false
}

// Options controls verification.
type Options struct {
	// AllowOverlay admits overlay filesystems (CI containers only).
	AllowOverlay bool
	// AllowTmpfs admits tmpfs (tests only).
	AllowTmpfs bool
	// SkipOwnerCheck disables the owner check. Tests only; never set by the
	// public API.
	SkipOwnerCheck bool
}

// Close releases the root handle and any platform directory pin.
func (r *Root) Close() error {
	return errors.Join(r.r.Close(), r.pin.close())
}

// validName refuses absolute names, empty components, "." and "..", and
// backslashes, so every name is a clean, root-relative, slash-separated path.
func validName(name string) error {
	if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, "\\") {
		return ErrBadName
	}
	for _, c := range strings.Split(name, "/") {
		if c == "" || c == "." || c == ".." {
			return ErrBadName
		}
	}
	return nil
}

// checkComponents Lstats every ancestor directory of name and refuses any that
// is a symlink or not a directory. The final component is checked by the
// caller against the opened object.
func (r *Root) checkComponents(name string) error {
	dir := path.Dir(name)
	if dir == "." {
		return nil
	}
	parts := strings.Split(dir, "/")
	for i := range parts {
		p := strings.Join(parts[:i+1], "/")
		fi, err := r.r.Lstat(p)
		if err != nil {
			return err
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return ErrSymlink
		}
		if !fi.IsDir() {
			return ErrSpecialFile
		}
	}
	return nil
}

// checkComponentsVerified verifies every ancestor directory of name: not a
// symlink, a real directory, owned by the current principal, and free of
// group/other permissions.
func (r *Root) checkComponentsVerified(name string, opts Options) error {
	dir := path.Dir(name)
	if dir == "." {
		return nil
	}
	parts := strings.Split(dir, "/")
	for i := range parts {
		p := strings.Join(parts[:i+1], "/")
		fi, err := r.r.Lstat(p)
		if err != nil {
			return err
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return ErrSymlink
		}
		if !fi.IsDir() {
			return ErrSpecialFile
		}
		if err := checkObject(fi, true, opts); err != nil {
			return err
		}
		if err := r.checkDirHandle(p, opts); err != nil {
			return err
		}
	}
	return nil
}

// StatDirVerified verifies that name is an existing directory within the root
// whose ancestors and handle pass symlink, type, owner, and permission checks.
func (r *Root) StatDirVerified(name string, opts Options) error {
	if err := validName(name); err != nil {
		return err
	}
	if err := r.checkComponentsVerified(name, opts); err != nil {
		return err
	}
	fi, err := r.checkFinal(name)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return ErrSpecialFile
	}
	if err := checkObject(fi, true, opts); err != nil {
		return err
	}
	return r.checkDirHandle(name, opts)
}

// checkFinal Lstats the final component and refuses a symlink or special file.
func (r *Root) checkFinal(name string) (fs.FileInfo, error) {
	fi, err := r.r.Lstat(name)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return nil, ErrSymlink
	}
	if !fi.Mode().IsRegular() && !fi.IsDir() {
		return nil, ErrSpecialFile
	}
	return fi, nil
}

// OpenRead opens an existing regular file for reading, refusing symlinks,
// special files and hardlinks, and verifying the opened object.
func (r *Root) OpenRead(name string, opts Options) (*os.File, error) {
	if err := validName(name); err != nil {
		return nil, err
	}
	if err := r.checkComponentsVerified(name, opts); err != nil {
		return nil, err
	}
	if _, err := r.checkFinal(name); err != nil {
		return nil, err
	}
	f, err := r.r.OpenFile(name, os.O_RDONLY|oNoFollow, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if err := checkObject(fi, false, opts); err != nil {
		f.Close()
		return nil, err
	}
	if err := checkHandle(f, false, opts); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// CreateExclusive creates a new file that must not already exist, with
// owner-only mode from the first byte.
func (r *Root) CreateExclusive(name string) (*os.File, error) {
	if err := validName(name); err != nil {
		return nil, err
	}
	if err := r.checkComponents(name); err != nil {
		return nil, err
	}
	return r.r.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|oNoFollow, FileMode)
}

// OpenAppend opens an existing store file for appending, verifying it.
func (r *Root) OpenAppend(name string, opts Options) (*os.File, error) {
	return r.openExistingWrite(name, os.O_WRONLY|os.O_APPEND, opts)
}

// OpenWrite opens an existing store file for writing without O_APPEND,
// verifying it. It never creates the file. On Windows a truncate needs
// write access that an append handle does not have.
func (r *Root) OpenWrite(name string, opts Options) (*os.File, error) {
	return r.openExistingWrite(name, os.O_WRONLY, opts)
}

func (r *Root) openExistingWrite(name string, flag int, opts Options) (*os.File, error) {
	if err := validName(name); err != nil {
		return nil, err
	}
	if err := r.checkComponentsVerified(name, opts); err != nil {
		return nil, err
	}
	if _, err := r.checkFinal(name); err != nil {
		return nil, err
	}
	f, err := r.r.OpenFile(name, flag|oNoFollow, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if err := checkObject(fi, false, opts); err != nil {
		f.Close()
		return nil, err
	}
	if err := checkHandle(f, false, opts); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// Mkdir creates a directory with owner-only mode. It is not an error if the
// directory already exists as a verified directory.
func (r *Root) Mkdir(name string, opts Options) error {
	if err := validName(name); err != nil {
		return err
	}
	if err := r.checkComponentsVerified(name, opts); err != nil {
		return err
	}
	err := r.r.Mkdir(name, DirMode)
	if err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	fi, err := r.checkFinal(name)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return ErrSpecialFile
	}
	if err := checkObject(fi, true, opts); err != nil {
		return err
	}
	return r.checkDirHandle(name, opts)
}

// openDirVerified opens a directory through the root without blocking on
// special files or following symlinks, and verifies the opened handle's type,
// owner, and permissions (including every traversed ancestor handle).
func (r *Root) openDirVerified(name string, opts Options) (*os.File, error) {
	d, err := openDirRaw(r, name, &opts)
	if err != nil {
		return nil, err
	}
	fi, err := d.Stat()
	if err != nil {
		d.Close()
		return nil, err
	}
	if err := checkObject(fi, true, opts); err != nil {
		d.Close()
		return nil, err
	}
	if err := checkHandle(d, true, opts); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

// checkDirHandle opens a directory through the root and verifies it by handle.
func (r *Root) checkDirHandle(name string, opts Options) error {
	d, err := r.openDirVerified(name, opts)
	if err != nil {
		return err
	}
	return d.Close()
}

// Rename atomically renames oldname to newname within the root. Both names
// are validated and their ancestors checked.
func (r *Root) Rename(oldname, newname string) error {
	for _, n := range []string{oldname, newname} {
		if err := validName(n); err != nil {
			return err
		}
		if err := r.checkComponents(n); err != nil {
			return err
		}
	}
	return r.r.Rename(oldname, newname)
}

// Remove removes a file within the root, refusing symlinks.
func (r *Root) Remove(name string) error {
	if err := validName(name); err != nil {
		return err
	}
	if err := r.checkComponents(name); err != nil {
		return err
	}
	if _, err := r.checkFinal(name); err != nil {
		return err
	}
	return r.r.Remove(name)
}

// Lstat returns information about name without following a final symlink.
func (r *Root) Lstat(name string) (fs.FileInfo, error) {
	if err := validName(name); err != nil {
		return nil, err
	}
	if err := r.checkComponents(name); err != nil {
		return nil, err
	}
	return r.r.Lstat(name)
}

// SyncDir fsyncs a directory within the root (or the root itself for ".").
// On platforms where directory fsync is unsupported it is a no-op.
func (r *Root) SyncDir(name string) error {
	if name != "." {
		if err := validName(name); err != nil {
			return err
		}
		if err := r.checkComponents(name); err != nil {
			return err
		}
	}
	return syncDir(r, name)
}

// OpenLockFile opens (creating if needed) the store's lock file through the
// confined root, refusing symlinks and special files, and verifies it.
func (r *Root) OpenLockFile(name string, opts Options) (*os.File, error) {
	if err := validName(name); err != nil {
		return nil, err
	}
	if err := r.checkComponentsVerified(name, opts); err != nil {
		return nil, err
	}
	if fi, err := r.r.Lstat(name); err == nil {
		if fi.Mode()&fs.ModeSymlink != 0 {
			return nil, ErrSymlink
		}
		if !fi.Mode().IsRegular() {
			return nil, ErrSpecialFile
		}
	}
	// Open existing first; create exclusively on ErrNotExist and fall back to
	// opening existing on ErrExist. Avoids the Darwin/XNU kernel race where
	// concurrent openat(..., O_CREAT|O_NOFOLLOW) returns spurious ENOENT.
	f, err := r.r.OpenFile(name, os.O_RDWR|oNoFollow, 0)
	if errors.Is(err, fs.ErrNotExist) {
		f, err = r.r.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL|oNoFollow, FileMode)
		if errors.Is(err, fs.ErrExist) {
			f, err = r.r.OpenFile(name, os.O_RDWR|oNoFollow, 0)
		}
	}
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if err := checkObject(fi, false, opts); err != nil {
		f.Close()
		return nil, err
	}
	if err := checkHandle(f, false, opts); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// OpenLockFileReadOnly opens an existing store lock file read-only through the
// confined root, never creating it, refusing symlinks, special files, and
// hardlinks, and verifying the opened handle.
func (r *Root) OpenLockFileReadOnly(name string, opts Options) (*os.File, error) {
	if err := validName(name); err != nil {
		return nil, err
	}
	if err := r.checkComponentsVerified(name, opts); err != nil {
		return nil, err
	}
	fi, err := r.r.Lstat(name)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return nil, ErrSymlink
	}
	if !fi.Mode().IsRegular() {
		return nil, ErrSpecialFile
	}
	f, err := r.r.OpenFile(name, os.O_RDONLY|oNoFollow, 0)
	if err != nil {
		return nil, err
	}
	fi, err = f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if err := checkObject(fi, false, opts); err != nil {
		f.Close()
		return nil, err
	}
	if err := checkHandle(f, false, opts); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// ReadDirNames lists, sorted, the entries of a verified directory within the
// root (or the root itself for ".").
func (r *Root) ReadDirNames(name string, opts Options) ([]string, error) {
	if name != "." {
		if err := validName(name); err != nil {
			return nil, err
		}
		if err := r.checkComponentsVerified(name, opts); err != nil {
			return nil, err
		}
		fi, err := r.checkFinal(name)
		if err != nil {
			return nil, err
		}
		if !fi.IsDir() {
			return nil, ErrSpecialFile
		}
	}
	d, err := r.openDirVerified(name, opts)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	names, err := d.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	return names, nil
}

// IsDirEmpty reports whether a verified directory within the root (or the root
// itself for ".") contains zero entries, reading at most one entry name.
func (r *Root) IsDirEmpty(name string, opts Options) (bool, error) {
	if name != "." {
		if err := validName(name); err != nil {
			return false, err
		}
		if err := r.checkComponentsVerified(name, opts); err != nil {
			return false, err
		}
		fi, err := r.checkFinal(name)
		if err != nil {
			return false, err
		}
		if !fi.IsDir() {
			return false, ErrSpecialFile
		}
	}
	d, err := r.openDirVerified(name, opts)
	if err != nil {
		return false, err
	}
	defer d.Close()
	names, err := d.Readdirnames(1)
	if errors.Is(err, io.EOF) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return len(names) == 0, nil
}
