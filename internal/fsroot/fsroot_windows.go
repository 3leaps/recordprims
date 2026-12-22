//go:build windows

package fsroot

import (
	"errors"
	"io/fs"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

// oNoFollow has no open-flag equivalent on Windows; reparse points are refused
// by checkObject, by the component Lstat checks and by checkHandle instead.
const oNoFollow = 0

// rootPin retains a directory handle opened without FILE_SHARE_DELETE for the
// lifetime of Root so the store directory cannot be renamed or deleted while
// open, and provides the parent handle for relative component walks.
type rootPin struct {
	h *atomic.Uintptr
}

func newRootPin(h windows.Handle) rootPin {
	p := new(atomic.Uintptr)
	p.Store(uintptr(h))
	return rootPin{h: p}
}

func (p *rootPin) handle() (windows.Handle, error) {
	if p.h == nil {
		return windows.InvalidHandle, os.ErrClosed
	}
	v := windows.Handle(p.h.Load())
	if v == windows.InvalidHandle {
		return windows.InvalidHandle, os.ErrClosed
	}
	return v, nil
}

func (p *rootPin) close() error {
	if p.h == nil {
		return nil
	}
	v := windows.Handle(p.h.Swap(uintptr(windows.InvalidHandle)))
	if v == windows.InvalidHandle {
		return nil
	}
	return windows.CloseHandle(v)
}

func mapNtOpenErr(err error) error {
	if err == nil {
		return nil
	}
	var st windows.NTStatus
	if errors.As(err, &st) {
		switch st {
		case windows.STATUS_REPARSE_POINT_ENCOUNTERED:
			return ErrSymlink
		case windows.STATUS_NOT_A_DIRECTORY:
			return ErrSpecialFile
		case windows.STATUS_OBJECT_NAME_INVALID:
			return ErrBadName
		}
		errno := st.Errno()
		if isNotDirErr(errno) {
			return ErrSpecialFile
		}
		return errno
	}
	if isNotDirErr(err) {
		return ErrSpecialFile
	}
	return err
}

func openRelativeDirHandle(parent windows.Handle, relName string) (windows.Handle, error) {
	var uname *windows.NTUnicodeString
	if relName == "" {
		uname = &windows.NTUnicodeString{}
	} else {
		var err error
		uname, err = windows.NewNTUnicodeString(relName)
		if err != nil {
			return windows.InvalidHandle, ErrBadName
		}
	}
	oa := &windows.OBJECT_ATTRIBUTES{
		Length:        uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory: parent,
		ObjectName:    uname,
		Attributes:    windows.OBJ_CASE_INSENSITIVE,
	}
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	ntErr := windows.NtCreateFile(
		&h,
		windows.SYNCHRONIZE|windows.FILE_GENERIC_READ|windows.READ_CONTROL,
		oa,
		&iosb,
		nil,
		windows.FILE_ATTRIBUTE_NORMAL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		windows.FILE_OPEN,
		windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_OPEN_FOR_BACKUP_INTENT|windows.FILE_OPEN_REPARSE_POINT,
		0,
		0,
	)
	runtime.KeepAlive(uname)
	runtime.KeepAlive(oa)
	if ntErr != nil {
		return windows.InvalidHandle, mapNtOpenErr(ntErr)
	}
	ft, ferr := windows.GetFileType(h)
	if ferr != nil {
		windows.CloseHandle(h)
		return windows.InvalidHandle, ferr
	}
	if ft != windows.FILE_TYPE_DISK {
		windows.CloseHandle(h)
		return windows.InvalidHandle, ErrSpecialFile
	}
	var info windows.ByHandleFileInformation
	if gerr := windows.GetFileInformationByHandle(h, &info); gerr != nil {
		windows.CloseHandle(h)
		return windows.InvalidHandle, gerr
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		windows.CloseHandle(h)
		return windows.InvalidHandle, ErrSymlink
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		windows.CloseHandle(h)
		return windows.InvalidHandle, ErrSpecialFile
	}
	return h, nil
}

func openDirRaw(r *Root, name string, opts *Options) (*os.File, error) {
	rootH, err := r.pin.handle()
	if err != nil {
		return nil, err
	}
	if name == "." {
		h, err := openRelativeDirHandle(rootH, "")
		if err != nil {
			return nil, err
		}
		return os.NewFile(uintptr(h), "."), nil
	}
	parts := strings.Split(name, "/")
	cur := windows.InvalidHandle
	for i, part := range parts {
		if part == "" || part == "." || part == ".." || strings.ContainsAny(part, `/\:`) {
			if cur != windows.InvalidHandle {
				windows.CloseHandle(cur)
			}
			return nil, ErrBadName
		}
		parent := rootH
		if cur != windows.InvalidHandle {
			parent = cur
		}
		next, err := openRelativeDirHandle(parent, part)
		if err != nil {
			if cur != windows.InvalidHandle {
				windows.CloseHandle(cur)
			}
			return nil, err
		}
		if i < len(parts)-1 && opts != nil {
			if cerr := checkSecurity(next, *opts); cerr != nil {
				windows.CloseHandle(next)
				if cur != windows.InvalidHandle {
					windows.CloseHandle(cur)
				}
				return nil, cerr
			}
		}
		if cur != windows.InvalidHandle {
			windows.CloseHandle(cur)
		}
		cur = next
	}
	return os.NewFile(uintptr(cur), parts[len(parts)-1]), nil
}

// checkObject verifies an opened object's type on Windows: a regular file or
// directory, not a reparse point. Owner, DACL and link count need the open
// handle and are checked by checkHandle.
func checkObject(fi fs.FileInfo, isDir bool, opts Options) error {
	if isDir != fi.IsDir() {
		return ErrSpecialFile
	}
	if !isDir && !fi.Mode().IsRegular() {
		return ErrSpecialFile
	}
	if fi.Mode()&fs.ModeSymlink != 0 || fi.Mode()&fs.ModeIrregular != 0 {
		return ErrSymlink
	}
	return nil
}

// checkHandle verifies an open file or directory through its handle: not a
// reparse point, exactly one link for regular files, owned by the current
// principal, and a DACL that grants access to no one but the owner and the
// local administrators (the Windows equivalent of the Unix owner and mode
// checks).
func checkHandle(f *os.File, isDir bool, opts Options) error {
	h := windows.Handle(f.Fd())
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return ErrSymlink
	}
	if isDir != (info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) {
		return ErrSpecialFile
	}
	if !isDir && info.NumberOfLinks != 1 {
		return ErrMultipleLink
	}
	return checkSecurity(h, opts)
}

// principal holds the SIDs of the current process token.
type principal struct {
	user         *windows.SID // the token's user
	defaultOwner *windows.SID // the owner the token assigns to new objects
	trusted      []*windows.SID
	err          error
}

var (
	principalOnce sync.Once
	current       principal
)

func currentPrincipal() (*principal, error) {
	principalOnce.Do(func() {
		tok := windows.GetCurrentProcessToken()
		u, err := tok.GetTokenUser()
		if err != nil {
			current.err = err
			return
		}
		if current.user, err = u.User.Sid.Copy(); err != nil {
			current.err = err
			return
		}
		if current.defaultOwner, err = tokenDefaultOwner(tok); err != nil {
			current.err = err
			return
		}
		// SYSTEM and the local administrators can read any owner-only file,
		// like root on Unix. CREATOR OWNER and OWNER RIGHTS resolve to the
		// object's owner.
		for _, w := range []windows.WELL_KNOWN_SID_TYPE{
			windows.WinLocalSystemSid,
			windows.WinBuiltinAdministratorsSid,
			windows.WinCreatorOwnerSid,
			windows.WinCreatorOwnerRightsSid,
		} {
			s, err := windows.CreateWellKnownSid(w)
			if err != nil {
				current.err = err
				return
			}
			current.trusted = append(current.trusted, s)
		}
	})
	return &current, current.err
}

// tokenDefaultOwner returns the TokenOwner SID: the owner Windows assigns to
// objects this token creates (the user, or the Administrators group for an
// elevated administrator).
func tokenDefaultOwner(tok windows.Token) (*windows.SID, error) {
	n := uint32(64)
	for {
		b := make([]byte, n)
		err := windows.GetTokenInformation(tok, windows.TokenOwner, &b[0], uint32(len(b)), &n)
		if err == nil {
			// TOKEN_OWNER is a single pointer to a SID stored in b.
			sid := *(**windows.SID)(unsafe.Pointer(&b[0]))
			return sid.Copy()
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) || n <= uint32(len(b)) {
			return nil, err
		}
	}
}

func (p *principal) isOwner(s *windows.SID) bool {
	return s.Equals(p.user) || s.Equals(p.defaultOwner)
}

func (p *principal) isTrusted(s, owner *windows.SID) bool {
	if s.Equals(owner) || p.isOwner(s) {
		return true
	}
	for _, t := range p.trusted {
		if s.Equals(t) {
			return true
		}
	}
	return false
}

// checkSecurity verifies the owner and DACL of an open handle. Every ACE that
// grants access, including inheritable ones (they define what new store files
// receive), must name a trusted principal. Deny ACEs are always acceptable.
// A missing or NULL DACL grants everyone access and is refused.
func checkSecurity(h windows.Handle, opts Options) error {
	p, err := currentPrincipal()
	if err != nil {
		return err
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return ErrOwner
	}
	if !opts.SkipOwnerCheck && !p.isOwner(owner) {
		return ErrOwner
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return ErrMode
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return ErrMode
		}
		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if !p.isTrusted(sid, owner) {
				return ErrMode
			}
		case windows.ACCESS_DENIED_ACE_TYPE, aceTypeAccessDeniedObject,
			aceTypeAccessDeniedCallback, aceTypeAccessDeniedCallbackObject:
		default:
			// Object and callback allow ACEs are not expected on a local
			// store; refuse rather than interpret them.
			return ErrMode
		}
	}
	return nil
}

// Deny ACE types beyond ACCESS_DENIED_ACE_TYPE (winnt.h).
const (
	aceTypeAccessDeniedObject         = 0x6
	aceTypeAccessDeniedCallback       = 0xA
	aceTypeAccessDeniedCallbackObject = 0xC
)

// syncDir is a no-op on Windows: directory handles cannot be flushed through
// the portable API, and NTFS journals metadata. The profile's failure model
// (survives_process_loss) does not depend on it.
func syncDir(r *Root, name string) error { return nil }

// allowedWindowsFS is the Windows filesystem allowlist.
var allowedWindowsFS = map[string]bool{"NTFS": true, "ReFS": true}

func checkVolumeHandle(h windows.Handle) error {
	name := make([]uint16, windows.MAX_PATH+1)
	if err := windows.GetVolumeInformationByHandle(h, nil, 0, nil, nil, nil, &name[0], uint32(len(name))); err != nil {
		return err
	}
	if !allowedWindowsFS[windows.UTF16ToString(name)] {
		return ErrFSType
	}
	remote, err := isRemote(h)
	if err != nil {
		return err
	}
	if remote {
		return ErrFSType
	}
	return nil
}

// checkFSType admits local NTFS and ReFS volumes, read from the pinned root
// handle. Network shares are refused even when the server reports NTFS.
func checkFSType(r *Root, opts Options) error {
	h, err := r.pin.handle()
	if err != nil {
		return err
	}
	return checkVolumeHandle(h)
}

func finalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, 512)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
		if err != nil {
			return "", err
		}
		if n < uint32(len(buf)) {
			return windows.UTF16ToString(buf[:n]), nil
		}
		buf = make([]uint16, n+1)
	}
}

// isRemote reports whether the handle resolves to a UNC path (a network share
// or a mapped network drive): local paths come back as \\?\C:\..., remote ones
// as \\?\UNC\server\share\....
func isRemote(h windows.Handle) (bool, error) {
	p, err := finalPath(h)
	if err != nil {
		return false, err
	}
	return strings.HasPrefix(p, `\\?\UNC\`), nil
}

// ProcessIdentityAmbiguous reports whether the process identity is ambiguous
// for the same-owner default: an elevated process token, a thread that is
// impersonating, or a token that cannot be queried (fail closed).
func ProcessIdentityAmbiguous() bool {
	var elevated uint32
	var n uint32
	err := windows.GetTokenInformation(windows.GetCurrentProcessToken(), windows.TokenElevation,
		(*byte)(unsafe.Pointer(&elevated)), uint32(unsafe.Sizeof(elevated)), &n)
	if err != nil || elevated != 0 {
		return true
	}
	var t windows.Token
	err = windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &t)
	if err == nil {
		t.Close()
		return true
	}
	return !errors.Is(err, windows.ERROR_NO_TOKEN)
}

func isPathSep(b byte) bool { return b == '/' || b == '\\' }

func isNotDirErr(err error) bool {
	return errors.Is(err, windows.ERROR_DIRECTORY)
}

func isSymlinkLoopErr(err error) bool {
	return errors.Is(err, windows.ERROR_CANT_RESOLVE_FILENAME)
}

func openRootVerified(clean string, li fs.FileInfo) (*os.Root, rootPin, error) {
	pathp, err := windows.UTF16PtrFromString(clean)
	if err != nil {
		return nil, rootPin{}, ErrBadName
	}
	h, err := windows.CreateFile(
		pathp,
		windows.SYNCHRONIZE|windows.FILE_GENERIC_READ|windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		if isNotDirErr(err) {
			return nil, rootPin{}, ErrSpecialFile
		}
		return nil, rootPin{}, err
	}
	ft, ferr := windows.GetFileType(h)
	if ferr != nil {
		windows.CloseHandle(h)
		return nil, rootPin{}, ferr
	}
	if ft != windows.FILE_TYPE_DISK {
		windows.CloseHandle(h)
		return nil, rootPin{}, ErrSpecialFile
	}
	var infoA windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &infoA); err != nil {
		windows.CloseHandle(h)
		return nil, rootPin{}, err
	}
	if infoA.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		windows.CloseHandle(h)
		return nil, rootPin{}, ErrSymlink
	}
	if infoA.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		windows.CloseHandle(h)
		return nil, rootPin{}, ErrSpecialFile
	}
	r, err := os.OpenRoot(clean)
	if err != nil {
		windows.CloseHandle(h)
		return nil, rootPin{}, err
	}
	d, err := r.Open(".")
	if err != nil {
		r.Close()
		windows.CloseHandle(h)
		return nil, rootPin{}, err
	}
	var infoB windows.ByHandleFileInformation
	err = windows.GetFileInformationByHandle(windows.Handle(d.Fd()), &infoB)
	d.Close()
	if err != nil {
		r.Close()
		windows.CloseHandle(h)
		return nil, rootPin{}, err
	}
	if infoB.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		infoA.VolumeSerialNumber != infoB.VolumeSerialNumber ||
		infoA.FileIndexHigh != infoB.FileIndexHigh ||
		infoA.FileIndexLow != infoB.FileIndexLow {
		r.Close()
		windows.CloseHandle(h)
		return nil, rootPin{}, ErrSymlink
	}
	return r, newRootPin(h), nil
}

func buildOwnerOnlyDirSD() (*windows.SECURITY_DESCRIPTOR, error) {
	p, err := currentPrincipal()
	if err != nil {
		return nil, err
	}
	entries := []windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.GENERIC_ALL,
		AccessMode:        windows.SET_ACCESS,
		Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
			TrusteeValue: windows.TrusteeValueFromSID(p.defaultOwner),
		},
	}}
	if !p.user.Equals(p.defaultOwner) {
		entries = append(entries, windows.EXPLICIT_ACCESS{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.SET_ACCESS,
			Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
				TrusteeValue: windows.TrusteeValueFromSID(p.user),
			},
		})
	}
	dacl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return nil, err
	}
	sd, err := windows.NewSecurityDescriptor()
	if err != nil {
		return nil, err
	}
	if err := sd.SetDACL(dacl, true, false); err != nil {
		return nil, err
	}
	if err := sd.SetControl(windows.SE_DACL_PROTECTED, windows.SE_DACL_PROTECTED); err != nil {
		return nil, err
	}
	relSD, err := sd.ToSelfRelative()
	runtime.KeepAlive(dacl)
	runtime.KeepAlive(sd)
	if err != nil {
		return nil, err
	}
	return relSD, nil
}

func createRelativeDirHandle(parent windows.Handle, leaf string, sd *windows.SECURITY_DESCRIPTOR) (windows.Handle, error) {
	uname, err := windows.NewNTUnicodeString(leaf)
	if err != nil {
		return windows.InvalidHandle, ErrBadName
	}
	oa := &windows.OBJECT_ATTRIBUTES{
		Length:             uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory:      parent,
		ObjectName:         uname,
		Attributes:         windows.OBJ_CASE_INSENSITIVE,
		SecurityDescriptor: sd,
	}
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	ntErr := windows.NtCreateFile(
		&h,
		windows.SYNCHRONIZE|windows.FILE_GENERIC_READ|windows.READ_CONTROL,
		oa,
		&iosb,
		nil,
		windows.FILE_ATTRIBUTE_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		windows.FILE_CREATE,
		windows.FILE_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_OPEN_FOR_BACKUP_INTENT|windows.FILE_OPEN_REPARSE_POINT,
		0,
		0,
	)
	runtime.KeepAlive(uname)
	runtime.KeepAlive(oa)
	runtime.KeepAlive(sd)
	if ntErr != nil {
		return windows.InvalidHandle, ntErr
	}
	ft, ferr := windows.GetFileType(h)
	if ferr != nil {
		windows.CloseHandle(h)
		return windows.InvalidHandle, ferr
	}
	if ft != windows.FILE_TYPE_DISK {
		windows.CloseHandle(h)
		return windows.InvalidHandle, ErrSpecialFile
	}
	var info windows.ByHandleFileInformation
	if gerr := windows.GetFileInformationByHandle(h, &info); gerr != nil {
		windows.CloseHandle(h)
		return windows.InvalidHandle, gerr
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		windows.CloseHandle(h)
		return windows.InvalidHandle, ErrSymlink
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		windows.CloseHandle(h)
		return windows.InvalidHandle, ErrSpecialFile
	}
	return h, nil
}

func openOrCreateLeaf(clean, parent, leaf string, opts Options) (*EnsuredRoot, error) {
	parentp, err := windows.UTF16PtrFromString(parent)
	if err != nil {
		return nil, ErrBadName
	}
	// Open parent without FILE_SHARE_DELETE and without owner/DACL checks
	// (legitimate Windows parents carry inherited ACEs).
	parentH, err := windows.CreateFile(
		parentp,
		windows.SYNCHRONIZE|windows.FILE_GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		cerr := classifyRootStatErr(parent, err)
		if errors.Is(cerr, fs.ErrNotExist) {
			return nil, &OpError{Op: "open", Err: fs.ErrNotExist}
		}
		return nil, cerr
	}
	defer windows.CloseHandle(parentH)

	ft, ferr := windows.GetFileType(parentH)
	if ferr != nil {
		return nil, &OpError{Op: "stat", Err: ferr}
	}
	if ft != windows.FILE_TYPE_DISK {
		return nil, ErrSpecialFile
	}
	var pinfo windows.ByHandleFileInformation
	if gerr := windows.GetFileInformationByHandle(parentH, &pinfo); gerr != nil {
		return nil, &OpError{Op: "stat", Err: gerr}
	}
	if pinfo.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return nil, ErrParentSymlink
	}
	if pinfo.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return nil, ErrSpecialFile
	}

	// First try opening an existing leaf relative to the held parent handle.
	leafH, err := openRelativeDirHandle(parentH, leaf)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		// Leaf does not exist: verify parent volume is local NTFS/ReFS before
		// creating anything.
		if err := checkVolumeHandle(parentH); err != nil {
			return nil, err
		}
		sd, err := buildOwnerOnlyDirSD()
		if err != nil {
			return nil, &OpError{Op: "mkdir", Err: err}
		}
		leafH, err = createRelativeDirHandle(parentH, leaf, sd)
		if err != nil {
			var st windows.NTStatus
			if errors.As(err, &st) && st == windows.STATUS_OBJECT_NAME_COLLISION {
				// Raced with another creator: open existing without mutating DACL.
				leafH, err = openRelativeDirHandle(parentH, leaf)
				if err != nil {
					if errors.Is(err, fs.ErrNotExist) {
						return nil, ErrLeafVanished
					}
					return nil, err
				}
			} else {
				mapped := mapNtOpenErr(err)
				if errors.Is(mapped, ErrSymlink) || errors.Is(mapped, ErrSpecialFile) || errors.Is(mapped, ErrBadName) {
					return nil, mapped
				}
				return nil, &OpError{Op: "mkdir", Err: mapped}
			}
		}
	}

	var infoA windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(leafH, &infoA); err != nil {
		windows.CloseHandle(leafH)
		return nil, &OpError{Op: "stat", Err: err}
	}
	if infoA.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		windows.CloseHandle(leafH)
		return nil, ErrSymlink
	}
	if infoA.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		windows.CloseHandle(leafH)
		return nil, ErrSpecialFile
	}
	if err := checkSecurity(leafH, opts); err != nil {
		windows.CloseHandle(leafH)
		return nil, err
	}
	if err := checkVolumeHandle(leafH); err != nil {
		windows.CloseHandle(leafH)
		return nil, err
	}

	// Hold both parentH and leafH (without FILE_SHARE_DELETE) through the
	// os.OpenRoot identity bind.
	r, err := os.OpenRoot(clean)
	if err != nil {
		windows.CloseHandle(leafH)
		cerr := classifyRootStatErr(clean, err)
		if errors.Is(cerr, fs.ErrNotExist) {
			return nil, ErrLeafVanished
		}
		return nil, cerr
	}
	d, err := r.Open(".")
	if err != nil {
		r.Close()
		windows.CloseHandle(leafH)
		return nil, err
	}
	var infoB windows.ByHandleFileInformation
	err = windows.GetFileInformationByHandle(windows.Handle(d.Fd()), &infoB)
	d.Close()
	if err != nil {
		r.Close()
		windows.CloseHandle(leafH)
		return nil, err
	}
	if infoB.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		infoA.VolumeSerialNumber != infoB.VolumeSerialNumber ||
		infoA.FileIndexHigh != infoB.FileIndexHigh ||
		infoA.FileIndexLow != infoB.FileIndexLow {
		r.Close()
		windows.CloseHandle(leafH)
		return nil, ErrSymlink
	}

	root := &Root{r: r, pin: newRootPin(leafH)}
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
	return &EnsuredRoot{Root: root}, nil
}
