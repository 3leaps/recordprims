//go:build windows

package fsroot

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// makePermissive adds an ACE granting Everyone read access to path.
func makePermissive(t *testing.T, path string) {
	t.Helper()
	if err := grantEveryone(path); err != nil {
		t.Fatal(err)
	}
}

func grantEveryone(path string) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	everyone, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		return err
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.GENERIC_READ,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(everyone),
		},
	}}, dacl)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

func TestProcessIdentityAmbiguousDoesNotPanic(t *testing.T) {
	t.Logf("ambiguous=%v", ProcessIdentityAmbiguous())
}

func TestCurrentPrincipalResolves(t *testing.T) {
	p, err := currentPrincipal()
	if err != nil {
		t.Fatal(err)
	}
	if p.user == nil || p.defaultOwner == nil || len(p.trusted) == 0 {
		t.Fatal("principal incomplete")
	}
}

func TestWindowsRootPinPreventsRenameWhileOpen(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "store")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	r, err := Open(dir, testOpts)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	moved := filepath.Join(parent, "moved")
	if err := os.Rename(dir, moved); err == nil {
		r.Close()
		t.Fatal("expected os.Rename on open store root to fail without FILE_SHARE_DELETE")
	}
	if err := r.Mkdir("streams", testOpts); err != nil {
		r.Close()
		t.Fatalf("Mkdir(streams): %v", err)
	}
	if err := r.Mkdir("streams/sub", testOpts); err != nil {
		r.Close()
		t.Fatalf("Mkdir(streams/sub): %v", err)
	}
	if err := r.StatDirVerified("streams/sub", testOpts); err != nil {
		r.Close()
		t.Fatalf("StatDirVerified(streams/sub): %v", err)
	}
	f, err := r.CreateExclusive("streams/file")
	if err != nil {
		r.Close()
		t.Fatalf("CreateExclusive: %v", err)
	}
	f.Close()
	if err := r.StatDirVerified("streams/file", testOpts); !errors.Is(err, ErrSpecialFile) {
		r.Close()
		t.Fatalf("StatDirVerified(file): got %v, want ErrSpecialFile", err)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := os.Rename(dir, moved); err != nil {
		t.Fatalf("os.Rename after Close failed: %v", err)
	}
}
