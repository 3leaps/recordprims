//go:build windows

package recordprims

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func daclHasEveryoneACE(t *testing.T, path string) bool {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%s): %v", path, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("DACL(%s): dacl=%v err=%v", path, dacl, err)
	}
	everyone, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		t.Fatal(err)
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatal(err)
		}
		if ace.Header.AceType == windows.ACCESS_ALLOWED_ACE_TYPE {
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if sid.Equals(everyone) {
				return true
			}
		}
	}
	return false
}

func makeInheritablePermissive(t *testing.T, path string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	everyone, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		t.Fatal(err)
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.GENERIC_READ,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(everyone),
		},
	}}, dacl)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
}

func TestOpenOrInitWindowsPermissiveParentProtectedLeafAndChildWrites(t *testing.T) {
	base := t.TempDir()
	parent := filepath.Join(base, "permissive-parent")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	makeInheritablePermissive(t, parent)
	if !daclHasEveryoneACE(t, parent) {
		t.Fatal("setup: parent does not carry Everyone ACE")
	}

	leaf := filepath.Join(parent, "store")
	s, err := OpenOrInit(leaf, openOrInitTestOpts())
	if err != nil {
		t.Fatalf("OpenOrInit under permissive Windows parent: %v", err)
	}
	defer s.Close()
	if !s.InitializedByOpen() {
		t.Fatal("expected InitializedByOpen() == true")
	}
	if daclHasEveryoneACE(t, leaf) {
		t.Fatal("created Windows leaf inherited Everyone ACE from parent")
	}

	// Verify child writes (stream + body) inside the newly created leaf inherit
	// the protected owner-only DACL and pass all fsroot verification checks.
	ctx := context.Background()
	ref, lease, err := s.PutBody(ctx, bytes.NewReader([]byte("win-body")), "text/plain")
	if err != nil {
		t.Fatalf("PutBody inside new leaf: %v", err)
	}
	st, err := s.OpenStream("s.win", ModeRevisioned)
	if err != nil {
		t.Fatalf("OpenStream inside new leaf: %v", err)
	}
	rec, err := st.Append(ctx, Write{
		IdempotencyKey: "k-win-1",
		Record:         testRecordJSON("s.win", "r1", 1, "", &ref),
		Lease:          &lease,
	})
	if err != nil || rec.Outcome != OutcomeAppended {
		t.Fatalf("Append inside new leaf: rec=%+v err=%v", rec, err)
	}
}

func TestOpenOrInitWindowsPreExistingPermissiveLeafRefusedUnchanged(t *testing.T) {
	parent := t.TempDir()
	leaf := filepath.Join(parent, "existing-permissive")
	if err := os.Mkdir(leaf, 0o700); err != nil {
		t.Fatal(err)
	}
	makePermissive(t, leaf)
	if !daclHasEveryoneACE(t, leaf) {
		t.Fatal("setup: leaf does not carry Everyone ACE")
	}

	_, err := OpenOrInit(leaf, openOrInitTestOpts())
	if !errors.Is(err, ErrStoreInvalid) || IsIndeterminate(err) {
		t.Fatalf("pre-existing permissive leaf: got %v, want determinate ErrStoreInvalid", err)
	}
	if !daclHasEveryoneACE(t, leaf) {
		t.Fatal("OpenOrInit mutated DACL of pre-existing permissive leaf")
	}
}

func TestOpenOrInitWindowsJunctionParentAndLeafRefused(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "real-dir")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Create NTFS directory junction (works without SeCreateSymbolicLinkPrivilege).
	jParent := filepath.Join(base, "junc-parent")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", jParent, realDir).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J parent: %v (%s)", err, string(out))
	}
	for _, candidate := range []string{
		filepath.Join(jParent, "leaf"),
		jParent + `\.\leaf`,
		jParent + `\.\.\leaf`,
	} {
		_, err := OpenOrInit(candidate, openOrInitTestOpts())
		if !errors.Is(err, ErrStoreInvalid) || !strings.Contains(err.Error(), "parent is a symlink") || IsIndeterminate(err) {
			t.Fatalf("junction parent (%q): got %v, want determinate ErrStoreInvalid (parent is a symlink)", candidate, err)
		}
		if _, serr := os.Lstat(filepath.Join(realDir, "leaf")); !os.IsNotExist(serr) {
			t.Fatalf("OpenOrInit (%q) created leaf through junction parent: %v", candidate, serr)
		}
	}

	jLeaf := filepath.Join(base, "junc-leaf")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", jLeaf, realDir).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J leaf: %v (%s)", err, string(out))
	}
	if _, err := OpenOrInit(jLeaf, openOrInitTestOpts()); !errors.Is(err, ErrStoreInvalid) || IsIndeterminate(err) {
		t.Fatalf("junction leaf: got %v, want determinate ErrStoreInvalid", err)
	}
}
