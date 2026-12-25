//go:build windows

package main

import (
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func assertOwnerOnlyDACL(t *testing.T, path string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo: %v", err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatalf("Control: %v", err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatal("DACL is not protected from inherited directory permissions")
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatalf("DACL: %v", err)
	}
	if dacl == nil {
		t.Fatal("file has no DACL")
	}
	if dacl.AceCount != 1 {
		t.Fatalf("DACL has %d ACEs, want exactly one owner entry", dacl.AceCount)
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(dacl, 0, &ace); err != nil {
		t.Fatalf("GetAce: %v", err)
	}
	if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
		t.Fatalf("ACE type = %d, want access allowed", ace.Header.AceType)
	}
	owner, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
	if !windows.EqualSid(aceSID, owner.User.Sid) {
		t.Fatalf("DACL ACE SID = %s, want current user %s", aceSID, owner.User.Sid)
	}
}

func TestWritePrivateFileRestrictsWindowsDACLToOwner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "goiabada.env")
	if err := writePrivateFile(path, "secrets"); err != nil {
		t.Fatalf("writePrivateFile: %v", err)
	}
	assertOwnerOnlyDACL(t, path)
}

func TestCreatePrivateFileAppliesRestrictedDACLAtCreation(t *testing.T) {
	file, err := createPrivateFile(t.TempDir(), ".goiabada.env.*")
	if err != nil {
		t.Fatalf("createPrivateFile: %v", err)
	}
	defer func() { _ = file.Close() }()
	assertOwnerOnlyDACL(t, file.Name())
}
