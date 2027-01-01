//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func assertOwnerOnly(t *testing.T, path string) {
	t.Helper()
	queryPath, err := extendedWindowsPath(path)
	if err != nil {
		t.Fatalf("extendedWindowsPath: %v", err)
	}
	sd, err := windows.GetNamedSecurityInfo(queryPath, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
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
	if aceErr := windows.GetAce(dacl, 0, &ace); aceErr != nil {
		t.Fatalf("GetAce: %v", aceErr)
	}
	if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
		t.Fatalf("ACE type = %d, want access allowed", ace.Header.AceType)
	}
	const fileAllAccess = windows.ACCESS_MASK(0x001f01ff)
	if ace.Mask != fileAllAccess {
		t.Fatalf("ACE mask = %#x, want FILE_ALL_ACCESS (%#x)", ace.Mask, fileAllAccess)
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

func TestCreatePrivateFileRefusesUnverifiedAccessControl(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags uint32
		err   error
	}{
		{"no persistent ACLs", windows.FILE_CASE_PRESERVED_NAMES, nil},
		{"volume query failed", windows.FILE_PERSISTENT_ACLS, windows.ERROR_ACCESS_DENIED},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			file, err := createPrivateFileWithVolumeFlags(dir, ".goiabada.env.*", func(windows.Handle) (uint32, error) {
				return tc.flags, tc.err
			})
			if file != nil {
				_ = file.Close()
				t.Fatal("returned a file for writing without confirmed ACL support")
			}
			if err == nil || (tc.err != nil && !errors.Is(err, tc.err)) {
				t.Fatalf("expected refusal preserving any volume error, got %v", err)
			}
			entries, readErr := os.ReadDir(dir)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if len(entries) != 0 {
				t.Fatalf("left staged files behind: %v", entryNames(entries))
			}
		})
	}
}

func TestCreatePrivateFileRestrictsTheOpenStagedFile(t *testing.T) {
	file, err := createPrivateFile(t.TempDir(), ".goiabada.env.*")
	if err != nil {
		t.Fatalf("createPrivateFile: %v", err)
	}
	defer func() { _ = file.Close() }()
	assertOwnerOnly(t, file.Name())
}

func TestCreatePrivateFileHoldsStagingNameWhileOpen(t *testing.T) {
	file, err := createPrivateFile(t.TempDir(), ".goiabada.env.*")
	if err != nil {
		t.Fatalf("createPrivateFile: %v", err)
	}
	if err := os.Remove(file.Name()); err == nil {
		_ = file.Close()
		t.Fatal("staged file could be removed while its handle was open")
	}
	if err := file.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := os.Remove(file.Name()); err != nil {
		t.Fatalf("Remove after close: %v", err)
	}
}

func TestWritePrivateFileSupportsLongPaths(t *testing.T) {
	dir := t.TempDir()
	segment := strings.Repeat("a", 40)
	for len(filepath.Join(dir, "goiabada.env")) <= 270 {
		dir = filepath.Join(dir, segment)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	path := filepath.Join(dir, "goiabada.env")
	if err := writePrivateFile(path, "secrets"); err != nil {
		t.Fatalf("writePrivateFile: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(data) != "secrets" {
		t.Fatalf("file content = %q, want %q", data, "secrets")
	}
	assertOwnerOnly(t, path)
}

func TestExtendedWindowsPathUNC(t *testing.T) {
	got, err := extendedWindowsPath(`\\server\share\dir\file`)
	if err != nil {
		t.Fatalf("extendedWindowsPath: %v", err)
	}
	want := `\\?\UNC\server\share\dir\file`
	if got != want {
		t.Fatalf("extendedWindowsPath(UNC) = %q, want %q", got, want)
	}
	already := `\\?\C:\dir\file`
	if got, err := extendedWindowsPath(already); err != nil || got != already {
		t.Fatalf("extendedWindowsPath(extended) = %q, %v, want %q", got, err, already)
	}
	device := `\\.\C:\deploy\goiabada.env`
	if got, err := extendedWindowsPath(device); err != nil || got != device {
		t.Fatalf("extendedWindowsPath(device) = %q, %v, want %q", got, err, device)
	}
}

func TestPrivateTempNameKeepsLongBasenameWithinComponentLimit(t *testing.T) {
	base := strings.Repeat("a", 238)
	name, err := privateTempName("", "."+base+".*")
	if err != nil {
		t.Fatalf("privateTempName: %v", err)
	}
	if got := len(filepath.Base(name)); got > 255 {
		t.Fatalf("staged filename component length = %d, want <= 255", got)
	}
	if !strings.HasPrefix(filepath.Base(name), "."+base+".") {
		t.Fatalf("staged name = %q, want prefix %q", name, "."+base+".")
	}
}
