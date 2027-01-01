//go:build windows

package main

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"unsafe"

	"github.com/leodip/goiabada/core/errs"
	"golang.org/x/sys/windows"
)

// createPrivateFile creates a new staged file with a protected DACL that grants
// full control only to the current user. Windows ignores Go's permission bits
// beyond read-only, so a file created with os.CreateTemp would inherit the
// directory ACL (for example Users read access under a drive root or shared
// folder). Passing the security descriptor to CreateFile applies the DACL at
// creation, closing the window before a post-create ACL update.
func createPrivateFile(dir, pattern string) (*os.File, error) {
	return createPrivateFileWithVolumeFlags(dir, pattern, volumeFlags)
}

func volumeFlags(handle windows.Handle) (uint32, error) {
	var flags uint32
	err := windows.GetVolumeInformationByHandle(handle, nil, 0, nil, nil, &flags, nil, 0)
	return flags, err
}

func createPrivateFileWithVolumeFlags(dir, pattern string, query func(windows.Handle) (uint32, error)) (*os.File, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sddl := "D:P(A;;GA;;;" + user.User.Sid.String() + ")"
	runtime.KeepAlive(user)

	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, err
	}
	defer runtime.KeepAlive(sd)
	sa := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}

	for range 10000 {
		path, err := privateTempName(dir, pattern)
		if err != nil {
			return nil, err
		}
		createPath, err := extendedWindowsPath(path)
		if err != nil {
			return nil, err
		}
		pathPtr, err := windows.UTF16PtrFromString(createPath)
		if err != nil {
			return nil, err
		}
		handle, err := windows.CreateFile(
			pathPtr,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
			&sa,
			windows.CREATE_NEW,
			windows.FILE_ATTRIBUTE_NORMAL,
			0,
		)
		if err != nil {
			if errors.Is(err, windows.ERROR_FILE_EXISTS) {
				continue
			}
			return nil, &os.PathError{Op: "open", Path: path, Err: err}
		}
		// CreateFile can succeed even when the filesystem ignores the DACL.
		// Check the actual volume through the handle while the file is still empty.
		flags, queryErr := query(handle)
		if queryErr != nil || flags&windows.FILE_PERSISTENT_ACLS == 0 {
			_ = windows.CloseHandle(handle)
			_ = os.Remove(path)
			if queryErr != nil {
				return nil, errs.Wrap(queryErr, "cannot verify access control support on the output volume. Try a local NTFS volume")
			}
			return nil, errs.New("choose an output volume that enforces file access control lists, such as NTFS")
		}
		return os.NewFile(uintptr(handle), path), nil
	}
	return nil, &os.PathError{Op: "open", Path: filepath.Join(dir, pattern), Err: os.ErrExist}
}

// extendedWindowsPath returns an absolute extended-length path (\\?\ or
// \\?\UNC\) for CreateFile, on older Windows systems that still enforce
// MAX_PATH. The os.File keeps the original path so later os operations can
// apply Go's own long-path handling.
func extendedWindowsPath(path string) (string, error) {
	if hasWindowsNamespacePrefix(path) {
		return path, nil
	}
	absolute, err := windows.FullPath(path)
	if err != nil {
		return "", err
	}
	if hasWindowsNamespacePrefix(absolute) {
		return absolute, nil
	}
	if strings.HasPrefix(absolute, `\\`) {
		return `\\?\UNC\` + strings.TrimPrefix(absolute, `\\`), nil
	}
	return `\\?\` + absolute, nil
}

func hasWindowsNamespacePrefix(path string) bool {
	if strings.HasPrefix(path, `\??\`) {
		return true
	}
	if len(path) < 4 {
		return false
	}
	isSeparator := func(c byte) bool { return c == '\\' || c == '/' }
	return isSeparator(path[0]) && isSeparator(path[1]) &&
		(path[2] == '?' || path[2] == '.') && isSeparator(path[3])
}

func privateTempName(dir, pattern string) (string, error) {
	var suffix [4]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return "", err
	}
	random := strconv.FormatUint(uint64(binary.LittleEndian.Uint32(suffix[:])), 10)
	if i := strings.LastIndex(pattern, "*"); i >= 0 {
		return filepath.Join(dir, pattern[:i]+random+pattern[i+1:]), nil
	}
	return filepath.Join(dir, pattern+random), nil
}
