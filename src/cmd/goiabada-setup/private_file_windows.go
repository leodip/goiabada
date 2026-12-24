//go:build windows

package main

import (
	"runtime"

	"golang.org/x/sys/windows"
)

// restrictPrivateFile replaces path's DACL with a protected ACL that grants full control only to
// the current user. Windows ignores Go's permission bits beyond read-only, so a file created with
// CreateTemp otherwise inherits the directory ACL (for example Users read access under a drive root
// or shared folder).
func restrictPrivateFile(path string) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	var pinner runtime.Pinner
	pinner.Pin(user)
	defer pinner.Unpin()
	runtime.KeepAlive(user)

	entries := []windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.GENERIC_ALL,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_USER,
			TrusteeValue: windows.TrusteeValueFromSID(user.User.Sid),
		},
	}}
	acl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return err
	}
	defer runtime.KeepAlive(acl)
	return windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		acl,
		nil,
	)
}
