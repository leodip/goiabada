//go:build !windows

package main

import "os"

// createPrivateFile stages a new file with owner-only permissions. On Unix
// os.CreateTemp already creates the file with mode 0600 and O_EXCL.
func createPrivateFile(dir, pattern string) (*os.File, error) {
	return os.CreateTemp(dir, pattern)
}
