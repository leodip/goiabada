//go:build !windows

package main

import (
	"os"
	"testing"
)

func assertOwnerOnly(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Errorf("%s mode is %v, want -rw-------", path, got)
	}
}
