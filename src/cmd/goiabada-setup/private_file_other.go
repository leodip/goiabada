//go:build !windows

package main

// restrictPrivateFile is a no-op on Unix: os.CreateTemp already creates the staged file with 0600.
func restrictPrivateFile(string) error { return nil }
