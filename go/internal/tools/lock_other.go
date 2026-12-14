//go:build !unix

package tools

// lock is a no-op where flock is unavailable; Install refuses to run on
// anything but Linux anyway.
func lock(string) (func(), error) { return func() {}, nil }
