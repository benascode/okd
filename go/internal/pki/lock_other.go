//go:build !unix

package pki

import "errors"

// Lock is not available here: the CA runs on the helper (Linux) only.
func Lock(string) (func(), error) {
	return nil, errors.New("the internal CA runs on Linux only")
}
