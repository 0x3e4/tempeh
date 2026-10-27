//go:build !unix

package flock

import "os"

// Without flock, locks always succeed: run a single worker per data
// directory there.
func lock(*os.File, bool) error { return nil }

func probe(*os.File) (held, ok bool) { return false, false }
