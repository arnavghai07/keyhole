//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package exec

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
)

// Placeholders are only created by the Linux bwrap backend. Elsewhere the
// file locks are emulated within the process, which is enough for the
// shared code paths and their tests.

const oNoFollow = 0

var errLockHeld = errors.New("lock held by another open file")

var heldLocks = struct {
	sync.Mutex
	m map[string]*os.File
}{m: map[string]*os.File{}}

func lockKey(f *os.File) string {
	if p, err := filepath.Abs(f.Name()); err == nil {
		return p
	}
	return f.Name()
}

func tryLockFile(f *os.File, _ bool) error {
	heldLocks.Lock()
	defer heldLocks.Unlock()
	k := lockKey(f)
	if h, ok := heldLocks.m[k]; ok && h != f {
		return errLockHeld
	}
	heldLocks.m[k] = f
	return nil
}

func unlockFile(f *os.File) {
	heldLocks.Lock()
	defer heldLocks.Unlock()
	if k := lockKey(f); heldLocks.m[k] == f {
		delete(heldLocks.m, k)
	}
}
