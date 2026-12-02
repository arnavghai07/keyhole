//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package exec

import (
	"os"
	"syscall"
)

const oNoFollow = syscall.O_NOFOLLOW

// errLockHeld is what tryLockFile returns when another open file holds a
// conflicting lock.
var errLockHeld error = syscall.EWOULDBLOCK

// tryLockFile takes a non-blocking flock(2) on f. flock locks belong to the
// open file description, so they conflict between two opens of the same file
// even within one process, and the kernel releases them when the holder
// exits, however it exits.
func tryLockFile(f *os.File, exclusive bool) error {
	how := syscall.LOCK_SH
	if exclusive {
		how = syscall.LOCK_EX
	}
	for {
		err := syscall.Flock(int(f.Fd()), how|syscall.LOCK_NB)
		if err != syscall.EINTR {
			return err
		}
	}
}

func unlockFile(f *os.File) { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }
