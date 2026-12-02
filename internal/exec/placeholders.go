package exec

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// Placeholders are shared between concurrent sessions.
//
// When a credential store such as ~/.aws does not exist, keyhole creates an
// empty placeholder on the host so bwrap has a mount point (planBwrapMounts).
// A second session that starts meanwhile sees ~/.aws as an existing dir and
// binds over it. If the first session then removed the placeholder on exit,
// the second session's bind mount would be detached from the host path and
// its agent could `mkdir ~/.aws` and write a credential_process config that
// the user's next unsandboxed shell runs.
//
// So placeholder setup and cleanup run under a per-user advisory lock, every
// session records in its session dir the mount targets it relies on and the
// placeholders it owns (its claim), and a placeholder is removed only by the
// last live session that references it. A session adopts any placeholder
// another session owns as soon as it binds over it, so whichever exits last
// cleans up.
//
// A claim is live while its session holds a lock on the claim file. The
// kernel drops that lock however the session ends, SIGKILL included, so a
// dead session neither blocks cleanup (no PID files, no PID reuse) nor leaks
// its placeholders: the next session to clean up removes them.

const (
	placeholderClaimFile = "placeholders.json"
	placeholderLockWait  = 5 * time.Second
)

// placeholderClaim is the content of a session's claim file.
type placeholderClaim struct {
	PID    int      `json:"pid"`    // informational only; liveness is the file lock
	Mounts []string `json:"mounts"` // every target the session's bwrap covers
	Owned  []string `json:"owned"`  // placeholders to remove when no live session needs them
}

type otherClaim struct {
	placeholderClaim
	path string
	live bool
	wild bool // live but unreadable: assume it references everything
}

// placeholderLockPath is the per-user lock file. It is per user (not a
// shared name) so that another account cannot hold or squat it.
func placeholderLockPath() string {
	dir := sessionParent()
	if dir == "" {
		dir = os.TempDir()
	}
	name := "keyhole-placeholders.lock"
	if uid := os.Geteuid(); uid >= 0 {
		name = fmt.Sprintf("keyhole-placeholders-%d.lock", uid)
	}
	return filepath.Join(dir, name)
}

// lockPlaceholders takes the per-user lock that serialises placeholder
// setup and cleanup across sessions. The lock is only held for those short
// critical sections, never while the agent runs.
func lockPlaceholders() (*os.File, error) {
	p := placeholderLockPath()
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE|oNoFollow, 0o600)
	if err != nil {
		return nil, fmt.Errorf("placeholder lock: %w", err)
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || !ownedByCurrentUser(fi) {
		f.Close()
		return nil, fmt.Errorf("placeholder lock: %s is not a regular file owned by the current user", p)
	}
	// Poll rather than block, so a holder stopped mid-setup (Ctrl-Z) cannot
	// hang every other session.
	deadline := time.Now().Add(placeholderLockWait)
	for {
		err := tryLockFile(f, true)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, errLockHeld) || time.Now().After(deadline) {
			f.Close()
			return nil, fmt.Errorf("placeholder lock %s: %w", p, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func unlockPlaceholders(f *os.File) {
	if f != nil {
		unlockFile(f)
		f.Close()
	}
}

// readClaims returns the claims of this user's other sessions. self is the
// caller's own (locked) claim file, if any.
func readClaims(self *os.File) []otherClaim {
	var selfFi os.FileInfo
	if self != nil {
		selfFi, _ = self.Stat()
	}
	var out []otherClaim
	for _, d := range sessionDirs() {
		p := filepath.Join(d, placeholderClaimFile)
		f, err := os.OpenFile(p, os.O_RDONLY|oNoFollow, 0)
		if err != nil {
			continue
		}
		fi, err := f.Stat()
		if err != nil || !fi.Mode().IsRegular() || (selfFi != nil && os.SameFile(fi, selfFi)) {
			f.Close()
			continue
		}
		c := otherClaim{path: p}
		if tryLockFile(f, false) == nil {
			unlockFile(f)
		} else {
			c.live = true // held by a running session (or unlockable: assume so)
		}
		b, err := io.ReadAll(io.LimitReader(f, 1<<20))
		f.Close()
		if err != nil || json.Unmarshal(b, &c.placeholderClaim) != nil {
			if !c.live {
				continue
			}
			c.wild = true
		}
		out = append(out, c)
	}
	return out
}

// referenced reports whether a live claim relies on p (or on a path inside it).
func referenced(p string, claims []otherClaim) bool {
	for _, c := range claims {
		if !c.live {
			continue
		}
		if c.wild {
			return true
		}
		for _, l := range [][]string{c.Mounts, c.Owned} {
			for _, m := range l {
				if within(m, p) {
					return true
				}
			}
		}
	}
	return false
}

func writeClaim(f *os.File, c placeholderClaim) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err := f.Truncate(0); err != nil {
		return err
	}
	_, err = f.WriteAt(b, 0)
	return err
}

// openClaim creates and locks the session's claim file. The lock is held
// until cleanup, or until the process dies.
func openClaim(sessionDir string) (*os.File, error) {
	p := filepath.Join(sessionDir, placeholderClaimFile)
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE|os.O_EXCL|oNoFollow, 0o600)
	if err != nil {
		return nil, err
	}
	if err := tryLockFile(f, true); err != nil {
		f.Close()
		os.Remove(p)
		return nil, err
	}
	return f, nil
}

// createPlaceholders plans the mounts (via plan, under the placeholder lock,
// so the plan sees a stable set of placeholders), makes the empty mount
// points for Create mounts and records the session's claim. It returns the
// mounts bwrap should use, a cleanup that removes the placeholders no live
// session needs any more, and a non-nil warning when sessions could not be
// coordinated. A path keyhole cannot create is dropped: the agent runs as
// the same user and cannot create it either.
func createPlaceholders(sessionDir string, plan func() []bwrapMount) ([]bwrapMount, func(), error) {
	lock, warn := lockPlaceholders()
	defer unlockPlaceholders(lock)

	claimF, err := openClaim(sessionDir)
	if err != nil && warn == nil {
		warn = fmt.Errorf("placeholder claim: %w", err)
	}
	ownedElsewhere := map[string]bool{}
	for _, c := range readClaims(claimF) {
		for _, p := range c.Owned {
			ownedElsewhere[p] = true
		}
	}

	var owned, targets []string
	var out []bwrapMount
	for _, m := range plan() {
		if m.Create {
			var err error
			if m.Dir {
				err = os.Mkdir(m.Target, 0o700)
			} else {
				var f *os.File
				if f, err = os.OpenFile(m.Target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); err == nil {
					err = f.Close()
				}
			}
			switch {
			case err == nil:
				owned = append(owned, m.Target)
			case os.IsExist(err):
				exists, isDir := (osFS{}).Stat(m.Target) // appeared meanwhile
				if !exists {
					continue
				}
				m = bwrapMount{Target: m.Target, Dir: isDir}
			default:
				continue
			}
		}
		if !m.Create && ownedElsewhere[m.Target] {
			owned = append(owned, m.Target) // another session's placeholder: adopt it
		}
		out = append(out, m)
		targets = append(targets, m.Target)
	}
	if claimF != nil {
		if err := writeClaim(claimF, placeholderClaim{PID: os.Getpid(), Mounts: targets, Owned: owned}); err != nil && warn == nil {
			warn = fmt.Errorf("placeholder claim: %w", err)
		}
	}
	if warn != nil {
		warn = fmt.Errorf("%v; placeholder mount points may be left behind", warn)
	}
	return out, func() { releasePlaceholders(claimF, owned) }, warn
}

// releasePlaceholders is the session's exit path: drop its claim and remove
// every empty placeholder that it, or a dead session, owned and that no
// live session still references.
func releasePlaceholders(claimF *os.File, owned []string) {
	lock, err := lockPlaceholders()
	defer unlockPlaceholders(lock) // deferred first, so it runs after the claim is dropped
	if claimF != nil {
		defer func() {
			os.Remove(claimF.Name())
			unlockFile(claimF)
			claimF.Close()
		}()
	}
	if err != nil {
		// Another session may be binding over a placeholder right now; an
		// empty directory left behind is harmless, a detached mount is not.
		return
	}

	claims := readClaims(claimF)
	skipped := map[string]bool{}
	remove := func(paths []string) {
		for i := len(paths) - 1; i >= 0; i-- {
			if referenced(paths[i], claims) {
				skipped[paths[i]] = true
			} else {
				removeIfEmpty(paths[i])
			}
		}
	}
	remove(owned)
	for _, c := range claims {
		if c.live {
			continue
		}
		remove(c.Owned) // left behind by a session that was killed
		keep := false
		for _, p := range c.Owned {
			keep = keep || skipped[p]
		}
		if !keep {
			os.Remove(c.path)
		}
	}
}

// removeIfEmpty deletes an empty dir or an empty regular file, and leaves
// anything else (e.g. a config the user wrote meanwhile) alone.
func removeIfEmpty(p string) {
	st, err := os.Lstat(p)
	if err != nil {
		return
	}
	if st.IsDir() || (st.Mode().IsRegular() && st.Size() == 0) {
		_ = os.Remove(p) // fails harmlessly for a non-empty dir
	}
}
