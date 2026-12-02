package exec

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

// Session is the ephemeral, per-invocation workspace that holds downscoped
// credential files. It lives in a mode-0700 temp directory and is removed by
// Close, which is safe to call more than once.
type Session struct {
	Dir string

	once sync.Once
	err  error
}

// SessionPrefix starts every session directory name.
const SessionPrefix = "kh-"

// NewSession creates a fresh mode-0700 kh-* directory, under /tmp on Unix
// (see sessionParent) and under the OS temp dir elsewhere.
func NewSession() (*Session, error) {
	dir, err := os.MkdirTemp(sessionParent(), SessionPrefix+"*")
	if err != nil {
		// /tmp exists but is unusable (read-only, full): use $TMPDIR.
		if dir, err = os.MkdirTemp("", SessionPrefix+"*"); err != nil {
			return nil, err
		}
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	s := &Session{Dir: dir}
	for _, sub := range []string{"aws", "kube", "kube/cache", "gh", "gcloud"} {
		if err := os.MkdirAll(s.Path(sub), 0o700); err != nil {
			_ = s.Close()
			return nil, err
		}
	}
	return s, nil
}

// sessionParent is where session dirs are created. On Unix it is /tmp rather
// than $TMPDIR, because macOS's per-user $TMPDIR
// (/var/folders/xx/yyyyyyyy/T/) can push $dir/elevate.sock past the 104-byte
// AF_UNIX sun_path limit. MkdirTemp creates the dir atomically with mode 0700
// under a random name, so the shared, sticky /tmp is safe to use.
func sessionParent() string { return chooseSessionParent(runtime.GOOS, osFS{}) }

func chooseSessionParent(goos string, fsys linkFS) string {
	if goos == "windows" {
		return "" // os.TempDir()
	}
	if exists, isDir := fsys.Stat("/tmp"); exists && isDir {
		return "/tmp"
	}
	return ""
}

// sessionParents lists every directory that may hold session dirs, for
// `keyhole approve` discovery.
func sessionParents() []string {
	out := []string{}
	if p := sessionParent(); p != "" {
		out = append(out, p)
	}
	if t := os.TempDir(); len(out) == 0 || filepath.Clean(t) != out[0] {
		out = append(out, t)
	}
	return out
}

// sessionDirs lists the current user's session directories (live or left
// behind by a killed keyhole) in every session parent.
func sessionDirs() []string {
	var out []string
	seen := map[string]bool{}
	for _, parent := range sessionParents() {
		matches, _ := filepath.Glob(filepath.Join(parent, SessionPrefix+"*"))
		for _, d := range matches {
			if seen[d] {
				continue
			}
			seen[d] = true
			if fi, err := os.Lstat(d); err == nil && fi.IsDir() && ownedByCurrentUser(fi) {
				out = append(out, d)
			}
		}
	}
	return out
}

// Path joins elem onto the session directory.
func (s *Session) Path(elem ...string) string {
	return filepath.Join(append([]string{s.Dir}, elem...)...)
}

// Close removes the session directory and everything in it.
func (s *Session) Close() error {
	s.once.Do(func() { s.err = removeAllRetry(s.Dir) })
	return s.err
}

// removeAllRetry tolerates brief sharing violations on Windows, where a file
// that a just-exited child had open may not be deletable immediately.
func removeAllRetry(dir string) error {
	var err error
	for i := 0; i < 20; i++ {
		if err = os.RemoveAll(dir); err == nil {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return err
}

// writeFileAtomic replaces path with data via a same-directory temp file and
// rename, so readers never observe a partially written credential file.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op after a successful rename
	if err := f.Chmod(perm); err != nil && !errors.Is(err, errors.ErrUnsupported) {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	// On Windows a reader holding the target open can briefly block rename.
	for i := 0; ; i++ {
		err = os.Rename(tmp, path)
		if err == nil || i >= 20 {
			return err
		}
		time.Sleep(25 * time.Millisecond)
	}
}
