package exec

import (
	"errors"
	"os"
	"path/filepath"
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

// NewSession creates a fresh keyhole-* directory under the OS temp dir.
func NewSession() (*Session, error) {
	dir, err := os.MkdirTemp("", "keyhole-*")
	if err != nil {
		return nil, err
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
