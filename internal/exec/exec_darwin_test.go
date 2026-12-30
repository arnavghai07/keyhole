//go:build darwin

package exec

import (
	"bytes"
	"context"
	"errors"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// seatbeltRun runs argv through the real `keyhole exec` path (session,
// Seatbelt profile, elevation socket) with home as $HOME and the given extra
// ambient environment. It returns the exit code and the combined output.
func seatbeltRun(t *testing.T, home string, extraEnv []string, argv ...string) (int, string) {
	t.Helper()
	var out bytes.Buffer
	o := Options{
		Command: argv,
		Environ: append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + home}, extraEnv...),
		Home:    home,
		WorkDir: t.TempDir(),
		Stdout:  &out,
		Stderr:  &out,
		// No kubectl in the loop: the session kubeconfig is simply empty.
		runner: &fakeRunner{fn: func(string, []string) ([]byte, error) {
			return nil, errors.New("kubectl not available in this test")
		}},
		prompter: &fakePrompter{},
		signals:  make(chan os.Signal, 1),
	}
	code := Run(context.Background(), o)
	if !strings.Contains(out.String(), "sandbox:   seatbelt") {
		t.Fatalf("keyhole exec did not use the Seatbelt sandbox:\n%s", out.String())
	}
	return code, out.String()
}

// tmpDir makes a directory directly under /tmp (a symlink to /private/tmp on
// macOS), unlike t.TempDir which lives under $TMPDIR in /var/folders. The
// name avoids the kh- prefix so `keyhole approve` never mistakes it for a
// session.
func tmpDir(t *testing.T, pattern string) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", pattern)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

// TestDarwinSeatbeltIntegration runs real `keyhole exec` subshells under
// sandbox-exec and checks that the kernel actually enforces the profile.
func TestDarwinSeatbeltIntegration(t *testing.T) {
	if _, err := osexec.LookPath("sandbox-exec"); err != nil {
		t.Skip("sandbox-exec not available")
	}
	const secret = "keyhole-ci-canary-secret"

	t.Run("existing credentials are unreadable", func(t *testing.T) {
		home := t.TempDir()
		creds := filepath.Join(home, ".aws", "credentials")
		if err := os.MkdirAll(filepath.Dir(creds), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(creds, []byte("[default]\naws_secret_access_key = "+secret+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out := seatbeltRun(t, home, nil, "cat", creds)
		if code == 0 || strings.Contains(out, secret) {
			t.Fatalf("cat %s was not denied (exit %d):\n%s", creds, code, out)
		}
		code, out = seatbeltRun(t, home, nil, "/bin/sh", "-c", `echo pwn > "$1"`, "sh", filepath.Join(home, ".aws", "config"))
		if code == 0 {
			t.Fatalf("writing into ~/.aws was not denied:\n%s", out)
		}
		if _, err := os.Stat(filepath.Join(home, ".aws", "config")); !os.IsNotExist(err) {
			t.Errorf("~/.aws/config was created on the host: %v", err)
		}
	})

	t.Run("credential files are unreadable and cannot be created", func(t *testing.T) {
		for _, name := range []string{".npmrc", ".git-credentials"} {
			home := t.TempDir()
			p := filepath.Join(home, name)
			if code, out := seatbeltRun(t, home, nil, "/bin/sh", "-c", `echo pwn > "$1"`, "sh", p); code == 0 {
				t.Errorf("creating %s was not denied:\n%s", p, out)
			}
			if _, err := os.Stat(p); !os.IsNotExist(err) {
				t.Errorf("%s was created on the host: %v", p, err)
			}
			if err := os.WriteFile(p, []byte(secret), 0o600); err != nil {
				t.Fatal(err)
			}
			if code, out := seatbeltRun(t, home, nil, "cat", p); code == 0 || strings.Contains(out, secret) {
				t.Errorf("cat %s was not denied (exit %d):\n%s", p, code, out)
			}
		}
	})

	t.Run("symlinked deny target under /tmp is blocked", func(t *testing.T) {
		home := t.TempDir()
		target := tmpDir(t, "khci-kube-")
		if err := os.WriteFile(filepath.Join(target, "config"), []byte(secret), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(home, ".kube")); err != nil {
			t.Fatal(err)
		}
		real, err := filepath.EvalSymlinks(target)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(real, "/private/tmp/") {
			t.Fatalf("expected /tmp to resolve through /private/tmp, got %s", real)
		}
		for _, argv := range [][]string{
			// A bare `ls <link>` only lstat()s the link inode, which lives in
			// the readable $HOME; these read through it into /private/tmp.
			{"ls", "-L", filepath.Join(home, ".kube")},
			{"ls", filepath.Join(home, ".kube") + "/"},
			{"cat", filepath.Join(home, ".kube", "config")},
			{"cat", filepath.Join(real, "config")},   // the real path
			{"cat", filepath.Join(target, "config")}, // the /tmp alias
		} {
			if code, out := seatbeltRun(t, home, nil, argv...); code == 0 || strings.Contains(out, secret) {
				t.Errorf("%v was not denied (exit %d):\n%s", argv, code, out)
			}
		}
	})

	t.Run("non-existent KUBECONFIG under /tmp is blocked", func(t *testing.T) {
		home := t.TempDir()
		parent := tmpDir(t, "khci-missing-")
		kc := filepath.Join(parent, "sub", "config") // neither sub nor config exist
		paths := realPaths(kc)
		want := filepath.Join("/private", kc)
		if len(paths) != 2 || paths[1] != want {
			t.Fatalf("realPaths(%s) = %v, want the longest existing parent resolved to %s", kc, paths, want)
		}
		env := []string{"KUBECONFIG=" + kc}
		for _, p := range []string{kc, want} {
			code, out := seatbeltRun(t, home, env, "/bin/sh", "-c", `mkdir -p "$(dirname "$1")" && echo pwn > "$1"`, "sh", p)
			if code == 0 {
				t.Errorf("creating %s was not denied:\n%s", p, out)
			}
			if _, err := os.Stat(kc); !os.IsNotExist(err) {
				t.Fatalf("%s was created on the host: %v", kc, err)
			}
		}
	})

	t.Run("session socket under /tmp/kh-* is created", func(t *testing.T) {
		home := t.TempDir()
		script := `case "$KEYHOLE_SESSION_DIR" in /tmp/kh-*) ;; *) echo "bad session dir $KEYHOLE_SESSION_DIR"; exit 3 ;; esac
test -S "$KEYHOLE_SESSION_DIR/` + SocketName + `" || { echo "no socket"; exit 4; }
echo "session ok"`
		code, out := seatbeltRun(t, home, nil, "/bin/sh", "-c", script)
		if code != 0 || !strings.Contains(out, "session ok") {
			t.Fatalf("session socket check failed (exit %d):\n%s", code, out)
		}
		if strings.Contains(out, "unavailable (") {
			t.Errorf("elevation socket reported unavailable:\n%s", out)
		}
	})
}
