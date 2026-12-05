//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package exec

import (
	"bufio"
	"fmt"
	"io"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func startGroupChild(t *testing.T, script string) (*osexec.Cmd, *jobControl) {
	t.Helper()
	cmd := osexec.Command("sh", "-c", script)
	setOwnProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// No terminal: fd -1 makes the tcsetpgrp calls no-ops.
	return cmd, &jobControl{fd: -1, self: syscall.Getpgrp(), pgid: cmd.Process.Pid}
}

// The job-control wait loop must treat keyhole's own SIGSTOP pause as a
// pause, not as the end of the child or a Ctrl-Z.
func TestJobControlWaitSurvivesPause(t *testing.T) {
	cmd, j := startGroupChild(t, "sleep 1; exit 7")
	codes := make(chan int, 1)
	go func() {
		code, err := j.wait(cmd.Process.Pid)
		if err != nil {
			t.Error(err)
		}
		codes <- code
	}()
	resume := j.pause()
	if resume == nil {
		t.Fatal("pause returned nil for a running child")
	}
	time.Sleep(100 * time.Millisecond)
	out, _ := osexec.Command("ps", "-o", "stat=", "-p", fmt.Sprint(cmd.Process.Pid)).Output()
	if !strings.HasPrefix(strings.TrimSpace(string(out)), "T") {
		t.Errorf("child not stopped during pause: %q", out)
	}
	select {
	case c := <-codes:
		t.Fatalf("wait returned %d while the child was only paused", c)
	default:
	}
	resume()
	select {
	case c := <-codes:
		if c != 7 {
			t.Errorf("exit code = %d, want 7", c)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("child never finished after resume")
	}
	if j.pause() != nil {
		t.Error("pause after the child was reaped must be a no-op")
	}
	if err := j.signal(syscall.SIGTERM); err != nil {
		t.Errorf("signal after reap must be a no-op, got %v", err)
	}
}

// Signals keyhole receives are forwarded to the whole group and a killed
// child reports 128+signal.
func TestJobControlForwardsSignalToGroup(t *testing.T) {
	cmd, j := startGroupChild(t, "sleep 30 & wait")
	codes := make(chan int, 1)
	go func() { c, _ := j.wait(cmd.Process.Pid); codes <- c }()
	time.Sleep(100 * time.Millisecond)
	if err := j.signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case c := <-codes:
		if c != 128+int(syscall.SIGTERM) {
			t.Errorf("exit code = %d, want %d", c, 128+int(syscall.SIGTERM))
		}
	case <-time.After(10 * time.Second):
		j.kill()
		t.Fatal("SIGTERM was not delivered to the group")
	}
	if out, _ := osexec.Command("pgrep", "-g", fmt.Sprint(cmd.Process.Pid)).Output(); len(strings.TrimSpace(string(out))) > 0 {
		t.Errorf("group members survived SIGTERM: %s", out)
	}
}

// placeholderHelperEnv makes TestPlaceholderSessionHelper act as one
// `keyhole exec` session whose credential stores live under the given home.
const placeholderHelperEnv = "KEYHOLE_TEST_PLACEHOLDER_HOME"

// openPlaceholderSession does what wrapSandbox does with placeholders for a
// session whose only deny path is home/.aws: plan under the lock, create,
// claim. exit is the session's exit path (sandbox cleanup, Session.Close).
func openPlaceholderSession(home string) (dir string, mounts []bwrapMount, exit func(), err error) {
	s, err := NewSession()
	if err != nil {
		return "", nil, nil, err
	}
	cfg := SandboxConfig{Home: home, SessionDir: s.Dir, DenyPaths: []string{filepath.Join(home, ".aws")}}
	mounts, cleanup, warn := createPlaceholders(s.Dir, func() []bwrapMount { return planBwrapMounts(cfg, osFS{}) })
	if warn != nil {
		cleanup()
		s.Close()
		return "", nil, nil, warn
	}
	return s.Dir, mounts, func() { cleanup(); s.Close() }, nil
}

// TestPlaceholderSessionHelper is not a test: it is the second process of
// TestConcurrentSessionPlaceholders. It sets up a session, reports its dir,
// and exits cleanly when its stdin closes (or dies to SIGKILL).
func TestPlaceholderSessionHelper(t *testing.T) {
	home := os.Getenv(placeholderHelperEnv)
	if home == "" {
		t.Skip("helper process for TestConcurrentSessionPlaceholders")
	}
	dir, _, exit, err := openPlaceholderSession(home)
	if err != nil {
		fmt.Printf("error %v\n", err)
		os.Exit(1)
	}
	fmt.Println("ready " + dir)
	_, _ = io.Copy(io.Discard, os.Stdin)
	exit()
}

// startHelperSession runs a session in another process and returns once its
// placeholders exist, with its session dir and a func that ends it
// gracefully or with SIGKILL.
func startHelperSession(t *testing.T, home string) (dir string, stop func(kill bool)) {
	t.Helper()
	cmd := osexec.Command(os.Args[0], "-test.run=^TestPlaceholderSessionHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(), placeholderHelperEnv+"="+home)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := false
	stop = func(kill bool) {
		if stopped {
			return
		}
		stopped = true
		if kill {
			_ = cmd.Process.Kill() // SIGKILL: no cleanup runs
		} else {
			stdin.Close()
		}
		_ = cmd.Wait()
	}
	t.Cleanup(func() { stop(true) })
	timer := time.AfterFunc(30*time.Second, func() { _ = cmd.Process.Kill() })
	line, err := bufio.NewReader(stdout).ReadString('\n')
	timer.Stop()
	dir, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), "ready ")
	if !ok || !strings.HasPrefix(filepath.Base(dir), SessionPrefix) {
		t.Fatalf("helper session failed to start: %q %v", line, err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) }) // what a SIGKILLed helper leaves behind
	return dir, stop
}

// Two overlapping `keyhole exec` sessions on a host without ~/.aws: session
// 1 creates the placeholder, session 2 binds over it. Whichever exits first
// must leave the placeholder alone (removing it would detach session 2's
// mount and let its agent create ~/.aws on the host); the last one out
// removes it. A SIGKILLed session must neither block nor leak.
func TestConcurrentSessionPlaceholders(t *testing.T) {
	exists := func(p string) bool { _, err := os.Lstat(p); return err == nil }
	setup := func(t *testing.T) (home, aws string) {
		home = t.TempDir()
		return home, filepath.Join(home, ".aws")
	}
	inProcess := func(t *testing.T, home, aws string) func() {
		t.Helper()
		_, mounts, exit, err := openPlaceholderSession(home)
		if err != nil {
			t.Fatal(err)
		}
		// Targets are symlink-resolved: t.TempDir is /var/folders/... on
		// macOS, a link to /private/var/folders/....
		if want := fmt.Sprintf("%+v", []bwrapMount{{Target: resolvePath(osFS{}, aws), Dir: true}}); fmt.Sprintf("%+v", mounts) != want {
			t.Fatalf("session 2 should bind over the existing placeholder: got %v, want %v", mounts, want)
		}
		return exit
	}

	t.Run("first out leaves it, last out removes it", func(t *testing.T) {
		home, aws := setup(t)
		_, stop1 := startHelperSession(t, home)
		if st, err := os.Stat(aws); err != nil || !st.IsDir() {
			t.Fatalf("session 1 did not create the placeholder: %v", err)
		}
		exit2 := inProcess(t, home, aws)

		stop1(false)
		if !exists(aws) {
			t.Fatal("session 1 removed the placeholder while session 2 still has a bind mount on it")
		}
		exit2()
		if exists(aws) {
			t.Error("the last session out must remove the empty placeholder")
		}
	})

	t.Run("creator exits last", func(t *testing.T) {
		home, aws := setup(t)
		_, stop1 := startHelperSession(t, home)
		exit2 := inProcess(t, home, aws)

		exit2()
		if !exists(aws) {
			t.Fatal("session 2 removed the placeholder while session 1 still uses it")
		}
		stop1(false)
		if exists(aws) {
			t.Error("session 1 must remove its placeholder once it is the last session")
		}
	})

	t.Run("SIGKILLed session neither blocks nor leaks", func(t *testing.T) {
		home, aws := setup(t)
		dir1, stop1 := startHelperSession(t, home)
		exit2 := inProcess(t, home, aws)

		stop1(true)
		stale := filepath.Join(dir1, placeholderClaimFile)
		if !exists(aws) || !exists(stale) {
			t.Fatal("SIGKILL cannot have run cleanup")
		}
		exit2()
		if exists(aws) {
			t.Error("a killed session's claim must not keep the placeholder alive")
		}
		if exists(stale) {
			t.Error("the killed session's claim should be dropped once its placeholder is gone")
		}

		// A session killed with nobody else around: the next session adopts
		// and removes what it left.
		_, stop3 := startHelperSession(t, home)
		stop3(true)
		if !exists(aws) {
			t.Fatal("SIGKILL cannot have run cleanup")
		}
		exit4 := inProcess(t, home, aws)
		exit4()
		if exists(aws) {
			t.Error("the next session must clean up a killed session's placeholder")
		}
	})

	t.Run("user content is kept", func(t *testing.T) {
		home, aws := setup(t)
		_, stop1 := startHelperSession(t, home)
		if err := os.WriteFile(filepath.Join(aws, "config"), []byte("[default]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		stop1(false)
		if !exists(filepath.Join(aws, "config")) {
			t.Error("a placeholder the user wrote into must be kept")
		}
	})
}
