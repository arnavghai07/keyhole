//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package exec

import (
	"fmt"
	osexec "os/exec"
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
