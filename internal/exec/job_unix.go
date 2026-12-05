//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package exec

import (
	"fmt"
	"os"
	osexec "os/exec"
	"os/signal"
	"sync"
	"syscall"
	"unsafe"
)

// jobControl runs the child as its own foreground process group on the
// controlling terminal, the way a shell runs a job. That lets keyhole
//   - stop the whole agent with kill(-pgid, SIGSTOP) and take the terminal
//     while it asks for approval, so a raw-mode TUI can neither race it for
//     keystrokes nor clobber the terminal modes (pause);
//   - keep Ctrl-Z working: when the terminal stops the child, keyhole takes
//     the terminal back and stops itself, so the shell regains control; on
//     `fg` it hands the terminal back and continues the child (suspend);
//   - leave Ctrl-C and Ctrl-\ to the child's group alone: keyhole is not in
//     the foreground group, so the terminal never signals it.
type jobControl struct {
	tty  *os.File
	fd   int
	self int // keyhole's own process group

	mu   sync.Mutex
	pgid int  // the child's process group (its pid); 0 before start
	done bool // child reaped: pgid may be recycled, never signal it again
}

// newJobControl returns nil unless keyhole is the foreground job of a
// controlling terminal and every stdio stream is an *os.File (jobControl
// reaps the child with wait4 itself, which os/exec copy goroutines would not
// survive).
func newJobControl(stdio ...any) *jobControl {
	for _, f := range stdio {
		if f == nil {
			continue
		}
		if _, ok := f.(*os.File); !ok {
			return nil
		}
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil
	}
	fd := int(tty.Fd())
	if fg, err := tcgetpgrp(fd); err != nil || fg != syscall.Getpgrp() {
		tty.Close()
		return nil // background job, or no usable terminal
	}
	return &jobControl{tty: tty, fd: fd, self: syscall.Getpgrp()}
}

// configure makes cmd start in a new process group that owns the terminal.
func (j *jobControl) configure(cmd *osexec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	cmd.SysProcAttr.Foreground = true
	cmd.SysProcAttr.Ctty = j.fd // a parent fd for Foreground
}

// started records the child. From here on keyhole is a background process
// on its own terminal, so SIGTTOU is ignored: otherwise its log lines (with
// `stty tostop`) and its tcsetpgrp calls would stop it. Ignoring it only now,
// after the fork, keeps the child's SIGTTOU at its default.
func (j *jobControl) started(pid int) {
	j.mu.Lock()
	j.pgid = pid
	j.mu.Unlock()
	signal.Ignore(syscall.SIGTTOU)
}

// wait reaps the child, handling terminal stops, and returns its exit code
// (128+signal if it was killed by a signal).
func (j *jobControl) wait(pid int) (int, error) {
	for {
		var ws syscall.WaitStatus
		_, err := syscall.Wait4(pid, &ws, syscall.WUNTRACED, nil)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return 1, err
		}
		if sig, ok := stopSignal(ws); ok {
			switch sig {
			case syscall.SIGTSTP, syscall.SIGTTIN, syscall.SIGTTOU:
				j.suspend()
			}
			continue // SIGSTOP: our own pause (or someone's kill -STOP)
		}
		j.mu.Lock()
		j.done = true
		j.mu.Unlock()
		if ws.Signaled() {
			return 128 + int(ws.Signal()), nil
		}
		return ws.ExitStatus(), nil
	}
}

// stopSignal reports whether ws is a stop (WIFSTOPPED) and by which signal.
// It decodes the status itself because on the BSDs, darwin included, Go's
// WaitStatus.Stopped() is false for a SIGSTOP stop (it reads that as
// "continued"), which would make a paused child look like it exited with -1.
// The layout (0x7f in the low byte, signal in the next) is common to Linux
// and the BSDs.
func stopSignal(ws syscall.WaitStatus) (syscall.Signal, bool) {
	if uint32(ws)&0xff != 0x7f {
		return 0, false
	}
	return syscall.Signal((uint32(ws) >> 8) & 0xff), true
}

// suspend mirrors a terminal stop of the child onto keyhole's own job.
func (j *jobControl) suspend() {
	_ = tcsetpgrp(j.fd, j.self)
	// Stop our job so the shell takes over. For an orphaned process group
	// the kernel discards SIGTSTP and we simply carry on below.
	_ = syscall.Kill(0, syscall.SIGTSTP)

	j.mu.Lock()
	defer j.mu.Unlock()
	if j.done {
		return
	}
	// `fg` gives us the terminal: pass it on. After `bg` the shell keeps it
	// and the child just continues in the background.
	if fg, err := tcgetpgrp(j.fd); err == nil && fg == j.self {
		_ = tcsetpgrp(j.fd, j.pgid)
	}
	_ = syscall.Kill(-j.pgid, syscall.SIGCONT)
}

// pause stops the child's whole process group and takes the terminal. It
// returns nil if there is nothing to pause.
func (j *jobControl) pause() func() {
	j.mu.Lock()
	if j.done || j.pgid == 0 {
		j.mu.Unlock()
		return nil
	}
	pgid := j.pgid
	resume, err := pauseProcessGroup(pgid)
	j.mu.Unlock()
	if err != nil {
		return nil
	}
	fg, _ := tcgetpgrp(j.fd)
	took := fg == pgid
	if took {
		_ = tcsetpgrp(j.fd, j.self)
	}
	return func() {
		j.mu.Lock()
		defer j.mu.Unlock()
		if j.done {
			return
		}
		if took {
			_ = tcsetpgrp(j.fd, pgid)
		}
		resume()
	}
}

// signal forwards s (which did not come from the terminal) to the child's
// whole group. A stopped group is continued so it can act on SIGTERM/SIGHUP.
func (j *jobControl) signal(s os.Signal) error {
	sig, ok := s.(syscall.Signal)
	if !ok {
		return fmt.Errorf("unsupported signal %v", s)
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.done || j.pgid == 0 {
		return nil
	}
	err := syscall.Kill(-j.pgid, sig)
	if sig != syscall.SIGINT {
		_ = syscall.Kill(-j.pgid, syscall.SIGCONT)
	}
	return err
}

func (j *jobControl) kill() {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.done && j.pgid != 0 {
		_ = syscall.Kill(-j.pgid, syscall.SIGKILL)
	}
}

// restore takes the terminal back for keyhole's last messages (and the
// shell) and re-arms SIGTTOU.
func (j *jobControl) restore() {
	_ = tcsetpgrp(j.fd, j.self)
	signal.Reset(syscall.SIGTTOU)
	j.tty.Close()
}

// pauseProcessGroup stops every process in group pgid (kill(-pgid, SIGSTOP))
// and returns a function that continues them.
func pauseProcessGroup(pgid int) (resume func(), err error) {
	if err := syscall.Kill(-pgid, syscall.SIGSTOP); err != nil {
		return nil, err
	}
	return func() { _ = syscall.Kill(-pgid, syscall.SIGCONT) }, nil
}

// setOwnProcessGroup starts cmd as the leader of a new process group.
func setOwnProcessGroup(cmd *osexec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
}

func ownedByCurrentUser(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}

func tcgetpgrp(fd int) (int, error) {
	var pgid int32
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TIOCGPGRP), uintptr(unsafe.Pointer(&pgid))); e != 0 {
		return 0, e
	}
	return int(pgid), nil
}

func tcsetpgrp(fd, pgid int) error {
	p := int32(pgid)
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TIOCSPGRP), uintptr(unsafe.Pointer(&p))); e != 0 {
		return e
	}
	return nil
}

// RunShim implements the hidden `keyhole __shim -- <command...>` that bwrap
// runs inside the sandbox. keyhole starts bwrap with SIGINT and SIGQUIT
// ignored so that Ctrl-C cannot kill the outer bwrap, whose death would
// SIGKILL the whole sandbox through --die-with-parent instead of letting the
// agent handle the interrupt. Ignored dispositions survive exec, so the shim
// installs handlers (which execve resets to SIG_DFL) before exec'ing the
// agent: the agent gets normal Ctrl-C behaviour.
func RunShim(args []string) int {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "keyhole: missing command")
		return 2
	}
	signal.Notify(make(chan os.Signal, 1), os.Interrupt, syscall.SIGQUIT)
	path, err := osexec.LookPath(args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "keyhole: %v\n", err)
		return 127
	}
	err = syscall.Exec(path, args, os.Environ())
	fmt.Fprintf(os.Stderr, "keyhole: exec %s: %v\n", args[0], err)
	return 126
}
