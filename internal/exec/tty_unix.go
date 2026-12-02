//go:build !windows

package exec

import (
	"io"
	"os"
	osexec "os/exec"
	"strings"
)

// ttyPrompter asks on /dev/tty, so the answer comes from the human at the
// controlling terminal rather than from the agent's stdin/stdout pipes. When
// job control is available, Elevator.Pause has already stopped the agent and
// made keyhole the terminal's foreground process group.
type ttyPrompter struct{}

func (ttyPrompter) Confirm(req PromptRequest) (bool, error) {
	out, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0)
	if err != nil {
		return false, err
	}
	defer out.Close()
	// A separate read handle, so aborting the read (by closing it) neither
	// breaks the echo below nor the stty restore, which opens its own handle.
	in, err := os.OpenFile("/dev/tty", os.O_RDONLY, 0)
	if err != nil {
		return false, err
	}
	defer in.Close()
	restore := cbreak()
	defer restore()
	if _, err := io.WriteString(out, req.Text); err != nil {
		return false, err
	}
	yes, echo := awaitAnswer(in, req.External, promptTimeout, func() { in.Close() })
	io.WriteString(out, echo+"\r\n")
	return yes, nil
}

// cbreak switches the terminal to single-keystroke input via stty (keeping
// keyhole free of x/term) and returns a function restoring the old mode.
func cbreak() func() {
	saved, err := stty("-g")
	if err != nil {
		return func() {}
	}
	_, _ = stty("-icanon", "-echo", "min", "1")
	return func() { _, _ = stty(strings.TrimSpace(string(saved))) }
}

func stty(args ...string) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer tty.Close()
	cmd := osexec.Command("stty", args...)
	cmd.Stdin = tty
	return cmd.Output()
}
