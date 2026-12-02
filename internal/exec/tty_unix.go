//go:build !windows

package exec

import (
	"io"
	"os"
	osexec "os/exec"
	"strings"
)

// ttyPrompter asks on /dev/tty, so the answer comes from the human at the
// controlling terminal rather than from the agent's stdin/stdout pipes.
type ttyPrompter struct{}

func (ttyPrompter) Confirm(prompt string) (bool, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return false, err
	}
	defer tty.Close()
	restore := cbreak(tty)
	defer restore()
	if _, err := io.WriteString(tty, prompt); err != nil {
		return false, err
	}
	b, err := readKey(tty, promptTimeout, func() { tty.Close() })
	yes := err == nil && (b == 'y' || b == 'Y')
	if yes {
		io.WriteString(tty, "y\r\n")
	} else {
		io.WriteString(tty, "N\r\n")
	}
	return yes, nil
}

// cbreak switches the terminal to single-keystroke input via stty (keeping
// keyhole free of x/term) and returns a function restoring the old mode.
func cbreak(tty *os.File) func() {
	get := osexec.Command("stty", "-g")
	get.Stdin = tty
	saved, err := get.Output()
	if err != nil {
		return func() {}
	}
	set := osexec.Command("stty", "-icanon", "-echo", "min", "1")
	set.Stdin = tty
	_ = set.Run()
	return func() {
		r := osexec.Command("stty", strings.TrimSpace(string(saved)))
		r.Stdin = tty
		_ = r.Run()
	}
}
