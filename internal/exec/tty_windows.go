//go:build windows

package exec

import (
	"io"
	"os"
	"syscall"
)

var procSetConsoleMode = syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")

const (
	enableLineInput = 0x0002
	enableEchoInput = 0x0004
)

// ttyPrompter asks on the console (CONIN$/CONOUT$), not the agent's pipes.
type ttyPrompter struct{}

func (ttyPrompter) Confirm(prompt string) (bool, error) {
	in, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		return false, err
	}
	defer in.Close()
	out, err := os.OpenFile("CONOUT$", os.O_RDWR, 0)
	if err != nil {
		return false, err
	}
	defer out.Close()

	h := syscall.Handle(in.Fd())
	var mode uint32
	if syscall.GetConsoleMode(h, &mode) == nil {
		procSetConsoleMode.Call(uintptr(h), uintptr(mode&^(enableLineInput|enableEchoInput)))
		defer procSetConsoleMode.Call(uintptr(h), uintptr(mode))
	}
	if _, err := io.WriteString(out, prompt); err != nil {
		return false, err
	}
	b, err := readKey(in, promptTimeout, func() { in.Close() })
	yes := err == nil && (b == 'y' || b == 'Y')
	if yes {
		io.WriteString(out, "y\r\n")
	} else {
		io.WriteString(out, "N\r\n")
	}
	return yes, nil
}
