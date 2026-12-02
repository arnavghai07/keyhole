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

func (ttyPrompter) Confirm(req PromptRequest) (bool, error) {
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
	// The console mode is restored through its own handle: an aborted read
	// closes in.
	mode, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		return false, err
	}
	defer mode.Close()

	h := syscall.Handle(mode.Fd())
	var m uint32
	if syscall.GetConsoleMode(h, &m) == nil {
		procSetConsoleMode.Call(uintptr(h), uintptr(m&^(enableLineInput|enableEchoInput)))
		defer procSetConsoleMode.Call(uintptr(h), uintptr(m))
	}
	if _, err := io.WriteString(out, req.Text); err != nil {
		return false, err
	}
	yes, echo := awaitAnswer(in, req.External, promptTimeout, func() { in.Close() })
	io.WriteString(out, echo+"\r\n")
	return yes, nil
}
