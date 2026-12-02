//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package exec

import (
	"errors"
	"fmt"
	"os"
	osexec "os/exec"
)

// Without POSIX job control the child shares keyhole's console and cannot be
// paused while keyhole prompts; `keyhole approve` from a second terminal
// avoids racing the agent for keystrokes.
type jobControl struct{}

func newJobControl(...any) *jobControl      { return nil }
func (*jobControl) configure(*osexec.Cmd)   {}
func (*jobControl) started(int)             {}
func (*jobControl) wait(int) (int, error)   { return 1, errUnsupported }
func (*jobControl) pause() func()           { return nil }
func (*jobControl) signal(os.Signal) error  { return errUnsupported }
func (*jobControl) kill()                   {}
func (*jobControl) restore()                {}
func setOwnProcessGroup(*osexec.Cmd)        {}
func ownedByCurrentUser(os.FileInfo) bool   { return true }
func pauseProcessGroup(int) (func(), error) { return nil, errUnsupported }

var errUnsupported = errors.New("process groups are not supported on this OS")

// RunShim is only used by the Linux bwrap backend.
func RunShim([]string) int {
	fmt.Fprintln(os.Stderr, "keyhole: the sandbox shim is not supported on this OS")
	return 2
}
