//go:build linux

package exec

import (
	"fmt"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"
)

func wrapSandbox(cfg SandboxConfig, argv []string) (SandboxResult, error) {
	bw, err := osexec.LookPath("bwrap")
	if err != nil {
		if cfg.Strict {
			return SandboxResult{}, fmt.Errorf("bubblewrap (bwrap) not found; refusing to run with --strict")
		}
		return SandboxResult{Argv: argv, Backend: "none", Warnings: []string{
			"bubblewrap (bwrap) not found: filesystem isolation is DISABLED. " +
				"Credential env vars were stripped, but these remain readable by the agent: " +
				strings.Join(cfg.DenyPaths, ", ") +
				". Install bubblewrap (apt/dnf/pacman install bubblewrap) for read isolation.",
		}}, nil
	}
	empty := filepath.Join(cfg.SessionDir, "empty")
	if err := os.Mkdir(empty, 0o500); err != nil && !os.IsExist(err) {
		return SandboxResult{}, err
	}
	return SandboxResult{
		Argv:     append([]string{bw}, BwrapArgs(cfg, empty, argv, statKind)...),
		Backend:  "bwrap",
		Warnings: workDirWarning(cfg),
	}, nil
}
