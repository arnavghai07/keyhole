//go:build !darwin && !linux && !windows

package exec

import "fmt"

func wrapSandbox(cfg SandboxConfig, argv []string) (SandboxResult, error) {
	if cfg.Strict {
		return SandboxResult{}, fmt.Errorf("no filesystem isolation backend on this OS; refusing to run with --strict")
	}
	return SandboxResult{Argv: argv, Backend: "env-only", Warnings: []string{
		"no filesystem isolation backend on this OS: only credential env vars were stripped",
	}}, nil
}
