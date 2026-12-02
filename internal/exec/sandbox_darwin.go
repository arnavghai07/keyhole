//go:build darwin

package exec

import (
	"fmt"
	"os"
	osexec "os/exec"
	"path/filepath"
)

// realPaths returns p plus its symlink-resolved form. Seatbelt matches real
// paths (/var is /private/var, /tmp is /private/tmp on macOS), so both are
// listed. resolvePath also handles paths that do not exist yet (a custom
// KUBECONFIG under /tmp) by resolving the longest existing ancestor and
// re-appending the rest, which plain EvalSymlinks cannot.
func realPaths(p string) []string {
	out := []string{p}
	if r := resolvePath(osFS{}, p); r != p {
		out = append(out, r)
	}
	return out
}

func wrapSandbox(cfg SandboxConfig, argv []string) (SandboxResult, error) {
	sbx, err := osexec.LookPath("sandbox-exec")
	if err != nil {
		if cfg.Strict {
			return SandboxResult{}, fmt.Errorf("sandbox-exec not found; refusing to run with --strict")
		}
		return SandboxResult{Argv: argv, Backend: "none",
			Warnings: []string{"sandbox-exec not found: filesystem isolation is DISABLED"}}, nil
	}
	resolved := cfg
	resolved.DenyPaths = nil
	for _, p := range cfg.DenyPaths {
		resolved.DenyPaths = append(resolved.DenyPaths, realPaths(p)...)
	}
	if r, err := filepath.EvalSymlinks(cfg.SessionDir); err == nil {
		resolved.SessionDir = r
	}
	if r, err := filepath.EvalSymlinks(cfg.WorkDir); err == nil {
		resolved.WorkDir = r
	}
	profile := filepath.Join(cfg.SessionDir, "seatbelt.sb")
	if err := os.WriteFile(profile, []byte(SeatbeltProfile(resolved)), 0o600); err != nil {
		return SandboxResult{}, err
	}
	return SandboxResult{
		Argv:     append([]string{sbx, "-f", profile}, argv...),
		Backend:  "seatbelt",
		Warnings: workDirWarning(resolved),
	}, nil
}
