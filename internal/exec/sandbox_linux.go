//go:build linux

package exec

import (
	"bytes"
	"context"
	"fmt"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"
	"time"
)

// seccompFD is where the child finds the seccomp program: ExtraFiles[0].
const seccompFD = 3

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
	// Planned under the placeholder lock, so that a concurrent session's
	// placeholder is seen (and adopted) rather than raced; see placeholders.go.
	mounts, cleanup, placeholderWarn := createPlaceholders(cfg.SessionDir, func() []bwrapMount {
		return planBwrapMounts(cfg, osFS{})
	})

	// Run the agent through `keyhole __shim`, which restores SIGINT/SIGQUIT
	// (ignored for the outer bwrap, see SandboxResult.IgnoreInterrupts).
	inner, shim := argv, false
	if exe, err := os.Executable(); err == nil && shimReachable(exe, mounts) {
		inner, shim = append([]string{exe, ShimCommand, "--"}, argv...), true
	}

	if err := preflightBwrap(bw, BwrapArgs(cfg, mounts, empty, seccompFD, []string{"true"})); err != nil {
		cleanup()
		if cfg.Strict {
			return SandboxResult{}, fmt.Errorf("%v; refusing to run with --strict", err)
		}
		return SandboxResult{Argv: argv, Backend: "none", Warnings: []string{
			err.Error() + ". Filesystem isolation is DISABLED: " + strings.Join(cfg.DenyPaths, ", ") +
				" remain readable by the agent.",
		}}, nil
	}

	filter, err := seccompPipe()
	if err != nil {
		cleanup()
		return SandboxResult{}, err
	}
	covered := append([]string{}, cfg.DenyPaths...)
	for _, m := range mounts {
		covered = append(covered, m.Target)
	}
	warnings := workDirWarning(SandboxConfig{WorkDir: cfg.WorkDir, DenyPaths: covered})
	if placeholderWarn != nil {
		warnings = append(warnings, placeholderWarn.Error())
	}
	return SandboxResult{
		Argv:             append([]string{bw}, BwrapArgs(cfg, mounts, empty, seccompFD, inner)...),
		Backend:          "bwrap",
		Warnings:         warnings,
		ExtraFiles:       []*os.File{filter},
		IgnoreInterrupts: shim,
		Cleanup:          cleanup,
	}, nil
}

// shimReachable reports whether the keyhole binary stays executable inside
// the sandbox (it is not under a covered credential store).
func shimReachable(exe string, mounts []bwrapMount) bool {
	if strings.HasSuffix(exe, " (deleted)") {
		return false
	}
	real := resolvePath(osFS{}, exe)
	for _, m := range mounts {
		if within(exe, m.Target) || within(real, m.Target) {
			return false
		}
	}
	return true
}

// seccompPipe returns a pipe from which bwrap reads the TIOCSTI filter.
func seccompPipe() (*os.File, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	// The program is ~250 bytes, far below the pipe buffer, so this cannot block.
	_, werr := w.Write(encodeBPF(tiocstiFilter()))
	if cerr := w.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		r.Close()
		return nil, werr
	}
	return r, nil
}

// preflightBwrap runs the exact sandbox with `true` so that a bwrap which
// cannot create namespaces (Ubuntu 24.04+ AppArmor userns restriction, a
// container without CAP_SYS_ADMIN, ...) is reported with a hint before the
// agent starts, instead of as a bare bwrap error after.
func preflightBwrap(bw string, args []string) error {
	filter, err := seccompPipe()
	if err != nil {
		return err
	}
	defer filter.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := osexec.CommandContext(ctx, bw, args...)
	cmd.ExtraFiles = []*os.File{filter}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		if len(msg) > 300 {
			msg = msg[:300] + "..."
		}
		out := "bubblewrap failed to start: " + msg
		if hint := bwrapFailureHint(msg); hint != "" {
			out += ". Hint: " + hint
		}
		return fmt.Errorf("%s", out)
	}
	return nil
}
