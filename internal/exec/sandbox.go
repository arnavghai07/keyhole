package exec

import (
	"os"
	"path/filepath"
	"strings"
)

// SandboxConfig describes the filesystem view the child should get.
type SandboxConfig struct {
	Home       string
	SessionDir string
	WorkDir    string
	DenyPaths  []string // ambient credential stores (dirs or files)
	Strict     bool     // refuse to run without OS-level isolation
}

// SandboxResult is the (possibly wrapped) argv plus user-facing warnings.
type SandboxResult struct {
	Argv     []string
	Warnings []string
	Backend  string
}

// defaultDenyPaths returns the ambient credential stores to hide: the
// well-known home dirs plus any custom locations named by the ambient env.
func defaultDenyPaths(home string, ambient []string) []string {
	paths := []string{
		filepath.Join(home, ".aws"),
		filepath.Join(home, ".kube"),
		filepath.Join(home, ".ssh"),
		filepath.Join(home, ".config", "gcloud"),
		filepath.Join(home, ".config", "gh"),
	}
	for _, k := range []string{"AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE", "GOOGLE_APPLICATION_CREDENTIALS", "GH_CONFIG_DIR", "CLOUDSDK_CONFIG"} {
		if v := lookupEnv(ambient, k); v != "" {
			paths = append(paths, v)
		}
	}
	if v := lookupEnv(ambient, "KUBECONFIG"); v != "" {
		paths = append(paths, filepath.SplitList(v)...)
	}
	seen := map[string]bool{}
	var out []string
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
			p = filepath.Join(home, p[2:])
		}
		if !filepath.IsAbs(p) {
			continue
		}
		p = filepath.Clean(p)
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// within reports whether p is base or inside it.
func within(p, base string) bool {
	rel, err := filepath.Rel(base, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func sbplQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// SeatbeltProfile renders a macOS sandbox-exec (SBPL) profile. In SBPL the
// last matching rule wins, so the order is deliberate:
//  1. allow the working directory,
//  2. deny the credential stores (overrides 1 even if they sit under the
//     working directory, e.g. when it is $HOME),
//  3. allow the session directory (never under a denied path).
//
// Writes are denied too, so an agent cannot plant a credential_process or
// exec plugin in ~/.aws or ~/.kube for the user to run later.
func SeatbeltProfile(cfg SandboxConfig) string {
	var b strings.Builder
	b.WriteString("(version 1)\n")
	b.WriteString("(allow default)\n")
	if cfg.WorkDir != "" {
		b.WriteString("; keyhole: the project directory stays readable\n")
		b.WriteString("(allow file-read* (subpath " + sbplQuote(cfg.WorkDir) + "))\n")
	}
	if len(cfg.DenyPaths) > 0 {
		b.WriteString("; keyhole: hide ambient credential stores from the agent\n")
		b.WriteString("(deny file-read* file-write*\n")
		for _, p := range cfg.DenyPaths {
			b.WriteString("    (subpath " + sbplQuote(p) + ")\n")
		}
		b.WriteString(")\n")
	}
	if cfg.SessionDir != "" {
		b.WriteString("; keyhole: session-scoped, downscoped credentials\n")
		b.WriteString("(allow file-read* file-write* (subpath " + sbplQuote(cfg.SessionDir) + "))\n")
	}
	return b.String()
}

// pathKind reports whether p exists and is a directory.
type pathKind func(p string) (exists, isDir bool)

func statKind(p string) (bool, bool) {
	st, err := os.Stat(p)
	if err != nil {
		return false, false
	}
	return true, st.IsDir()
}

// BwrapArgs builds a bubblewrap command line: the host root is bind-mounted,
// then each existing credential dir is covered by an empty read-only dir
// (files by /dev/null). --unshare-pid with a fresh /proc stops the child from
// reading keyhole's own environment via /proc/$PPID/environ, and
// --new-session blocks TIOCSTI keystroke injection into the approval prompt.
func BwrapArgs(cfg SandboxConfig, emptyDir string, argv []string, kind pathKind) []string {
	args := []string{
		"--die-with-parent",
		"--new-session",
		"--unshare-pid",
		"--bind", "/", "/",
		"--dev-bind", "/dev", "/dev",
		"--proc", "/proc",
	}
	for _, p := range cfg.DenyPaths {
		exists, isDir := kind(p)
		switch {
		case !exists:
			continue // bwrap cannot mount over a missing path without creating it
		case isDir:
			args = append(args, "--ro-bind", emptyDir, p)
		default:
			args = append(args, "--ro-bind", "/dev/null", p)
		}
	}
	if cfg.WorkDir != "" {
		args = append(args, "--chdir", cfg.WorkDir)
	}
	args = append(args, "--")
	return append(args, argv...)
}

// workDirWarning flags a working directory that sits inside a hidden store.
func workDirWarning(cfg SandboxConfig) []string {
	for _, p := range cfg.DenyPaths {
		if cfg.WorkDir != "" && within(cfg.WorkDir, p) {
			return []string{"working directory " + cfg.WorkDir + " is inside hidden credential store " + p + "; it will not be readable"}
		}
	}
	return nil
}
