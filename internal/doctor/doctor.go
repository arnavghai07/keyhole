// Package doctor implements `keyhole doctor`: a pre-flight check of the OS
// sandbox backend, the terminal, ambient credentials on disk, the cloud CLIs
// keyhole drives, and the keyhole config. It never prints secret values.
package doctor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/arnavghai07/keyhole/internal/audit"
	"github.com/arnavghai07/keyhole/internal/config"
	kexec "github.com/arnavghai07/keyhole/internal/exec"
)

// Version is the schema version of the --json report.
const Version = "1"

// Status is the outcome of one check.
type Status string

const (
	OK   Status = "ok"
	Warn Status = "warn"
	Fail Status = "fail"
)

// Check is one line of the report.
type Check struct {
	ID       string `json:"id"`
	Category string `json:"category"`
	Status   Status `json:"status"`
	Title    string `json:"title"`
	Detail   string `json:"detail,omitempty"`
	Fix      string `json:"fix,omitempty"`
}

// Summary counts checks by status.
type Summary struct {
	OK   int `json:"ok"`
	Warn int `json:"warn"`
	Fail int `json:"fail"`
}

// Report is the full doctor result.
type Report struct {
	Tool    string  `json:"tool"`
	Version string  `json:"version"`
	OS      string  `json:"os"`
	Arch    string  `json:"arch"`
	Checks  []Check `json:"checks"`
	Summary Summary `json:"summary"`
}

// Failed reports whether any check failed.
func (r Report) Failed() bool { return r.Summary.Fail > 0 }

// Env is everything doctor reads from the host, so tests can fake it.
type Env struct {
	GOOS     string
	Arch     string
	Home     string
	WorkDir  string
	TempDir  string // where macOS sessions live (/tmp)
	Getenv   func(string) string
	LookPath func(string) (string, error)
	// Run executes a command and returns its combined output.
	Run      func(ctx context.Context, name string, args ...string) (string, error)
	ReadFile func(string) ([]byte, error)
}

// DefaultEnv inspects the real host.
func DefaultEnv() Env {
	home, _ := os.UserHomeDir()
	wd, _ := os.Getwd()
	return Env{
		GOOS: runtime.GOOS, Arch: runtime.GOARCH, Home: home, WorkDir: wd, TempDir: "/tmp",
		Getenv: os.Getenv, LookPath: osexec.LookPath, ReadFile: os.ReadFile,
		Run: func(ctx context.Context, name string, args ...string) (string, error) {
			out, err := osexec.CommandContext(ctx, name, args...).CombinedOutput()
			return string(out), err
		},
	}
}

// Run performs every check.
func Run(e Env) Report {
	r := Report{Tool: "keyhole", Version: Version, OS: e.GOOS, Arch: e.Arch}
	add := func(c Check) { r.Checks = append(r.Checks, c) }
	sandboxChecks(e, add)
	terminalChecks(e, add)
	credentialChecks(e, add)
	cliChecks(e, add)
	configChecks(e, add)
	for _, c := range r.Checks {
		switch c.Status {
		case OK:
			r.Summary.OK++
		case Warn:
			r.Summary.Warn++
		case Fail:
			r.Summary.Fail++
		}
	}
	return r
}

const cmdTimeout = 10 * time.Second

func run(e Env, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	out, err := e.Run(ctx, name, args...)
	return strings.TrimSpace(out), err
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// ------------------------------------------------------------ sandbox ----

func sandboxChecks(e Env, add func(Check)) {
	switch e.GOOS {
	case "linux":
		linuxSandbox(e, add)
	case "darwin":
		darwinSandbox(e, add)
	case "windows":
		add(Check{ID: "sandbox.backend", Category: "sandbox", Status: Warn,
			Title: "OS filesystem masking is unavailable on Windows",
			Detail: "keyhole exec still strips credential env vars and points the AWS/kube/gh/gcloud CLIs at " +
				"the session dir (env/credential scoping only), but files under %USERPROFILE%\\.aws, .kube, " +
				".ssh, .config\\gcloud, .config\\gh, .npmrc and .git-credentials stay readable by the agent. --strict refuses to run.",
			Fix: "for filesystem isolation run the agent in WSL2 with bubblewrap, in Windows Sandbox, or under a separate Windows account"})
	default:
		add(Check{ID: "sandbox.backend", Category: "sandbox", Status: Warn,
			Title: "no filesystem isolation backend on " + e.GOOS,
			Fix:   "keyhole exec only strips credential env vars here; --strict refuses to run"})
	}
}

// apparmorFix is the fix for Ubuntu 24.04+'s unprivileged userns restriction.
func apparmorFix(bwrap string) string {
	return "allow bwrap to create user namespaces with an AppArmor profile, then reload AppArmor:\n" +
		"sudo tee /etc/apparmor.d/bwrap >/dev/null <<'EOF'\n" +
		"abi <abi/4.0>,\n" +
		"include <tunables/global>\n" +
		"profile bwrap " + bwrap + " flags=(unconfined) {\n" +
		"  userns,\n" +
		"  include if exists <local/bwrap>\n" +
		"}\n" +
		"EOF\n" +
		"sudo systemctl reload apparmor"
}

func linuxSandbox(e Env, add func(Check)) {
	bw, err := e.LookPath("bwrap")
	if err != nil {
		add(Check{ID: "sandbox.bwrap", Category: "sandbox", Status: Fail,
			Title:  "bubblewrap (bwrap) not found in $PATH",
			Detail: "keyhole exec cannot hide ~/.aws, ~/.kube, ~/.ssh, ~/.config/gcloud, ~/.config/gh, ~/.npmrc or ~/.git-credentials from the agent",
			Fix:    "install bubblewrap: sudo apt install bubblewrap (dnf/pacman/zypper install bubblewrap)"})
		return
	}
	ver, err := run(e, bw, "--version")
	if err != nil {
		add(Check{ID: "sandbox.bwrap", Category: "sandbox", Status: Warn,
			Title: "bwrap found at " + bw + " but `bwrap --version` failed", Detail: truncate(ver, 300)})
	} else {
		add(Check{ID: "sandbox.bwrap", Category: "sandbox", Status: OK,
			Title: firstLine(ver) + " (" + bw + ")"})
	}

	truePath, err := e.LookPath("true")
	if err != nil {
		truePath = "/bin/true"
	}
	out, err := run(e, bw, "--ro-bind", "/", "/", truePath)
	if err == nil {
		add(Check{ID: "sandbox.userns", Category: "sandbox", Status: OK,
			Title: "unprivileged user namespaces work (bwrap --ro-bind / / " + truePath + ")"})
		return
	}
	c := Check{ID: "sandbox.userns", Category: "sandbox", Status: Fail,
		Title:  "bwrap cannot create a sandbox (unprivileged user namespaces)",
		Detail: truncate(firstNonEmpty(out, err.Error()), 300)}
	restricted := false
	if e.ReadFile != nil {
		if b, err := e.ReadFile("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"); err == nil {
			restricted = strings.TrimSpace(string(b)) == "1"
		}
	}
	switch {
	case restricted || kexec.BwrapFailureHint(out) != "":
		if restricted {
			c.Detail += " (kernel.apparmor_restrict_unprivileged_userns=1, the Ubuntu 24.04+ default)"
		}
		c.Fix = apparmorFix(bw)
	default:
		c.Fix = "check that user namespaces are enabled (sysctl user.max_user_namespaces > 0) and, " +
			"inside a container, that it may create namespaces"
	}
	add(c)
}

func darwinSandbox(e Env, add func(Check)) {
	sbx, err := e.LookPath("sandbox-exec")
	if err != nil {
		add(Check{ID: "sandbox.seatbelt", Category: "sandbox", Status: Fail,
			Title:  "sandbox-exec not found in $PATH",
			Detail: "keyhole exec cannot hide credential stores from the agent",
			Fix:    "make sure /usr/bin is on $PATH (sandbox-exec ships with macOS)"})
	} else {
		truePath, err := e.LookPath("true")
		if err != nil {
			truePath = "/usr/bin/true"
		}
		if out, err := run(e, sbx, "-p", "(version 1)(allow default)", truePath); err != nil {
			add(Check{ID: "sandbox.seatbelt", Category: "sandbox", Status: Fail,
				Title:  "sandbox-exec found at " + sbx + " but cannot apply a profile",
				Detail: truncate(firstNonEmpty(out, err.Error()), 300),
				Fix:    "sandbox-exec cannot be nested: run keyhole outside other sandboxed apps or containers"})
		} else {
			add(Check{ID: "sandbox.seatbelt", Category: "sandbox", Status: OK,
				Title: "sandbox-exec works (" + sbx + ")"})
		}
	}

	// Session dirs (and their elevate.sock) live in /tmp/kh-*, because the
	// per-user $TMPDIR can exceed the 104-byte AF_UNIX path limit.
	tmp := firstNonEmpty(e.TempDir, "/tmp")
	// Not kh-*: `keyhole approve` scans for those.
	dir, err := os.MkdirTemp(tmp, "keyhole-doctor-*")
	if err != nil {
		add(Check{ID: "sandbox.tmp", Category: "sandbox", Status: Warn,
			Title:  tmp + " is not writable for " + kexec.SessionPrefix + "* session dirs",
			Detail: err.Error() + "; keyhole falls back to $TMPDIR, whose path may be too long for the elevation socket",
			Fix:    "restore /tmp (a symlink to /private/tmp, mode 1777)"})
		return
	}
	_ = os.Remove(dir)
	sock := filepath.Join(dir, "elevate.sock")
	if len(sock) >= 104 {
		add(Check{ID: "sandbox.tmp", Category: "sandbox", Status: Warn,
			Title: "session socket path is too long for AF_UNIX (" + fmt.Sprint(len(sock)) + " bytes)",
			Fix:   "JIT elevation over the socket will fail; make sure /tmp is the standard /private/tmp"})
		return
	}
	add(Check{ID: "sandbox.tmp", Category: "sandbox", Status: OK,
		Title: tmp + " is writable for " + kexec.SessionPrefix + "* session dirs and sockets"})
}

// ----------------------------------------------------------- terminal ----

func terminalChecks(e Env, add func(Check)) {
	var mux string
	switch {
	case e.Getenv("TMUX") != "":
		mux = "tmux"
	case e.Getenv("STY") != "":
		mux = "GNU screen"
	}
	if mux == "" {
		add(Check{ID: "terminal.multiplexer", Category: "terminal", Status: OK,
			Title: "not inside tmux or GNU screen"})
		return
	}
	add(Check{ID: "terminal.multiplexer", Category: "terminal", Status: Warn,
		Title: "running inside " + mux,
		Detail: "inline /dev/tty elevation prompts are less reliable in a multiplexer, and an agent that can " +
			"drive it (e.g. tmux send-keys) could answer the prompt itself",
		Fix: "approve elevation out of band from a separate terminal: keyhole approve <code>"})
}

// -------------------------------------------------------- credentials ----

func credentialChecks(e Env, add func(Check)) {
	if e.Home == "" {
		add(Check{ID: "credentials.home", Category: "credentials", Status: Warn,
			Title: "cannot determine the home directory; ambient credential files not checked"})
		return
	}
	hidden := "hidden from agents run under keyhole exec"
	switch e.GOOS {
	case "linux":
		hidden += " (bwrap)"
	case "darwin":
		hidden += " (sandbox-exec)"
	default:
		hidden = "NOT hidden by keyhole exec on " + e.GOOS + " (no filesystem sandbox)"
	}
	type store struct{ id, rel string }
	for _, s := range []store{
		{"credentials.aws", filepath.Join(".aws", "credentials")},
		{"credentials.kube", filepath.Join(".kube", "config")},
		{"credentials.gcloud", filepath.Join(".config", "gcloud")},
	} {
		p := filepath.Join(e.Home, s.rel)
		if _, err := os.Stat(p); err != nil {
			add(Check{ID: s.id, Category: "credentials", Status: OK, Title: "~/" + filepath.ToSlash(s.rel) + " not present"})
			continue
		}
		add(Check{ID: s.id, Category: "credentials", Status: Warn,
			Title:  "~/" + filepath.ToSlash(s.rel) + " exists",
			Detail: "readable by any process you start outside keyhole exec; " + hidden,
			Fix:    "run agents through keyhole exec; keyhole audit shows what the file grants"})
	}

	ghCheck(e, hidden, add)

	matches, _ := filepath.Glob(filepath.Join(e.Home, ".ssh", "id_*"))
	var keys []string
	for _, m := range matches {
		if !strings.HasSuffix(m, ".pub") {
			keys = append(keys, "~/.ssh/"+filepath.Base(m))
		}
	}
	if len(keys) == 0 {
		add(Check{ID: "credentials.ssh", Category: "credentials", Status: OK, Title: "no ~/.ssh/id_* private keys"})
		return
	}
	add(Check{ID: "credentials.ssh", Category: "credentials", Status: Warn,
		Title:  fmt.Sprintf("%d SSH private key(s): %s", len(keys), strings.Join(keys, ", ")),
		Detail: hidden + "; an inherited SSH_AUTH_SOCK still lets the agent use loaded keys",
		Fix:    "run agents through keyhole exec; protect keys with a passphrase (ssh-keygen -p -f <key>)"})
}

// ghCheck looks for gh CLI logins in the same places as keyhole audit.
func ghCheck(e Env, hidden string, add func(Check)) {
	var found, exposed []string
	for i, p := range (audit.Env{Home: e.Home, GOOS: e.GOOS, Getenv: e.Getenv}).GHHostsPaths() {
		if st, err := os.Stat(p); err != nil || st.IsDir() {
			continue
		}
		found = append(found, tildePath(e.Home, p))
		// keyhole exec hides ~/.config/gh and $GH_CONFIG_DIR (listed first), but
		// not $XDG_CONFIG_HOME/gh.
		inDenyList := filepath.Dir(p) == filepath.Join(e.Home, ".config", "gh") ||
			i == 0 && strings.TrimSpace(e.Getenv("GH_CONFIG_DIR")) != ""
		if !inDenyList {
			exposed = append(exposed, tildePath(e.Home, filepath.Dir(p)))
		}
	}
	if len(found) == 0 {
		add(Check{ID: "credentials.gh", Category: "credentials", Status: OK, Title: "no gh CLI hosts.yml found"})
		return
	}
	c := Check{ID: "credentials.gh", Category: "credentials", Status: Warn,
		Title:  "gh CLI login: " + strings.Join(found, ", ") + " exists",
		Detail: "readable by any process you start outside keyhole exec; " + hidden,
		Fix:    "run agents through keyhole exec; keyhole audit shows what the file grants"}
	if len(exposed) > 0 && (e.GOOS == "linux" || e.GOOS == "darwin") {
		dirs := strings.Join(exposed, ", ")
		c.Detail = dirs + " is NOT hidden by keyhole exec by default"
		c.Fix = "add " + dirs + " to extra_deny_paths in the keyhole config, then run agents through keyhole exec"
	}
	add(c)
}

// tildePath abbreviates paths under home to ~/...
func tildePath(home, p string) string {
	if rel, err := filepath.Rel(home, p); err == nil && filepath.IsLocal(rel) {
		return "~/" + filepath.ToSlash(rel)
	}
	return p
}

// --------------------------------------------------------------- CLIs ----

func cliChecks(e Env, add func(Check)) {
	for _, c := range []struct{ name, use, install string }{
		{"aws", "--aws-role (sts assume-role)", "install AWS CLI v2: https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html"},
		{"kubectl", "--k8s-sa tokens and kube_context", "install kubectl: https://kubernetes.io/docs/tasks/tools/"},
	} {
		if p, err := e.LookPath(c.name); err == nil {
			add(Check{ID: "cli." + c.name, Category: "cli", Status: OK, Title: c.name + " found (" + p + ")"})
			continue
		}
		add(Check{ID: "cli." + c.name, Category: "cli", Status: Warn,
			Title:  c.name + " not found in $PATH",
			Detail: "needed for " + c.use,
			Fix:    c.install})
	}
}

// ------------------------------------------------------------- config ----

func configChecks(e Env, add func(Check)) {
	_, path, err := config.Load(e.WorkDir, e.Home, e.Getenv)
	switch {
	case err != nil:
		add(Check{ID: "config", Category: "config", Status: Fail,
			Title: "invalid keyhole config", Detail: err.Error(),
			Fix: "fix the file, or recreate it with keyhole init --force"})
	case path == "":
		add(Check{ID: "config", Category: "config", Status: OK,
			Title: "no keyhole config (optional)", Fix: "keyhole init writes " + config.ProjectFile + " with defaults"})
	default:
		add(Check{ID: "config", Category: "config", Status: OK, Title: "config loaded from " + path})
	}
}

// ------------------------------------------------------------- output ----

// WriteJSON writes the machine-readable report.
func WriteJSON(w io.Writer, r Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

var categoryTitles = []struct{ id, title string }{
	{"sandbox", "OS sandbox backend"},
	{"terminal", "Terminal"},
	{"credentials", "Ambient credentials on disk"},
	{"cli", "Cloud CLIs"},
	{"config", "Config"},
}

// WriteText writes the human-readable report.
func WriteText(w io.Writer, r Report) {
	fmt.Fprintf(w, "keyhole doctor (%s/%s)\n", r.OS, r.Arch)
	for _, cat := range categoryTitles {
		first := true
		for _, c := range r.Checks {
			if c.Category != cat.id {
				continue
			}
			if first {
				fmt.Fprintf(w, "\n%s\n", cat.title)
				first = false
			}
			tag := map[Status]string{OK: "[OK]  ", Warn: "[WARN]", Fail: "[FAIL]"}[c.Status]
			fmt.Fprintf(w, "  %s %s\n", tag, c.Title)
			const indent = "         "
			if c.Detail != "" {
				fmt.Fprintf(w, "%s%s\n", indent, c.Detail)
			}
			if c.Fix != "" && c.Status != OK {
				lines := strings.Split(c.Fix, "\n")
				fmt.Fprintf(w, "%sfix: %s\n", indent, lines[0])
				for _, l := range lines[1:] {
					fmt.Fprintf(w, "%s     %s\n", indent, l)
				}
			}
		}
	}
	fmt.Fprintf(w, "\nSummary: %d ok, %d warn, %d fail\n", r.Summary.OK, r.Summary.Warn, r.Summary.Fail)
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return strings.TrimSpace(s)
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}
