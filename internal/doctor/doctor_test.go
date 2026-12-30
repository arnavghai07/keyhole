package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/arnavghai07/keyhole/internal/audit"
)

// fakeEnv returns an Env with no tools installed and an empty home.
func fakeEnv(t *testing.T, goos string) Env {
	t.Helper()
	return Env{
		GOOS: goos, Arch: "amd64", Home: t.TempDir(), WorkDir: t.TempDir(), TempDir: t.TempDir(),
		Getenv:   func(string) string { return "" },
		LookPath: func(name string) (string, error) { return "", errors.New("not found") },
		Run: func(context.Context, string, ...string) (string, error) {
			return "", errors.New("unexpected command")
		},
		ReadFile: func(string) ([]byte, error) { return nil, os.ErrNotExist },
	}
}

func tools(names ...string) func(string) (string, error) {
	return func(name string) (string, error) {
		for _, n := range names {
			if n == name {
				return "/usr/bin/" + name, nil
			}
		}
		return "", errors.New("not found")
	}
}

func find(t *testing.T, r Report, id string) Check {
	t.Helper()
	for _, c := range r.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("no check %q in %+v", id, r.Checks)
	return Check{}
}

func TestLinuxBwrapMissing(t *testing.T) {
	r := Run(fakeEnv(t, "linux"))
	c := find(t, r, "sandbox.bwrap")
	if c.Status != Fail || !strings.Contains(c.Fix, "install bubblewrap") {
		t.Errorf("missing bwrap: %+v", c)
	}
	if !r.Failed() {
		t.Error("a missing sandbox backend must fail the report")
	}
	for _, ch := range r.Checks {
		if ch.ID == "sandbox.userns" {
			t.Error("userns must not be probed without bwrap")
		}
	}
}

func TestLinuxUsernsBlockedByAppArmor(t *testing.T) {
	e := fakeEnv(t, "linux")
	e.LookPath = tools("bwrap", "true")
	var calls [][]string
	e.Run = func(_ context.Context, name string, args ...string) (string, error) {
		calls = append(calls, append([]string{name}, args...))
		if len(args) == 1 && args[0] == "--version" {
			return "bubblewrap 0.9.0\n", nil
		}
		return "bwrap: setting up uid map: Permission denied\n", errors.New("exit status 1")
	}
	e.ReadFile = func(p string) ([]byte, error) {
		if p == "/proc/sys/kernel/apparmor_restrict_unprivileged_userns" {
			return []byte("1\n"), nil
		}
		return nil, os.ErrNotExist
	}
	r := Run(e)

	if c := find(t, r, "sandbox.bwrap"); c.Status != OK || !strings.Contains(c.Title, "bubblewrap 0.9.0") {
		t.Errorf("bwrap version: %+v", c)
	}
	c := find(t, r, "sandbox.userns")
	if c.Status != Fail || !strings.Contains(c.Detail, "Permission denied") || !strings.Contains(c.Detail, "apparmor_restrict_unprivileged_userns=1") {
		t.Errorf("userns: %+v", c)
	}
	for _, want := range []string{"profile bwrap /usr/bin/bwrap flags=(unconfined)", "userns,", "systemctl reload apparmor"} {
		if !strings.Contains(c.Fix, want) {
			t.Errorf("AppArmor fix lacks %q:\n%s", want, c.Fix)
		}
	}
	probe := calls[len(calls)-1]
	if strings.Join(probe, " ") != "/usr/bin/bwrap --ro-bind / / /usr/bin/true" {
		t.Errorf("userns probe = %v", probe)
	}

	// Text output shows the multi-line fix indented under the check.
	var buf bytes.Buffer
	WriteText(&buf, r)
	out := buf.String()
	for _, want := range []string{"[FAIL] bwrap cannot create a sandbox", "fix: allow bwrap", "     profile bwrap", "Summary:"} {
		if !strings.Contains(out, want) {
			t.Errorf("text output lacks %q:\n%s", want, out)
		}
	}
}

func TestLinuxSandboxWorks(t *testing.T) {
	e := fakeEnv(t, "linux")
	e.LookPath = tools("bwrap", "true", "aws", "kubectl")
	e.Run = func(_ context.Context, name string, args ...string) (string, error) { return "bubblewrap 0.11.0", nil }
	r := Run(e)
	if c := find(t, r, "sandbox.userns"); c.Status != OK {
		t.Errorf("userns: %+v", c)
	}
	if r.Failed() || r.Summary.Warn != 0 {
		t.Errorf("clean host must be all OK: %+v", r.Summary)
	}
}

// shortTempDir is a temp dir whose path leaves room for a socket name under
// the 104-byte AF_UNIX limit (macOS's t.TempDir() does not).
func shortTempDir(t *testing.T) string {
	t.Helper()
	parent := ""
	if st, err := os.Stat("/tmp"); err == nil && st.IsDir() {
		parent = "/tmp"
	}
	d, err := os.MkdirTemp(parent, "khd-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func TestDarwinSandbox(t *testing.T) {
	e := fakeEnv(t, "darwin")
	e.TempDir = shortTempDir(t)
	e.LookPath = tools("sandbox-exec", "true")
	e.Run = func(_ context.Context, name string, args ...string) (string, error) {
		if name != "/usr/bin/sandbox-exec" || args[0] != "-p" {
			t.Errorf("unexpected probe %s %v", name, args)
		}
		return "", nil
	}
	r := Run(e)
	if c := find(t, r, "sandbox.seatbelt"); c.Status != OK {
		t.Errorf("seatbelt: %+v", c)
	}
	if c := find(t, r, "sandbox.tmp"); c.Status != OK {
		t.Errorf("tmp: %+v", c)
	}
	if left, _ := filepath.Glob(filepath.Join(e.TempDir, "*")); len(left) != 0 {
		t.Errorf("doctor left %v behind", left)
	}

	e.TempDir = filepath.Join(e.TempDir, "missing", "dir")
	e.LookPath = tools()
	r = Run(e)
	if c := find(t, r, "sandbox.seatbelt"); c.Status != Fail {
		t.Errorf("missing sandbox-exec: %+v", c)
	}
	if c := find(t, r, "sandbox.tmp"); c.Status != Warn {
		t.Errorf("unwritable tmp: %+v", c)
	}
}

func TestWindowsReportsBoundary(t *testing.T) {
	r := Run(fakeEnv(t, "windows"))
	c := find(t, r, "sandbox.backend")
	if c.Status != Warn || !strings.Contains(c.Title, "unavailable on Windows") || !strings.Contains(c.Detail, "env/credential scoping only") {
		t.Errorf("windows: %+v", c)
	}
	if r.Failed() {
		t.Error("Windows is a known boundary, not a failure")
	}
}

func TestTerminalMultiplexer(t *testing.T) {
	for env, want := range map[string]string{"TMUX": "tmux", "STY": "GNU screen", "": ""} {
		e := fakeEnv(t, "linux")
		e.Getenv = func(k string) string {
			if k == env {
				return "/tmp/tmux-1000/default,1,0"
			}
			return ""
		}
		c := find(t, Run(e), "terminal.multiplexer")
		if want == "" {
			if c.Status != OK {
				t.Errorf("no multiplexer: %+v", c)
			}
			continue
		}
		if c.Status != Warn || !strings.Contains(c.Title, want) || !strings.Contains(c.Fix, "keyhole approve <code>") {
			t.Errorf("%s: %+v", env, c)
		}
	}
}

func TestAmbientCredentials(t *testing.T) {
	e := fakeEnv(t, "linux")
	for _, p := range []string{".aws/credentials", ".kube/config", ".ssh/id_ed25519", ".ssh/id_ed25519.pub", ".ssh/id_rsa", ".config/gh/hosts.yml"} {
		full := filepath.Join(e.Home, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("SECRET-VALUE"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r := Run(e)
	for id, st := range map[string]Status{
		"credentials.aws": Warn, "credentials.kube": Warn, "credentials.gh": Warn,
		"credentials.gcloud": OK, "credentials.ssh": Warn,
	} {
		if c := find(t, r, id); c.Status != st {
			t.Errorf("%s: %+v, want %s", id, c, st)
		}
	}
	ssh := find(t, r, "credentials.ssh")
	if !strings.Contains(ssh.Title, "2 SSH private key(s)") || strings.Contains(ssh.Title, ".pub") {
		t.Errorf("ssh keys: %+v", ssh)
	}
	for id, st := range map[string]Status{"cli.aws": Warn, "cli.kubectl": Warn} {
		if c := find(t, r, id); c.Status != st {
			t.Errorf("%s: %+v", id, c)
		}
	}
	var buf bytes.Buffer
	_ = WriteJSON(&buf, r)
	if strings.Contains(buf.String(), "SECRET-VALUE") {
		t.Error("doctor must never print file contents")
	}
}

func TestGHLoginMatchesAudit(t *testing.T) {
	for _, tc := range []struct {
		name, goos, envVar, envDir, file string
		want                             Status
		detail                           string
	}{
		{"none", "windows", "", "", "", OK, ""},
		{"default", "linux", "", "", ".config/gh/hosts.yml", Warn, "hidden from agents"},
		{"config dir without login", "linux", "", "", ".config/gh/config.yml", OK, ""},
		{"GH_CONFIG_DIR", "linux", "GH_CONFIG_DIR", "custom", "custom/hosts.yml", Warn, "hidden from agents"},
		{"XDG_CONFIG_HOME", "linux", "XDG_CONFIG_HOME", "xdg", "xdg/gh/hosts.yml", Warn, "~/xdg/gh is NOT hidden"},
		{"APPDATA", "windows", "APPDATA", "AppData/Roaming", "AppData/Roaming/GitHub CLI/hosts.yml", Warn, "NOT hidden by keyhole exec on windows"},
		{"APPDATA off Windows", "linux", "APPDATA", "AppData/Roaming", "AppData/Roaming/GitHub CLI/hosts.yml", OK, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := fakeEnv(t, tc.goos)
			e.Getenv = func(k string) string {
				if tc.envVar != "" && k == tc.envVar {
					return filepath.Join(e.Home, filepath.FromSlash(tc.envDir))
				}
				return ""
			}
			if tc.file != "" {
				full := filepath.Join(e.Home, filepath.FromSlash(tc.file))
				if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(full, []byte("github.com:\n    user: octo\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			c := find(t, Run(e), "credentials.gh")
			if c.Status != tc.want || !strings.Contains(c.Detail, tc.detail) {
				t.Errorf("got %+v, want status %s, detail containing %q", c, tc.want, tc.detail)
			}
			if tc.want == Warn && !strings.Contains(c.Title, "~/"+tc.file) {
				t.Errorf("title %q does not name %s", c.Title, tc.file)
			}
			audited := audit.CheckGitHub(audit.Env{Home: e.Home, GOOS: e.GOOS, Getenv: e.Getenv})
			if (len(audited) > 0) != (c.Status == Warn) {
				t.Errorf("doctor says %s but audit found %+v", c.Status, audited)
			}
		})
	}
}

func TestConfigCheck(t *testing.T) {
	e := fakeEnv(t, "linux")
	if c := find(t, Run(e), "config"); c.Status != OK {
		t.Errorf("no config: %+v", c)
	}
	if err := os.WriteFile(filepath.Join(e.WorkDir, ".keyhole.json"), []byte(`{"aws_role": "x"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if c := find(t, Run(e), "config"); c.Status != Fail || !strings.Contains(c.Detail, "unknown key") {
		t.Errorf("invalid config: %+v", c)
	}
}

func TestJSONReport(t *testing.T) {
	e := fakeEnv(t, "windows")
	r := Run(e)
	var buf bytes.Buffer
	if err := WriteJSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Tool, Version, OS string
		Checks            []map[string]any
		Summary           map[string]int
	}
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, buf.String())
	}
	if got.Tool != "keyhole" || got.Version != Version || got.OS != "windows" || len(got.Checks) != len(r.Checks) {
		t.Errorf("report header: %+v", got)
	}
	total := got.Summary["ok"] + got.Summary["warn"] + got.Summary["fail"]
	if total != len(got.Checks) {
		t.Errorf("summary %v does not add up to %d checks", got.Summary, len(got.Checks))
	}
	for _, c := range got.Checks {
		for _, k := range []string{"id", "category", "status", "title"} {
			if _, ok := c[k]; !ok {
				t.Errorf("check lacks %q: %v", k, c)
			}
		}
	}
}
