package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/arnavghai07/keyhole/internal/config"
	"github.com/arnavghai07/keyhole/internal/doctor"
	kexec "github.com/arnavghai07/keyhole/internal/exec"
)

// parseExec parses exec flags the way runExec does and applies cfg.
func parseExec(t *testing.T, cfg config.Config, args ...string) kexec.Options {
	t.Helper()
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var o kexec.Options
	fs.StringVar(&o.AWSRole, "aws-role", "", "")
	fs.StringVar(&o.KubeContext, "kube-context", "", "")
	fs.DurationVar(&o.Duration, "duration", kexec.DefaultDuration, "")
	fs.BoolVar(&o.Strict, "strict", false, "")
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	if err := applyConfig(&o, cfg, explicitFlags(fs)); err != nil {
		t.Fatal(err)
	}
	return o
}

func TestConfigFillsUnsetFlags(t *testing.T) {
	cfg := config.Config{
		AWSRoleARN: "arn:aws:iam::1:role/FromConfig", AWSSessionDuration: "20m",
		KubeContext: "staging", ExtraDenyPaths: []string{".env"}, Strict: true,
	}
	o := parseExec(t, cfg)
	if o.AWSRole != cfg.AWSRoleARN || o.KubeContext != "staging" || o.Duration != 20*time.Minute || !o.Strict ||
		len(o.ExtraDenyPaths) != 1 || o.ExtraDenyPaths[0] != ".env" {
		t.Errorf("config defaults not applied: %+v", o)
	}
}

func TestExplicitFlagsOverrideConfig(t *testing.T) {
	cfg := config.Config{
		AWSRoleARN: "arn:aws:iam::1:role/FromConfig", AWSSessionDuration: "20m",
		KubeContext: "staging", ExtraDenyPaths: []string{".env"}, Strict: true,
	}
	o := parseExec(t, cfg,
		"--aws-role", "arn:aws:iam::1:role/FromFlag", "--kube-context", "prod",
		"--duration", "1h", // equal to the default, but explicit: still wins
		"--strict=false")
	if o.AWSRole != "arn:aws:iam::1:role/FromFlag" || o.KubeContext != "prod" || o.Duration != time.Hour || o.Strict {
		t.Errorf("explicit flags must win: %+v", o)
	}
	if len(o.ExtraDenyPaths) != 1 {
		t.Errorf("extra_deny_paths only add protection and always apply: %v", o.ExtraDenyPaths)
	}
}

func TestEmptyConfigChangesNothing(t *testing.T) {
	o := parseExec(t, config.Config{})
	if o.AWSRole != "" || o.KubeContext != "" || o.Duration != kexec.DefaultDuration || o.Strict || len(o.ExtraDenyPaths) != 0 {
		t.Errorf("empty config changed options: %+v", o)
	}
}

func TestExecRejectsInvalidConfig(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile(config.ProjectFile, []byte(`{"aws_role": "typo"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"exec", "--", "true"}, &stdout, &stderr); code != 2 {
		t.Fatalf("exit %d, want 2; stderr: %s", code, &stderr)
	}
	if !strings.Contains(stderr.String(), "unknown key") || !strings.Contains(stderr.String(), "--no-config") {
		t.Errorf("stderr: %s", &stderr)
	}
}

func TestInitWritesDefaultsAndRespectsForce(t *testing.T) {
	dir := t.TempDir()
	var stdout, stderr bytes.Buffer
	if code := runInit([]string{"--aws-role", "arn:aws:iam::1:role/Dev", "--kube-context", "dev", "--strict"}, dir, &stdout, &stderr); code != 0 {
		t.Fatalf("init exit %d: %s", code, &stderr)
	}
	cfg, path, err := config.Load(dir, t.TempDir(), func(string) string { return "" })
	if err != nil || path != filepath.Join(dir, config.ProjectFile) {
		t.Fatalf("load written config: %q %v", path, err)
	}
	if cfg.AWSRoleARN != "arn:aws:iam::1:role/Dev" || cfg.KubeContext != "dev" || !cfg.Strict ||
		cfg.AWSSessionDuration != "1h" || len(cfg.ExtraDenyPaths) == 0 {
		t.Errorf("written config: %+v", cfg)
	}

	// No overwrite without --force.
	stdout.Reset()
	stderr.Reset()
	if code := runInit(nil, dir, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "--force") {
		t.Errorf("existing file: exit %d, stderr %s", code, &stderr)
	}
	if code := runInit([]string{"--force"}, dir, &stdout, &stderr); code != 0 {
		t.Fatalf("--force: exit %d: %s", code, &stderr)
	}
	if cfg, _, _ := config.Load(dir, "", nil); cfg.AWSRoleARN != "" {
		t.Errorf("--force did not overwrite: %+v", cfg)
	}

	// Invalid flags write nothing.
	empty := t.TempDir()
	if code := runInit([]string{"--aws-role", "Dev"}, empty, &stdout, &stderr); code != 2 {
		t.Errorf("invalid --aws-role: exit %d", code)
	}
	if _, err := os.Stat(filepath.Join(empty, config.ProjectFile)); !errors.Is(err, os.ErrNotExist) {
		t.Error("invalid config was written")
	}
}

func TestInitClaudeMergesSettings(t *testing.T) {
	dir := t.TempDir()
	settings := filepath.Join(dir, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(settings), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings, []byte(`{"model": "opus", "permissions": {"allow": ["Bash(go test:*)"]}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	// Even with an existing .keyhole.json (kept), --claude still wires Claude Code.
	if err := os.WriteFile(filepath.Join(dir, config.ProjectFile), []byte(`{"strict": true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := runInit([]string{"--claude"}, dir, &stdout, &stderr); code != 0 {
		t.Fatalf("init --claude exit %d: %s", code, &stderr)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, config.ProjectFile)); string(b) != `{"strict": true}` {
		t.Errorf("existing .keyhole.json overwritten without --force: %s", b)
	}

	var s map[string]any
	b, _ := os.ReadFile(settings)
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	if s["model"] != "opus" || s["permissions"] == nil {
		t.Errorf("existing settings keys lost: %s", b)
	}
	if list, _ := s["enabledMcpjsonServers"].([]any); len(list) != 1 || list[0] != "keyhole" {
		t.Errorf("enabledMcpjsonServers: %s", b)
	}
	var m struct {
		MCPServers map[string]struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		} `json:"mcpServers"`
	}
	b, _ = os.ReadFile(filepath.Join(dir, ".mcp.json"))
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if k := m.MCPServers["keyhole"]; k.Command != "keyhole" || len(k.Args) != 1 || k.Args[0] != "mcp" {
		t.Errorf(".mcp.json: %s", b)
	}
}

func TestDoctorJSON(t *testing.T) {
	env := doctor.Env{
		GOOS: "linux", Arch: "amd64", Home: t.TempDir(), WorkDir: t.TempDir(), TempDir: t.TempDir(),
		Getenv:   func(k string) string { return map[string]string{"TMUX": "/tmp/tmux"}[k] },
		LookPath: func(string) (string, error) { return "", errors.New("not found") },
		Run:      func(context.Context, string, ...string) (string, error) { return "", errors.New("no") },
		ReadFile: os.ReadFile,
	}
	var stdout, stderr bytes.Buffer
	code := doctorReport(env, true, &stdout, &stderr)
	if code != 1 {
		t.Errorf("missing bwrap must exit 1, got %d", code)
	}
	var r doctor.Report
	if err := json.Unmarshal(stdout.Bytes(), &r); err != nil {
		t.Fatalf("doctor --json is not JSON: %v\n%s", err, &stdout)
	}
	if r.Tool != "keyhole" || r.Version != doctor.Version || r.Summary.Fail == 0 {
		t.Errorf("report: %+v", r)
	}
	statuses := map[string]doctor.Status{}
	for _, c := range r.Checks {
		statuses[c.ID] = c.Status
	}
	if statuses["sandbox.bwrap"] != doctor.Fail || statuses["terminal.multiplexer"] != doctor.Warn {
		t.Errorf("statuses: %v", statuses)
	}

	// The real host produces valid JSON too, whatever its state.
	stdout.Reset()
	if code := run([]string{"doctor", "--json"}, &stdout, &stderr); code != 0 && code != 1 {
		t.Errorf("doctor --json exit %d", code)
	}
	if !json.Valid(stdout.Bytes()) {
		t.Errorf("doctor --json on the host is not JSON:\n%s", &stdout)
	}
	if code := run([]string{"doctor", "extra"}, &stdout, &stderr); code != 2 {
		t.Errorf("unexpected argument: exit %d", code)
	}
}

func TestVersionCommandAndFlags(t *testing.T) {
	oldV, oldC, oldD := version, commit, date
	t.Cleanup(func() { version, commit, date = oldV, oldC, oldD })
	version, commit, date = "0.1.0", "abc1234", "2026-12-05T00:00:00Z"
	want := "keyhole 0.1.0\ncommit: abc1234\nbuilt:  2026-12-05T00:00:00Z\n"
	for _, arg := range []string{"version", "--version", "-v"} {
		var out, errb bytes.Buffer
		if code := run([]string{arg}, &out, &errb); code != 0 {
			t.Fatalf("%s: exit %d, stderr %q", arg, code, errb.String())
		}
		if out.String() != want {
			t.Errorf("%s: got %q, want %q", arg, out.String(), want)
		}
	}
}

func TestBuildMetadataFallback(t *testing.T) {
	oldV, oldC, oldD := version, commit, date
	t.Cleanup(func() { version, commit, date = oldV, oldC, oldD })

	info := func(mod string, settings ...string) *debug.BuildInfo {
		bi := &debug.BuildInfo{Main: debug.Module{Version: mod}}
		for i := 0; i < len(settings); i += 2 {
			bi.Settings = append(bi.Settings, debug.BuildSetting{Key: settings[i], Value: settings[i+1]})
		}
		return bi
	}
	const rev, when = "0123456789abcdef0123456789abcdef01234567", "2026-12-05T10:11:12Z"
	defaults := [3]string{"dev", "none", "unknown"}
	for _, tc := range []struct {
		name    string
		ldflags [3]string
		bi      *debug.BuildInfo
		want    [3]string
	}{
		{"no build info", defaults, nil, defaults},
		{"devel without vcs", defaults, info("(devel)"), defaults},
		{"checkout", defaults, info("(devel)", "vcs.revision", rev, "vcs.time", when, "vcs.modified", "false"),
			[3]string{"dev", "0123456", when}},
		{"dirty checkout, settings in any order", defaults, info("(devel)", "vcs.modified", "true", "vcs.time", when, "vcs.revision", rev),
			[3]string{"dev", "0123456-dirty", when}},
		{"go install of a tag", defaults, info("v0.1.0"),
			[3]string{"0.1.0", "not recorded (go install of v0.1.0)", "not recorded (go install of v0.1.0)"}},
		{"go install of a pseudo-version", defaults, info("v0.1.1-0.20261205101112-abcdef123456"),
			[3]string{"0.1.1-0.20261205101112-abcdef123456", "abcdef1", when}},
		{"ldflags win", [3]string{"0.2.0", "fedcba9", "2027-01-01T00:00:00Z"},
			info("v0.1.0", "vcs.revision", rev, "vcs.time", when, "vcs.modified", "true"),
			[3]string{"0.2.0", "fedcba9", "2027-01-01T00:00:00Z"}},
	} {
		version, commit, date = tc.ldflags[0], tc.ldflags[1], tc.ldflags[2]
		v, c, d := buildMetadata(tc.bi)
		if got := [3]string{v, c, d}; got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}
