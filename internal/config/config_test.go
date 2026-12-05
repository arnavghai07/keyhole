package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func noEnv(string) string { return "" }

func TestLoadPrecedence(t *testing.T) {
	work, home := t.TempDir(), t.TempDir()
	user := filepath.Join(home, ".config", "keyhole", "config.json")

	// Nothing: no config, no error.
	if cfg, p, err := Load(work, home, noEnv); err != nil || p != "" || !reflect.DeepEqual(cfg, Config{}) {
		t.Fatalf("no config: %+v %q %v", cfg, p, err)
	}

	// User config is the fallback.
	write(t, user, `{"aws_role_arn": "arn:aws:iam::1:role/User", "strict": true}`)
	cfg, p, err := Load(work, home, noEnv)
	if err != nil || p != user || cfg.AWSRoleARN != "arn:aws:iam::1:role/User" || !cfg.Strict {
		t.Fatalf("user config: %+v %q %v", cfg, p, err)
	}

	// An empty project file counts as absent.
	project := filepath.Join(work, ProjectFile)
	write(t, project, "  \n")
	if _, p, err := Load(work, home, noEnv); err != nil || p != user {
		t.Fatalf("empty project file: %q %v", p, err)
	}

	// A project config replaces (does not merge with) the user config.
	write(t, project, `{"_comment": "hi", "kube_context": "dev", "aws_session_duration": "30m",
		"extra_deny_paths": [".env", "terraform.tfstate"]}`)
	cfg, p, err = Load(work, home, noEnv)
	if err != nil || p != project {
		t.Fatalf("project config: %q %v", p, err)
	}
	want := Config{KubeContext: "dev", AWSSessionDuration: "30m", ExtraDenyPaths: []string{".env", "terraform.tfstate"}}
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("project config:\n got %+v\nwant %+v", cfg, want)
	}
	if d, err := cfg.Duration(); err != nil || d != 30*time.Minute {
		t.Errorf("Duration() = %v, %v", d, err)
	}

	// An invalid project config is an error naming the file, not a fallback.
	write(t, project, `{"aws_role": "arn:aws:iam::1:role/Typo"}`)
	if _, p, err := Load(work, home, noEnv); err == nil || p != project || !strings.Contains(err.Error(), "aws_role") {
		t.Errorf("unknown key: %q %v", p, err)
	}
}

func TestUserPathHonorsXDG(t *testing.T) {
	home, xdg := t.TempDir(), t.TempDir()
	env := func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return xdg
		}
		return ""
	}
	if got, want := UserPath(home, env), filepath.Join(xdg, "keyhole", "config.json"); got != want {
		t.Errorf("UserPath = %s, want %s", got, want)
	}
	rel := func(string) string { return "relative/dir" }
	if got, want := UserPath(home, rel), filepath.Join(home, ".config", "keyhole", "config.json"); got != want {
		t.Errorf("relative XDG_CONFIG_HOME must be ignored: %s", got)
	}
}

func TestParseRejectsBadValues(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{`not json`, "invalid JSON"},
		{`[]`, "invalid JSON"},
		{`{"strict": "yes"}`, "invalid value"},
		{`{"extra_deny_paths": ".env"}`, "invalid value"},
		{`{"aws_role_arn": "Dev"}`, "IAM role ARN"},
		{`{"aws_session_duration": "forever"}`, "aws_session_duration"},
		{`{"aws_session_duration": "-1h"}`, "aws_session_duration"},
		{`{"stric": true, "aws_rol": ""}`, "unknown key(s) aws_rol, stric"},
	} {
		if _, err := Parse([]byte(tc.in)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("Parse(%s): err=%v, want %q", tc.in, err, tc.want)
		}
	}
}

func TestWriteProjectDefaultsRoundTripAndForce(t *testing.T) {
	dir := t.TempDir()
	p, err := WriteProject(dir, Default(), false)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	for _, k := range []string{`"_comment"`, `"aws_role_arn": ""`, `"aws_session_duration": "1h"`, `"kube_context": ""`, `".env"`, `"strict": false`} {
		if !strings.Contains(string(b), k) {
			t.Errorf("default config lacks %s:\n%s", k, b)
		}
	}
	cfg, err := Parse(b)
	if err != nil {
		t.Fatalf("written config does not load: %v", err)
	}
	if cfg.AWSSessionDuration != "1h" || len(cfg.ExtraDenyPaths) == 0 {
		t.Errorf("round trip: %+v", cfg)
	}

	// No overwrite without force; the file is unchanged.
	custom := Default()
	custom.AWSRoleARN = "arn:aws:iam::1:role/Dev"
	if _, err := WriteProject(dir, custom, false); !errors.Is(err, ErrExists) {
		t.Fatalf("existing file without force: %v", err)
	}
	if b2, _ := os.ReadFile(p); string(b2) != string(b) {
		t.Error("file changed without --force")
	}
	if _, err := WriteProject(dir, custom, true); err != nil {
		t.Fatal(err)
	}
	if b2, _ := os.ReadFile(p); !strings.Contains(string(b2), "role/Dev") {
		t.Errorf("--force did not overwrite:\n%s", b2)
	}
	// Invalid values are never written.
	bad := Default()
	bad.AWSRoleARN = "Dev"
	if _, err := WriteProject(t.TempDir(), bad, false); err == nil {
		t.Error("invalid config written")
	}
}

func readJSON(t *testing.T, p string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("%s: %v\n%s", p, err, b)
	}
	return m
}

func TestWireClaudePreservesExistingKeys(t *testing.T) {
	dir := t.TempDir()
	settings := filepath.Join(dir, ".claude", "settings.json")
	mcp := filepath.Join(dir, ".mcp.json")
	write(t, settings, `{
  "permissions": {"allow": ["Bash(ls:*)"], "deny": ["Read(.env)"]},
  "env": {"FOO": "bar"},
  "enabledMcpjsonServers": ["github"],
  "cleanupPeriodDays": 12345678901234567
}`)
	write(t, mcp, `{"mcpServers": {"github": {"command": "gh-mcp", "args": ["--x"]}}, "other": true}`)

	r, err := WireClaude(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !r.MCPChanged || !r.SettingsChanged {
		t.Errorf("first run must change both files: %+v", r)
	}

	s := readJSON(t, settings)
	if !reflect.DeepEqual(s["enabledMcpjsonServers"], []any{"github", "keyhole"}) {
		t.Errorf("enabledMcpjsonServers = %v", s["enabledMcpjsonServers"])
	}
	if !reflect.DeepEqual(s["env"], map[string]any{"FOO": "bar"}) ||
		!reflect.DeepEqual(s["permissions"], map[string]any{"allow": []any{"Bash(ls:*)"}, "deny": []any{"Read(.env)"}}) {
		t.Errorf("existing settings clobbered: %v", s)
	}
	if b, _ := os.ReadFile(settings); !strings.Contains(string(b), "12345678901234567") {
		t.Errorf("large integer not preserved exactly:\n%s", b)
	}

	m := readJSON(t, mcp)
	servers := m["mcpServers"].(map[string]any)
	if !reflect.DeepEqual(servers["keyhole"], map[string]any{"command": "keyhole", "args": []any{"mcp"}}) {
		t.Errorf("keyhole server = %v", servers["keyhole"])
	}
	if servers["github"] == nil || m["other"] != true {
		t.Errorf("existing .mcp.json keys clobbered: %v", m)
	}

	// Idempotent: a second run changes nothing.
	before, _ := os.ReadFile(settings)
	if r, err := WireClaude(dir); err != nil || r.MCPChanged || r.SettingsChanged {
		t.Errorf("second run: %+v %v", r, err)
	}
	if after, _ := os.ReadFile(settings); string(after) != string(before) {
		t.Error("second run rewrote settings.json")
	}
}

func TestWireClaudeCreatesFilesAndKeepsCustomEntry(t *testing.T) {
	dir := t.TempDir()
	// A user-customised keyhole entry is left alone.
	write(t, filepath.Join(dir, ".mcp.json"), `{"mcpServers": {"keyhole": {"command": "/opt/keyhole", "args": ["mcp"]}}}`)
	r, err := WireClaude(dir)
	if err != nil {
		t.Fatal(err)
	}
	if r.MCPChanged || !r.SettingsChanged {
		t.Errorf("result %+v", r)
	}
	m := readJSON(t, filepath.Join(dir, ".mcp.json"))
	if m["mcpServers"].(map[string]any)["keyhole"].(map[string]any)["command"] != "/opt/keyhole" {
		t.Errorf("custom entry overwritten: %v", m)
	}
	s := readJSON(t, filepath.Join(dir, ".claude", "settings.json"))
	if !reflect.DeepEqual(s, map[string]any{"enabledMcpjsonServers": []any{"keyhole"}}) {
		t.Errorf("new settings.json = %v", s)
	}
}

func TestWireClaudeRefusesInvalidFiles(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"settings not JSON":         {".claude/settings.json": `{"permissions": `},
		"settings is an array":      {".claude/settings.json": `[1]`},
		"enabled list not an array": {".claude/settings.json": `{"enabledMcpjsonServers": "keyhole"}`},
		"mcpServers not an object":  {".mcp.json": `{"mcpServers": []}`},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for rel, body := range files {
				write(t, filepath.Join(dir, rel), body)
			}
			if _, err := WireClaude(dir); err == nil {
				t.Fatal("want an error")
			}
			for rel, body := range files {
				if b, _ := os.ReadFile(filepath.Join(dir, rel)); string(b) != body {
					t.Errorf("%s was modified: %s", rel, b)
				}
			}
		})
	}
}
