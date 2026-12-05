// Package config loads keyhole's optional JSON config: .keyhole.json in the
// working directory, else the user config (~/.config/keyhole/config.json).
// It also writes the files `keyhole init` creates.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ProjectFile is the per-project config file name.
const ProjectFile = ".keyhole.json"

// Config holds defaults for `keyhole exec`. Explicit CLI flags always win.
// Empty strings mean "not set".
type Config struct {
	// Comment is ignored; JSON has no comments, so any key starting with
	// "_" is accepted as one.
	Comment            string   `json:"_comment,omitempty"`
	AWSRoleARN         string   `json:"aws_role_arn"`
	AWSSessionDuration string   `json:"aws_session_duration"`
	KubeContext        string   `json:"kube_context"`
	ExtraDenyPaths     []string `json:"extra_deny_paths"`
	Strict             bool     `json:"strict"`
}

var knownKeys = map[string]bool{
	"aws_role_arn": true, "aws_session_duration": true, "kube_context": true,
	"extra_deny_paths": true, "strict": true,
}

// Validate checks the values that `keyhole exec` would otherwise reject later
// with a less precise message.
func (c Config) Validate() error {
	if c.AWSRoleARN != "" && !strings.HasPrefix(c.AWSRoleARN, "arn:") {
		return fmt.Errorf("aws_role_arn %q: want an IAM role ARN", c.AWSRoleARN)
	}
	if _, err := c.Duration(); err != nil {
		return err
	}
	return nil
}

// Duration parses aws_session_duration (0 when unset).
func (c Config) Duration() (time.Duration, error) {
	if c.AWSSessionDuration == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(c.AWSSessionDuration)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("aws_session_duration %q: want a positive duration such as \"1h\" or \"30m\"", c.AWSSessionDuration)
	}
	return d, nil
}

// UserPath returns the user-level config path: $XDG_CONFIG_HOME/keyhole/config.json
// when XDG_CONFIG_HOME is set, else ~/.config/keyhole/config.json.
func UserPath(home string, getenv func(string) string) string {
	if getenv != nil {
		if x := getenv("XDG_CONFIG_HOME"); x != "" && filepath.IsAbs(x) {
			return filepath.Join(x, "keyhole", "config.json")
		}
	}
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".config", "keyhole", "config.json")
}

// Load returns the first config found: <workDir>/.keyhole.json, then the
// user config. path is "" when there is none. An empty file counts as absent.
// The two files are not merged: a project config replaces the user config.
func Load(workDir, home string, getenv func(string) string) (cfg Config, path string, err error) {
	var cands []string
	if workDir != "" {
		cands = append(cands, filepath.Join(workDir, ProjectFile))
	}
	if u := UserPath(home, getenv); u != "" {
		cands = append(cands, u)
	}
	for _, p := range cands {
		b, err := os.ReadFile(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return Config{}, p, err
		}
		if len(bytes.TrimSpace(b)) == 0 {
			continue
		}
		cfg, err := Parse(b)
		if err != nil {
			return Config{}, p, fmt.Errorf("%s: %w", p, err)
		}
		return cfg, p, nil
	}
	return Config{}, "", nil
}

// Parse decodes and validates a config. Unknown keys are rejected (a typo
// such as "aws_role" must not silently fall back to zero AWS access), except
// those starting with "_", which serve as comments.
func Parse(b []byte) (Config, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return Config{}, fmt.Errorf("invalid JSON: %w", err)
	}
	var unknown []string
	for k := range raw {
		if !knownKeys[k] && !strings.HasPrefix(k, "_") {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return Config{}, fmt.Errorf("unknown key(s) %s", strings.Join(unknown, ", "))
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return Config{}, fmt.Errorf("invalid value: %w", err)
	}
	c.Comment = ""
	return c, c.Validate()
}

// Default is the config `keyhole init` writes when no flags are given.
func Default() Config {
	return Config{
		Comment: "keyhole exec defaults; explicit CLI flags override them. Empty strings mean unset. " +
			"extra_deny_paths (relative to the working dir, or ~/...) are hidden from the agent when they exist. " +
			"See https://github.com/arnavghai07/keyhole#configuration",
		AWSSessionDuration: "1h",
		ExtraDenyPaths:     []string{".env", ".env.local", "terraform.tfstate", "terraform.tfstate.backup"},
	}
}

// ErrExists is returned by WriteProject when the file exists and force is false.
var ErrExists = errors.New("already exists (use --force to overwrite)")

// WriteProject writes cfg to <dir>/.keyhole.json.
func WriteProject(dir string, cfg Config, force bool) (string, error) {
	if err := cfg.Validate(); err != nil {
		return "", err
	}
	p := filepath.Join(dir, ProjectFile)
	if _, err := os.Lstat(p); err == nil && !force {
		return p, ErrExists
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return p, err
	}
	return p, writeAtomic(p, append(b, '\n'), 0o644)
}

// MCPServerName is the name keyhole's MCP server is registered under.
const MCPServerName = "keyhole"

// ClaudeResult says what WireClaude changed.
type ClaudeResult struct {
	MCPPath, SettingsPath       string
	MCPChanged, SettingsChanged bool
}

// WireClaude registers `keyhole mcp` for Claude Code in dir. Claude Code
// reads project MCP servers from .mcp.json and asks before starting them
// unless .claude/settings.json approves them, so both files are updated:
//
//   - .mcp.json: mcpServers.keyhole = {"command": "keyhole", "args": ["mcp"]}
//   - .claude/settings.json: "keyhole" added to enabledMcpjsonServers
//
// Every other key is preserved. An existing mcpServers.keyhole entry is left
// alone. A file that is not a JSON object is an error and is not touched.
func WireClaude(dir string) (ClaudeResult, error) {
	r := ClaudeResult{
		MCPPath:      filepath.Join(dir, ".mcp.json"),
		SettingsPath: filepath.Join(dir, ".claude", "settings.json"),
	}
	var err error
	r.MCPChanged, err = updateJSON(r.MCPPath, func(m map[string]any) (bool, error) {
		servers, ok := m["mcpServers"]
		if !ok || servers == nil {
			servers = map[string]any{}
		}
		sm, ok := servers.(map[string]any)
		if !ok {
			return false, errors.New(`"mcpServers" is not an object`)
		}
		if _, exists := sm[MCPServerName]; exists {
			return false, nil
		}
		sm[MCPServerName] = map[string]any{"command": "keyhole", "args": []any{"mcp"}}
		m["mcpServers"] = sm
		return true, nil
	})
	if err != nil {
		return r, err
	}
	r.SettingsChanged, err = updateJSON(r.SettingsPath, func(m map[string]any) (bool, error) {
		var list []any
		switch v := m["enabledMcpjsonServers"].(type) {
		case nil:
		case []any:
			list = v
		default:
			return false, errors.New(`"enabledMcpjsonServers" is not an array`)
		}
		for _, s := range list {
			if s == MCPServerName {
				return false, nil
			}
		}
		m["enabledMcpjsonServers"] = append(list, MCPServerName)
		return true, nil
	})
	return r, err
}

// updateJSON applies fn to the JSON object in path (an empty object when the
// file is missing or empty) and rewrites the file only when fn changed it.
func updateJSON(path string, fn func(map[string]any) (bool, error)) (bool, error) {
	m := map[string]any{}
	mode := fs.FileMode(0o644)
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return false, err
	default:
		if st, err := os.Stat(path); err == nil {
			mode = st.Mode().Perm()
		}
		if len(bytes.TrimSpace(b)) > 0 {
			dec := json.NewDecoder(bytes.NewReader(b))
			dec.UseNumber() // keep large integers exact
			if err := dec.Decode(&m); err != nil || m == nil {
				return false, fmt.Errorf("%s: not a JSON object, leaving it unchanged", path)
			}
		}
	}
	changed, err := fn(m)
	if err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	if !changed {
		return false, nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(m); err != nil {
		return false, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	return true, writeAtomic(path, buf.Bytes(), mode)
}

// writeAtomic replaces path with data via a temp file in the same dir.
func writeAtomic(path string, data []byte, mode fs.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op after a successful rename
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	_ = f.Chmod(mode) // best effort: keep the original file's mode (no-op on Windows)
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
