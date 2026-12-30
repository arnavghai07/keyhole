// Package audit implements keyhole's read-only checks for credentials and
// secrets that a local AI coding agent would inherit from its environment.
//
// Every check is static: files are only read, nothing is written, and no
// network calls or external CLIs are executed. Secret values are always
// passed through MaskSecret before they are placed in a Finding.
package audit

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// Version is the report format version emitted by `keyhole audit`.
const Version = "2"

// Risk is the severity assigned to a finding.
type Risk string

const (
	RiskHigh   Risk = "HIGH"
	RiskMedium Risk = "MEDIUM"
	RiskLow    Risk = "LOW"
	RiskInfo   Risk = "INFO"
)

func (r Risk) rank() int {
	switch r {
	case RiskHigh:
		return 0
	case RiskMedium:
		return 1
	case RiskLow:
		return 2
	default:
		return 3
	}
}

// Finding is a single exposure. Evidence, when present, is always masked.
type Finding struct {
	Category string `json:"category"`
	Target   string `json:"target"`
	Risk     Risk   `json:"risk"`
	Detail   string `json:"detail"`
	Evidence string `json:"evidence,omitempty"`
	Source   string `json:"source,omitempty"`
}

// Env describes the environment being audited. It is injectable so tests can
// point the checks at a temporary home directory and fake env vars.
type Env struct {
	Home      string
	Workspace string
	GOOS      string
	Getenv    func(string) string
}

// DefaultEnv returns an Env for the current user and process environment.
func DefaultEnv(workspace string) Env {
	home, _ := os.UserHomeDir()
	if workspace == "" {
		workspace = "."
	}
	return Env{Home: home, Workspace: workspace, GOOS: runtime.GOOS, Getenv: os.Getenv}
}

func (e Env) env(key string) string {
	if e.Getenv == nil {
		return ""
	}
	return strings.TrimSpace(e.Getenv(key))
}

func (e Env) home(parts ...string) string {
	return filepath.Join(append([]string{e.Home}, parts...)...)
}

// expand resolves a leading "~" against the audited home directory.
func (e Env) expand(p string) string {
	if p == "~" {
		return e.Home
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		return filepath.Join(e.Home, p[2:])
	}
	return p
}

// Run executes every check and returns findings sorted by risk.
func Run(e Env) []Finding {
	var out []Finding
	out = append(out, CheckAWS(e)...)
	out = append(out, CheckKube(e)...)
	out = append(out, CheckGitHub(e)...)
	out = append(out, CheckGCloud(e)...)
	out = append(out, CheckSSH(e)...)
	out = append(out, CheckNPM(e)...)
	out = append(out, CheckGitCredentials(e)...)
	out = append(out, CheckTranscripts(e)...)
	out = append(out, CheckWorkspaceEnv(e)...)
	SortFindings(out)
	return out
}

// SortFindings orders findings by risk (HIGH first), then category and target.
func SortFindings(f []Finding) {
	sort.SliceStable(f, func(i, j int) bool {
		if f[i].Risk.rank() != f[j].Risk.rank() {
			return f[i].Risk.rank() < f[j].Risk.rank()
		}
		if f[i].Category != f[j].Category {
			return f[i].Category < f[j].Category
		}
		return f[i].Target < f[j].Target
	})
}

// Summary counts findings by risk.
type Summary struct {
	Total  int `json:"total"`
	High   int `json:"high"`
	Medium int `json:"medium"`
	Low    int `json:"low"`
	Info   int `json:"info"`
}

// Report is the top-level document written by --json.
type Report struct {
	Tool     string    `json:"tool"`
	Version  string    `json:"version"`
	Findings []Finding `json:"findings"`
	Summary  Summary   `json:"summary"`
}

// NewReport builds a Report from findings.
func NewReport(findings []Finding) Report {
	if findings == nil {
		findings = []Finding{}
	}
	s := Summary{Total: len(findings)}
	for _, f := range findings {
		switch f.Risk {
		case RiskHigh:
			s.High++
		case RiskMedium:
			s.Medium++
		case RiskLow:
			s.Low++
		default:
			s.Info++
		}
	}
	return Report{Tool: "keyhole", Version: Version, Findings: findings, Summary: s}
}

// WriteJSON writes the report as indented JSON.
func WriteJSON(w io.Writer, r Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteText writes a human-readable report.
func WriteText(w io.Writer, r Report) {
	rule := strings.Repeat("=", 76)
	fmt.Fprintf(w, "\nKEYHOLE AUDIT v%s - Local AI Agent Credential & Secret Exposure\n%s\n", r.Version, rule)
	if len(r.Findings) == 0 {
		fmt.Fprintln(w, "No ambient cloud credentials or plaintext agent secrets detected.")
		return
	}
	for _, f := range r.Findings {
		fmt.Fprintf(w, "[%-6s] %-16s | %s\n         -> %s\n", f.Risk, f.Category, f.Target, f.Detail)
		if f.Evidence != "" {
			fmt.Fprintf(w, "            evidence: %s\n", f.Evidence)
		}
		if f.Source != "" {
			fmt.Fprintf(w, "            source:   %s\n", f.Source)
		}
	}
	fmt.Fprintln(w, rule)
	fmt.Fprintf(w, "Total exposures: %d (high %d, medium %d, low %d, info %d)\n",
		r.Summary.Total, r.Summary.High, r.Summary.Medium, r.Summary.Low, r.Summary.Info)
}

// MaskSecret redacts a secret, keeping only enough of its edges to identify it.
// Values of 8 characters or fewer are fully masked.
func MaskSecret(s string) string {
	n := len(s)
	switch {
	case n == 0:
		return ""
	case n <= 8:
		return "****"
	case n < 16:
		return s[:2] + "****" + s[n-2:]
	default:
		return s[:4] + "****" + s[n-4:]
	}
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func dedupe(paths []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range paths {
		if p == "" {
			continue
		}
		k := filepath.Clean(p)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, k)
	}
	return out
}
