package audit

import (
	"bufio"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	catTranscript = "Agent Transcript"
	catMCPConfig  = "MCP Config"
)

type secretPattern struct {
	kind string
	re   *regexp.Regexp
	// skip rejects matches that belong to a more specific pattern.
	skip func(string) bool
}

// No leading \b: in JSON/JSONL secrets often follow escapes like `\n`.
var secretPatterns = []secretPattern{
	{kind: "AWS access key", re: regexp.MustCompile(`(?:AKIA|ASIA)[0-9A-Z]{16}`)},
	{kind: "GitHub token", re: regexp.MustCompile(`(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}`)},
	{kind: "private key", re: regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----`)},
	{kind: "Anthropic API key", re: regexp.MustCompile(`sk-ant-[A-Za-z0-9_\-]{20,}`)},
	{kind: "OpenAI API key", re: regexp.MustCompile(`sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}`),
		skip: func(m string) bool { return strings.HasPrefix(m, "sk-ant-") }},
	{kind: "JWT", re: regexp.MustCompile(`eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}`)},
}

// SecretMatch is a detected secret; Masked is safe to print, the raw value is
// never retained.
type SecretMatch struct {
	Kind   string
	Masked string
}

// ScanSecrets finds secrets in text and returns masked matches.
func ScanSecrets(text string) []SecretMatch {
	var out []SecretMatch
	for _, p := range secretPatterns {
		for _, m := range p.re.FindAllString(text, -1) {
			if p.skip != nil && p.skip(m) {
				continue
			}
			masked := MaskSecret(m)
			if p.kind == "private key" {
				masked = "[private key block]"
			}
			out = append(out, SecretMatch{Kind: p.kind, Masked: masked})
		}
	}
	return out
}

// CheckTranscripts scans MCP configs and Claude Code session transcripts for
// leaked credentials. Findings contain only masked values.
func CheckTranscripts(e Env) []Finding {
	var out []Finding
	configs := []string{
		filepath.Join(e.Workspace, ".mcp.json"),
		e.home(".claude.json"),
		e.home(".cursor", "mcp.json"),
	}
	for _, p := range dedupe(configs) {
		if f, ok := scanFileForSecrets(p, catMCPConfig); ok {
			out = append(out, f)
		}
	}
	root := e.home(".claude", "projects")
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() && p != root {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() || !strings.EqualFold(filepath.Ext(p), ".jsonl") || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if f, ok := scanFileForSecrets(p, catTranscript); ok {
			out = append(out, f)
		}
		return nil
	})
	return out
}

const maxSamples = 3

func scanFileForSecrets(path, category string) (Finding, bool) {
	f, err := os.Open(path)
	if err != nil {
		return Finding{}, false
	}
	defer f.Close()
	counts := map[string]int{}
	var samples []string
	seen := map[string]bool{}
	r := bufio.NewReaderSize(f, 64*1024)
	for {
		line, err := r.ReadString('\n')
		for _, m := range ScanSecrets(line) {
			counts[m.Kind]++
			key := m.Kind + ":" + m.Masked
			if !seen[key] && len(samples) < maxSamples {
				seen[key] = true
				samples = append(samples, fmt.Sprintf("%s %s", m.Kind, m.Masked))
			}
		}
		if err == io.EOF || err != nil {
			break
		}
	}
	if len(counts) == 0 {
		return Finding{}, false
	}
	kinds := make([]string, 0, len(counts))
	total := 0
	for k, n := range counts {
		kinds = append(kinds, fmt.Sprintf("%d %s", n, k))
		total += n
	}
	sort.Strings(kinds)
	return Finding{
		Category: category,
		Target:   filepath.Base(path),
		Risk:     RiskHigh,
		Detail:   fmt.Sprintf("%d plaintext secret(s) persisted on disk: %s", total, strings.Join(kinds, ", ")),
		Evidence: strings.Join(samples, "; "),
		Source:   path,
	}, true
}
