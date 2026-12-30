package audit

import (
	"bufio"
	"fmt"
	"io"
	"io/fs"
	"math"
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
	// re matches the secret, or context plus the secret in capture group 1.
	re *regexp.Regexp
	// valid, if set, rejects candidates that only look like the secret.
	valid func(string) bool
}

// No leading \b: in JSON/JSONL secrets often follow escapes like `\n`.
var secretPatterns = []secretPattern{
	{kind: "AWS access key", re: regexp.MustCompile(`(?:AKIA|ASIA)[0-9A-Z]{16}`)},
	{kind: "GitHub token", re: regexp.MustCompile(`(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}`)},
	{kind: "private key", re: regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----`)},
	{kind: "Anthropic API key", re: regexp.MustCompile(`sk-ant-[A-Za-z0-9_\-]{20,}`)},
	{kind: "OpenAI API key", re: regexp.MustCompile(tokenStart + `(sk-[A-Za-z0-9_\-]{20,})`), valid: isOpenAIKey},
	{kind: "JWT", re: regexp.MustCompile(`eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}`)},
}

// tokenStart matches what may precede a token: the start of the text, a
// character that cannot continue a word or slug (so "task-..." and "risk-..."
// do not match as "sk-..."), or an escape that ends in a word character: a JSON
// escape, a percent-encoded byte or an ANSI color code.
const tokenStart = `(?:^|[^A-Za-z0-9\-]|\\[bfnrt]|\\u[0-9A-Fa-f]{4}|%[0-9A-Fa-f]{2}|\[[0-9;]*m)`

// openAIMarker (base64 "OpenAI") sits between the random halves of most keys.
const openAIMarker = "T3BlbkFJ"

// isOpenAIKey reports whether a "sk-..." token is shaped like an OpenAI key
// rather than a hyphenated slug, ID or placeholder.
func isOpenAIKey(tok string) bool {
	body := strings.TrimPrefix(tok, "sk-")
	if strings.HasPrefix(body, "ant-") || shannonEntropy(body) < 3 {
		return false
	}
	// Any prefix, including the service names in older service account keys.
	if i := strings.Index(body, openAIMarker); i >= 20 && len(body)-i-len(openAIMarker) >= 20 {
		return true
	}
	hasLower := strings.ContainsAny(body, "abcdefghijklmnopqrstuvwxyz")
	hasUpper := strings.ContainsAny(body, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	hasDigit := strings.ContainsAny(body, "0123456789")
	for _, prefix := range []string{"proj-", "svcacct-", "admin-", "None-"} {
		if rest, ok := strings.CutPrefix(body, prefix); ok {
			// The rest is random base64url: mixed character classes, and "-" or
			// "_" about once in 32 characters, where slugs have one per word.
			seps := strings.Count(rest, "-") + strings.Count(rest, "_")
			return len(rest) >= 40 && hasLower && hasUpper && hasDigit && seps*8 <= len(rest)
		}
	}
	// Legacy keys are one unbroken base62 run (48 characters; 32 also covers
	// OpenAI-compatible providers that reuse the format).
	return len(body) >= 32 && !strings.ContainsAny(body, "-_") && hasDigit && (hasLower || hasUpper)
}

// shannonEntropy returns the entropy of s in bits per byte.
func shannonEntropy(s string) float64 {
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	var h float64
	for _, n := range counts {
		if n > 0 {
			p := float64(n) / float64(len(s))
			h -= p * math.Log2(p)
		}
	}
	return h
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
		for _, groups := range p.re.FindAllStringSubmatch(text, -1) {
			m := groups[len(groups)-1]
			if p.valid != nil && !p.valid(m) {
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
