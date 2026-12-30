package audit

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	catGitHub = "GitHub"
	catGCloud = "GCP"
	catSSH    = "SSH"
)

func classifyGitHubToken(t string) string {
	switch {
	case strings.HasPrefix(t, "github_pat_"):
		return "fine-grained personal access token"
	case strings.HasPrefix(t, "ghp_"):
		return "classic personal access token"
	case strings.HasPrefix(t, "gho_"):
		return "OAuth token"
	case strings.HasPrefix(t, "ghu_"):
		return "GitHub App user token"
	case strings.HasPrefix(t, "ghs_"):
		return "GitHub App installation token"
	default:
		return "token"
	}
}

// GHHostsPaths returns every location where the gh CLI may keep hosts.yml, most
// specific first. It is shared with keyhole doctor so both commands agree.
func (e Env) GHHostsPaths() []string {
	var paths []string
	if d := e.env("GH_CONFIG_DIR"); d != "" {
		paths = append(paths, filepath.Join(e.expand(d), "hosts.yml"))
	}
	if d := e.env("XDG_CONFIG_HOME"); d != "" {
		paths = append(paths, filepath.Join(e.expand(d), "gh", "hosts.yml"))
	}
	paths = append(paths, e.home(".config", "gh", "hosts.yml"))
	if e.GOOS == "windows" {
		if d := e.env("APPDATA"); d != "" {
			paths = append(paths, filepath.Join(d, "GitHub CLI", "hosts.yml"))
		}
	}
	return dedupe(paths)
}

// CheckGitHub inspects GH_TOKEN/GITHUB_TOKEN and gh CLI hosts.yml files.
func CheckGitHub(e Env) []Finding {
	var out []Finding
	for _, k := range []string{"GH_TOKEN", "GITHUB_TOKEN"} {
		if v := e.env(k); v != "" {
			out = append(out, Finding{Category: catGitHub, Target: "env:" + k, Risk: RiskHigh,
				Detail:   "GitHub " + classifyGitHubToken(v) + " exported in environment; used automatically by gh, git helpers and MCP servers",
				Evidence: MaskSecret(v)})
		}
	}

	for _, p := range e.GHHostsPaths() {
		out = append(out, checkGHHosts(p)...)
	}
	return out
}

func checkGHHosts(path string) []Finding {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	type hostInfo struct {
		user   string
		tokens []string
	}
	var order []string
	hosts := map[string]*hostInfo{}
	var cur *hostInfo
	for _, raw := range strings.Split(strings.TrimPrefix(string(data), "\uFEFF"), "\n") {
		line := strings.TrimRight(raw, "\r \t")
		trimmed := strings.TrimLeft(line, " ")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		k, v := splitYAMLKey(trimmed)
		if len(line) == len(trimmed) { // top-level key = hostname
			h := strings.TrimSuffix(trimmed, ":")
			cur = &hostInfo{}
			hosts[h] = cur
			order = append(order, h)
			continue
		}
		if cur == nil {
			continue
		}
		switch k {
		case "user":
			if cur.user == "" && v != "" {
				cur.user = v
			}
		case "oauth_token":
			if v != "" && !contains(cur.tokens, v) {
				cur.tokens = append(cur.tokens, v)
			}
		}
	}
	var out []Finding
	for _, h := range order {
		hi := hosts[h]
		target := "gh:" + h
		if len(hi.tokens) > 0 {
			var masked []string
			for _, t := range hi.tokens {
				masked = append(masked, MaskSecret(t))
			}
			out = append(out, Finding{Category: catGitHub, Target: target, Risk: RiskHigh,
				Detail:   fmt.Sprintf("plaintext gh OAuth token(s) for user %s readable by agent file tools", orNone(hi.user)),
				Evidence: strings.Join(masked, ", "), Source: path})
		} else {
			out = append(out, Finding{Category: catGitHub, Target: target, Risk: RiskMedium,
				Detail: fmt.Sprintf("gh CLI logged in as %s; token is in the OS keyring but any agent shell can run `gh auth token`", orNone(hi.user)),
				Source: path})
		}
	}
	return out
}

// CheckGCloud inspects Application Default Credentials files.
func CheckGCloud(e Env) []Finding {
	var candidates []string
	if p := e.env("GOOGLE_APPLICATION_CREDENTIALS"); p != "" {
		candidates = append(candidates, e.expand(p))
	}
	if d := e.env("CLOUDSDK_CONFIG"); d != "" {
		candidates = append(candidates, filepath.Join(e.expand(d), "application_default_credentials.json"))
	}
	candidates = append(candidates, e.home(".config", "gcloud", "application_default_credentials.json"))
	if e.GOOS == "windows" {
		if d := e.env("APPDATA"); d != "" {
			candidates = append(candidates, filepath.Join(d, "gcloud", "application_default_credentials.json"))
		}
	}
	var out []Finding
	for _, p := range dedupe(candidates) {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var c struct {
			Type         string `json:"type"`
			ClientEmail  string `json:"client_email"`
			PrivateKeyID string `json:"private_key_id"`
			RefreshToken string `json:"refresh_token"`
			Account      string `json:"account"`
		}
		if json.Unmarshal(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), &c) != nil {
			continue
		}
		f := Finding{Category: catGCloud, Target: "adc:" + orNone(c.Type), Source: p}
		switch c.Type {
		case "service_account":
			f.Risk = RiskHigh
			f.Detail = fmt.Sprintf("service account private key for %s; never expires unless rotated", orNone(c.ClientEmail))
			f.Evidence = MaskSecret(c.PrivateKeyID)
		case "authorized_user":
			f.Risk = RiskHigh
			f.Detail = "user refresh token grants all of your GCP permissions to any Google SDK an agent runs"
			if c.Account != "" {
				f.Detail += " (" + c.Account + ")"
			}
			f.Evidence = MaskSecret(c.RefreshToken)
		default:
			f.Risk = RiskMedium
			f.Detail = fmt.Sprintf("application default credentials of type %q", c.Type)
		}
		out = append(out, f)
	}
	return out
}

var pemPrivateKeyRe = regexp.MustCompile(`-----BEGIN ([A-Z0-9 ]*)PRIVATE KEY-----`)

// CheckSSH flags private keys in ~/.ssh (unencrypted keys are HIGH) and an
// exposed ssh-agent socket.
func CheckSSH(e Env) []Finding {
	var out []Finding
	if sock := e.env("SSH_AUTH_SOCK"); sock != "" {
		out = append(out, Finding{Category: catSSH, Target: "env:SSH_AUTH_SOCK", Risk: RiskMedium,
			Detail: "ssh-agent socket is inherited; agents can authenticate with any loaded key (" + sock + ")"})
	}
	dir := e.home(".ssh")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, de := range entries {
		name := de.Name()
		if de.IsDir() || strings.HasSuffix(name, ".pub") || strings.HasPrefix(name, "known_hosts") ||
			strings.HasPrefix(name, "authorized_keys") || name == "config" {
			continue
		}
		p := filepath.Join(dir, name)
		info, err := de.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		kind, encrypted, ok := inspectPrivateKey(data)
		if !ok {
			continue
		}
		f := Finding{Category: catSSH, Target: "~/.ssh/" + name, Source: p}
		switch encrypted {
		case "no":
			f.Risk, f.Detail = RiskHigh, kind+" private key is NOT passphrase-protected; readable and usable by agents"
		case "yes":
			f.Risk, f.Detail = RiskLow, kind+" private key is passphrase-protected"
		default:
			f.Risk, f.Detail = RiskMedium, kind+" private key (encryption status unknown)"
		}
		out = append(out, f)
	}
	return out
}

// inspectPrivateKey returns the key format, whether it is encrypted
// ("yes", "no", "unknown") and whether data is a private key at all.
func inspectPrivateKey(data []byte) (kind, encrypted string, ok bool) {
	text := string(data)
	if strings.HasPrefix(text, "PuTTY-User-Key-File-") {
		if strings.Contains(text, "Encryption: none") {
			return "PuTTY", "no", true
		}
		return "PuTTY", "yes", true
	}
	m := pemPrivateKeyRe.FindStringSubmatch(text)
	if m == nil {
		return "", "", false
	}
	label := strings.TrimSpace(m[1])
	block, _ := pem.Decode(data[strings.Index(text, m[0]):])
	if block == nil {
		return orDefault(label, "PEM"), "unknown", true
	}
	switch {
	case block.Type == "OPENSSH PRIVATE KEY":
		return "OpenSSH", opensshEncrypted(block.Bytes), true
	case block.Type == "ENCRYPTED PRIVATE KEY", strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED"):
		return orDefault(label, "PKCS#8"), "yes", true
	default:
		return orDefault(label, "PKCS#8"), "no", true
	}
}

func opensshEncrypted(b []byte) string {
	const magic = "openssh-key-v1\x00"
	if !bytes.HasPrefix(b, []byte(magic)) || len(b) < len(magic)+4 {
		return "unknown"
	}
	b = b[len(magic):]
	n := binary.BigEndian.Uint32(b[:4])
	if int(n) > len(b)-4 {
		return "unknown"
	}
	if string(b[4:4+n]) == "none" {
		return "no"
	}
	return "yes"
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
