package audit

import (
	"os"
	"regexp"
	"strings"
)

const (
	catNPM = "npm"
	catGit = "Git"
)

// npmEnvRefRe matches a value that is only an environment reference, such as
// ${NPM_TOKEN} (or ${NPM_TOKEN?}): the file itself then holds no secret.
var npmEnvRefRe = regexp.MustCompile(`^\$\{[A-Za-z_][A-Za-z0-9_]*\??\}$`)

// CheckNPM reports auth fields in ~/.npmrc.
func CheckNPM(e Env) []Finding {
	path := e.home(".npmrc")
	var out []Finding
	for _, line := range readLines(path) {
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		// "//registry.npmjs.org/:_authToken", or a bare "_authToken".
		registry, field := "", unquote(strings.TrimSpace(key))
		if i := strings.LastIndex(field, ":"); i >= 0 {
			registry, field = field[:i], field[i+1:]
		}
		value = unquote(strings.TrimSpace(value))
		if value == "" {
			continue
		}

		var kind, evidence string
		switch field {
		case "_authToken":
			kind, evidence = "registry auth token", MaskSecret(value)
		case "_auth":
			// _auth and _password are plain base64, so even a few characters
			// of the edges decode to part of the username or password.
			kind, evidence = "base64-encoded username:password", "****"
		case "_password":
			kind, evidence = "base64-encoded password", "****"
		default:
			continue
		}
		registry = strings.Trim(registry, "/")
		if registry == "" {
			registry = "default registry"
		}
		f := Finding{Category: catNPM, Target: "npm:" + registry, Risk: RiskHigh,
			Detail:   "plaintext " + kind + " (" + field + ") readable by agent file tools; used automatically by npm",
			Evidence: evidence, Source: path}
		if npmEnvRefRe.MatchString(value) {
			f.Risk, f.Evidence = RiskLow, ""
			f.Detail = field + " is read from the environment (" + value + "); no secret stored in the file"
		}
		out = append(out, f)
	}
	return out
}

// CheckGitCredentials reports the credentials that `git credential-store`
// keeps in ~/.git-credentials, one URL per line.
func CheckGitCredentials(e Env) []Finding {
	path := e.home(".git-credentials")
	var out []Finding
	for _, line := range readLines(path) {
		host, secret, ok := parseGitCredential(line)
		if !ok {
			continue
		}
		kind := classifyGitHubToken(secret)
		if kind == "token" {
			kind = "token or password"
		}
		out = append(out, Finding{Category: catGit, Target: "git:" + host, Risk: RiskHigh,
			Detail:   "plaintext " + kind + " in the git credential store; readable by agent file tools and used automatically by git",
			Evidence: MaskSecret(secret), Source: path})
	}
	return out
}

// parseGitCredential splits http(s)://user:token@host[:port][/path]. It does
// not use net/url, which rejects hand-written lines with unescaped characters.
func parseGitCredential(line string) (host, secret string, ok bool) {
	scheme, rest, ok := strings.Cut(line, "://")
	if !ok || !(strings.EqualFold(scheme, "http") || strings.EqualFold(scheme, "https")) {
		return "", "", false
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	// The last "@", so an unescaped "@" in a password cannot push part of the
	// password into the reported host.
	at := strings.LastIndex(rest, "@")
	if at < 0 {
		return "", "", false
	}
	user, secret, _ := strings.Cut(rest[:at], ":")
	if secret == "x-oauth-basic" { // GitHub's token-as-username form
		secret = user
	}
	host = rest[at+1:]
	return host, secret, host != "" && secret != ""
}

// readLines returns the trimmed, non-empty lines of a file, or nil when it
// cannot be read (usually because it does not exist).
func readLines(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Split(strings.TrimPrefix(string(data), "\uFEFF"), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}
