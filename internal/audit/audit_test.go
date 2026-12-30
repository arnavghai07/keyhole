package audit

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Fake secrets are assembled at runtime so the repository itself never
// contains strings that look like real credentials.
var (
	fakeRandom    = "aB3dE5fG7hJ9kL2mN4pQ" + "6rS8tU1vW0xYzA9bC8dE7fG6hK5j" // 48 base62 chars
	fakeAKIA      = "AKIA" + "TESTSTATICKEY123"
	fakeASIA      = "ASIA" + "TESTSESSIONKEY99"
	fakeGHP       = "ghp_" + strings.Repeat("a1B2", 9)
	fakeFineGrain = "github_pat_" + strings.Repeat("Zz9_", 8)
	fakeAnthropic = "sk-ant-" + "api03-" + strings.Repeat("Q7w", 10)
	fakeOpenAI    = "sk-proj-" + fakeRandom[:44]
	fakeJWT       = "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0" + "." + "dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"
)

func write(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func testEnv(t *testing.T, vars map[string]string) Env {
	t.Helper()
	return Env{
		Home:      t.TempDir(),
		Workspace: t.TempDir(),
		GOOS:      "linux",
		Getenv:    func(k string) string { return vars[k] },
	}
}

func byTarget(fs []Finding) map[string][]Finding {
	m := map[string][]Finding{}
	for _, f := range fs {
		m[f.Target] = append(m[f.Target], f)
	}
	return m
}

func one(t *testing.T, m map[string][]Finding, target string) Finding {
	t.Helper()
	got := m[target]
	if len(got) != 1 {
		t.Fatalf("want exactly 1 finding for %q, got %d: %+v", target, len(got), got)
	}
	return got[0]
}

func TestMaskSecret(t *testing.T) {
	cases := map[string]string{
		"":                 "",
		"short":            "****",
		"abcdefghij":       "ab****ij",
		"AKIAABCDEFGHIJKL": "AKIA****IJKL",
	}
	for in, want := range cases {
		if got := MaskSecret(in); got != want {
			t.Errorf("MaskSecret(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAWSProfilesAcrossCredentialsAndConfig(t *testing.T) {
	vars := map[string]string{}
	e := testEnv(t, vars)

	// Custom credentials location via AWS_SHARED_CREDENTIALS_FILE.
	credPath := write(t, filepath.Join(t.TempDir(), "creds.ini"), `
[default]
aws_access_key_id = `+fakeAKIA+`
aws_secret_access_key = notarealsecret

[ci-session]
aws_access_key_id=`+fakeASIA+`
aws_secret_access_key=notarealsecret
aws_session_token=notarealtoken

[helper]
credential_process = /usr/local/bin/get-creds --profile helper
`)
	vars["AWS_SHARED_CREDENTIALS_FILE"] = credPath

	// Config at the default ~/.aws/config location.
	write(t, e.home(".aws", "config"), `
[default]
region = us-east-1

[profile prod-admin]
role_arn = arn:aws:iam::123456789012:role/OrganizationAdmin
source_profile = default

[profile dev-sso]
sso_session = corp
sso_account_id = 123456789012
sso_role_name = ReadOnly

[profile plain]
region = eu-west-1

[sso-session corp]
sso_start_url = https://corp.awsapps.com/start
`)
	// A credentials file at the default path must be ignored when overridden.
	write(t, e.home(".aws", "credentials"), "[ignored]\naws_access_key_id = "+fakeAKIA+"\n")

	fs := CheckAWS(e)
	m := byTarget(fs)

	if f := one(t, m, "profile:default"); f.Risk != RiskHigh || !strings.Contains(f.Detail, "AKIA") || f.Source != credPath {
		t.Errorf("default profile: %+v", f)
	}
	if f := one(t, m, "profile:ci-session"); f.Risk != RiskMedium || !strings.Contains(f.Detail, "ASIA") {
		t.Errorf("ci-session profile: %+v", f)
	}
	if f := one(t, m, "profile:helper"); f.Risk != RiskMedium || !strings.Contains(f.Detail, "credential_process") {
		t.Errorf("helper profile: %+v", f)
	}
	if f := one(t, m, "profile:prod-admin"); f.Risk != RiskHigh || !strings.Contains(f.Detail, "OrganizationAdmin") {
		t.Errorf("prod-admin profile: %+v", f)
	}
	if f := one(t, m, "profile:dev-sso"); f.Risk != RiskMedium {
		t.Errorf("dev-sso profile: %+v", f)
	}
	for _, absent := range []string{"profile:plain", "profile:corp", "profile:sso-session corp", "profile:ignored"} {
		if len(m[absent]) != 0 {
			t.Errorf("unexpected finding for %s: %+v", absent, m[absent])
		}
	}
	assertNoRaw(t, fs, fakeAKIA, fakeASIA, "notarealsecret")
}

func TestAWSEnvVarsWithoutAwsDir(t *testing.T) {
	for _, tc := range []struct {
		key  string
		risk Risk
	}{{fakeAKIA, RiskHigh}, {fakeASIA, RiskMedium}} {
		e := testEnv(t, map[string]string{
			"AWS_ACCESS_KEY_ID":     tc.key,
			"AWS_SECRET_ACCESS_KEY": "notarealsecret",
			"AWS_SESSION_TOKEN":     "tok",
			"AWS_PROFILE":           "staging",
		})
		m := byTarget(CheckAWS(e))
		f := one(t, m, "env:AWS_ACCESS_KEY_ID")
		if f.Risk != tc.risk || f.Evidence != MaskSecret(tc.key) {
			t.Errorf("key %s: got %+v", tc.key[:4], f)
		}
		if p := one(t, m, "env:AWS_PROFILE"); !strings.Contains(p.Detail, "staging") {
			t.Errorf("AWS_PROFILE: %+v", p)
		}
	}
}

const kubeA = `apiVersion: v1
kind: Config
current-context: kind-dev
clusters:
- cluster:
    certificate-authority-data: AAAA
    server: https://127.0.0.1:43211
  name: kind-dev
- cluster:
    server: "https://prod.k8s.example.com:6443"
  name: prod
contexts:
- context:
    cluster: kind-dev
    user: kind-dev
  name: kind-dev
- context:
    cluster: prod
    namespace: payments
    user: prod-admin
  name: prod-admin
users:
- name: kind-dev
  user:
    client-certificate-data: BBBB
    client-key-data: CCCC
- name: prod-admin
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      command: aws
      env:
      - name: AWS_PROFILE
        value: prod
`

const kubeB = `apiVersion: v1
kind: Config
current-context: ignored-because-first-file-wins
clusters:
  - name: staging
    cluster:
      server: https://10.20.0.5:6443
  - name: desktop
    cluster:
      server: https://kubernetes.docker.internal:6443
contexts:
  - name: staging
    context:
      cluster: staging
      user: staging-bot
  - name: docker-desktop
    context:
      cluster: desktop
      user: staging-bot
  - name: prod-admin
    context:
      cluster: desktop
      user: staging-bot
users:
  - name: staging-bot
    user:
      token: not-a-real-token
`

func TestKubeFlagsInactiveRemoteContextsAcrossKubeconfigFiles(t *testing.T) {
	dir := t.TempDir()
	a := write(t, filepath.Join(dir, "a.yaml"), kubeA)
	b := write(t, filepath.Join(dir, "b.yaml"), kubeB)
	missing := filepath.Join(dir, "missing.yaml")
	e := testEnv(t, map[string]string{
		"KUBECONFIG": strings.Join([]string{a, missing, b}, string(os.PathListSeparator)),
	})

	m := byTarget(CheckKube(e))

	for _, local := range []string{"context:kind-dev", "context:docker-desktop"} {
		if len(m[local]) != 0 {
			t.Errorf("local context %s should not be flagged: %+v", local, m[local])
		}
	}
	prod := one(t, m, "context:prod-admin")
	if prod.Risk != RiskMedium || !strings.Contains(prod.Detail, "kubectl --context prod-admin") ||
		!strings.Contains(prod.Detail, "prod.k8s.example.com") || !strings.Contains(prod.Detail, "user prod-admin") ||
		!strings.Contains(prod.Detail, "exec credential plugin (aws)") || prod.Source != a {
		t.Errorf("prod-admin (first definition must win, inactive => MEDIUM): %+v", prod)
	}
	staging := one(t, m, "context:staging")
	if staging.Risk != RiskMedium || !strings.Contains(staging.Detail, "kubectl --context staging") ||
		!strings.Contains(staging.Detail, "static bearer token") || staging.Source != b {
		t.Errorf("staging: %+v", staging)
	}
	if len(m) != 2 {
		t.Errorf("want 2 flagged contexts, got %d: %+v", len(m), m)
	}
}

func TestKubeCurrentRemoteContextIsHigh(t *testing.T) {
	e := testEnv(t, nil)
	write(t, e.home(".kube", "config"), strings.Replace(kubeA, "current-context: kind-dev", "current-context: prod-admin", 1))
	m := byTarget(CheckKube(e))
	if f := one(t, m, "context:prod-admin"); f.Risk != RiskHigh || !strings.Contains(f.Detail, "current-context") {
		t.Errorf("current remote context: %+v", f)
	}
}

func TestKubeJSONConfig(t *testing.T) {
	e := testEnv(t, nil)
	write(t, e.home(".kube", "config"), `{"current-context":"a","clusters":[{"name":"c","cluster":{"server":"https://remote.example:443"}}],
"contexts":[{"name":"a","context":{"cluster":"c","user":"u"}},{"name":"b","context":{"cluster":"c","user":"u"}}],
"users":[{"name":"u","user":{"token":"x"}}]}`)
	m := byTarget(CheckKube(e))
	if one(t, m, "context:a").Risk != RiskHigh || one(t, m, "context:b").Risk != RiskMedium {
		t.Errorf("json kubeconfig: %+v", m)
	}
}

func TestTranscriptSecretsAreAlwaysMasked(t *testing.T) {
	e := testEnv(t, nil)
	raws := []string{fakeAKIA, fakeGHP, fakeFineGrain, fakeAnthropic, fakeOpenAI, fakeJWT}

	line1, _ := json.Marshal(map[string]string{"type": "tool_result",
		"content": "export AWS_ACCESS_KEY_ID=" + fakeAKIA + "\nGH=" + fakeGHP})
	line2, _ := json.Marshal(map[string]string{"type": "assistant",
		"content": "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA==\n-----END OPENSSH PRIVATE KEY-----"})
	line3, _ := json.Marshal(map[string]string{"content": "ANTHROPIC_API_KEY=" + fakeAnthropic + " OPENAI_API_KEY=" + fakeOpenAI})
	line4, _ := json.Marshal(map[string]string{"content": "Authorization: Bearer " + fakeJWT + " pat " + fakeFineGrain})
	session := write(t, e.home(".claude", "projects", "d--repo", "abc.jsonl"),
		strings.Join([]string{string(line1), string(line2), string(line3), string(line4)}, "\n")+"\n")
	write(t, e.home(".claude", "projects", "d--repo", "clean.jsonl"), `{"content":"nothing to see"}`+"\n")
	write(t, e.home(".claude", "projects", "d--repo", "notes.txt"), fakeGHP)

	mcp := write(t, filepath.Join(e.Workspace, ".mcp.json"),
		`{"mcpServers":{"github":{"command":"npx","env":{"GITHUB_PERSONAL_ACCESS_TOKEN":"`+fakeGHP+`"}}}}`)
	write(t, e.home(".cursor", "mcp.json"), `{"mcpServers":{"x":{"env":{"OPENAI_API_KEY":"`+fakeOpenAI+`"}}}}`)
	write(t, e.home(".claude.json"), `{"projects":{}}`)

	fs := CheckTranscripts(e)
	bySource := map[string]Finding{}
	for _, f := range fs {
		bySource[f.Source] = f
	}
	if len(fs) != 3 {
		t.Fatalf("want 3 findings (session, .mcp.json, cursor mcp.json), got %d: %+v", len(fs), fs)
	}
	sf, ok := bySource[session]
	if !ok || sf.Category != catTranscript || sf.Risk != RiskHigh {
		t.Fatalf("session finding missing or wrong: %+v", fs)
	}
	for _, want := range []string{"1 AWS access key", "2 GitHub token", "1 private key", "1 Anthropic API key", "1 OpenAI API key", "1 JWT"} {
		if !strings.Contains(sf.Detail, want) {
			t.Errorf("session detail %q missing %q", sf.Detail, want)
		}
	}
	if !strings.Contains(sf.Evidence, MaskSecret(fakeAKIA)) {
		t.Errorf("evidence should carry masked samples, got %q", sf.Evidence)
	}
	if mf := bySource[mcp]; mf.Category != catMCPConfig || !strings.Contains(mf.Detail, "GitHub token") {
		t.Errorf(".mcp.json finding: %+v", mf)
	}
	assertNoRaw(t, fs, raws...)
}

func TestScanSecretsDoesNotDoubleCountAnthropicAsOpenAI(t *testing.T) {
	ms := ScanSecrets("key=" + fakeAnthropic)
	if len(ms) != 1 || ms[0].Kind != "Anthropic API key" {
		t.Fatalf("got %+v", ms)
	}
}

func TestOpenAIKeyDetection(t *testing.T) {
	marked := fakeRandom[:20] + "T3Blbk" + "FJ" + fakeRandom[20:40]
	urlSafe := fakeRandom[:15] + "_" + fakeRandom[15:30] + "-" + fakeRandom[30:]
	keys := map[string]string{
		"legacy":                    "sk-" + fakeRandom,
		"legacy with marker":        "sk-" + marked,
		"project":                   "sk-proj-" + urlSafe,
		"project with marker":       "sk-proj-" + urlSafe + "T3Blbk" + "FJ" + urlSafe,
		"service account":           "sk-svcacct-" + urlSafe,
		"admin":                     "sk-admin-" + urlSafe,
		"None":                      "sk-None-" + urlSafe,
		"named service account":     "sk-my-service-" + marked,
		"32 hex, compatible vendor": "sk-" + "0f1e2d3c4b5a6978" + "8796a5b4c3d2e1f0",
	}
	for name, k := range keys {
		for _, format := range []string{
			"%s", "OPENAI_API_KEY=%s", `{"key":"%s"}`, `line\n%s\nnext`, `\u003d%s`,
			"?key%%3D%s&x=1", `\u001b[32m%s\u001b[0m`, "Bearer %s.",
		} {
			text := fmt.Sprintf(format, k)
			ms := ScanSecrets(text)
			if len(ms) != 1 || ms[0].Kind != "OpenAI API key" || ms[0].Masked != MaskSecret(k) {
				t.Errorf("%s in %q: got %+v", name, format, ms)
			}
		}
	}
	if ms := ScanSecrets(keys["legacy"] + " " + keys["project"]); len(ms) != 2 {
		t.Errorf("adjacent keys: got %+v", ms)
	}

	for _, s := range []string{
		// Shapes seen in real transcripts: "sk-" inside a word, and slugs.
		"multi-task-agent-tool-config-permission-systems",
		"see 12/risk-assessment-for-distributed-systems",
		"feature/sk-yaml-parser-fixes-to-be-merged-3ab1",
		"https://example.com/sk-learn-pipeline-tutorial-part-2024",
		"task-" + fakeRandom,
		"sk-123e4567-e89b-12d3-a456-426614174000",
		"sk-proj-my-new-project-with-a-long-name-and-id-1fl5",
		"sk-proj-My-New-Project-With-A-Long-Name-And-Id-1fl5",
		"sk-" + strings.Repeat("x", 48),
		"sk-proj-" + strings.Repeat("Xx0", 16),
		"sk-averyveryverylongidentifierwithoutanydigits",
		"sk-" + fakeRandom[:20],
	} {
		if ms := ScanSecrets(s); len(ms) != 0 {
			t.Errorf("false positive on %q: %+v", s, ms)
		}
	}
}

func opensshKey(cipher string) string {
	var b bytes.Buffer
	b.WriteString("openssh-key-v1\x00")
	_ = binary.Write(&b, binary.BigEndian, uint32(len(cipher)))
	b.WriteString(cipher)
	b.WriteString("rest-of-key")
	return string(pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: b.Bytes()}))
}

func TestCloudAndSSH(t *testing.T) {
	e := testEnv(t, map[string]string{"GH_TOKEN": fakeFineGrain})
	write(t, e.home(".ssh", "id_ed25519"), opensshKey("none"))
	write(t, e.home(".ssh", "id_work"), opensshKey("aes256-ctr"))
	write(t, e.home(".ssh", "id_ed25519.pub"), "ssh-ed25519 AAAA user@host")
	write(t, e.home(".ssh", "config"), "Host *\n")
	write(t, e.home(".config", "gh", "hosts.yml"),
		"github.com:\n    users:\n        octo:\n            oauth_token: "+fakeGHP+"\n    user: octo\n    oauth_token: "+fakeGHP+"\n    git_protocol: https\nghe.corp.example:\n    user: octo2\n")
	write(t, e.home(".config", "gcloud", "application_default_credentials.json"),
		`{"type":"authorized_user","client_id":"x","refresh_token":"1//notarealrefreshtoken"}`)

	all := append(append(CheckGitHub(e), CheckGCloud(e)...), CheckSSH(e)...)
	m := byTarget(all)

	if f := one(t, m, "env:GH_TOKEN"); f.Risk != RiskHigh || !strings.Contains(f.Detail, "fine-grained") {
		t.Errorf("GH_TOKEN: %+v", f)
	}
	if f := one(t, m, "gh:github.com"); f.Risk != RiskHigh || f.Evidence != MaskSecret(fakeGHP) {
		t.Errorf("hosts.yml github.com: %+v", f)
	}
	if f := one(t, m, "gh:ghe.corp.example"); f.Risk != RiskMedium || !strings.Contains(f.Detail, "octo2") {
		t.Errorf("hosts.yml keyring host: %+v", f)
	}
	if f := one(t, m, "adc:authorized_user"); f.Risk != RiskHigh {
		t.Errorf("gcloud ADC: %+v", f)
	}
	if f := one(t, m, "~/.ssh/id_ed25519"); f.Risk != RiskHigh {
		t.Errorf("unencrypted key: %+v", f)
	}
	if f := one(t, m, "~/.ssh/id_work"); f.Risk != RiskLow {
		t.Errorf("encrypted key: %+v", f)
	}
	if len(m["~/.ssh/id_ed25519.pub"])+len(m["~/.ssh/config"]) != 0 {
		t.Errorf("non-key files flagged: %+v", m)
	}
	assertNoRaw(t, all, fakeFineGrain, fakeGHP, "notarealrefreshtoken")
}

func TestRunAndReportJSON(t *testing.T) {
	e := testEnv(t, map[string]string{"AWS_ACCESS_KEY_ID": fakeAKIA})
	write(t, filepath.Join(e.Workspace, ".env"), "SECRET="+fakeOpenAI)
	write(t, filepath.Join(e.Workspace, ".env.example"), "SECRET=")
	r := NewReport(Run(e))
	var buf bytes.Buffer
	if err := WriteJSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	var back Report
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, buf.String())
	}
	if back.Version != Version || back.Summary.Total != 2 || back.Summary.High != 1 || back.Findings[0].Risk != RiskHigh {
		t.Errorf("unexpected report: %s", buf.String())
	}
	if strings.Contains(buf.String(), fakeAKIA) || strings.Contains(buf.String(), fakeOpenAI) {
		t.Errorf("raw secret leaked in JSON report")
	}

	empty := NewReport(nil)
	buf.Reset()
	_ = WriteJSON(&buf, empty)
	if !strings.Contains(buf.String(), `"findings": []`) {
		t.Errorf("empty report should encode findings as [], got %s", buf.String())
	}
}

// assertNoRaw renders findings in both output formats and fails if any raw
// secret appears.
func assertNoRaw(t *testing.T, fs []Finding, raws ...string) {
	t.Helper()
	r := NewReport(fs)
	var text, js bytes.Buffer
	WriteText(&text, r)
	if err := WriteJSON(&js, r); err != nil {
		t.Fatal(err)
	}
	for _, raw := range raws {
		if strings.Contains(text.String(), raw) || strings.Contains(js.String(), raw) {
			t.Errorf("raw secret %s... leaked into report output", raw[:6])
		}
	}
}
