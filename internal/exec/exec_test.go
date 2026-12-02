package exec

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// ------------------------------------------------------------ fakes ----

type fakeRunner struct {
	mu    sync.Mutex
	calls [][]string
	fn    func(name string, args []string) ([]byte, error)
}

func (f *fakeRunner) Run(_ context.Context, _ []string, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, append([]string{name}, args...))
	f.mu.Unlock()
	return f.fn(name, args)
}

func (f *fakeRunner) callsTo(sub string) [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out [][]string
	for _, c := range f.calls {
		if strings.Contains(strings.Join(c, " "), sub) {
			out = append(out, c)
		}
	}
	return out
}

type fakePrompter struct {
	mu      sync.Mutex
	answer  bool
	prompts []string
}

func (p *fakePrompter) Confirm(prompt string) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prompts = append(p.prompts, prompt)
	return p.answer, nil
}

func hasArg(args []string, a string) bool {
	for _, x := range args {
		if x == a {
			return true
		}
	}
	return false
}

func argAfter(args []string, flag string) string {
	for i, x := range args {
		if x == flag && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

// stsFake answers `aws sts assume-role`, returning a different key for
// read-only (policy attached) and elevated (no policy) sessions.
func stsFake(name string, args []string) ([]byte, error) {
	if name != "aws" {
		return nil, errors.New("kubectl: not installed")
	}
	key := "ASIAELEVATEDKEY00001"
	if hasArg(args, "--policy") {
		key = "ASIAREADONLYKEY00001"
	}
	return []byte(fmt.Sprintf(`{"Credentials":{"AccessKeyId":%q,"SecretAccessKey":"s3cr3t-%s","SessionToken":"tok-%s","Expiration":"2030-01-01T00:00:00Z"}}`, key, key, key)), nil
}

// ------------------------------------------------- helper process ----

// TestHelperProcess is not a real test: Run re-executes the test binary as the
// child command so the whole exec path is exercised end to end.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("KEYHOLE_TEST_HELPER") != "1" {
		return
	}
	args := os.Args
	for len(args) > 0 && args[0] != "--" {
		args = args[1:]
	}
	if len(args) < 3 {
		os.Exit(90)
	}
	mode, out := args[1], args[2]
	switch mode {
	case "snapshot":
		creds, _ := os.ReadFile(os.Getenv("AWS_SHARED_CREDENTIALS_FILE"))
		kube, _ := os.ReadFile(os.Getenv("KUBECONFIG"))
		b, _ := json.Marshal(map[string]any{"env": os.Environ(), "creds": string(creds), "kube": string(kube)})
		_ = os.WriteFile(out, b, 0o600)
		os.Exit(3)
	case "sleep":
		_ = os.WriteFile(out, []byte(os.Getenv("KEYHOLE_SESSION_DIR")), 0o600)
		time.Sleep(60 * time.Second)
		os.Exit(0)
	}
	os.Exit(91)
}

func helperOptions(t *testing.T, mode, out string) Options {
	t.Helper()
	var stderr bytes.Buffer
	return Options{
		Command: []string{os.Args[0], "-test.run=^TestHelperProcess$", "--", mode, out},
		Environ: append(os.Environ(),
			"KEYHOLE_TEST_HELPER=1",
			"AWS_ACCESS_KEY_ID=AKIAAMBIENTKEY000001",
			"AWS_SECRET_ACCESS_KEY=ambient-secret",
			"AWS_PROFILE=prod",
			"GH_TOKEN=ghp_ambient",
		),
		Home:      t.TempDir(),
		WorkDir:   t.TempDir(),
		Stderr:    &stderr,
		runner:    &fakeRunner{fn: stsFake},
		prompter:  &fakePrompter{},
		signals:   make(chan os.Signal, 1),
		noSandbox: true,
	}
}

// ---------------------------------------------------------- session ----

func TestSessionDirIsPrivateAndRemovedOnClose(t *testing.T) {
	s, err := NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(filepath.Base(s.Dir), "keyhole-") {
		t.Errorf("unexpected session dir name %s", s.Dir)
	}
	st, err := os.Stat(s.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o700 {
		t.Errorf("session dir mode = %v, want 0700", st.Mode().Perm())
	}
	if err := writeFileAtomic(s.Path("aws", "credentials"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(s.Path("aws", "credentials"), []byte("y"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(s.Path("aws", "credentials")); string(b) != "y" {
		t.Errorf("atomic replace failed: %q", b)
	}
	if entries, _ := os.ReadDir(s.Path("aws")); len(entries) != 1 {
		t.Errorf("temp files left behind: %v", entries)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.Dir); !os.IsNotExist(err) {
		t.Errorf("session dir still exists after Close: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

func TestRunStripsAmbientCredentialsAndCleansUp(t *testing.T) {
	out := filepath.Join(t.TempDir(), "snapshot.json")
	o := helperOptions(t, "snapshot", out)

	code := Run(context.Background(), o)
	if code != 3 {
		t.Fatalf("exit code = %d, want child's 3; stderr:\n%s", code, o.Stderr)
	}
	var snap struct {
		Env   []string `json:"env"`
		Creds string   `json:"creds"`
		Kube  string   `json:"kube"`
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &snap); err != nil {
		t.Fatal(err)
	}
	dir := lookupEnv(snap.Env, "KEYHOLE_SESSION_DIR")
	if dir == "" {
		t.Fatal("KEYHOLE_SESSION_DIR not set in child")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("session dir %s not removed after exit", dir)
	}
	for _, k := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_PROFILE", "GH_TOKEN"} {
		if v := lookupEnv(snap.Env, k); v != "" {
			t.Errorf("ambient %s leaked into child: %q", k, v)
		}
	}
	for k, want := range map[string]string{
		"AWS_SHARED_CREDENTIALS_FILE": filepath.Join(dir, "aws", "credentials"),
		"AWS_CONFIG_FILE":             filepath.Join(dir, "aws", "config"),
		"KUBECONFIG":                  filepath.Join(dir, "kube", "config"),
		"AWS_EC2_METADATA_DISABLED":   "true",
	} {
		if got := lookupEnv(snap.Env, k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if strings.Contains(snap.Creds, "aws_access_key_id") || !strings.Contains(snap.Creds, "No AWS credentials") {
		t.Errorf("without --aws-role the credentials file must be empty, got:\n%s", snap.Creds)
	}
	if !strings.Contains(snap.Kube, `"contexts": []`) {
		t.Errorf("kubectl unavailable => empty kubeconfig, got:\n%s", snap.Kube)
	}
}

func TestRunCleansUpOnSIGTERM(t *testing.T) {
	out := filepath.Join(t.TempDir(), "dir.txt")
	o := helperOptions(t, "sleep", out)

	done := make(chan int, 1)
	go func() { done <- Run(context.Background(), o) }()

	var dir string
	deadline := time.Now().Add(20 * time.Second)
	for dir == "" && time.Now().Before(deadline) {
		if b, err := os.ReadFile(out); err == nil && len(b) > 0 {
			dir = string(b)
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if dir == "" {
		t.Fatal("child never started")
	}
	o.signals <- syscall.SIGTERM

	select {
	case code := <-done:
		if code == 0 {
			t.Errorf("exit code 0 after SIGTERM")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Run did not return after SIGTERM")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("session dir %s not removed after SIGTERM", dir)
	}
}

func TestRunRejectsBadOptions(t *testing.T) {
	var stderr bytes.Buffer
	for _, o := range []Options{
		{Command: nil},
		{Command: []string{"x"}, Profile: "admin"},
		{Command: []string{"x"}, AWSRole: "role/foo"},
		{Command: []string{"x"}, K8sSA: "no-slash"},
	} {
		o.Stderr = &stderr
		if code := Run(context.Background(), o); code != 2 {
			t.Errorf("%+v: exit %d, want 2", o, code)
		}
	}
}

// --------------------------------------------------------------- env ----

func TestChildEnvStripsCredentialsCaseInsensitively(t *testing.T) {
	s := &Session{Dir: filepath.Join("tmp", "keyhole-x")}
	env := childEnv([]string{
		"PATH=/usr/bin", "AWS_REGION=eu-west-1", "=C:=C:\\work",
		"AWS_ACCESS_KEY_ID=AKIA", "aws_secret_access_key=x", "AWS_SESSION_TOKEN=t",
		"KUBECONFIG=/home/u/.kube/prod", "GITHUB_TOKEN=g", "SSH_AUTH_SOCK=/tmp/agent",
		"GOOGLE_APPLICATION_CREDENTIALS=/k.json", "AWS_CONTAINER_CREDENTIALS_FULL_URI=http://x",
	}, sessionEnv(s, ProfileReadOnly))
	joined := strings.Join(env, "\n")
	for _, bad := range []string{"AKIA", "aws_secret_access_key", "AWS_SESSION_TOKEN", ".kube/prod", "GITHUB_TOKEN", "SSH_AUTH_SOCK", "/k.json", "FULL_URI"} {
		if strings.Contains(joined, bad) {
			t.Errorf("child env still contains %q", bad)
		}
	}
	for _, keep := range []string{"PATH=/usr/bin", "AWS_REGION=eu-west-1", "=C:=C:\\work", "KEYHOLE_PROFILE=readonly"} {
		if !strings.Contains(joined, keep) {
			t.Errorf("child env lost %q", keep)
		}
	}
}

// ------------------------------------------------------- kubeconfig ----

const ambientKube = `{
  "apiVersion": "v1", "kind": "Config", "current-context": "dev",
  "clusters": [
    {"name": "dev-cluster",  "cluster": {"server": "https://dev.example:6443", "certificate-authority-data": "REVWQ0E="}},
    {"name": "prod-cluster", "cluster": {"server": "https://prod.example:6443"}},
    {"name": "stg-cluster",  "cluster": {"server": "https://stg.example:6443"}}
  ],
  "contexts": [
    {"name": "dev",  "context": {"cluster": "dev-cluster",  "user": "dev-user", "namespace": "team"}},
    {"name": "prod", "context": {"cluster": "prod-cluster", "user": "prod-admin"}},
    {"name": "stg",  "context": {"cluster": "stg-cluster",  "user": "stg-user"}}
  ],
  "users": [
    {"name": "dev-user",   "user": {"exec": {"apiVersion": "client.authentication.k8s.io/v1beta1", "command": "aws", "args": ["eks", "get-token", "--cluster-name", "dev"]}}},
    {"name": "prod-admin", "user": {"token": "PROD-ADMIN-TOKEN"}},
    {"name": "stg-user",   "user": {"client-key-data": "U1RHLUtFWQ=="}}
  ]
}`

func TestStripKubeconfigKeepsOnlyCurrentContext(t *testing.T) {
	out, err := StripKubeconfig([]byte(ambientKube), "")
	if err != nil {
		t.Fatal(err)
	}
	var cfg kubeConfig
	if err := json.Unmarshal(out, &cfg); err != nil {
		t.Fatalf("output is not a valid kubeconfig: %v\n%s", err, out)
	}
	if cfg.CurrentContext != "dev" || len(cfg.Contexts) != 1 || len(cfg.Clusters) != 1 || len(cfg.Users) != 1 {
		t.Fatalf("want exactly one context/cluster/user, got %s", out)
	}
	if cfg.Contexts[0].Context.Namespace != "team" || cfg.Clusters[0].Name != "dev-cluster" {
		t.Errorf("context not preserved: %s", out)
	}
	s := string(out)
	for _, leaked := range []string{"prod", "stg", "PROD-ADMIN-TOKEN", "U1RHLUtFWQ=="} {
		if strings.Contains(s, leaked) {
			t.Errorf("stripped kubeconfig still references %q:\n%s", leaked, s)
		}
	}
	// The exec plugin config (args list) must survive byte-for-byte.
	if !strings.Contains(s, `"get-token"`) || !strings.Contains(s, "REVWQ0E=") {
		t.Errorf("user exec config or CA data lost:\n%s", s)
	}

	named, err := StripKubeconfig([]byte(ambientKube), "stg")
	if err != nil || !strings.Contains(string(named), "stg.example") || strings.Contains(string(named), "dev.example") {
		t.Errorf("named context: err=%v\n%s", err, named)
	}
	if _, err := StripKubeconfig([]byte(ambientKube), "nope"); !errors.Is(err, ErrNoKubeContext) {
		t.Errorf("unknown context: err=%v", err)
	}
}

func TestEmptyKubeconfigIsValidAndGrantsNothing(t *testing.T) {
	var cfg kubeConfig
	if err := json.Unmarshal(EmptyKubeconfig(), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Kind != "Config" || len(cfg.Contexts)+len(cfg.Clusters)+len(cfg.Users) != 0 || cfg.CurrentContext != "" {
		t.Errorf("unexpected empty kubeconfig %+v", cfg)
	}
}

func TestKubeProviderModes(t *testing.T) {
	r := &fakeRunner{fn: func(name string, args []string) ([]byte, error) {
		switch {
		case hasArg(args, "view"):
			return []byte(ambientKube), nil
		case hasArg(args, "token"):
			return []byte("SA-TOKEN-123\n"), nil
		}
		return nil, errors.New("unexpected")
	}}
	ctx := context.Background()

	// --k8s-sa: standalone token kubeconfig.
	k := &KubeProvider{Runner: r, SA: "ci/deployer", ElevatedSA: "ci/admin"}
	cfg, desc, _, err := k.Render(ctx, false, 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	mint := r.callsTo("create token")
	if len(mint) != 1 || !hasArg(mint[0], "deployer") || argAfter(mint[0], "-n") != "ci" || !hasArg(mint[0], "--duration=1800s") {
		t.Errorf("kubectl create token invocation: %v", mint)
	}
	s := string(cfg)
	if !strings.Contains(s, "SA-TOKEN-123") || !strings.Contains(s, "dev.example") || strings.Contains(s, "prod.example") ||
		strings.Contains(s, "get-token") || !strings.Contains(s, `"namespace": "ci"`) || !strings.Contains(desc, "ci/deployer") {
		t.Errorf("token kubeconfig:\n%s", s)
	}

	// Elevation mints from the elevated SA; durations below 10m are raised.
	if _, desc, _, err := k.Render(ctx, true, time.Minute); err != nil || !strings.Contains(desc, "ci/admin") {
		t.Errorf("elevated render: %v %s", err, desc)
	}
	if last := r.callsTo("create token"); !hasArg(last[len(last)-1], "admin") || !hasArg(last[len(last)-1], "--duration=600s") {
		t.Errorf("elevated mint: %v", last)
	}

	// Strict without SA: empty, and kubectl is never consulted.
	r2 := &fakeRunner{fn: func(string, []string) ([]byte, error) { t.Error("kubectl called in strict mode"); return nil, nil }}
	cfg, _, _, _ = (&KubeProvider{Runner: r2, Strict: true}).Render(ctx, false, time.Hour)
	if !bytes.Equal(cfg, EmptyKubeconfig()) {
		t.Errorf("strict mode must produce an empty kubeconfig:\n%s", cfg)
	}

	// No SA, not strict: stripped single context.
	cfg, desc, _, _ = (&KubeProvider{Runner: r}).Render(ctx, false, time.Hour)
	if strings.Contains(string(cfg), "prod.example") || !strings.Contains(desc, "dev") {
		t.Errorf("stripped render: %s\n%s", desc, cfg)
	}
}

// --------------------------------------------------------------- AWS ----

func TestReadOnlySessionPolicy(t *testing.T) {
	p := ReadOnlySessionPolicy()
	if len(p) >= 2048 {
		t.Errorf("session policy is %d chars; AWS limit is 2048", len(p))
	}
	if strings.ContainsAny(p, " \n\t") {
		t.Errorf("policy should be compact JSON: %s", p)
	}
	var doc policyDocument
	if err := json.Unmarshal([]byte(p), &doc); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if doc.Version != "2012-10-17" || len(doc.Statement) != 2 {
		t.Fatalf("unexpected document: %+v", doc)
	}
	allow, deny := doc.Statement[0], doc.Statement[1]
	if allow.Effect != "Allow" || allow.Resource != "*" ||
		strings.Join(allow.Action, ",") != "*:Describe*,*:Get*,*:List*" {
		t.Errorf("allow statement: %+v", allow)
	}
	for _, a := range allow.Action {
		if !strings.HasPrefix(a, "*:Describe") && !strings.HasPrefix(a, "*:Get") && !strings.HasPrefix(a, "*:List") {
			t.Errorf("non read-only action allowed: %s", a)
		}
	}
	if deny.Effect != "Deny" {
		t.Errorf("second statement must be a Deny: %+v", deny)
	}
	for _, must := range []string{"secretsmanager:GetSecretValue", "ssm:GetParameter*", "sts:GetSessionToken"} {
		if !hasArg(deny.Action, must) {
			t.Errorf("deny statement missing %s", must)
		}
	}
}

func TestAWSProviderAssumeRole(t *testing.T) {
	r := &fakeRunner{fn: stsFake}
	p := &AWSProvider{RoleARN: "arn:aws:iam::123456789012:role/Dev", Runner: r, User: `CORP\jane doe`,
		now: func() time.Time { return time.Unix(1700000000, 0) }}

	c, err := p.AssumeRole(context.Background(), true, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	call := r.calls[0]
	if call[0] != "aws" || argAfter(call, "--role-arn") != p.RoleARN || argAfter(call, "--duration-seconds") != "900" {
		t.Errorf("assume-role call: %v", call)
	}
	if argAfter(call, "--policy") != ReadOnlySessionPolicy() {
		t.Errorf("read-only call must carry the inline session policy: %v", call)
	}
	if name := argAfter(call, "--role-session-name"); name != "keyhole-ro-CORPjanedoe-1700000000" {
		t.Errorf("session name = %q", name)
	}
	if c.AccessKeyID != "ASIAREADONLYKEY00001" || c.Expiration.Year() != 2030 {
		t.Errorf("credentials: %+v", c)
	}

	if _, err := p.AssumeRole(context.Background(), false, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if hasArg(r.calls[1], "--policy") || argAfter(r.calls[1], "--duration-seconds") != "43200" {
		t.Errorf("elevated call must not carry a policy and is capped at 12h: %v", r.calls[1])
	}

	file := string(renderAWSCredentials(c, "baseline"))
	for _, want := range []string{"[default]", "aws_access_key_id = ASIAREADONLYKEY00001", "aws_session_token = tok-", "expires: 2030-01-01T00:00:00Z"} {
		if !strings.Contains(file, want) {
			t.Errorf("credentials file missing %q:\n%s", want, file)
		}
	}
}

// ----------------------------------------------------------- sandbox ----

func TestSeatbeltProfile(t *testing.T) {
	// Paths are macOS-style literals so the generator is tested identically on
	// every OS; defaultDenyPaths is covered separately with native paths.
	cfg := SandboxConfig{
		Home:       "/Users/me",
		SessionDir: "/private/var/folders/xy/T/keyhole-123",
		WorkDir:    "/Users/me",
		DenyPaths: []string{
			"/Users/me/.aws", "/Users/me/.kube", "/Users/me/.ssh", "/Users/me/.config/gcloud", "/Users/me/.config/gh",
			"/Users/me/kc/a.yaml", "/etc/kube/b.yaml", `/Users/me/odd "dir"/cfg`,
		},
	}
	p := SeatbeltProfile(cfg)

	if !strings.HasPrefix(p, "(version 1)\n(allow default)\n") {
		t.Errorf("profile header:\n%s", p)
	}
	for _, sub := range []string{".aws", ".kube", ".ssh", ".config/gcloud", ".config/gh"} {
		want := `(subpath "/Users/me/` + sub + `")`
		if !strings.Contains(p, want) {
			t.Errorf("missing deny for %s:\n%s", want, p)
		}
	}
	for _, extra := range []string{"kc/a.yaml", "/etc/kube/b.yaml", `odd \"dir\"`} {
		if !strings.Contains(p, extra) {
			t.Errorf("ambient path %s not denied / escaped:\n%s", extra, p)
		}
	}
	if !strings.Contains(p, "(deny file-read* file-write*") {
		t.Errorf("deny rule must cover reads and writes:\n%s", p)
	}
	// Last match wins in SBPL: cwd allow < deny < session allow.
	iCwd := strings.Index(p, `(allow file-read* (subpath "/Users/me"))`)
	iDeny := strings.Index(p, "(deny file-read*")
	iSess := strings.Index(p, `(allow file-read* file-write* (subpath "/private/var/folders/xy/T/keyhole-123"))`)
	if iCwd < 0 || iDeny < 0 || iSess < 0 || !(iCwd < iDeny && iDeny < iSess) {
		t.Errorf("rule order must be cwd-allow(%d) < deny(%d) < session-allow(%d):\n%s", iCwd, iDeny, iSess, p)
	}
}

func TestDefaultDenyPaths(t *testing.T) {
	home := t.TempDir()
	other := t.TempDir()
	kcA, kcB := filepath.Join(other, "a.yaml"), filepath.Join(other, "b.yaml")
	got := defaultDenyPaths(home, []string{
		"KUBECONFIG=" + kcA + string(os.PathListSeparator) + kcB + string(os.PathListSeparator),
		"AWS_SHARED_CREDENTIALS_FILE=" + filepath.Join(other, "creds"),
		"GOOGLE_APPLICATION_CREDENTIALS=relative/key.json", // not absolute: ignored
		"AWS_CONFIG_FILE=" + filepath.Join(home, ".aws", "config"),
	})
	want := []string{
		filepath.Join(home, ".aws"), filepath.Join(home, ".kube"), filepath.Join(home, ".ssh"),
		filepath.Join(home, ".config", "gcloud"), filepath.Join(home, ".config", "gh"),
		filepath.Join(other, "creds"), filepath.Join(home, ".aws", "config"), kcA, kcB,
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("defaultDenyPaths:\n got %v\nwant %v", got, want)
	}
	if w := workDirWarning(SandboxConfig{WorkDir: filepath.Join(home, ".kube", "x"), DenyPaths: got}); len(w) != 1 {
		t.Errorf("expected a warning for a working dir inside ~/.kube, got %v", w)
	}
	if w := workDirWarning(SandboxConfig{WorkDir: home, DenyPaths: got}); len(w) != 0 {
		t.Errorf("$HOME as working dir is fine (denies still win), got %v", w)
	}
}

func TestBwrapArgs(t *testing.T) {
	cfg := SandboxConfig{WorkDir: "/work", DenyPaths: []string{"/h/.aws", "/h/.kube", "/h/creds.ini", "/h/.ssh"}}
	kind := func(p string) (bool, bool) {
		switch p {
		case "/h/.aws", "/h/.kube":
			return true, true
		case "/h/creds.ini":
			return true, false
		}
		return false, false
	}
	args := strings.Join(BwrapArgs(cfg, "/s/empty", []string{"claude", "--resume"}, kind), " ")
	for _, want := range []string{
		"--die-with-parent", "--new-session", "--unshare-pid --bind / / --dev-bind /dev /dev --proc /proc",
		"--ro-bind /s/empty /h/.aws", "--ro-bind /s/empty /h/.kube", "--ro-bind /dev/null /h/creds.ini",
		"--chdir /work", "-- claude --resume",
	} {
		if !strings.Contains(args, want) {
			t.Errorf("bwrap args missing %q:\n%s", want, args)
		}
	}
	if strings.Contains(args, "/h/.ssh") {
		t.Errorf("missing paths must be skipped:\n%s", args)
	}
	if !strings.HasSuffix(args, "-- claude --resume") {
		t.Errorf("command must come last: %s", args)
	}
}

// --------------------------------------------------------------- JIT ----

func TestSanitizeReason(t *testing.T) {
	in := "deploy\x1b[2J\x1b]0;pwned\x07 hotfix\r\n[keyhole] Approve? y" + string(rune(0x202e)) + strings.Repeat("x", 300)
	out := SanitizeReason(in)
	if strings.ContainsAny(out, "\x1b\x07\r\n") || strings.ContainsRune(out, 0x202e) {
		t.Errorf("control characters survived: %q", out)
	}
	if !strings.HasPrefix(out, "deploy [2J ]0;pwned hotfix [keyhole]") {
		t.Errorf("unexpected sanitized text: %q", out)
	}
	if n := len([]rune(out)); n > maxReasonLen+3 {
		t.Errorf("reason not truncated: %d runes", n)
	}
}

func readCreds(t *testing.T, s *Session) string {
	t.Helper()
	b, err := os.ReadFile(s.Path("aws", "credentials"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestElevationOverSocketSwapsAndReverts(t *testing.T) {
	s, err := NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	creds := &CredentialManager{
		Session:  s,
		AWS:      &AWSProvider{RoleARN: "arn:aws:iam::1:role/Dev", Runner: &fakeRunner{fn: stsFake}},
		Deadline: time.Now().Add(time.Hour),
	}
	if _, err := creds.Apply(context.Background(), false, time.Hour); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(readCreds(t, s), "ASIAREADONLYKEY00001") {
		t.Fatal("baseline must be the read-only key")
	}

	prompter := &fakePrompter{answer: false}
	var log bytes.Buffer
	elev := &Elevator{Creds: creds, Prompt: prompter, Log: &syncWriter{w: &log}, Min: 10 * time.Millisecond}
	defer elev.Close()
	l, err := ListenElevation(s.Dir)
	if err != nil {
		t.Skipf("unix sockets unavailable: %v", err)
	}
	defer l.Close()
	go elev.Serve(context.Background(), l)

	// Denied: nothing changes.
	resp, err := RequestElevation(s.Dir, ElevationRequest{Reason: "rotate certs\x1b[31m", Duration: "300ms"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.OK || !strings.Contains(resp.Message, "denied") || !strings.Contains(readCreds(t, s), "READONLY") {
		t.Fatalf("denied elevation changed state: %+v", resp)
	}
	if p := prompter.prompts[0]; strings.Contains(p, "\x1b") || !strings.Contains(p, "rotate certs") || !strings.Contains(p, "[y/N]") {
		t.Errorf("prompt not sanitized or malformed: %q", p)
	}

	// Approved: files are swapped in place, then revert on their own.
	prompter.mu.Lock()
	prompter.answer = true
	prompter.mu.Unlock()
	resp, err = RequestElevation(s.Dir, ElevationRequest{Reason: "apply migration", Duration: "300ms"})
	if err != nil || !resp.OK {
		t.Fatalf("approved elevation failed: %+v %v", resp, err)
	}
	if !strings.Contains(readCreds(t, s), "ASIAELEVATEDKEY00001") {
		t.Fatal("credentials file was not swapped to the elevated key")
	}
	if !strings.Contains(resp.Message, "STS minimum lifetime") {
		t.Errorf("response should explain the 15m STS floor: %s", resp.Message)
	}
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(readCreds(t, s), "READONLY") {
		if time.Now().After(deadline) {
			t.Fatal("credentials did not revert to baseline after the elevation window")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Missing reason and bad duration are rejected without prompting.
	n := len(prompter.prompts)
	if r, _ := RequestElevation(s.Dir, ElevationRequest{Reason: "  \x1b "}); r.OK {
		t.Error("empty reason accepted")
	}
	if r, _ := RequestElevation(s.Dir, ElevationRequest{Reason: "x", Duration: "soon"}); r.OK {
		t.Error("bad duration accepted")
	}
	if len(prompter.prompts) != n {
		t.Error("invalid requests must not reach the user prompt")
	}
}

func TestElevationRequiresSomethingToElevate(t *testing.T) {
	e := &Elevator{Creds: &CredentialManager{Kube: &KubeProvider{SA: "a/b"}}, Prompt: &fakePrompter{answer: true}}
	if r := e.Handle(ElevationRequest{Reason: "x"}); r.OK || !strings.Contains(r.Message, "nothing to elevate") {
		t.Errorf("got %+v", r)
	}
	e = &Elevator{Creds: &CredentialManager{AWS: &AWSProvider{}}, Elevated: true, Prompt: &fakePrompter{answer: true}}
	if r := e.Handle(ElevationRequest{Reason: "x"}); r.OK || !strings.Contains(r.Message, "already") {
		t.Errorf("got %+v", r)
	}
}

type syncWriter struct {
	mu sync.Mutex
	w  *bytes.Buffer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

// --------------------------------------------------------------- MCP ----

func TestMCPServer(t *testing.T) {
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"request_elevation","arguments":{"reason":"terraform apply","duration":"15m"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"other","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"resources/list"}`,
		`not json`,
	}, "\n") + "\n"

	var got ElevationRequest
	var out bytes.Buffer
	err := ServeMCP(strings.NewReader(in), &out, "test", func(r ElevationRequest) (ElevationResponse, error) {
		got = r
		return ElevationResponse{OK: true, Message: "elevated until later"}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var resps []map[string]any
	sc := bufio.NewScanner(&out)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("bad response line %q: %v", sc.Text(), err)
		}
		resps = append(resps, m)
	}
	if len(resps) != 6 {
		t.Fatalf("want 6 responses (notification gets none), got %d: %s", len(resps), out.String())
	}
	init := resps[0]["result"].(map[string]any)
	if init["protocolVersion"] != "2025-03-26" || init["serverInfo"].(map[string]any)["name"] != "keyhole" {
		t.Errorf("initialize: %v", init)
	}
	tools := resps[1]["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 1 || tools[0].(map[string]any)["name"] != "request_elevation" {
		t.Errorf("tools/list: %v", tools)
	}
	call := resps[2]["result"].(map[string]any)
	if call["isError"] != false || !strings.Contains(fmt.Sprint(call["content"]), "elevated until later") {
		t.Errorf("tools/call: %v", call)
	}
	if got.Reason != "terraform apply" || got.Duration != "15m" {
		t.Errorf("forwarded request: %+v", got)
	}
	for i, code := range map[int]float64{3: -32602, 4: -32601, 5: -32700} {
		if e, ok := resps[i]["error"].(map[string]any); !ok || e["code"] != code {
			t.Errorf("response %d: want error %v, got %v", i, code, resps[i])
		}
	}
}
